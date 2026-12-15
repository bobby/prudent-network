//! Durable floor for one independently pinned transparency log.

use std::{path::Path, sync::Mutex};

use prudent_core::clock::{DecisionTime, DecisionTimeError};
use prudent_core::transparency::CheckpointRef;
use rusqlite::{params, Connection, TransactionBehavior};
use sha2::{Digest, Sha256};
use sigstore_merkle::verify_consistency_proof;
use sigstore_types::Sha256Hash;

use super::{
    cache::{checkpoint_window, observation_advances, DISASTER_TTL_SECS, NOMINAL_TTL_SECS},
    proof::{check_checkpoint_matches, MAX_CHECKPOINT_BYTES},
    verify_signed_checkpoint, CacheStats, LogId, PinnedContentLog, ProofError, RekorError,
    STHCache, STHError, STHLookup, SignedCheckpoint,
};
use crate::verifier::{
    status_history::{blob, durability, initialize_database, open_database, sync_new_database},
    StatusError,
};

const APP_ID: i64 = 0x50434c31;
const SCHEMA: &str = include_str!("../../../../spec/local/checkpoint-history.sql");
pub const MAX_CONSISTENCY_HASHES: usize = 65;
const MAX_ANCESTORS: i64 = 32;

#[derive(Debug, thiserror::Error)]
pub enum CheckpointHistoryError {
    #[error("protected checkpoint storage: {0}")]
    Storage(#[from] StatusError),
    #[error("checkpoint database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("checkpoint history has invalid {0}")]
    Format(&'static str),
    #[error("checkpoint history unavailable")]
    Unavailable,
    #[error("checkpoint history belongs to a different log")]
    LogMismatch,
    #[error("checkpoint note rejected: {0}")]
    Note(#[from] ProofError),
    #[error("checkpoint advance rejected: {0}")]
    Advance(#[from] STHError),
    #[error("checkpoint observation clock: {0}")]
    Clock(#[from] DecisionTimeError),
    #[error("checkpoint consistency proof exceeds its size limit")]
    ProofTooLong,
    #[error("checkpoint consistency proof rejected")]
    Consistency,
    #[error(transparent)]
    Receipt(#[from] RekorError),
}

struct Store {
    connection: Connection,
    poisoned: bool,
}

/// One configured log's authenticated durable checkpoint. Every advance is
/// checked against the committed floor under the write transaction, including
/// observations made through other handles or processes.
pub struct CheckpointHistory {
    pin: PinnedContentLog,
    store: Mutex<Store>,
}

impl CheckpointHistory {
    pub(super) fn log_id(&self) -> LogId {
        self.pin.id()
    }

    pub(super) fn origin(&self) -> &str {
        self.pin.origin()
    }

    /// Initialize a new floor from an operator-provisioned signed note and
    /// its trusted observation time. An existing file is never overwritten.
    pub fn initialize(
        path: &Path,
        pin: &PinnedContentLog,
        note: &[u8],
        observed_at: u64,
    ) -> Result<(), CheckpointHistoryError> {
        let checkpoint = authenticate(pin, note, observed_at)?;
        let clock = observation_value(observed_at)?;
        let (mut connection, file) = initialize_database(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APP_ID)?;
        tx.pragma_update(None, "user_version", 1)?;
        tx.execute(
            "INSERT INTO prudent_checkpoint (id, log_id, note, observed_at) VALUES (1, ?1, ?2, ?3)",
            params![pin.id().0.as_slice(), checkpoint.note_bytes, clock],
        )?;
        tx.commit()?;
        sync_new_database(path, connection, file)?;
        Ok(())
    }

    /// Open an existing floor and authenticate its retained record. A corrupt,
    /// empty, or missing store cannot become a new floor by opening it.
    pub fn open_existing(
        path: &Path,
        pin: PinnedContentLog,
    ) -> Result<Self, CheckpointHistoryError> {
        let connection = open_database(path)?;
        validate_schema(&connection)?;
        durability(&connection)?;
        let check: String = connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if check != "ok" {
            return Err(CheckpointHistoryError::Format("database integrity"));
        }
        let tx = connection.unchecked_transaction()?;
        let head = read(&tx, &pin)?;
        verify_ancestry(&tx, reference(&head), 0, |_, _| {})?;
        tx.commit()?;
        Ok(Self {
            pin,
            store: Mutex::new(Store {
                connection,
                poisoned: false,
            }),
        })
    }

    /// Return the authenticated floor even if its original observation expired.
    /// Call `lookup` when deciding whether it still supplies authority.
    pub fn current(&self) -> Result<SignedCheckpoint, CheckpointHistoryError> {
        let store = self
            .store
            .lock()
            .map_err(|_| CheckpointHistoryError::Unavailable)?;
        if store.poisoned {
            return Err(CheckpointHistoryError::Unavailable);
        }
        read(&store.connection, &self.pin)
    }

    /// Fingerprint the authenticated logical state for exact recovery comparison.
    /// The encoding is specified in ADR-0165.
    pub fn durable_fingerprint(&self) -> Result<[u8; 32], CheckpointHistoryError> {
        let store = self
            .store
            .lock()
            .map_err(|_| CheckpointHistoryError::Unavailable)?;
        if store.poisoned {
            return Err(CheckpointHistoryError::Unavailable);
        }
        let tx = store.connection.unchecked_transaction()?;
        let head = read(&tx, &self.pin)?;
        let mut digest = Sha256::new();
        digest.update(b"prudent-checkpoint-history-fingerprint-v1\0");
        digest.update(self.pin.id().0);
        digest.update(head.observed_at.to_be_bytes());
        digest.update((head.note_bytes.len() as u32).to_be_bytes());
        digest.update(&head.note_bytes);
        verify_ancestry(&tx, reference(&head), 0, |ancestor, proof| {
            digest.update(ancestor.tree_size.to_be_bytes());
            digest.update(ancestor.root_hash);
            digest.update((proof.len() as u32).to_be_bytes());
            digest.update(proof);
        })?;
        tx.commit()?;
        Ok(digest.finalize().into())
    }

    pub fn lookup(&self, now_secs: u64) -> Result<STHLookup, CheckpointHistoryError> {
        Ok(checkpoint_window(
            self.current()?,
            now_secs,
            NOMINAL_TTL_SECS,
        ))
    }

    fn read_receipt(
        &self,
        requested: &CheckpointRef,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, CheckpointHistoryError> {
        let store = self
            .store
            .lock()
            .map_err(|_| CheckpointHistoryError::Unavailable)?;
        if store.poisoned {
            return Err(CheckpointHistoryError::Unavailable);
        }
        // The signed head and links must come from the same SQLite snapshot.
        let tx = store.connection.unchecked_transaction()?;
        let head = read(&tx, &self.pin)?;
        let (head, deadline) = checkpoint_window(head, now_secs, ttl_secs).require_fresh()?;
        let mut proven = reference(&head);
        if requested.tree_size < proven.tree_size {
            proven = verify_ancestry(&tx, proven, requested.tree_size, |_, _| {})?;
        }
        check_checkpoint_matches(requested, proven.tree_size, &proven.root_hash)
            .map_err(RekorError::from)?;
        tx.commit()?;
        Ok(deadline)
    }

    fn retained_receipt_deadline(
        &self,
        log: &LogId,
        requested: &CheckpointRef,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<u64, RekorError> {
        if *log != self.pin.id() {
            return Err(RekorError::NoCachedSTH);
        }
        self.read_receipt(requested, now_secs, ttl_secs)
            .map_err(|error| match error {
                CheckpointHistoryError::Receipt(error) => error,
                error => {
                    tracing::error!(%error, "could not authenticate the retained checkpoint chain");
                    RekorError::STHUnavailable
                }
            })
    }

    /// Verify a signed observation and its append-only path to the current
    /// floor. An unchanged root preserves the previously recorded deadline.
    pub fn observe(
        &self,
        note: &[u8],
        consistency_path: &[[u8; 32]],
        time: DecisionTime,
    ) -> Result<SignedCheckpoint, CheckpointHistoryError> {
        if consistency_path.len() > MAX_CONSISTENCY_HASHES {
            return Err(CheckpointHistoryError::ProofTooLong);
        }
        let mut next = authenticate(&self.pin, note, time.interval()?.earliest_ms() / 1_000)?;
        let mut store = self
            .store
            .lock()
            .map_err(|_| CheckpointHistoryError::Unavailable)?;
        if store.poisoned {
            return Err(CheckpointHistoryError::Unavailable);
        }
        let tx = store
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = read(&tx, &self.pin)?;
        if !observation_advances(&current, &next)? {
            tx.commit()?;
            return Ok(current);
        }

        verify_edge(&reference(&current), &reference(&next), consistency_path)?;
        if current.tree_size != 0 {
            tx.execute(
                "INSERT INTO prudent_checkpoint_ancestor (tree_size, root_hash, proof) VALUES (?1, ?2, ?3)",
                params![
                    current.tree_size.to_be_bytes().as_slice(),
                    current.root_hash.as_slice(),
                    consistency_path.as_flattened(),
                ],
            )?;
            tx.execute(
                "DELETE FROM prudent_checkpoint_ancestor WHERE tree_size IN (
                    SELECT tree_size FROM prudent_checkpoint_ancestor
                    ORDER BY tree_size DESC LIMIT -1 OFFSET ?1
                )",
                [MAX_ANCESTORS],
            )?;
        }

        let interval = time.interval()?;
        next.observed_at = interval.earliest_ms() / 1_000;
        checkpoint_window(next.clone(), interval.latest_ms() / 1_000, NOMINAL_TTL_SECS)
            .require_fresh()?;
        tx.execute(
            "UPDATE prudent_checkpoint SET note = ?1, observed_at = ?2 WHERE id = 1",
            params![next.note_bytes, observation_value(next.observed_at)?],
        )?;
        if let Err(error) = tx.commit() {
            store.poisoned = true;
            return Err(error.into());
        }
        Ok(next)
    }
}

impl STHCache for CheckpointHistory {
    fn lookup(&self, log: &LogId, now_secs: u64) -> STHLookup {
        if *log != self.pin.id() {
            return STHLookup::Missing;
        }
        self.lookup(now_secs).unwrap_or_else(|error| {
            tracing::error!(%error, "could not read the configured checkpoint history");
            STHLookup::Unavailable
        })
    }

    fn receipt_deadline(
        &self,
        log: &LogId,
        requested: &CheckpointRef,
        now_secs: u64,
    ) -> Result<u64, RekorError> {
        self.retained_receipt_deadline(log, requested, now_secs, NOMINAL_TTL_SECS)
    }

    fn disaster_receipt_deadline(
        &self,
        log: &LogId,
        requested: &CheckpointRef,
        now_secs: u64,
    ) -> Result<u64, RekorError> {
        self.retained_receipt_deadline(log, requested, now_secs, DISASTER_TTL_SECS)
    }

    fn advance(&self, _log: &LogId, _new: SignedCheckpoint) -> Result<(), STHError> {
        Err(STHError::ProofRequired)
    }

    fn cache_stats(&self) -> CacheStats {
        CacheStats {
            entries: usize::from(self.current().is_ok()),
        }
    }
}

pub(super) fn reference(checkpoint: &SignedCheckpoint) -> CheckpointRef {
    CheckpointRef {
        tree_size: checkpoint.tree_size,
        root_hash: checkpoint.root_hash,
    }
}

pub(super) fn verify_edge(
    older: &CheckpointRef,
    newer: &CheckpointRef,
    path: &[[u8; 32]],
) -> Result<(), CheckpointHistoryError> {
    let hashes: Vec<_> = path.iter().copied().map(Sha256Hash::from_bytes).collect();
    verify_consistency_proof(
        older.tree_size,
        newer.tree_size,
        &hashes,
        &Sha256Hash::from_bytes(older.root_hash),
        &Sha256Hash::from_bytes(newer.root_hash),
    )
    .map_err(|_| CheckpointHistoryError::Consistency)
}

fn verify_ancestry(
    connection: &Connection,
    mut proven: CheckpointRef,
    through_size: u64,
    mut visit: impl FnMut(&CheckpointRef, &[u8]),
) -> Result<CheckpointRef, CheckpointHistoryError> {
    let mut statement = connection.prepare(
        "SELECT tree_size, root_hash, proof FROM prudent_checkpoint_ancestor
         ORDER BY tree_size DESC LIMIT ?1",
    )?;
    let mut rows = statement.query([MAX_ANCESTORS + 1])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        count += 1;
        if count > MAX_ANCESTORS {
            return Err(CheckpointHistoryError::Format("ancestor count"));
        }
        let tree_size = u64::from_be_bytes(
            blob(row, 0, 8)?
                .try_into()
                .map_err(|_| CheckpointHistoryError::Format("ancestor size"))?,
        );
        if tree_size == 0 || tree_size >= proven.tree_size {
            return Err(CheckpointHistoryError::Format("ancestor order"));
        }
        if tree_size < through_size {
            break;
        }
        let root_hash = blob(row, 1, 32)?
            .try_into()
            .map_err(|_| CheckpointHistoryError::Format("ancestor root"))?;
        let proof = blob(row, 2, MAX_CONSISTENCY_HASHES * 32)?;
        let (path, remainder) = proof.as_chunks::<32>();
        if path.is_empty() || !remainder.is_empty() {
            return Err(CheckpointHistoryError::Format("ancestor proof"));
        }
        let older = CheckpointRef {
            tree_size,
            root_hash,
        };
        verify_edge(&older, &proven, path)?;
        visit(&older, &proof);
        proven = older;
    }
    Ok(proven)
}

fn observation_value(observed_at: u64) -> Result<i64, CheckpointHistoryError> {
    observed_at
        .checked_add(NOMINAL_TTL_SECS)
        .and_then(|deadline| deadline.checked_mul(1_000))
        .ok_or(CheckpointHistoryError::Format("observation deadline"))?;
    i64::try_from(observed_at).map_err(|_| CheckpointHistoryError::Format("observation time"))
}

fn authenticate(
    pin: &PinnedContentLog,
    note: &[u8],
    observed_at: u64,
) -> Result<SignedCheckpoint, CheckpointHistoryError> {
    Ok(verify_signed_checkpoint(
        note,
        pin.verifier_key(),
        Some(pin.origin()),
        observed_at,
    )?)
}

fn read(
    connection: &Connection,
    pin: &PinnedContentLog,
) -> Result<SignedCheckpoint, CheckpointHistoryError> {
    let (log, note, observed_at) = connection.query_row(
        "SELECT log_id, note, observed_at FROM prudent_checkpoint WHERE id = 1",
        [],
        |row| {
            Ok((
                blob(row, 0, 32)?,
                blob(row, 1, MAX_CHECKPOINT_BYTES)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )?;
    if log != pin.id().0 {
        return Err(CheckpointHistoryError::LogMismatch);
    }
    let observed_at = u64::try_from(observed_at)
        .map_err(|_| CheckpointHistoryError::Format("observation time"))?;
    authenticate(pin, &note, observed_at)
}

fn validate_schema(connection: &Connection) -> Result<(), CheckpointHistoryError> {
    let application: i64 =
        connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if application != APP_ID || version != 1 {
        return Err(CheckpointHistoryError::Format("application or version"));
    }
    let objects: i64 = connection.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'",
        [],
        |row| row.get(0),
    )?;
    let mut statement = connection.prepare(
        "SELECT sql FROM sqlite_schema WHERE type = 'table'
         AND name IN ('prudent_checkpoint', 'prudent_checkpoint_ancestor') ORDER BY name",
    )?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        actual.push(row.get::<_, String>(0)?);
    }
    let expected = SCHEMA
        .split("CREATE TABLE ")
        .skip(1)
        .map(|body| body.trim_end().trim_end_matches(';'));
    if objects != 2
        || actual.len() != 2
        || !actual
            .iter()
            .filter_map(|sql| sql.strip_prefix("CREATE TABLE "))
            .eq(expected)
    {
        return Err(CheckpointHistoryError::Format("table schema"));
    }
    Ok(())
}

#[cfg(all(test, not(madsim)))]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::SigningKey;
    use prudent_core::clock::FixedClock;
    use sigstore_merkle::tree::{hash_children, hash_leaf};

    use super::*;

    const ORIGIN: &str = "checkpoint.example/log";
    const NOW: u64 = 1_700_000_000;

    fn signer(seed: u8) -> (signed_note::Ed25519NoteSigner, PinnedContentLog) {
        let name = signed_note::KeyName::new(ORIGIN.to_owned()).unwrap();
        let key = SigningKey::from_bytes(&[seed; 32]);
        let encoded = signed_note::new_encoded_ed25519_verifier_key(&name, &key.verifying_key());
        (
            signed_note::Ed25519NoteSigner::new(name, key),
            PinnedContentLog::new(ORIGIN.into(), encoded).unwrap(),
        )
    }

    fn note(signer: &signed_note::Ed25519NoteSigner, size: u64, root: &Sha256Hash) -> Vec<u8> {
        let body = format!("{ORIGIN}\n{size}\n{}\n", STANDARD.encode(root.as_bytes()));
        let mut signed = signed_note::Note::new(body.as_bytes(), &[]).unwrap();
        signed.add_sigs(&[signer]).unwrap();
        signed.to_bytes()
    }

    #[test]
    fn reopening_preserves_the_first_observation_and_rejects_wrong_pins() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("checkpoint.sqlite");
        let (signer, pin) = signer(1);
        let signed = note(&signer, 1, &hash_leaf(b"a"));
        assert!(CheckpointHistory::open_existing(&path, pin.clone()).is_err());
        CheckpointHistory::initialize(&path, &pin, &signed, NOW).unwrap();
        assert!(CheckpointHistory::initialize(&path, &pin, &signed, NOW + 1).is_err());
        let expired = NOW + NOMINAL_TTL_SECS;
        let clock = FixedClock::new(expired * 1000);
        {
            let store = CheckpointHistory::open_existing(&path, pin.clone()).unwrap();
            assert_eq!(
                store
                    .observe(&signed, &[], clock.decision())
                    .unwrap()
                    .observed_at,
                NOW
            );
            assert_eq!(store.lookup(expired).unwrap(), STHLookup::Stale);
        }
        let store = CheckpointHistory::open_existing(&path, pin).unwrap();
        assert_eq!(store.current().unwrap().observed_at, NOW);
        let (_, foreign) = self::signer(2);
        assert!(matches!(
            CheckpointHistory::open_existing(&path, foreign),
            Err(CheckpointHistoryError::LogMismatch)
        ));
    }

    #[test]
    fn consistency_is_required_against_the_committed_floor_from_another_handle() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("checkpoint.sqlite");
        let (signer, pin) = signer(1);
        let a = hash_leaf(b"a");
        let b = hash_leaf(b"b");
        let c = hash_leaf(b"c");
        let ab = hash_children(&a, &b);
        let abc = hash_children(&ab, &c);
        let one = note(&signer, 1, &a);
        let two = note(&signer, 2, &ab);
        let three = note(&signer, 3, &abc);
        CheckpointHistory::initialize(&path, &pin, &one, NOW).unwrap();
        let first = CheckpointHistory::open_existing(&path, pin.clone()).unwrap();
        let second = CheckpointHistory::open_existing(&path, pin).unwrap();
        let clock = FixedClock::new((NOW + 1) * 1000);

        assert!(matches!(
            first.observe(&two, &[], clock.decision()),
            Err(CheckpointHistoryError::Consistency)
        ));
        assert!(matches!(
            first.observe(
                &two,
                &[[0; 32]; MAX_CONSISTENCY_HASHES + 1],
                clock.decision()
            ),
            Err(CheckpointHistoryError::ProofTooLong)
        ));
        first
            .observe(&two, &[*b.as_bytes()], clock.decision())
            .unwrap();
        assert_eq!(second.current().unwrap().tree_size, 2);

        assert!(matches!(
            second.observe(&three, &[*b.as_bytes(), *c.as_bytes()], clock.decision()),
            Err(CheckpointHistoryError::Consistency)
        ));
        assert!(matches!(
            second.observe(&one, &[], clock.decision()),
            Err(CheckpointHistoryError::Advance(
                STHError::NonMonotonicAdvance { .. }
            ))
        ));
        second
            .observe(&three, &[*c.as_bytes()], clock.decision())
            .unwrap();
        assert_eq!(first.current().unwrap().tree_size, 3);
    }

    #[test]
    fn durable_fingerprint_matches_go_history_witness() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("checkpoint.sqlite");
        let (signer, pin) = signer(0x71);
        let a = hash_leaf(b"a");
        let b = hash_leaf(b"b");
        let c = hash_leaf(b"c");
        let ab = hash_children(&a, &b);
        let abc = hash_children(&ab, &c);
        CheckpointHistory::initialize(&path, &pin, &note(&signer, 1, &a), NOW).unwrap();
        let store = CheckpointHistory::open_existing(&path, pin).unwrap();
        store
            .observe(
                &note(&signer, 2, &ab),
                &[*b.as_bytes()],
                FixedClock::new((NOW + 1) * 1000).decision(),
            )
            .unwrap();
        store
            .observe(
                &note(&signer, 3, &abc),
                &[*c.as_bytes()],
                FixedClock::new((NOW + 2) * 1000).decision(),
            )
            .unwrap();
        let expected =
            include_str!("../../../../spec/vectors/checkpoint/history-fingerprint.sha256");
        assert_eq!(
            crate::agents::common::hex_lower(&store.durable_fingerprint().unwrap()),
            expected.trim()
        );
    }

    #[test]
    fn committed_growth_survives_an_abrupt_process_exit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("checkpoint.sqlite");
        let (signer, pin) = signer(1);
        let initial = note(&signer, 1, &hash_leaf(b"a"));
        CheckpointHistory::initialize(&path, &pin, &initial, NOW).unwrap();
        let writer = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "transparency::checkpoint_history::tests::subprocess_checkpoint_writer",
                "--ignored",
            ])
            .env("PRUDENT_CHECKPOINT_TEST_STORE", &path)
            .status()
            .unwrap();
        assert_eq!(writer.code(), Some(77));
        let reopened = CheckpointHistory::open_existing(&path, pin).unwrap();
        let checkpoint = reopened.current().unwrap();
        assert_eq!(checkpoint.tree_size, 2);
        assert_eq!(checkpoint.observed_at, NOW + 1);
    }

    #[test]
    #[ignore = "subprocess fixture"]
    fn subprocess_checkpoint_writer() {
        let Some(path) = std::env::var_os("PRUDENT_CHECKPOINT_TEST_STORE") else {
            return;
        };
        let (signer, pin) = signer(1);
        let store = CheckpointHistory::open_existing(Path::new(&path), pin).unwrap();
        let a = hash_leaf(b"a");
        let b = hash_leaf(b"b");
        let two = note(&signer, 2, &hash_children(&a, &b));
        let clock = FixedClock::new((NOW + 1) * 1000);
        store
            .observe(&two, &[*b.as_bytes()], clock.decision())
            .unwrap();
        std::process::exit(77);
    }

    #[test]
    fn receipt_history_prunes_oldest_links_and_rechecks_retained_proofs_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("checkpoint.sqlite");
        let (signer, pin) = signer(1);
        let original = hash_leaf(b"original");
        let sibling = hash_leaf(b"subtree fixture");
        CheckpointHistory::initialize(&path, &pin, &note(&signer, 1, &original), NOW).unwrap();
        let history = CheckpointHistory::open_existing(&path, pin.clone()).unwrap();
        let clock = FixedClock::new((NOW + 1) * 1000);
        let mut root = original;
        let retained_root = hash_children(&original, &sibling);
        for height in 1..=MAX_ANCESTORS + 1 {
            root = hash_children(&root, &sibling);
            history
                .observe(
                    &note(&signer, 1 << height, &root),
                    &[*sibling.as_bytes()],
                    clock.decision(),
                )
                .unwrap();
        }
        drop(history);

        let history = CheckpointHistory::open_existing(&path, pin.clone()).unwrap();
        let first = CheckpointRef {
            tree_size: 1,
            root_hash: *original.as_bytes(),
        };
        let retained = CheckpointRef {
            tree_size: 2,
            root_hash: *retained_root.as_bytes(),
        };
        let wrong = CheckpointRef {
            tree_size: 2,
            root_hash: *original.as_bytes(),
        };
        assert!(matches!(
            history.receipt_deadline(&pin.id(), &first, NOW + 1),
            Err(RekorError::Proof(ProofError::CheckpointSizeMismatch { .. }))
        ));
        assert!(matches!(
            history.receipt_deadline(&pin.id(), &wrong, NOW + 1),
            Err(RekorError::Proof(ProofError::CheckpointRootMismatch { .. }))
        ));
        let expiry = NOW + 1 + NOMINAL_TTL_SECS;
        assert_eq!(
            history
                .receipt_deadline(&pin.id(), &retained, expiry - 1)
                .unwrap(),
            expiry * 1_000
        );
        assert!(matches!(
            history.receipt_deadline(&pin.id(), &retained, expiry),
            Err(RekorError::STHStale)
        ));

        let disaster_expiry = NOW + 1 + DISASTER_TTL_SECS;
        assert_eq!(
            history
                .disaster_receipt_deadline(&pin.id(), &retained, expiry)
                .unwrap(),
            disaster_expiry * 1_000
        );
        assert!(matches!(
            history.disaster_receipt_deadline(&pin.id(), &first, expiry),
            Err(RekorError::Proof(ProofError::CheckpointSizeMismatch { .. }))
        ));
        assert!(matches!(
            history.disaster_receipt_deadline(&pin.id(), &wrong, expiry),
            Err(RekorError::Proof(ProofError::CheckpointRootMismatch { .. }))
        ));
        assert!(matches!(
            history.disaster_receipt_deadline(&pin.id(), &retained, disaster_expiry),
            Err(RekorError::STHStale)
        ));

        let disk = open_database(&path).unwrap();
        assert_eq!(
            disk.query_row(
                "SELECT count(*) FROM prudent_checkpoint_ancestor",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            MAX_ANCESTORS
        );
        disk.execute(
            "UPDATE prudent_checkpoint_ancestor SET proof = zeroblob(32) WHERE tree_size = ?1",
            [2u64.to_be_bytes().as_slice()],
        )
        .unwrap();
        assert!(matches!(
            history.receipt_deadline(&pin.id(), &retained, NOW + 1),
            Err(RekorError::STHUnavailable)
        ));
        assert!(matches!(
            history.disaster_receipt_deadline(&pin.id(), &retained, expiry),
            Err(RekorError::STHUnavailable)
        ));
        assert!(matches!(
            CheckpointHistory::open_existing(&path, pin),
            Err(CheckpointHistoryError::Consistency)
        ));
    }

    #[test]
    fn reopening_reauthenticates_retained_notes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("checkpoint.sqlite");
        let (signer, pin) = signer(1);
        let signed = note(&signer, 1, &hash_leaf(b"a"));
        CheckpointHistory::initialize(&path, &pin, &signed, NOW).unwrap();
        open_database(&path)
            .unwrap()
            .execute(
                "UPDATE prudent_checkpoint SET note = ?1",
                [b"not a signed checkpoint".as_slice()],
            )
            .unwrap();
        assert!(matches!(
            CheckpointHistory::open_existing(&path, pin),
            Err(CheckpointHistoryError::Note(_))
        ));
    }
}
