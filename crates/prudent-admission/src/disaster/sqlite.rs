//! Protected, restart-safe storage for one signed disaster round.

use std::{path::Path, sync::Mutex, time::Duration};

use ed25519_dalek::VerifyingKey;
use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    disaster::{
        DisasterBinding, DisasterDeployment, DisasterError, DisasterLogEntry, DisasterLogRecord,
        EntryType, MAX_DISASTER_LOG_ENTRY_PAYLOAD, MAX_LOG_ENTRIES_PER_BATCH,
    },
};
use rusqlite::{params, Connection, TransactionBehavior};

use crate::verifier::{
    status_history::{blob, durability, initialize_database, open_database, sync_new_database},
    TrustedRoot,
};

use super::{
    batch::verify_logged_issuance,
    log::{BuildLogEntry, RoundLog, SignedLogEntry},
    recovery::{DisasterLogFingerprint, DisasterLogFloor},
    DisasterIssuerError, DisasterLog,
};

const SCHEMA: &str = include_str!("../../../../spec/local/disaster-log.sql");
const APP_ID: i64 = 0x5044_5231;
const MAX_RECORD_BYTES: usize = MAX_DISASTER_LOG_ENTRY_PAYLOAD + 256;

struct Store {
    connection: Connection,
    floor: DisasterLogFloor,
    poisoned: bool,
}

struct RoundPin {
    root: TrustedRoot,
    round_id: [u8; 8],
    thumbprint: [u8; 32],
    key: VerifyingKey,
    binding: Option<DisasterBinding>,
}

/// An append-only outage log shared by processes on a protected filesystem.
/// Its operations perform synchronous filesystem I/O.
pub struct SqliteDisasterLog {
    pin: RoundPin,
    store: Mutex<Store>,
}

impl SqliteDisasterLog {
    /// Provision a new store. Existing files are never overwritten.
    pub fn initialize(
        path: &Path,
        root: TrustedRoot,
        round_id: [u8; 8],
    ) -> Result<(), DisasterIssuerError> {
        Self::initialize_pinned(path, RoundPin::new(root, round_id, None)?)
    }

    /// Provision a store for one independently configured deployment.
    pub fn initialize_scoped(
        path: &Path,
        root: TrustedRoot,
        round_id: [u8; 8],
        deployment: DisasterDeployment,
    ) -> Result<(), DisasterIssuerError> {
        Self::initialize_pinned(path, RoundPin::new(root, round_id, Some(deployment))?)
    }

    fn initialize_pinned(path: &Path, pin: RoundPin) -> Result<(), DisasterIssuerError> {
        let (mut connection, file) = initialize_database(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APP_ID)?;
        tx.pragma_update(None, "user_version", 2)?;
        tx.execute(
            "INSERT INTO prudent_disaster_meta VALUES (1, ?1, ?2, ?3, ?4)",
            params![
                pin.root.site.as_str(),
                pin.thumbprint.as_slice(),
                pin.round_id.as_slice(),
                binding_bytes(pin.binding.as_ref()),
            ],
        )?;
        tx.commit()?;
        sync_new_database(path, connection, file)?;
        Ok(())
    }

    /// Authenticate an existing round and require its independently retained
    /// prefix. Pass `DisasterLogFloor::EMPTY` for the initial provisioned log.
    pub fn open_existing(
        path: &Path,
        root: TrustedRoot,
        round_id: [u8; 8],
        floor: DisasterLogFloor,
    ) -> Result<Self, DisasterIssuerError> {
        Self::open_pinned(path, RoundPin::new(root, round_id, None)?, floor)
    }

    /// Authenticate a deployment-specific round and its retained exact prefix.
    pub fn open_existing_scoped(
        path: &Path,
        root: TrustedRoot,
        round_id: [u8; 8],
        floor: DisasterLogFloor,
        deployment: DisasterDeployment,
    ) -> Result<Self, DisasterIssuerError> {
        Self::open_pinned(
            path,
            RoundPin::new(root, round_id, Some(deployment))?,
            floor,
        )
    }

    fn open_pinned(
        path: &Path,
        pin: RoundPin,
        floor: DisasterLogFloor,
    ) -> Result<Self, DisasterIssuerError> {
        let mut connection = open_database(path)?;
        connection.busy_timeout(Duration::from_millis(250))?;
        durability(&connection)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        validate_schema(&tx)?;
        let (site, thumbprint, round, binding) = tx.query_row(
            "SELECT site, root_thumbprint, round_id, deployment_binding FROM prudent_disaster_meta WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    blob(row, 1, 32)?,
                    blob(row, 2, 8)?,
                    blob(row, 3, 133)?,
                ))
            },
        )?;
        if site != pin.root.site.as_str()
            || thumbprint != pin.thumbprint
            || round != pin.round_id
            || binding != binding_bytes(pin.binding.as_ref())
        {
            return Err(DisasterIssuerError::LogFormat);
        }
        let (_, fingerprint) = pin.read_round(&tx, floor)?;
        let floor = fingerprint.floor();
        tx.commit()?;
        Ok(Self {
            pin,
            store: Mutex::new(Store {
                connection,
                floor,
                poisoned: false,
            }),
        })
    }

    /// Get the current verified prefix for storage outside the log backup.
    pub fn recovery_floor(&self) -> Result<DisasterLogFloor, DisasterIssuerError> {
        self.read(|_, floor| floor)
    }

    pub(super) fn recovered_opening(
        &self,
        root: &TrustedRoot,
        round_id: [u8; 8],
        authorization: &[u8],
        earliest_ms: u64,
        binding: Option<&DisasterBinding>,
    ) -> Result<Ed25519Envelope, DisasterIssuerError> {
        if self.pin.root.site != root.site
            || self.pin.root.root_pubkeys != root.root_pubkeys
            || self.pin.round_id != round_id
            || binding_bytes(self.pin.binding.as_ref()) != binding_bytes(binding)
        {
            return Err(DisasterIssuerError::LogFormat);
        }
        self.read(|log, _| {
            let mut records = log.entries.into_iter();
            let (_, opening) = records.next().ok_or(DisasterIssuerError::RoundNotOpen)?;
            let mut recorded = false;
            for (entry, _) in records {
                if entry.entry_type == EntryType::RoundClose {
                    return Err(DisasterIssuerError::RoundAlreadyClosed);
                }
                recorded |= entry.timestamp <= earliest_ms && entry.payload == authorization;
            }
            if !recorded {
                return Err(DisasterIssuerError::Audit(
                    "exact issuance is absent from recovered log",
                ));
            }
            Ok(opening)
        })?
    }

    fn read<T>(
        &self,
        result: impl FnOnce(RoundLog, DisasterLogFloor) -> T,
    ) -> Result<T, DisasterIssuerError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| DisasterIssuerError::LogUnavailable)?;
        if store.poisoned {
            return Err(DisasterIssuerError::LogUnavailable);
        }
        let floor = store.floor;
        let tx = store
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let (state, fingerprint) = self.pin.read_round(&tx, floor)?;
        let floor = fingerprint.floor();
        tx.commit()?;
        store.floor = floor;
        Ok(result(state, floor))
    }
}

impl DisasterLog for SqliteDisasterLog {
    fn head(&self) -> Result<Option<DisasterLogEntry>, DisasterIssuerError> {
        self.read(|mut state, _| state.entries.pop().map(|(entry, _)| entry))
    }

    fn append_with_links(
        &self,
        builder: &mut BuildLogEntry<'_>,
    ) -> Result<u64, DisasterIssuerError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| DisasterIssuerError::LogUnavailable)?;
        if store.poisoned {
            return Err(DisasterIssuerError::LogUnavailable);
        }
        let floor = store.floor;
        let tx = store
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut state, mut fingerprint) = self.pin.read_round(&tx, floor)?;
        let (entry, envelope) = state.build(builder)?;
        let record = DisasterLogRecord::from_envelope(&envelope)?;
        if record.entry() != &entry {
            return Err(DisasterIssuerError::LogFormat);
        }
        self.pin.verify_record(&state, &record)?;
        let seq = state.push((entry, envelope))?;
        tx.execute(
            "INSERT INTO prudent_disaster_records (sequence, envelope) VALUES (?1, ?2)",
            params![seq as i64, record.as_bytes()],
        )?;
        fingerprint.append(record.as_bytes());
        if let Err(error) = tx.commit() {
            store.poisoned = true;
            return Err(error.into());
        }
        store.floor = fingerprint.floor();
        Ok(seq)
    }

    fn snapshot(&self) -> Result<Vec<SignedLogEntry>, DisasterIssuerError> {
        self.read(|state, _| state.entries)
    }
}

impl RoundPin {
    fn new(
        root: TrustedRoot,
        round_id: [u8; 8],
        deployment: Option<DisasterDeployment>,
    ) -> Result<Self, DisasterIssuerError> {
        let thumbprint = root
            .root_pubkeys
            .thumbprint()
            .map_err(DisasterError::SubjectKeyset)?;
        let binding = deployment.map(|policy| policy.bind(&root.site, thumbprint));
        if let Some(binding) = &binding {
            binding.check_round(round_id)?;
        }
        let key = VerifyingKey::from_bytes(&root.root_pubkeys.ed25519)
            .map_err(|_| DisasterIssuerError::LogFormat)?;
        Ok(Self {
            root,
            round_id,
            thumbprint: *thumbprint.as_bytes(),
            key,
            binding,
        })
    }

    fn read_round(
        &self,
        conn: &Connection,
        floor: DisasterLogFloor,
    ) -> Result<(RoundLog, DisasterLogFingerprint), DisasterIssuerError> {
        floor.validate()?;
        let mut fingerprint = DisasterLogFingerprint::new(
            &self.root.site,
            self.thumbprint,
            self.round_id,
            self.binding.as_ref(),
        );
        let mut state = RoundLog::default();

        let mut statement = conn.prepare(
            "SELECT sequence, envelope FROM prudent_disaster_records ORDER BY sequence LIMIT ?1",
        )?;
        let mut rows = statement.query([MAX_LOG_ENTRIES_PER_BATCH as i64 + 1])?;
        while let Some(row) = rows.next()? {
            if state.entries.len() >= MAX_LOG_ENTRIES_PER_BATCH {
                return Err(DisasterIssuerError::RoundCapacity);
            }
            let bytes = blob(row, 1, MAX_RECORD_BYTES)?;
            let record = DisasterLogRecord::decode(&bytes)?;
            if u64::try_from(row.get::<_, i64>(0)?).ok() != Some(record.entry().seq) {
                return Err(DisasterIssuerError::LogFormat);
            }
            self.verify_record(&state, &record)?;
            state.push((record.entry().clone(), record.envelope().clone()))?;
            fingerprint.append(&bytes);
            fingerprint.check_at(floor)?;
        }
        if state.entries.len() < floor.record_count {
            return Err(DisasterIssuerError::LogFloor);
        }
        Ok((state, fingerprint))
    }

    fn verify_record(
        &self,
        state: &RoundLog,
        record: &DisasterLogRecord,
    ) -> Result<(), DisasterIssuerError> {
        let entry = record.entry();
        if entry.seq != state.entries.len() as u64 || entry.round_id != self.round_id {
            return Err(DisasterIssuerError::LogFormat);
        }
        record
            .envelope()
            .verify(
                DisasterBinding::context_for(self.binding.as_ref(), CosePurpose::DisasterLogEntry),
                &self.key,
            )
            .map_err(|source| DisasterError::LogEntrySigFailed {
                at_seq: entry.seq,
                source,
            })?;
        match state.entries.last() {
            None if entry.entry_type == EntryType::RoundOpen
                && entry.payload.is_empty()
                && entry.prev_hash == DisasterLogEntry::genesis_prev_hash() => {}
            Some((previous, _))
                if previous.entry_type != EntryType::RoundClose
                    && entry.timestamp >= previous.timestamp
                    && entry.prev_hash == previous.canonical_hash() =>
            {
                match entry.entry_type {
                    EntryType::Issuance => {
                        verify_logged_issuance(
                            entry,
                            &self.root.site,
                            &self.root.root_pubkeys,
                            self.binding.as_ref(),
                        )?;
                    }
                    EntryType::RoundClose if entry.payload.is_empty() => {}
                    _ => return Err(DisasterIssuerError::LogFormat),
                }
            }
            _ => return Err(DisasterIssuerError::LogFormat),
        }
        Ok(())
    }
}

fn binding_bytes(binding: Option<&DisasterBinding>) -> &[u8] {
    binding.map_or(&[], |scope| scope.as_bytes().as_slice())
}

fn validate_schema(conn: &Connection) -> Result<(), DisasterIssuerError> {
    let app: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let integrity: String = conn.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
    if app != APP_ID || version != 2 || integrity != "ok" {
        return Err(DisasterIssuerError::LogFormat);
    }
    let mut statement =
        conn.prepare("SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY name")?;
    let mut rows = statement.query([])?;
    for expected in SCHEMA
        .split(';')
        .map(str::trim)
        .filter(|sql| !sql.is_empty())
    {
        let Some(row) = rows.next()? else {
            return Err(DisasterIssuerError::LogFormat);
        };
        if row.get::<_, String>(0)? != expected {
            return Err(DisasterIssuerError::LogFormat);
        }
    }
    if rows.next()?.is_some() {
        return Err(DisasterIssuerError::LogFormat);
    }
    Ok(())
}
