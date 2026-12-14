//! Protected, restart-safe storage for one signed disaster round.

use std::{path::Path, sync::Mutex, time::Duration};

use ed25519_dalek::VerifyingKey;
use prudent_core::{
    codec::CosePurpose,
    disaster::{
        DisasterError, DisasterLogEntry, DisasterLogRecord, EntryType,
        MAX_DISASTER_LOG_ENTRY_PAYLOAD, MAX_LOG_ENTRIES_PER_BATCH,
    },
};
use rusqlite::{params, Connection, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::verifier::{
    status_history::{blob, durability, initialize_database, open_database, sync_new_database},
    TrustedRoot,
};

use super::{
    batch::verify_logged_issuance,
    log::{BuildLogEntry, RoundLog, SignedLogEntry},
    DisasterIssuerError, DisasterLog,
};

const SCHEMA: &str = include_str!("../../../../spec/local/disaster-log.sql");
const APP_ID: i64 = 0x5044_5231;
const MAX_RECORD_BYTES: usize = MAX_DISASTER_LOG_ENTRY_PAYLOAD + 256;

/// Independently retained identity of an exact signed log prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisasterLogFloor {
    pub record_count: usize,
    pub fingerprint: [u8; 32],
}

impl DisasterLogFloor {
    /// The floor for a newly provisioned round.
    pub const EMPTY: Self = Self {
        record_count: 0,
        fingerprint: [0; 32],
    };

    fn for_prefix(count: usize, digest: &Sha256) -> Self {
        if count == 0 {
            return Self::EMPTY;
        }
        Self {
            record_count: count,
            fingerprint: digest.clone().finalize().into(),
        }
    }
}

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
        let pin = RoundPin::new(root, round_id)?;
        let (mut connection, file) = initialize_database(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APP_ID)?;
        tx.pragma_update(None, "user_version", 1)?;
        tx.execute(
            "INSERT INTO prudent_disaster_meta VALUES (1, ?1, ?2, ?3)",
            params![
                pin.root.site.as_str(),
                pin.thumbprint.as_slice(),
                pin.round_id.as_slice()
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
        let pin = RoundPin::new(root, round_id)?;
        let mut connection = open_database(path)?;
        connection.busy_timeout(Duration::from_millis(250))?;
        durability(&connection)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        validate_schema(&tx)?;
        let (site, thumbprint, round) = tx.query_row(
            "SELECT site, root_thumbprint, round_id FROM prudent_disaster_meta WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    blob(row, 1, 32)?,
                    blob(row, 2, 8)?,
                ))
            },
        )?;
        if site != pin.root.site.as_str() || thumbprint != pin.thumbprint || round != round_id {
            return Err(DisasterIssuerError::LogFormat);
        }
        let (state, digest) = pin.read_round(&tx, floor)?;
        let floor = DisasterLogFloor::for_prefix(state.entries.len(), &digest);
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
        let (state, digest) = self.pin.read_round(&tx, floor)?;
        let floor = DisasterLogFloor::for_prefix(state.entries.len(), &digest);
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
        let (mut state, mut digest) = self.pin.read_round(&tx, floor)?;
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
        hash_record(&mut digest, record.as_bytes());
        if let Err(error) = tx.commit() {
            store.poisoned = true;
            return Err(error.into());
        }
        store.floor = DisasterLogFloor::for_prefix(state.entries.len(), &digest);
        Ok(seq)
    }

    fn snapshot(&self) -> Result<Vec<SignedLogEntry>, DisasterIssuerError> {
        self.read(|state, _| state.entries)
    }
}

impl RoundPin {
    fn new(root: TrustedRoot, round_id: [u8; 8]) -> Result<Self, DisasterIssuerError> {
        let thumbprint = *root
            .root_pubkeys
            .thumbprint()
            .map_err(DisasterError::SubjectKeyset)?
            .as_bytes();
        let key = VerifyingKey::from_bytes(&root.root_pubkeys.ed25519)
            .map_err(|_| DisasterIssuerError::LogFormat)?;
        Ok(Self {
            root,
            round_id,
            thumbprint,
            key,
        })
    }

    fn read_round(
        &self,
        conn: &Connection,
        floor: DisasterLogFloor,
    ) -> Result<(RoundLog, Sha256), DisasterIssuerError> {
        if floor.record_count > MAX_LOG_ENTRIES_PER_BATCH
            || (floor.record_count == 0 && floor != DisasterLogFloor::EMPTY)
        {
            return Err(DisasterIssuerError::LogFloor);
        }
        let mut digest = Sha256::new();
        digest.update(b"prudent-disaster-log-recovery-v1\0");
        digest.update(self.thumbprint);
        digest.update(self.round_id);
        hash_record(&mut digest, self.root.site.as_str().as_bytes());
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
            hash_record(&mut digest, &bytes);
            if state.entries.len() == floor.record_count
                && DisasterLogFloor::for_prefix(state.entries.len(), &digest) != floor
            {
                return Err(DisasterIssuerError::LogFloor);
            }
        }
        if state.entries.len() < floor.record_count {
            return Err(DisasterIssuerError::LogFloor);
        }
        Ok((state, digest))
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
            .verify(CosePurpose::DisasterLogEntry, &self.key)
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
                        verify_logged_issuance(entry, &self.root.site, &self.root.root_pubkeys)?;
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

fn hash_record(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

fn validate_schema(conn: &Connection) -> Result<(), DisasterIssuerError> {
    let app: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let integrity: String = conn.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
    if app != APP_ID || version != 1 || integrity != "ok" {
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
