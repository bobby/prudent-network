//! Durable offline offer redemption on a protected local filesystem.

use std::{path::Path, sync::Mutex, time::Duration};

use prudent_core::{codec::domain_separated_digest, credentials::DidUri};
use rusqlite::{params, Connection, TransactionBehavior};
use sha2::{Digest, Sha256};

use super::{ReplayCache, ReplayCacheError};
use crate::verifier::{
    status_history::{blob, durability, initialize_database, open_database, sync_new_database},
    StatusError,
};

const APP_ID: i64 = 0x504f5231;
const SCHEMA: &str = include_str!("../../../../../spec/local/offline-offer-redemption.sql");
const BUSY_TIMEOUT: Duration = Duration::from_millis(250);

/// Maximum claims retained in a durable redemption store.
pub const MAX_DURABLE_REDEEMED_OFFERS: i64 = 262_144;

/// Initialization and startup errors for the durable replay store.
#[derive(Debug, thiserror::Error)]
pub enum SqliteReplayCacheError {
    #[error("protected offline offer storage: {0}")]
    Storage(#[from] StatusError),
    #[error("offline offer database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("offline offer database has invalid {0}")]
    Format(&'static str),
    #[error("offline offer store ID must be nonzero")]
    EmptyId,
    #[error("offline offer database ID differs from the configured ID")]
    StoreMismatch,
    #[error("offline offer history differs from the independently retained fingerprint")]
    RecoveryMismatch,
    #[error("offline offer replay store is unavailable")]
    Unavailable,
}

struct Store {
    connection: Connection,
    poisoned: bool,
}

/// Atomic redemption shared by processes using the same protected local file.
///
/// Initialization is explicit. Normal open requires the configured store ID
/// and an existing initialized file. Store operations perform blocking I/O.
pub struct SqliteReplayCache {
    store: Mutex<Store>,
    id: [u8; 32],
}

impl SqliteReplayCache {
    /// Initialize a new store. An existing file is never overwritten.
    pub fn initialize(path: &Path, store_id: [u8; 32]) -> Result<(), SqliteReplayCacheError> {
        check_id(store_id)?;
        let (mut connection, file) = initialize_database(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APP_ID)?;
        tx.pragma_update(None, "user_version", 1)?;
        tx.execute(
            "INSERT INTO prudent_offline_store (id, store_id) VALUES (1, ?1)",
            [store_id.as_slice()],
        )?;
        tx.commit()?;
        sync_new_database(path, connection, file)?;
        Ok(())
    }

    /// Open the configured store and validate its schema, integrity and ID.
    pub fn open_existing(path: &Path, store_id: [u8; 32]) -> Result<Self, SqliteReplayCacheError> {
        check_id(store_id)?;
        let mut connection = open_database(path)?;
        connection.busy_timeout(BUSY_TIMEOUT)?;
        durability(&connection)?;

        let tx = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        validate_schema(&tx)?;
        let integrity: String = tx.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
        if integrity != "ok" {
            return Err(SqliteReplayCacheError::Format("integrity check"));
        }
        let disk_id = tx.query_row(
            "SELECT store_id FROM prudent_offline_store WHERE id = 1",
            [],
            |row| blob(row, 0, 32),
        )?;
        if disk_id != store_id {
            return Err(SqliteReplayCacheError::StoreMismatch);
        }
        tx.commit()?;

        Ok(Self {
            store: Mutex::new(Store {
                connection,
                poisoned: false,
            }),
            id: store_id,
        })
    }

    /// Reopen a supervised restore while redemption workers are stopped.
    /// The expected fingerprint must come from outside the restored backup.
    pub fn open_recovered(
        path: &Path,
        store_id: [u8; 32],
        expected: [u8; 32],
    ) -> Result<Self, SqliteReplayCacheError> {
        let store = Self::open_existing(path, store_id)?;
        if store.durable_fingerprint()? != expected {
            return Err(SqliteReplayCacheError::RecoveryMismatch);
        }
        Ok(store)
    }

    /// Fingerprint the store ID and the sorted retained claim digests.
    /// Quiesce workers before recording this value for a supervised backup.
    pub fn durable_fingerprint(&self) -> Result<[u8; 32], SqliteReplayCacheError> {
        let store = self
            .store
            .lock()
            .map_err(|_| SqliteReplayCacheError::Unavailable)?;
        if store.poisoned {
            return Err(SqliteReplayCacheError::Unavailable);
        }
        let tx = store.connection.unchecked_transaction()?;
        let disk_id = tx.query_row(
            "SELECT store_id FROM prudent_offline_store WHERE id = 1",
            [],
            |row| blob(row, 0, 32),
        )?;
        if disk_id != self.id {
            return Err(SqliteReplayCacheError::StoreMismatch);
        }
        let (count, last): (i64, i64) = tx.query_row(
            "SELECT count(*), coalesce(max(sequence), 0) FROM prudent_offline_claims",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if count != last || count > MAX_DURABLE_REDEEMED_OFFERS {
            return Err(SqliteReplayCacheError::Format("redemption sequence"));
        }
        let mut hash = Sha256::new();
        hash.update(b"prudent-offline-offer-history-v1\0");
        hash.update(self.id);
        {
            let mut statement =
                tx.prepare("SELECT claim FROM prudent_offline_claims ORDER BY claim")?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let claim = blob(row, 0, 32)?;
                if claim.len() != 32 {
                    return Err(SqliteReplayCacheError::Format("claim digest"));
                }
                hash.update(claim);
            }
        }
        tx.commit()?;
        Ok(hash.finalize().into())
    }
}

fn check_id(id: [u8; 32]) -> Result<(), SqliteReplayCacheError> {
    if id == [0; 32] {
        return Err(SqliteReplayCacheError::EmptyId);
    }
    Ok(())
}

fn validate_schema(connection: &Connection) -> Result<(), SqliteReplayCacheError> {
    let app: i64 = connection.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i64 = connection.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if app != APP_ID || version != 1 {
        return Err(SqliteReplayCacheError::Format("application ID or version"));
    }
    let mut statement = connection
        .prepare("SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY name")?;
    let mut rows = statement.query([])?;
    for expected in SCHEMA
        .split(';')
        .map(str::trim)
        .filter(|sql| !sql.is_empty())
    {
        let sql = rows
            .next()?
            .map(|row| row.get::<_, String>(0))
            .transpose()?;
        if sql.as_deref() != Some(expected) {
            return Err(SqliteReplayCacheError::Format("table contract"));
        }
    }
    if rows.next()?.is_some() {
        return Err(SqliteReplayCacheError::Format("unexpected schema object"));
    }
    Ok(())
}

fn claim_key(issuer: &DidUri, offer_id: [u8; 16]) -> [u8; 32] {
    let issuer = issuer.as_str().as_bytes();
    let mut bytes = Vec::with_capacity(issuer.len() + offer_id.len());
    bytes.extend_from_slice(issuer);
    bytes.extend_from_slice(&offer_id);
    domain_separated_digest(b"prudent-offline-offer-claim-v1\0", &bytes)
}

fn unavailable(_: rusqlite::Error) -> ReplayCacheError {
    ReplayCacheError::Unavailable
}

impl ReplayCache for SqliteReplayCache {
    fn redeem_once(&self, issuer: &DidUri, offer_id: [u8; 16]) -> Result<bool, ReplayCacheError> {
        let key = claim_key(issuer, offer_id);
        let mut store = self
            .store
            .lock()
            .map_err(|_| ReplayCacheError::Unavailable)?;
        if store.poisoned {
            return Err(ReplayCacheError::Unavailable);
        }
        // Serialize the lookup, capacity check and insert across connections.
        let tx = store
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let claimed: bool = tx
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM prudent_offline_claims WHERE claim = ?1)",
                [key.as_slice()],
                |row| row.get(0),
            )
            .map_err(unavailable)?;
        if claimed {
            return Ok(false);
        }
        let last: i64 = tx
            .query_row(
                "SELECT coalesce(max(sequence), 0) FROM prudent_offline_claims",
                [],
                |row| row.get(0),
            )
            .map_err(unavailable)?;
        if last >= MAX_DURABLE_REDEEMED_OFFERS {
            return Err(ReplayCacheError::AtCapacity);
        }

        let inserted = tx
            .execute(
                "INSERT INTO prudent_offline_claims (sequence, claim) VALUES (?1, ?2)",
                params![last + 1, key.as_slice()],
            )
            .map_err(unavailable)?;
        if inserted != 1 {
            return Err(ReplayCacheError::Unavailable);
        }

        if tx.commit().is_err() {
            store.poisoned = true;
            return Err(ReplayCacheError::Unavailable);
        }
        Ok(true)
    }
}
