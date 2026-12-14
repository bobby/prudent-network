//! Protected local SQLite boundary. Policy inputs are authenticated by parent.
use super::*;
use rusqlite::{
    config::DbConfig, limits::Limit, Connection, OpenFlags, OptionalExtension, TransactionBehavior,
};
use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    time::Duration,
};
const APP_ID: i64 = 0x50534831; // PSH1, local artifact; not a protocol discriminator.
const SCHEMA: &str = include_str!("../../../../../spec/local/status-history.sql");
const SELECT_META: &str = "SELECT body FROM prudent_status_meta WHERE id=1";
const SELECT_ROW: &str = "SELECT observation FROM prudent_status_buckets WHERE identity=?1";
const MAX_SQL_VALUE: i32 = (MAX_HISTORY_RECORD_BYTES + MAX_HISTORY_KEY_BYTES + 4096) as i32;
const MAX_WAL_BYTES: u64 = 16 * 1024 * 1024;

pub(super) struct Store {
    connection: Connection,
    id: StatusHistoryId,
    poisoned: bool,
}
fn sql_error(error: rusqlite::Error) -> StatusError {
    StatusHistoryError::Sqlite(error).into()
}
impl From<rusqlite::Error> for StatusError {
    fn from(e: rusqlite::Error) -> Self {
        sql_error(e)
    }
}
impl From<std::io::Error> for StatusError {
    fn from(e: std::io::Error) -> Self {
        StatusHistoryError::Io(e).into()
    }
}

fn protected_path(path: &Path, existing: bool) -> Result<(), StatusError> {
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().len() > MAX_HISTORY_PATH_BYTES {
        return Err(StatusHistoryError::Path.into());
    }
    let parent = path.parent().ok_or(StatusHistoryError::Path)?;
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if !parent_meta.is_dir() || parent_meta.file_type().is_symlink() {
        return Err(StatusHistoryError::Permissions.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if parent_meta.permissions().mode() & 0o022 != 0 {
            return Err(StatusHistoryError::Permissions.into());
        }
        if existing {
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.is_file()
                || meta.file_type().is_symlink()
                || meta.permissions().mode() & 0o077 != 0
            {
                return Err(StatusHistoryError::Permissions.into());
            }
            if meta.len() == 0 {
                return Err(StatusHistoryError::Format("empty existing history").into());
            }
            if meta.len() > MAX_HISTORY_DATABASE_BYTES {
                return Err(StatusHistoryError::DatabaseTooLarge.into());
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = existing;
        return Err(StatusHistoryError::Permissions.into());
    }
    Ok(())
}
fn connection(path: &Path) -> Result<Connection, StatusError> {
    // Absolute paths cannot select SQLite's URI or :memory: pseudo-filenames.
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::ZERO)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_SQL_VALUE)?;
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 16 * 1024)?;
    conn.set_limit(Limit::SQLITE_LIMIT_COLUMN, 16)?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    conn.set_limit(Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 0)?;
    conn.pragma_update(None, "trusted_schema", false)?;
    conn.pragma_update(None, "mmap_size", 0)?;
    conn.pragma_update(None, "cache_size", -2048)?;
    if conn.limit(Limit::SQLITE_LIMIT_LENGTH)? != MAX_SQL_VALUE {
        return Err(StatusHistoryError::Format("SQL value limit").into());
    }
    Ok(conn)
}
pub(crate) fn durability(conn: &Connection) -> Result<(), StatusError> {
    // Require the initialized file's WAL mode; normal open never changes it.
    let mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    if mode != "wal" {
        return Err(StatusHistoryError::Format("WAL history required").into());
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "fullfsync", true)?;
    conn.pragma_update(None, "checkpoint_fullfsync", true)?;
    conn.pragma_update(None, "wal_autocheckpoint", 64)?;
    conn.pragma_update(None, "journal_size_limit", 1024 * 1024)?;
    let page: i64 = conn.pragma_query_value(None, "page_size", |r| r.get(0))?;
    if page != 4096 {
        return Err(StatusHistoryError::Format("history page size").into());
    }
    conn.pragma_update(
        None,
        "max_page_count",
        (MAX_HISTORY_DATABASE_BYTES / 4096) as i64,
    )?;
    let sync: i64 = conn.pragma_query_value(None, "synchronous", |r| r.get(0))?;
    let fsync: i64 = conn.pragma_query_value(None, "fullfsync", |r| r.get(0))?;
    let max: i64 = conn.pragma_query_value(None, "max_page_count", |r| r.get(0))?;
    if sync != 2 || fsync != 1 || max != (MAX_HISTORY_DATABASE_BYTES / 4096) as i64 {
        return Err(StatusHistoryError::Format("durability settings").into());
    }
    Ok(())
}
pub(crate) fn blob(
    row: &rusqlite::Row<'_>,
    column: usize,
    cap: usize,
) -> rusqlite::Result<Vec<u8>> {
    let value = row.get_ref(column)?.as_blob()?;
    if value.len() > cap {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(value.to_vec())
}
fn meta_encode(id: StatusHistoryId, meta: Counters) -> Vec<u8> {
    let mut map = Map::new();
    map.insert("v", 1u64);
    map.insert("type", "status-history");
    map.insert("store_id", ByteString::from(id.0.as_slice()));
    map.insert("time_floor", meta.time_floor);
    map.insert("count", meta.count as u64);
    map.insert("inflated_bytes", meta.bytes as u64);
    CBOR::from(map).to_cbor_data()
}
fn meta_read(conn: &Connection, id: StatusHistoryId) -> Result<Counters, StatusError> {
    let bytes = conn.query_row(SELECT_META, [], |r| blob(r, 0, MAX_HISTORY_META_BYTES))?;
    let map = open_map(&bytes, MAX_HISTORY_META_BYTES, 6, "status-history")?;
    if bytes_field(&map, "store_id", 32)?.as_slice() != id.0 {
        return Err(StatusHistoryError::IdMismatch.into());
    }
    let count = uint_field(&map, "count")?;
    let bytes = uint_field(&map, "inflated_bytes")?;
    if count > MAX_TRACKED_STATUS_BUCKETS as u64 || bytes > MAX_STATUS_HISTORY_BYTES as u64 {
        return Err(StatusError::HistoryFull);
    }
    Ok(Counters {
        time_floor: uint_field(&map, "time_floor")?,
        count: count as usize,
        bytes: bytes as usize,
    })
}
fn schema(conn: &Connection) -> Result<(), StatusError> {
    let app: i64 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if app != APP_ID || version != 1 {
        return Err(StatusHistoryError::Format("database application/version").into());
    }
    let objects: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'",
        [],
        |r| r.get(0),
    )?;
    if objects != 2 {
        return Err(StatusHistoryError::Format("dedicated history tables required").into());
    }
    for name in ["prudent_status_meta", "prudent_status_buckets"] {
        let prefix = format!("CREATE TABLE {name}");
        let start = SCHEMA
            .find(&prefix)
            .ok_or(StatusHistoryError::Format("normative schema"))?;
        let expected = SCHEMA[start..]
            .split(';')
            .next()
            .ok_or(StatusHistoryError::Format("normative SQL"))?
            .trim();
        let (kind, sql): (String, String) = conn.query_row(
            "SELECT type,sql FROM sqlite_schema WHERE name=?1",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if kind != "table" || sql.len() > 16 * 1024 || sql != expected {
            return Err(StatusHistoryError::Format("normative history table schema").into());
        }
    }
    let rows: i64 = conn.query_row("SELECT count(*) FROM prudent_status_meta", [], |r| r.get(0))?;
    if rows != 1 {
        return Err(StatusHistoryError::Format("single metadata record required").into());
    }
    Ok(())
}
pub(crate) fn initialize_database(path: &Path) -> Result<(Connection, File), StatusError> {
    protected_path(path, false)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    let conn = connection(path)?;
    conn.pragma_update(None, "page_size", 4096)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    durability(&conn)?;
    Ok((conn, file))
}

pub(crate) fn sync_new_database(
    path: &Path,
    conn: Connection,
    file: File,
) -> Result<(), StatusError> {
    conn.close().map_err(|(_, error)| sql_error(error))?;
    file.sync_all()?;
    File::open(path.parent().ok_or(StatusHistoryError::Path)?)?.sync_all()?;
    Ok(())
}

pub(crate) fn open_database(path: &Path) -> Result<Connection, StatusError> {
    protected_path(path, true)?;
    let mut wal: std::ffi::OsString = path.as_os_str().to_owned();
    wal.push("-wal");
    if let Ok(meta) = std::fs::metadata(PathBuf::from(wal)) {
        if meta.len() > MAX_WAL_BYTES {
            return Err(StatusHistoryError::DatabaseTooLarge.into());
        }
    }
    connection(path)
}

fn selected_observation(
    tx: &Connection,
    key: &[u8],
    query: &KnownStatusRef,
    meta: Counters,
    pins: &HashMap<DidUri, VerifyingKey>,
) -> Result<Observation, StatusError> {
    let bytes = tx
        .query_row(SELECT_ROW, [key], |row| {
            blob(row, 0, MAX_HISTORY_RECORD_BYTES)
        })
        .optional()?
        .ok_or_else(|| StatusError::MissingObservation(query.clone()))?;
    let observation = Observation::decode(&bytes, pins)?;
    if observation.identity() != key {
        return Err(StatusHistoryError::Format("selected record identity").into());
    }
    if meta.count == 0 || observation.observed_at > meta.time_floor {
        return Err(
            StatusHistoryError::Format("selected observation accounting/time floor").into(),
        );
    }
    Ok(observation)
}

fn hash_snapshot_header(hash: &mut Sha256, id: StatusHistoryId, meta: Counters) {
    // The canonical local snapshot is [metadata bstr, array of rows].
    hash.update([0x82]);
    hash.update(CBOR::from(ByteString::from(meta_encode(id, meta).as_slice())).to_cbor_data());
    match meta.count {
        0..=23 => hash.update([0x80 | meta.count as u8]),
        24..=255 => hash.update([0x98, meta.count as u8]),
        _ => {
            hash.update([0x99]);
            hash.update((meta.count as u16).to_be_bytes());
        }
    }
}

fn verify_snapshot(
    conn: &mut Connection,
    id: StatusHistoryId,
    pins: &HashMap<DidUri, VerifyingKey>,
    mut hash: Option<&mut Sha256>,
) -> Result<(), StatusError> {
    // First read fixes the metadata and ordered rows to one transaction.
    let tx = conn.transaction()?;
    let expected = meta_read(&tx, id)?;
    if let Some(hash) = hash.as_deref_mut() {
        hash_snapshot_header(hash, id, expected);
    }
    let mut actual = Counters::default();
    let mut statement = tx.prepare(
        "SELECT identity,observation FROM prudent_status_buckets ORDER BY identity LIMIT 1025",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if actual.count >= MAX_TRACKED_STATUS_BUCKETS {
            return Err(StatusError::HistoryFull);
        }
        let identity = blob(row, 0, MAX_HISTORY_KEY_BYTES)?;
        let bytes = blob(row, 1, MAX_HISTORY_RECORD_BYTES)?;
        let old = Observation::decode(&bytes, pins)?;
        if identity != old.identity() {
            return Err(StatusHistoryError::Format("record identity binding").into());
        }
        actual.count += 1;
        actual.bytes += old.bits.as_bytes().len();
        actual.time_floor = actual.time_floor.max(old.observed_at);
        if actual.bytes > MAX_STATUS_HISTORY_BYTES {
            return Err(StatusError::HistoryFull);
        }
        if let Some(hash) = hash.as_deref_mut() {
            hash.update([0x82]);
            hash.update(CBOR::from(ByteString::from(identity.as_slice())).to_cbor_data());
            hash.update(CBOR::from(ByteString::from(bytes.as_slice())).to_cbor_data());
        }
    }
    if actual != expected {
        return Err(StatusHistoryError::Format("history accounting or time floor").into());
    }
    drop(rows);
    drop(statement);
    tx.commit()?;
    Ok(())
}

impl Store {
    pub(super) fn fingerprint(
        &mut self,
        pins: &HashMap<DidUri, VerifyingKey>,
    ) -> Result<[u8; 32], StatusError> {
        if self.poisoned {
            return Err(StatusError::HistoryUnavailable);
        }
        let mut hash = Sha256::new();
        verify_snapshot(&mut self.connection, self.id, pins, Some(&mut hash))?;
        Ok(hash.finalize().into())
    }

    pub(super) fn observation_time_floor(&self) -> Result<u64, StatusError> {
        if self.poisoned {
            return Err(StatusError::HistoryUnavailable);
        }
        Ok(meta_read(&self.connection, self.id)?.time_floor)
    }

    pub(super) fn check_known(
        &mut self,
        references: &KnownStatusReferences,
        now: u64,
        pins: &HashMap<DidUri, VerifyingKey>,
    ) -> Result<KnownStatusCeiling, StatusError> {
        if self.poisoned {
            return Err(StatusError::HistoryUnavailable);
        }
        // First read fixes the complete batch's snapshot, including independent
        // connections/processes. No source I/O and no process-local row cache.
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let meta = meta_read(&tx, self.id)?;
        if now < meta.time_floor {
            return Err(StatusError::Rollback(StatusRollback::ObservationTime));
        }
        let mut selected = HashMap::new();
        let mut deadline = u64::MAX;
        for query in references.as_slice() {
            let key = status_identity(
                &query.issuer,
                &query.reference.bucket_url,
                query.reference.bucket,
            );
            if key.len() > MAX_HISTORY_KEY_BYTES {
                return Err(StatusHistoryError::Format("identity byte cap").into());
            }
            let observation = match selected.entry(key) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let observation = selected_observation(&tx, entry.key(), query, meta, pins)?;
                    entry.insert(observation)
                }
            };
            deadline = deadline.min(observation.check_known(query)?);
        }
        tx.commit()?;
        Ok(KnownStatusCeiling::new(deadline))
    }

    pub(super) fn with_selected<T>(
        &mut self,
        query: &KnownStatusRef,
        decision_time: Option<u64>,
        pins: &HashMap<DidUri, VerifyingKey>,
        use_observation: impl FnOnce(&Observation) -> Result<T, StatusError>,
    ) -> Result<T, StatusError> {
        if self.poisoned {
            return Err(StatusError::HistoryUnavailable);
        }
        let key = status_identity(
            &query.issuer,
            &query.reference.bucket_url,
            query.reference.bucket,
        );
        if key.len() > MAX_HISTORY_KEY_BYTES {
            return Err(StatusHistoryError::Format("identity byte cap").into());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let meta = meta_read(&tx, self.id)?;
        if decision_time.is_some_and(|now| now < meta.time_floor) {
            return Err(StatusError::Rollback(StatusRollback::ObservationTime));
        }
        let observation = selected_observation(&tx, &key, query, meta, pins)?;
        let result = use_observation(&observation)?;
        tx.commit()?;
        Ok(result)
    }

    pub(super) fn initialize(path: &Path, id: StatusHistoryId) -> Result<(), StatusError> {
        let (mut conn, file) = initialize_database(path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APP_ID)?;
        tx.pragma_update(None, "user_version", 1)?;
        tx.execute(
            "INSERT INTO prudent_status_meta(id,body) VALUES(1,?1)",
            [meta_encode(id, Counters::default())],
        )?;
        tx.commit()?;
        sync_new_database(path, conn, file)
    }
    pub(super) fn open(
        path: &Path,
        id: StatusHistoryId,
        pins: &HashMap<DidUri, VerifyingKey>,
    ) -> Result<Self, StatusError> {
        let mut conn = open_database(path)?;
        schema(&conn)?;
        durability(&conn)?;
        let check: String = conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(StatusHistoryError::Format("database integrity check").into());
        }
        verify_snapshot(&mut conn, id, pins, None)?;
        Ok(Self {
            connection: conn,
            id,
            poisoned: false,
        })
    }
    pub(super) fn observe(
        &mut self,
        key: &[u8],
        next: &Observation,
        pins: &HashMap<DidUri, VerifyingKey>,
    ) -> Result<(), StatusError> {
        if self.poisoned {
            return Err(StatusError::HistoryUnavailable);
        }
        if key.len() > MAX_HISTORY_KEY_BYTES {
            return Err(StatusHistoryError::Format("identity byte cap").into());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = meta_read(&tx, self.id)?;
        let old_bytes = tx
            .query_row(SELECT_ROW, [key], |r| blob(r, 0, MAX_HISTORY_RECORD_BYTES))
            .optional()?;
        let previous = old_bytes
            .as_deref()
            .map(|bytes| Observation::decode(bytes, pins))
            .transpose()?;
        if let Some(old) = &previous {
            if old.identity() != key {
                return Err(StatusHistoryError::Format("selected record identity").into());
            }
        }
        let updated = decide(current, previous.as_ref(), next)?;
        if previous
            .as_ref()
            .is_some_and(|old| old.digest == next.digest && old.observed_at == next.observed_at)
            && current == updated
        {
            // No new accepted fact or clock floor to make durable.
            tx.rollback()?;
            return Ok(());
        }
        let record = next.encode()?;
        tx.execute("INSERT INTO prudent_status_buckets(identity,observation) VALUES(?1,?2) ON CONFLICT(identity) DO UPDATE SET observation=excluded.observation",rusqlite::params![key,record])?;
        tx.execute(
            "UPDATE prudent_status_meta SET body=?1 WHERE id=1",
            [meta_encode(self.id, updated)],
        )?;
        if let Err(error) = tx.commit() {
            self.poisoned = true;
            return Err(sql_error(error));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_snapshot_header_matches_dcbor_at_row_count_boundaries() {
        let id = StatusHistoryId::new([0x51; 32]).unwrap();
        for count in [0, 23, 24, 255, 256, MAX_TRACKED_STATUS_BUCKETS] {
            let meta = Counters {
                count,
                ..Counters::default()
            };
            // Each dummy row encodes as a single zero byte. This checks the
            // header against the canonical encoder without constructing records.
            let encoded = CBOR::from(vec![
                CBOR::from(ByteString::from(meta_encode(id, meta).as_slice())),
                CBOR::from(vec![CBOR::from(0u64); count]),
            ])
            .to_cbor_data();
            let mut header = Sha256::new();
            hash_snapshot_header(&mut header, id, meta);
            assert_eq!(
                header.finalize(),
                Sha256::digest(&encoded[..encoded.len() - count]),
                "array header at {count} rows",
            );
        }
    }
}
