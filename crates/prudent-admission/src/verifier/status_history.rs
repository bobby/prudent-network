//! Explicit status history and authenticated observation transactions (ADR-0102).
//! Memory is caller-selected; persistent stores are initialized separately.
use super::known_status::{KnownStatusCeiling, KnownStatusRef, KnownStatusReferences};
use super::status::{
    bind_bucket, StatusError, StatusRollback, WithdrawalEvidence, MAX_STATUS_HISTORY_BYTES,
    MAX_TRACKED_STATUS_BUCKETS,
};
use dcbor::CBOR;
#[cfg(feature = "durable-status")]
use dcbor::{ByteString, CBORCase, Map};
use ed25519_dalek::VerifyingKey;
#[cfg(feature = "durable-status")]
use prudent_core::codec::cbor::decode_with_limit;
use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, StatusListRef, MAX_BUCKET_URL_LEN},
    status_list::{DecompressedBucket, StatusListBucket},
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    str::FromStr,
    sync::{Arc, Mutex},
};
use thiserror::Error;

#[cfg(feature = "durable-status")]
mod sqlite;
#[cfg(feature = "durable-status")]
pub(crate) use sqlite::{blob, durability, initialize_database, open_database, sync_new_database};

/// Maximum local encoded identity/observation/metadata sizes, before copying.
pub const MAX_HISTORY_KEY_BYTES: usize = 1024;
pub const MAX_HISTORY_RECORD_BYTES: usize = 100 * 1024;
pub const MAX_HISTORY_META_BYTES: usize = 4096;
pub const MAX_HISTORY_DATABASE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_HISTORY_PATH_BYTES: usize = 4096;

/// Operator-facing metadata for an authenticated retained bucket.
#[derive(Debug, serde::Serialize)]
pub struct RetainedStatusSummary {
    pub generation: u64,
    pub issued_at_ms: u64,
    pub valid_until_ms: u64,
    pub observed_at_ms: u64,
    pub frozen: bool,
}

/// Public namespace identifier, not an access token or secret.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct StatusHistoryId([u8; 32]);
impl StatusHistoryId {
    pub fn new(bytes: [u8; 32]) -> Result<Self, StatusHistoryError> {
        if bytes == [0; 32] {
            return Err(StatusHistoryError::BadId);
        }
        Ok(Self(bytes))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl fmt::Display for StatusHistoryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
impl FromStr for StatusHistoryId {
    type Err = StatusHistoryError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 64 {
            return Err(StatusHistoryError::BadId);
        }
        let mut out = [0; 32];
        fn digit(b: u8) -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            }
        }
        for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
            out[i] = digit(pair[0]).ok_or(StatusHistoryError::BadId)? * 16
                + digit(pair[1]).ok_or(StatusHistoryError::BadId)?;
        }
        Self::new(out)
    }
}
#[derive(Debug, Error)]
pub enum StatusHistoryError {
    #[error("history ID must be 64 lowercase hex characters encoding a nonzero 32-byte ID")]
    BadId,
    #[error("status history namespace ID does not match configuration")]
    IdMismatch,
    #[error("invalid status history format: {0}")]
    Format(&'static str),
    #[error("stored signing-key provenance differs from configured pin for {0}")]
    KeyChanged(DidUri),
    #[error("status history requires a protected regular file and non-writable parent directory")]
    Permissions,
    #[error("status history path must be absolute and at most {MAX_HISTORY_PATH_BYTES} bytes")]
    Path,
    #[error("status history exceeds its database size cap")]
    DatabaseTooLarge,
    #[error("status history I/O: {0}")]
    Io(#[from] std::io::Error),
    #[cfg(feature = "durable-status")]
    #[error("status history transaction: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Sealed storage choice: callers must explicitly select memory or existing disk.
#[derive(Clone)]
pub struct StatusHistory(Arc<Inner>);
struct Inner {
    pins: HashMap<DidUri, VerifyingKey>,
    backend: Backend,
}
enum Backend {
    Memory(Mutex<Memory>),
    #[cfg(feature = "durable-status")]
    Sqlite(Mutex<sqlite::Store>),
}
#[derive(Default)]
struct Memory {
    meta: Counters,
    rows: HashMap<Vec<u8>, Observation>,
}
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
struct Counters {
    time_floor: u64,
    count: usize,
    bytes: usize,
}
struct Observation {
    bucket: StatusListBucket,
    #[cfg(feature = "durable-status")]
    envelope: Ed25519Envelope,
    root: [u8; 32],
    observed_at: u64,
    bits: DecompressedBucket,
    digest: [u8; 32],
}
impl StatusHistory {
    /// Volatile policy for deterministic simulation/fixtures or explicitly
    /// process-lifetime-only consumers. This is never a disk-error fallback.
    pub fn in_memory(pins: HashMap<DidUri, VerifyingKey>) -> Self {
        Self(Arc::new(Inner {
            pins,
            backend: Backend::Memory(Mutex::new(Memory::default())),
        }))
    }
    /// Explicit first initialization. Refuses overwrite, never used by normal open.
    #[cfg(feature = "durable-status")]
    pub fn initialize(path: &std::path::Path, id: StatusHistoryId) -> Result<(), StatusError> {
        sqlite::Store::initialize(path, id)
    }
    /// Open an existing protected history and authenticate all retained records.
    /// Missing/corrupt/mismatched state never creates an empty replacement.
    #[cfg(feature = "durable-status")]
    pub fn open_existing(
        path: &std::path::Path,
        id: StatusHistoryId,
        pins: HashMap<DidUri, VerifyingKey>,
    ) -> Result<Self, StatusError> {
        let store = sqlite::Store::open(path, id, &pins)?;
        Ok(Self(Arc::new(Inner {
            pins,
            backend: Backend::Sqlite(Mutex::new(store)),
        })))
    }
    /// SHA-256 of the authenticated canonical durable snapshot, independent of
    /// SQLite page layout. Compare against a fingerprint held outside the backup.
    #[cfg(feature = "durable-status")]
    pub fn durable_fingerprint(&self) -> Result<[u8; 32], StatusError> {
        match &self.0.backend {
            Backend::Sqlite(lock) => lock
                .lock()
                .map_err(|_| StatusError::HistoryUnavailable)?
                .fingerprint(&self.0.pins),
            Backend::Memory(_) => Err(StatusHistoryError::Format(
                "fingerprint requires durable status history",
            )
            .into()),
        }
    }

    #[cfg(feature = "durable-status")]
    pub(super) fn pinned_signing_key(&self, issuer: &DidUri) -> Option<[u8; 32]> {
        self.0.pins.get(issuer).map(VerifyingKey::to_bytes)
    }

    pub fn pinned_issuer_count(&self) -> usize {
        self.0.pins.len()
    }

    /// Latest committed observation time in milliseconds. This floor
    /// constrains a caller's clock. It cannot establish current time.
    pub fn observation_time_floor(&self) -> Result<u64, StatusError> {
        match &self.0.backend {
            Backend::Memory(lock) => {
                let memory = lock.lock().map_err(|_| StatusError::HistoryUnavailable)?;
                Ok(memory.meta.time_floor)
            }
            #[cfg(feature = "durable-status")]
            Backend::Sqlite(lock) => lock
                .lock()
                .map_err(|_| StatusError::HistoryUnavailable)?
                .observation_time_floor(),
        }
    }

    /// Inspect one retained observation without granting authority or updating
    /// the history. An expired observation still has diagnostic value.
    pub fn retained_summary(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
    ) -> Result<Option<RetainedStatusSummary>, StatusError> {
        match self.with_selected(issuer, reference, None, |observation| {
            let bucket = &observation.bucket;
            Ok(RetainedStatusSummary {
                generation: bucket.generation,
                issued_at_ms: bucket.issued_at,
                valid_until_ms: bucket.valid_until,
                observed_at_ms: observation.observed_at,
                frozen: bucket.frozen,
            })
        }) {
            Ok(summary) => Ok(Some(summary)),
            Err(StatusError::MissingObservation(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Read retained facts only. The returned expiry can tighten original
    /// authority but cannot renew it; callers must check live time afterwards.
    pub fn check_known(
        &self,
        references: &KnownStatusReferences,
        now: u64,
    ) -> Result<KnownStatusCeiling, StatusError> {
        match &self.0.backend {
            Backend::Memory(lock) => {
                let memory = lock.lock().map_err(|_| StatusError::HistoryUnavailable)?;
                if now < memory.meta.time_floor {
                    return Err(StatusError::Rollback(StatusRollback::ObservationTime));
                }
                let mut deadline = u64::MAX;
                for query in references.as_slice() {
                    let key = status_identity(
                        &query.issuer,
                        &query.reference.bucket_url,
                        query.reference.bucket,
                    );
                    let observation = memory
                        .rows
                        .get(&key)
                        .ok_or_else(|| StatusError::MissingObservation(query.clone()))?;
                    if observation.observed_at > memory.meta.time_floor {
                        return Err(StatusHistoryError::Format(
                            "selected observation exceeds time floor",
                        )
                        .into());
                    }
                    deadline = deadline.min(observation.check_known(query)?);
                }
                Ok(KnownStatusCeiling::new(deadline))
            }
            #[cfg(feature = "durable-status")]
            Backend::Sqlite(lock) => lock
                .lock()
                .map_err(|_| StatusError::HistoryUnavailable)?
                .check_known(references, now, &self.0.pins),
        }
    }

    #[cfg(not(madsim))]
    pub(crate) fn catalogue_entry(
        &self,
        envelope: Ed25519Envelope,
        url: &str,
    ) -> Result<KnownStatusRef, StatusError> {
        let bucket = StatusListBucket::decode_payload(&envelope.payload)?;
        let reference = StatusListRef::new(url, bucket.bucket, 0)
            .map_err(|_| StatusError::Transport("invalid status catalogue reference".into()))?;
        // Catalogue metadata establishes the configured identity only. No
        // envelope from the catalogue is installed as a current observation.
        Observation::authenticate(
            envelope,
            &self.0.pins,
            bucket.issued_at,
            None,
            Some((&bucket.issuer_did, &reference)),
        )?;
        Ok(KnownStatusRef {
            issuer: bucket.issuer_did,
            reference,
        })
    }

    #[cfg(not(madsim))]
    pub(crate) fn read_current(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: prudent_core::clock::TimeInterval,
    ) -> Result<StatusListBucket, StatusError> {
        self.with_selected(issuer, reference, Some(now.earliest_ms()), |observation| {
            observation.bucket.validate_at(now.earliest_ms())?;
            observation.bucket.validate_at(now.latest_ms())?;
            Ok(observation.bucket.clone())
        })
    }

    pub(super) fn retained_withdrawals(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: u64,
    ) -> Result<WithdrawalEvidence, StatusError> {
        self.with_selected(issuer, reference, Some(now), |observation| {
            Ok(WithdrawalEvidence(observation.bits.clone()))
        })
    }

    fn with_selected<T>(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        decision_time: Option<u64>,
        use_observation: impl FnOnce(&Observation) -> Result<T, StatusError>,
    ) -> Result<T, StatusError> {
        if reference.bucket_url.len() > MAX_BUCKET_URL_LEN {
            return Err(StatusError::ReferenceTooLong(reference.bucket_url.len()));
        }
        let query = KnownStatusRef {
            issuer: issuer.clone(),
            reference: reference.clone(),
        };
        let bound = |observation: &Observation| {
            bind_bucket(&observation.bucket, issuer, reference)?;
            use_observation(observation)
        };
        match &self.0.backend {
            Backend::Memory(lock) => {
                let memory = lock.lock().map_err(|_| StatusError::HistoryUnavailable)?;
                if decision_time.is_some_and(|now| now < memory.meta.time_floor) {
                    return Err(StatusError::Rollback(StatusRollback::ObservationTime));
                }
                let key = status_identity(issuer, &reference.bucket_url, reference.bucket);
                let observation = memory
                    .rows
                    .get(&key)
                    .ok_or_else(|| StatusError::MissingObservation(query.clone()))?;
                bound(observation)
            }
            #[cfg(feature = "durable-status")]
            Backend::Sqlite(lock) => lock
                .lock()
                .map_err(|_| StatusError::HistoryUnavailable)?
                .with_selected(&query, decision_time, &self.0.pins, bound),
        }
    }

    pub(crate) fn check_and_observe_interval(
        &self,
        envelope: Ed25519Envelope,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: prudent_core::clock::TimeInterval,
    ) -> Result<StatusListBucket, StatusError> {
        let next = Observation::authenticate(
            envelope,
            &self.0.pins,
            now.earliest_ms(),
            None,
            Some((issuer, reference)),
        )?;
        next.bucket.validate_at(now.latest_ms())?;
        let key = next.identity();
        let bucket = next.bucket.clone();
        match &self.0.backend {
            Backend::Memory(lock) => {
                let mut memory = lock.lock().map_err(|_| StatusError::HistoryUnavailable)?;
                let meta = decide(memory.meta, memory.rows.get(&key), &next)?;
                memory.rows.insert(key, next);
                memory.meta = meta;
            }
            #[cfg(feature = "durable-status")]
            Backend::Sqlite(lock) => {
                lock.lock()
                    .map_err(|_| StatusError::HistoryUnavailable)?
                    .observe(&key, &next, &self.0.pins)?;
            }
        }
        Ok(bucket)
    }
}
impl Observation {
    fn authenticate(
        envelope: Ed25519Envelope,
        pins: &HashMap<DidUri, VerifyingKey>,
        observed_at: u64,
        expected_root: Option<[u8; 32]>,
        expected_reference: Option<(&DidUri, &StatusListRef)>,
    ) -> Result<Self, StatusError> {
        let bucket = StatusListBucket::decode_payload(&envelope.payload)?;
        let key = pins.get(&bucket.issuer_did).ok_or_else(|| {
            StatusError::SignatureRejected(format!(
                "no pinned root key for bucket issuer {}",
                bucket.issuer_did
            ))
        })?;
        if expected_root.is_some_and(|root| root != key.to_bytes()) {
            return Err(StatusHistoryError::KeyChanged(bucket.issuer_did.clone()).into());
        }
        envelope
            .verify(CosePurpose::StatusBucket, key)
            .map_err(|e| StatusError::SignatureRejected(format!("bucket envelope verify: {e}")))?;
        if let Some((issuer, reference)) = expected_reference {
            bind_bucket(&bucket, issuer, reference)?;
        }
        bucket.validate_at(observed_at)?;
        let bits = bucket.decompress()?;
        let digest = Sha256::digest(&envelope.payload).into();
        Ok(Self {
            bucket,
            #[cfg(feature = "durable-status")]
            envelope,
            root: key.to_bytes(),
            observed_at,
            bits,
            digest,
        })
    }
    fn identity(&self) -> Vec<u8> {
        status_identity(
            &self.bucket.issuer_did,
            &self.bucket.bucket_url,
            self.bucket.bucket,
        )
    }
    fn check_known(&self, query: &KnownStatusRef) -> Result<u64, StatusError> {
        bind_bucket(&self.bucket, &query.issuer, &query.reference)?;
        if self.bits.is_revoked(query.reference.bucket_index)? {
            return Err(StatusError::KnownRevoked(query.clone()));
        }
        Ok(self.bucket.valid_until)
    }
    #[cfg(feature = "durable-status")]
    fn encode(&self) -> Result<Vec<u8>, StatusError> {
        let envelope = self
            .envelope
            .encode()
            .map_err(|_| StatusHistoryError::Format("stored COSE envelope"))?;
        if envelope.len() > super::admission_snapshot::MAX_BUCKET_ENVELOPE_BYTES {
            return Err(StatusHistoryError::Format("stored envelope byte cap").into());
        }
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "status-observation");
        map.insert("root_ed25519", ByteString::from(self.root.as_slice()));
        map.insert("observed_at", self.observed_at);
        map.insert("envelope", ByteString::from(envelope));
        Ok(CBOR::from(map).to_cbor_data())
    }
    #[cfg(feature = "durable-status")]
    fn decode(bytes: &[u8], pins: &HashMap<DidUri, VerifyingKey>) -> Result<Self, StatusError> {
        let map = open_map(bytes, MAX_HISTORY_RECORD_BYTES, 5, "status-observation")?;
        let root = bytes_field(&map, "root_ed25519", 32)?;
        let root: [u8; 32] = root
            .try_into()
            .map_err(|_| StatusHistoryError::Format("root key length"))?;
        let time = uint_field(&map, "observed_at")?;
        let envelope = bytes_field(
            &map,
            "envelope",
            super::admission_snapshot::MAX_BUCKET_ENVELOPE_BYTES,
        )?;
        let envelope = Ed25519Envelope::decode(&envelope)
            .map_err(|_| StatusHistoryError::Format("stored envelope profile"))?;
        let out = Self::authenticate(envelope, pins, time, Some(root), None)?;
        // Expiry at current time is irrelevant to retaining known revocations.
        // The original accepted observation still had to be within signed bounds.
        out.bucket.validate_at(time)?;
        Ok(out)
    }
}

fn status_identity(issuer: &DidUri, url: &str, bucket: u32) -> Vec<u8> {
    let values: Vec<CBOR> = vec![issuer.as_str().into(), url.into(), (bucket as u64).into()];
    CBOR::from(values).to_cbor_data()
}
fn decide(
    meta: Counters,
    previous: Option<&Observation>,
    next: &Observation,
) -> Result<Counters, StatusError> {
    if next.observed_at < meta.time_floor {
        return Err(StatusError::Rollback(StatusRollback::ObservationTime));
    }
    if let Some(old) = previous {
        if old.root != next.root {
            return Err(StatusHistoryError::KeyChanged(next.bucket.issuer_did.clone()).into());
        }
        let reason = if next.observed_at < old.observed_at {
            Some(StatusRollback::ObservationTime)
        } else if next.bucket.generation < old.bucket.generation {
            Some(StatusRollback::Generation)
        } else if next.bucket.generation == old.bucket.generation && next.digest != old.digest {
            Some(StatusRollback::Equivocation)
        } else if next.bucket.issued_at < old.bucket.issued_at {
            Some(StatusRollback::PublicationTime)
        } else if next.bits.size() != old.bits.size() {
            Some(StatusRollback::Size)
        } else if old.bucket.frozen && !next.bucket.frozen {
            Some(StatusRollback::Unfreeze)
        } else if old
            .bits
            .as_bytes()
            .iter()
            .zip(next.bits.as_bytes())
            .any(|(old, new)| old & !new != 0)
        {
            Some(StatusRollback::RevocationCleared)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(StatusError::Rollback(reason));
        }
    }
    let count = meta.count + usize::from(previous.is_none());
    let bytes = meta.bytes
        + if previous.is_none() {
            next.bits.as_bytes().len()
        } else {
            0
        };
    if count > MAX_TRACKED_STATUS_BUCKETS || bytes > MAX_STATUS_HISTORY_BYTES {
        return Err(StatusError::HistoryFull);
    }
    Ok(Counters {
        time_floor: next.observed_at,
        count,
        bytes,
    })
}
#[cfg(feature = "durable-status")]
fn open_map(
    bytes: &[u8],
    cap: usize,
    fields: usize,
    kind: &str,
) -> Result<Map, StatusHistoryError> {
    let value = decode_with_limit(bytes, cap)
        .map_err(|_| StatusHistoryError::Format("bounded canonical CBOR"))?;
    let CBORCase::Map(map) = value.into_case() else {
        return Err(StatusHistoryError::Format("map required"));
    };
    if map.len() != fields || uint_field(&map, "v")? != 1 {
        return Err(StatusHistoryError::Format("field count or version"));
    }
    let tag = map
        .get::<&str, CBOR>("type")
        .ok_or(StatusHistoryError::Format("missing type"))?;
    if !matches!(tag.as_case(),CBORCase::Text(s) if s==kind) {
        return Err(StatusHistoryError::Format("type"));
    }
    Ok(map)
}
#[cfg(feature = "durable-status")]
fn uint_field(map: &Map, name: &str) -> Result<u64, StatusHistoryError> {
    map.get::<&str, u64>(name)
        .ok_or(StatusHistoryError::Format("unsigned integer field"))
}
#[cfg(feature = "durable-status")]
fn bytes_field(map: &Map, name: &str, cap: usize) -> Result<Vec<u8>, StatusHistoryError> {
    let value = map
        .get::<&str, CBOR>(name)
        .ok_or(StatusHistoryError::Format("missing bytes"))?;
    let CBORCase::ByteString(b) = value.as_case() else {
        return Err(StatusHistoryError::Format("byte string field"));
    };
    if b.len() > cap {
        return Err(StatusHistoryError::Format("byte string cap"));
    }
    Ok(b.as_ref().to_vec())
}
