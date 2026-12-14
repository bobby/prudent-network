//! Local seeded status provisioning for the native daemon and L2 adapter.
//!
//! The artifact lists signed status buckets and the expected log ID.
//! Status authority comes from the configured issuer keys and retained status
//! history. Checkpoint authority comes from the verifier's separately
//! configured checkpoint source (ADR-0121).
//!
//! The local CDDL in `spec/cddl/admission/admission-snapshot.cddl` defines the
//! deterministic encoding and limits. Loading and decoding are bounded.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dcbor::{ByteString, CBORCase, Map, CBOR};

use ed25519_dalek::VerifyingKey;

use crate::transparency::{LogId, STHCache};
use crate::verifier::{
    InMemoryRawStatusProvider, RawStatusBucketProvider, SignedStatusProvider, StatusBucketProvider,
    StatusError, TrustedRoot, Verifier,
};
use prudent_core::codec::cbor::decode_with_limit;
use prudent_core::codec::cose_sign1::{CoseSign1Error, Ed25519Envelope};
use prudent_core::credentials::DidUri;

/// Format version. `decode` rejects any other value hard — dCBOR
/// strict-subset does not grant serde-style unknown-field tolerance, so
/// versions are explicit (matches the Site-root pubkey format).
pub const ADMISSION_SNAPSHOT_VERSION: u8 = 1;

/// The only valid `type` discriminator.
pub const ADMISSION_SNAPSHOT_TYPE: &str = "admission_snapshot";

/// L7 cap on the whole on-disk encoded snapshot. 64 buckets × ~96 KiB +
/// framing fits under 8 MiB.
pub const MAX_ADMISSION_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

/// L7 cap on the number of seeded buckets. A single-Site bench deployment
/// needs a handful; 64 is generous while bounding the allocator.
pub const MAX_SNAPSHOT_BUCKETS: usize = 64;

/// L7 cap on each bucket URL (matches / exceeds the VC's
/// `status_list_ref.url` cap so a legitimate URL always fits).
pub const MAX_SNAPSHOT_BUCKET_URL_LEN: usize = 512;

/// L7 cap on each embedded `Ed25519Envelope`. The bucket payload is bounded
/// by `MAX_BUCKET_PAYLOAD` (64 KiB); 96 KiB leaves COSE framing + the
/// 64-byte signature headroom.
pub const MAX_BUCKET_ENVELOPE_BYTES: usize = 96 * 1024;

/// One seeded status-list bucket: the URL the member VCs reference, plus the
/// Site-signed `Ed25519Envelope` (COSE_Sign1) bytes wrapping the bucket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotBucket {
    /// Bucket URL — MUST match `status_list_ref.url` in the admitted VCs.
    pub url: String,
    /// COSE_Sign1 `Ed25519Envelope` bytes (verified against the Site root
    /// at [`AdmissionSnapshot::build_verifier`] time).
    pub envelope_bytes: Vec<u8>,
}

/// Local snapshot of seeded signed status buckets for one configured log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionSnapshot {
    /// Format version (currently [`ADMISSION_SNAPSHOT_VERSION`]).
    pub version: u8,
    /// Full C2SP checkpoint-key ID derived from the pinned Rekor verifier. Becomes the verifier's
    /// [`LogId`] — this is what resolves the fail-closed stub's all-zero
    /// LogId for the seeded path.
    pub log_id: [u8; 32],
    /// Epoch ms the snapshot was captured (operator visibility).
    pub captured_at_ms: u64,
    /// Seeded status-list buckets (L7-capped at [`MAX_SNAPSHOT_BUCKETS`]).
    pub buckets: Vec<SnapshotBucket>,
}

/// Discriminated errors for the [`AdmissionSnapshot`] decode + provisioning
/// path (L11 — every failure mode is its own variant).
#[derive(Debug, thiserror::Error)]
pub enum AdmissionSnapshotError {
    /// File I/O failure from [`AdmissionSnapshot::load_from_file`].
    #[error("read admission_snapshot file: {0}")]
    Io(#[from] std::io::Error),

    /// The on-disk file exceeded [`MAX_ADMISSION_SNAPSHOT_BYTES`] before any
    /// bytes were read into memory (L7: bound at the I/O boundary, not after
    /// the whole file is already allocated).
    #[error("admission_snapshot file is {got} bytes, exceeds cap {max}")]
    FileTooLarge { got: u64, max: usize },

    /// dCBOR decode failed at the codec layer (oversize, structural, …).
    #[error("dcbor decode: {0}")]
    Codec(String),

    /// Decoded CBOR shape didn't match the expected map / field layout.
    #[error("structural decode error: {0}")]
    Structural(String),

    /// Format version is not [`ADMISSION_SNAPSHOT_VERSION`].
    #[error("unsupported version: got {got}, expected {expected}")]
    UnsupportedVersion { got: u64, expected: u8 },

    /// `type` discriminator was not [`ADMISSION_SNAPSHOT_TYPE`].
    #[error("type field must be `{ADMISSION_SNAPSHOT_TYPE}`, got `{0}`")]
    WrongType(String),

    /// A required map field was missing.
    #[error("missing field `{0}`")]
    MissingField(&'static str),

    /// A fixed-length byte-string field had the wrong length.
    #[error("field `{field}` has wrong length: got {got}, expected {expected}")]
    WrongLength {
        field: &'static str,
        got: usize,
        expected: usize,
    },

    /// The `buckets` array exceeded [`MAX_SNAPSHOT_BUCKETS`] (L7).
    #[error("buckets list has {got} entries, exceeds cap {max}")]
    TooManyBuckets { got: usize, max: usize },

    /// More than one bucket entry claims the same URL.
    #[error("duplicate bucket URL in admission snapshot")]
    DuplicateBucketUrl,

    /// A bucket URL exceeded [`MAX_SNAPSHOT_BUCKET_URL_LEN`] (L7).
    #[error("bucket url length {got} exceeds cap {max}")]
    BucketUrlTooLong { got: usize, max: usize },

    /// A bucket envelope exceeded [`MAX_BUCKET_ENVELOPE_BYTES`] (L7).
    #[error("bucket envelope length {got} exceeds cap {max}")]
    BucketEnvelopeTooLong { got: usize, max: usize },

    /// The Site root's Ed25519 pubkey bytes were not a valid point.
    #[error("site root ed25519 key is not a valid verifying key")]
    SiteRootKeyInvalid,

    /// A bucket's `Ed25519Envelope` bytes failed structural COSE decode.
    #[error("bucket `{url}` envelope decode: {source}")]
    BucketEnvelopeDecode { url: String, source: CoseSign1Error },

    /// A bucket failed site-signature verification against the trusted Site
    /// root (tampered / foreign-signed seed) — fatal at boot.
    #[error("bucket `{url}` failed site-signature verification: {reason}")]
    BucketVerify { url: String, reason: String },
}

impl AdmissionSnapshot {
    /// Encode to canonical dCBOR bytes (L3 — explicit `ByteString` at every
    /// byte-string field).
    pub fn encode(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("v", self.version as u64);
        m.insert("type", ADMISSION_SNAPSHOT_TYPE.to_string());
        m.insert("captured_at", self.captured_at_ms);
        m.insert("log_id", ByteString::from(self.log_id.as_slice()));

        let entries: Vec<CBOR> = self
            .buckets
            .iter()
            .map(|b| {
                let mut em = Map::new();
                em.insert("url", b.url.clone());
                em.insert("envelope", ByteString::from(b.envelope_bytes.as_slice()));
                CBOR::from(em)
            })
            .collect();
        m.insert("buckets", entries);

        let cbor: CBOR = m.into();
        cbor.to_cbor_data()
    }

    /// Decode from dCBOR bytes. Enforces the body cap, the version pin, the
    /// `type` discriminator, and every per-field L7 cap (L7 at decode time,
    /// not after).
    pub fn decode(bytes: &[u8]) -> Result<Self, AdmissionSnapshotError> {
        let cbor = decode_with_limit(bytes, MAX_ADMISSION_SNAPSHOT_BYTES)
            .map_err(|e| AdmissionSnapshotError::Codec(e.to_string()))?;
        let map = match cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => {
                return Err(AdmissionSnapshotError::Structural(
                    "expected top-level map".into(),
                ))
            }
        };

        let version = extract_u64(&map, "v")?;
        if version != ADMISSION_SNAPSHOT_VERSION as u64 {
            return Err(AdmissionSnapshotError::UnsupportedVersion {
                got: version,
                expected: ADMISSION_SNAPSHOT_VERSION,
            });
        }

        let ty = extract_string(&map, "type")?;
        if ty != ADMISSION_SNAPSHOT_TYPE {
            return Err(AdmissionSnapshotError::WrongType(ty));
        }

        let captured_at_ms = extract_u64(&map, "captured_at")?;
        let log_id = extract_bytes32(&map, "log_id")?;

        let buckets_cbor = map
            .get::<&str, CBOR>("buckets")
            .ok_or(AdmissionSnapshotError::MissingField("buckets"))?;
        let buckets_arr = match buckets_cbor.into_case() {
            CBORCase::Array(a) => a,
            _ => {
                return Err(AdmissionSnapshotError::Structural(
                    "buckets field is not an array".into(),
                ))
            }
        };
        if buckets_arr.len() > MAX_SNAPSHOT_BUCKETS {
            return Err(AdmissionSnapshotError::TooManyBuckets {
                got: buckets_arr.len(),
                max: MAX_SNAPSHOT_BUCKETS,
            });
        }

        let mut buckets = Vec::with_capacity(buckets_arr.len());
        for entry_cbor in buckets_arr {
            let entry_map = match entry_cbor.into_case() {
                CBORCase::Map(m) => m,
                _ => {
                    return Err(AdmissionSnapshotError::Structural(
                        "bucket entry is not a map".into(),
                    ))
                }
            };
            let url = extract_string(&entry_map, "url")?;
            if url.is_empty() {
                return Err(AdmissionSnapshotError::Structural(
                    "empty bucket URL".into(),
                ));
            }
            if url.len() > MAX_SNAPSHOT_BUCKET_URL_LEN {
                return Err(AdmissionSnapshotError::BucketUrlTooLong {
                    got: url.len(),
                    max: MAX_SNAPSHOT_BUCKET_URL_LEN,
                });
            }
            let envelope = extract_byte_string(&entry_map, "envelope")?;
            if envelope.is_empty() || entry_map.len() != 2 {
                return Err(AdmissionSnapshotError::Structural(
                    "invalid bucket entry fields".into(),
                ));
            }
            if envelope.len() > MAX_BUCKET_ENVELOPE_BYTES {
                return Err(AdmissionSnapshotError::BucketEnvelopeTooLong {
                    got: envelope.len(),
                    max: MAX_BUCKET_ENVELOPE_BYTES,
                });
            }
            buckets.push(SnapshotBucket {
                url,
                envelope_bytes: envelope.data().to_vec(),
            });
        }

        if map.len() != 5 {
            return Err(AdmissionSnapshotError::Structural(
                "unexpected snapshot field".into(),
            ));
        }

        Ok(Self {
            version: ADMISSION_SNAPSHOT_VERSION,
            log_id,
            captured_at_ms,
            buckets,
        })
    }

    /// Read + decode from disk. Bounded I/O (≤
    /// [`MAX_ADMISSION_SNAPSHOT_BYTES`]); the daemon calls this at startup AND
    /// on every live-reload fetch/poll tick, so the cap must be enforced
    /// *before* the whole file is slurped into memory — otherwise an oversized
    /// file (misconfiguration, tooling bug, or a compromised provisioning
    /// channel) is fully allocated on each call before `decode` rejects it.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, AdmissionSnapshotError> {
        let path = path.as_ref();
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        if len > MAX_ADMISSION_SNAPSHOT_BYTES as u64 {
            return Err(AdmissionSnapshotError::FileTooLarge {
                got: len,
                max: MAX_ADMISSION_SNAPSHOT_BYTES,
            });
        }
        // Read at most cap+1 bytes so a file that grows between the metadata
        // stat and the read (TOCTOU) still can't exceed the cap in memory.
        use std::io::Read;
        let mut bytes = Vec::with_capacity(len as usize);
        file.take(MAX_ADMISSION_SNAPSHOT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_ADMISSION_SNAPSHOT_BYTES {
            return Err(AdmissionSnapshotError::FileTooLarge {
                got: bytes.len() as u64,
                max: MAX_ADMISSION_SNAPSHOT_BYTES,
            });
        }
        Self::decode(&bytes)
    }

    /// Build the **static in-memory** status provider from this snapshot's
    /// embedded bucket envelopes, pinned to the Site root's Ed25519 key.
    ///
    /// The buckets are fixed at the moment the snapshot was decoded — this
    /// provider never re-reads. Suitable for unit tests and any boot verifier
    /// that only needs the seed state. The daemon prefers
    /// [`build_file_status_provider`] (which re-reads the file live, so
    /// operator revocations propagate without a restart — M4.2).
    ///
    /// `pinned` maps each issuing Site DID to its Ed25519 status-signing key;
    /// the `SignedStatusProvider` wrapper authenticates every bucket against
    /// it.
    pub fn in_memory_status_provider(
        &self,
        pinned: HashMap<DidUri, VerifyingKey>,
    ) -> Result<Arc<dyn StatusBucketProvider>, AdmissionSnapshotError> {
        if self.buckets.len() > MAX_SNAPSHOT_BUCKETS {
            return Err(AdmissionSnapshotError::TooManyBuckets {
                got: self.buckets.len(),
                max: MAX_SNAPSHOT_BUCKETS,
            });
        }
        let raw = InMemoryRawStatusProvider::new();
        let mut urls = HashSet::with_capacity(self.buckets.len());
        for b in &self.buckets {
            if !urls.insert(b.url.as_str()) {
                return Err(AdmissionSnapshotError::DuplicateBucketUrl);
            }
            let env = Ed25519Envelope::decode(&b.envelope_bytes).map_err(|source| {
                AdmissionSnapshotError::BucketEnvelopeDecode {
                    url: b.url.clone(),
                    source,
                }
            })?;
            raw.insert(b.url.clone(), env);
        }
        Ok(Arc::new(SignedStatusProvider::new(
            raw,
            crate::verifier::StatusHistory::in_memory(pinned),
        )))
    }

    /// Build a **functional** admission [`Verifier`] from this snapshot over
    /// the supplied `status_provider`, trusting exactly the supplied
    /// `trusted_roots`.
    ///
    /// The caller provisions both the status provider and the checkpoint
    /// source. The snapshot cannot create or advance checkpoint authority.
    ///
    /// Eagerly verify every bucket through `SignedStatusProvider`, reusing the
    /// same expected COSE purpose and pinned key as admission-time checks.
    ///
    /// Unlike the fail-closed stub, the returned verifier ADMITS a
    /// legitimately-issued member whose VC references a seeded bucket + STH.
    pub fn build_verifier(
        &self,
        trusted_roots: Vec<TrustedRoot>,
        status_provider: Arc<dyn StatusBucketProvider>,
        sth_cache: Arc<dyn STHCache>,
        now_ms: u64,
    ) -> Result<Arc<Verifier>, AdmissionSnapshotError> {
        self.validate_status_seeds(status_provider.as_ref(), now_ms)?;
        Ok(Arc::new(Verifier::new(
            trusted_roots,
            status_provider,
            sth_cache,
            LogId(self.log_id),
        )))
    }
    /// Authenticate every configured seed before activating file-backed admission.
    pub fn validate_status_seeds(
        &self,
        status_provider: &dyn StatusBucketProvider,
        now_ms: u64,
    ) -> Result<(), AdmissionSnapshotError> {
        self.validate_status_seeds_at_interval(
            status_provider,
            prudent_core::clock::TimeInterval::at(now_ms),
        )
    }

    /// Check configured seed authority over an authenticated time interval.
    pub fn validate_status_seeds_at_interval(
        &self,
        status_provider: &dyn StatusBucketProvider,
        now: prudent_core::clock::TimeInterval,
    ) -> Result<(), AdmissionSnapshotError> {
        // Eager fatal-on-boot verification via the provider. A file-backed
        // provider re-reads the live file here, so a bad seed is caught now.
        for b in &self.buckets {
            let envelope = Ed25519Envelope::decode(&b.envelope_bytes).map_err(|source| {
                AdmissionSnapshotError::BucketEnvelopeDecode {
                    url: b.url.clone(),
                    source,
                }
            })?;
            let bucket =
                prudent_core::status_list::StatusListBucket::decode_payload(&envelope.payload)
                    .map_err(|error| AdmissionSnapshotError::BucketVerify {
                        url: b.url.clone(),
                        reason: error.to_string(),
                    })?;
            let reference = prudent_core::credentials::StatusListRef::new(&b.url, bucket.bucket, 0)
                .map_err(|error| AdmissionSnapshotError::BucketVerify {
                    url: b.url.clone(),
                    reason: error.to_string(),
                })?;
            status_provider
                .fetch_at_interval(&bucket.issuer_did, &reference, now)
                .map_err(|e| AdmissionSnapshotError::BucketVerify {
                    url: b.url.clone(),
                    reason: e.to_string(),
                })?;
        }

        Ok(())
    }
}

/// A [`RawStatusBucketProvider`] that **re-reads the seeded snapshot file on
/// every fetch**, so an operator who atomically replaces
/// `cfg.admission_snapshot_path` with an updated bucket (out-of-band
/// revocation) has it reflected at the next admission check AND the next
/// RevocationPoller tick (M4.2) — no daemon restart. This is the offline
/// "freshness" source that turns the M4.1 static floor into a live status
/// plane. Each fetch is bounded by [`MAX_ADMISSION_SNAPSHOT_BYTES`] via
/// [`AdmissionSnapshot::load_from_file`].
#[derive(Clone, Debug)]
pub struct SnapshotFileStatusSource {
    path: PathBuf,
}

impl SnapshotFileStatusSource {
    /// Point the source at the on-disk snapshot file.
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl RawStatusBucketProvider for SnapshotFileStatusSource {
    fn fetch_envelope(&self, bucket_url: &str) -> Result<Ed25519Envelope, StatusError> {
        let snapshot = AdmissionSnapshot::load_from_file(&self.path)
            .map_err(|e| StatusError::Transport(format!("reload admission snapshot: {e}")))?;
        let mut matches = snapshot.buckets.iter().filter(|b| b.url == bucket_url);
        let bucket = matches
            .next()
            .ok_or_else(|| StatusError::NotFound(bucket_url.to_string()))?;
        if matches.next().is_some() {
            return Err(StatusError::Transport(
                AdmissionSnapshotError::DuplicateBucketUrl.to_string(),
            ));
        }
        Ed25519Envelope::decode(&bucket.envelope_bytes)
            .map_err(|e| StatusError::Transport(format!("bucket envelope decode: {e}")))
    }
}

/// Build a **live, file-backed** status provider from the seeded snapshot at
/// `snapshot_path`, using the explicitly supplied history and its pinned Site
/// keys. Production callers select durable history; fixtures may explicitly
/// select memory. Unlike
/// [`AdmissionSnapshot::in_memory_status_provider`], it re-reads the file on
/// every `fetch` (via [`SnapshotFileStatusSource`]), so out-of-band
/// revocations propagate live to both the admission gate and the
/// RevocationPoller (M4.2) without a restart. The `SignedStatusProvider`
/// wrapper verifies every fetched bucket against the pinned key(s).
pub fn build_file_status_provider(
    snapshot_path: &Path,
    history: crate::verifier::StatusHistory,
) -> Result<Arc<dyn StatusBucketProvider>, AdmissionSnapshotError> {
    let raw = SnapshotFileStatusSource::new(snapshot_path.to_path_buf());
    Ok(Arc::new(SignedStatusProvider::new(raw, history)))
}

// ------ Local extract helpers (the prudent-core variants are
// `pub(crate)`; site_root.rs sets the precedent of rolling our own). ------

fn extract_u64(map: &Map, key: &'static str) -> Result<u64, AdmissionSnapshotError> {
    map.extract::<&str, u64>(key)
        .map_err(|e| match map.get::<&str, CBOR>(key) {
            None => AdmissionSnapshotError::MissingField(key),
            Some(_) => AdmissionSnapshotError::Structural(format!("field `{key}`: {e}")),
        })
}

fn extract_string(map: &Map, key: &'static str) -> Result<String, AdmissionSnapshotError> {
    map.extract::<&str, String>(key)
        .map_err(|e| match map.get::<&str, CBOR>(key) {
            None => AdmissionSnapshotError::MissingField(key),
            Some(_) => AdmissionSnapshotError::Structural(format!("field `{key}`: {e}")),
        })
}

fn extract_byte_string(map: &Map, key: &'static str) -> Result<ByteString, AdmissionSnapshotError> {
    map.extract::<&str, ByteString>(key)
        .map_err(|error| match map.get::<&str, CBOR>(key) {
            None => AdmissionSnapshotError::MissingField(key),
            Some(_) => AdmissionSnapshotError::Structural(format!("field `{key}`: {error}")),
        })
}

fn extract_bytes32(map: &Map, key: &'static str) -> Result<[u8; 32], AdmissionSnapshotError> {
    let bytes = extract_byte_string(map, key)?;
    bytes
        .data()
        .try_into()
        .map_err(|_| AdmissionSnapshotError::WrongLength {
            field: key,
            got: bytes.len(),
            expected: 32,
        })
}
