//! [`AdmissionSnapshot`] — on-disk seeded provisioning for a
//! **functional** admission verifier (M4.1; ADR-0080).
//!
//! # Why this exists
//!
//! The in-workspace admission loop (admit / wrong-scope-reject /
//! revocation-evict) is already proven end-to-end in
//! `tests/runtime_admission_e2e.rs` — but those tests **inject** a
//! pre-seeded `Verifier` into `PeerEndpoint::bind`. The daemon's *own*
//! provisioning path (`trust_anchors::build_trust_mode` →
//! `build_admission_verifier`) still builds the **fail-closed stub**: an
//! empty `InMemoryStatusProvider`, an empty [`MemorySTHCache`], and an
//! all-zero [`LogId`]. On real hardware that verifier admits **nobody**.
//!
//! `AdmissionSnapshot` closes that gap. It is the seeded "cold-start /
//! partition floor" an operator installs at `cfg.admission_snapshot_path`;
//! the daemon reads it at boot and builds a verifier that actually admits
//! legitimately-issued members. See `spec/cddl/admission/admission-snapshot.cddl`.
//!
//! # Not an inter-node wire type
//!
//! This artifact is **node-local operator config** — it never crosses the
//! network, so it is out of scope for the two-implementation byte-equality
//! gate (same class as a Site-root pubkey and the bootstrap list). It gets a
//! CDDL contract (L1) + round-trip / negative unit tests, but no
//! cross-implementation `spec/vectors/`.
//!
//! # Shared home (ADR-0084)
//!
//! The status-bucket half of this format — the [`SnapshotFileStatusSource`]
//! that re-reads the file live + [`build_file_status_provider`] — is
//! consumed by BOTH `prudent-meshd` (the admission verifier) and
//! `prudent-l2d` (the live membership feed, ADR-0084 §3/§10). It therefore
//! lives here in `prudent-admission`, decoupled from any one plane's
//! Site-root wrapper: the provider builders take a pinned
//! `{issuer_did → VerifyingKey}` map and the verifier builder takes a
//! `Vec<TrustedRoot>` directly. `prudent-mesh` re-exports these and adapts
//! its `SiteRootPubkey` into those inputs.
//!
//! # Trust model
//!
//! - Status buckets are eagerly verified against the pinned Site status key
//!   through `SignedStatusProvider`, with the `StatusBucket` COSE purpose.
//!   A tampered, foreign-signed, or missing bucket is fatal at boot.
//! - `log_id` and `sth` remain trusted local seed artifacts, protected by the
//!   filesystem and install channel. Online checkpoint authentication is a
//!   separate production-source requirement.
//!
//! The seeded snapshot is the disaster-tolerant **floor**; the **online
//! freshness layer** (periodic refresh of the STH + revoked set) is the
//! [`RevocationPoller`](crate::agents::common::RevocationPoller) (M4.2). A
//! seeded STH older than the NOMINAL 24h staleness window fails-closed by
//! design until the poller refreshes it — we deliberately do NOT flip
//! [`STHCache::set_disaster_mode`] here.
//!
//! # Discipline
//!
//! - **L1** — CDDL before types (`admission-snapshot.cddl`).
//! - **L3** — explicit `ByteString` at every byte-string field.
//! - **L7** — decode-time caps on the file, the bucket count, each bucket
//!   URL, and each envelope; every field a discriminated error variant.
//! - **L15** — the verifier this builds enforces the cross-protocol binding;
//!   we only provision its inputs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dcbor::{ByteString, CBORCase, Map, CBOR};

use ed25519_dalek::VerifyingKey;

use crate::transparency::cache::{DISASTER_TTL_SECS, NOMINAL_TTL_SECS};
use crate::transparency::{
    CacheStats, LogId, MemorySTHCache, STHCache, STHError, STHLookup, SignedCheckpoint,
};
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

/// Seeded Rekor Signed Tree Head. `root_hash` + `tree_size` must match the
/// checkpoint reference in each admitted credential's detached receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotSth {
    /// Number of leaves in the pinned log at capture time.
    pub tree_size: u64,
    /// Merkle root at capture time.
    pub root_hash: [u8; 32],
    /// Epoch ms the STH was fetched (drives the NOMINAL 24h window).
    pub observed_at_ms: u64,
}

/// On-disk seeded admission snapshot. See module docs + the CDDL contract.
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
    /// Seeded Rekor STH. `None` seeds an empty STH cache — the verifier's
    /// Rekor step then fails-closed on every credential (no admission).
    pub rekor_sth: Option<SnapshotSth>,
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

    /// Seeding the STH cache failed (non-monotonic advance — cannot happen
    /// on a freshly-constructed cache, so this is a regression guard).
    #[error("seed STH cache: {0}")]
    Sth(String),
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

        if let Some(sth) = &self.rekor_sth {
            let mut sm = Map::new();
            sm.insert("tree_size", sth.tree_size);
            sm.insert("root_hash", ByteString::from(sth.root_hash.as_slice()));
            sm.insert("observed_at", sth.observed_at_ms);
            m.insert("sth", CBOR::from(sm));
        }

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
            if url.len() > MAX_SNAPSHOT_BUCKET_URL_LEN {
                return Err(AdmissionSnapshotError::BucketUrlTooLong {
                    got: url.len(),
                    max: MAX_SNAPSHOT_BUCKET_URL_LEN,
                });
            }
            let envelope_bytes = extract_bytes(&entry_map, "envelope")?;
            if envelope_bytes.len() > MAX_BUCKET_ENVELOPE_BYTES {
                return Err(AdmissionSnapshotError::BucketEnvelopeTooLong {
                    got: envelope_bytes.len(),
                    max: MAX_BUCKET_ENVELOPE_BYTES,
                });
            }
            buckets.push(SnapshotBucket {
                url,
                envelope_bytes,
            });
        }

        let rekor_sth = match map.get::<&str, CBOR>("sth") {
            None => None,
            Some(sth_cbor) => {
                let sth_map = match sth_cbor.into_case() {
                    CBORCase::Map(m) => m,
                    _ => {
                        return Err(AdmissionSnapshotError::Structural(
                            "sth field is not a map".into(),
                        ))
                    }
                };
                let tree_size = extract_u64(&sth_map, "tree_size")?;
                let root_hash = extract_bytes32(&sth_map, "root_hash")?;
                let observed_at_ms = extract_u64(&sth_map, "observed_at")?;
                Some(SnapshotSth {
                    tree_size,
                    root_hash,
                    observed_at_ms,
                })
            }
        };

        Ok(Self {
            version: ADMISSION_SNAPSHOT_VERSION,
            log_id,
            captured_at_ms,
            buckets,
            rekor_sth,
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
        let raw = InMemoryRawStatusProvider::new();
        for b in &self.buckets {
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
    /// Both the `status_provider` and the `sth_cache` are supplied by the
    /// caller — either the static in-memory forms
    /// ([`in_memory_status_provider`](Self::in_memory_status_provider) +
    /// [`in_memory_sth_cache`](Self::in_memory_sth_cache)) for tests, or the
    /// live file-backed forms ([`build_file_status_provider`] +
    /// [`build_file_sth_cache`]) for the daemon. The file-backed forms re-read
    /// the snapshot file on every access, so an operator refreshing the file
    /// (new revocations, a fresh STH) propagates to the running verifier
    /// without a restart.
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
                .fetch(&bucket.issuer_did, &reference, now_ms)
                .map_err(|e| AdmissionSnapshotError::BucketVerify {
                    url: b.url.clone(),
                    reason: e.to_string(),
                })?;
        }

        Ok(Arc::new(Verifier::new(
            trusted_roots,
            status_provider,
            sth_cache,
            LogId(self.log_id),
        )))
    }

    /// Build the static in-memory STH cache seeded from this snapshot's
    /// `rekor_sth` (the M4.1 behaviour), keyed by `log_id`, **NOMINAL** (no
    /// disaster flip; the seeded STH obeys the 24h staleness window). Suitable
    /// for tests + any boot verifier that only needs the seed state. The daemon
    /// prefers [`build_file_sth_cache`] (which re-reads the file live so an
    /// operator's STH refresh resets the staleness window without a restart —
    /// closing the ~24h admission cliff, #6).
    pub fn in_memory_sth_cache(&self) -> Result<Arc<dyn STHCache>, AdmissionSnapshotError> {
        let sth_cache = MemorySTHCache::new();
        if let Some(sth) = &self.rekor_sth {
            sth_cache
                .advance(
                    &LogId(self.log_id),
                    SignedCheckpoint {
                        origin: "admission-snapshot".to_string(),
                        tree_size: sth.tree_size,
                        root_hash: sth.root_hash,
                        note_bytes: Vec::new(),
                        observed_at: sth.observed_at_ms / 1_000,
                    },
                )
                .map_err(|e| AdmissionSnapshotError::Sth(format!("{e:?}")))?;
        }
        Ok(Arc::new(sth_cache))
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
        let bucket = snapshot
            .buckets
            .iter()
            .find(|b| b.url == bucket_url)
            .ok_or_else(|| StatusError::NotFound(bucket_url.to_string()))?;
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

/// A [`STHCache`] that **re-reads the seeded snapshot file's `rekor_sth` on
/// every lookup**, so an operator refreshing the STH (bumping `observed_at`)
/// resets the staleness window WITHOUT a daemon restart — closing the ~24h
/// admission cliff a static seeded STH would otherwise hit once it ages past
/// the nominal TTL (#6). The symmetric STH counterpart of
/// [`SnapshotFileStatusSource`].
///
/// **Read-only**: the snapshot file is the source of truth; [`advance`] is a
/// no-op (out-of-band ingestion updates the file, and the verifier only calls
/// `lookup`). A stale STH surfaces as [`STHLookup::Stale`] (admits nobody until
/// the operator refreshes the file) rather than a silent accept — the honest
/// fail-closed behaviour.
///
/// [`advance`]: STHCache::advance
#[derive(Debug)]
pub struct SnapshotFileSthCache {
    path: PathBuf,
    disaster_mode: std::sync::atomic::AtomicBool,
}

impl SnapshotFileSthCache {
    /// Point the cache at the on-disk snapshot file.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            disaster_mode: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn ttl_secs(&self) -> u64 {
        if self
            .disaster_mode
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            DISASTER_TTL_SECS
        } else {
            NOMINAL_TTL_SECS
        }
    }
}

impl STHCache for SnapshotFileSthCache {
    fn lookup(&self, log: &LogId, now_secs: u64) -> STHLookup {
        // Re-read the file live so a refreshed STH resets the window.
        let snapshot = match AdmissionSnapshot::load_from_file(&self.path) {
            Ok(s) => s,
            // Unreadable / malformed file → fail-closed (no admission), matching
            // the empty-cache Missing semantics. But a corrupt/truncated live
            // snapshot is NOT the same operational condition as a never-fetched
            // STH: the verifier can only surface `Missing` as `NoCachedSTH`,
            // which points the operator at the wrong cause. Log loudly with the
            // path + concrete error so the real failure is visible (L11/L28) —
            // this restores the path-attributed signal the old fatal boot-time
            // seed produced before the live re-read moved the load here.
            Err(e) => {
                tracing::error!(
                    path = %self.path.display(),
                    error = %e,
                    "admission STH cache: live snapshot unreadable/malformed — \
                     failing closed as Missing (admits nobody until repaired); \
                     this is a corrupt-file condition, not a never-fetched STH",
                );
                return STHLookup::Missing;
            }
        };
        if log != &LogId(snapshot.log_id) {
            return STHLookup::Missing;
        }
        let Some(sth) = &snapshot.rekor_sth else {
            return STHLookup::Missing;
        };
        let observed_at = sth.observed_at_ms / 1_000;
        // Saturating age (clock-skew lenient), mirroring `MemorySTHCache`.
        let age = now_secs.saturating_sub(observed_at);
        if age > self.ttl_secs() {
            STHLookup::Stale
        } else {
            STHLookup::Fresh(SignedCheckpoint {
                origin: "admission-snapshot".to_string(),
                tree_size: sth.tree_size,
                root_hash: sth.root_hash,
                note_bytes: Vec::new(),
                observed_at,
            })
        }
    }

    fn advance(&self, _log: &LogId, _new: SignedCheckpoint) -> Result<(), STHError> {
        // Read-only: the file is authoritative. The verifier never calls
        // advance on the admission path; accept as a no-op so any consumer that
        // does call it doesn't error.
        Ok(())
    }

    fn cache_stats(&self) -> CacheStats {
        let entries = AdmissionSnapshot::load_from_file(&self.path)
            .ok()
            .and_then(|s| s.rekor_sth.map(|_| 1usize))
            .unwrap_or(0);
        CacheStats {
            entries,
            disaster_mode: self
                .disaster_mode
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    fn set_disaster_mode(&self, on: bool) {
        self.disaster_mode
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Build a **live, file-backed** STH cache from the seeded snapshot at
/// `snapshot_path` (via [`SnapshotFileSthCache`]). The daemon uses this instead
/// of a static seeded [`MemorySTHCache`] so an operator's STH refresh resets the
/// staleness window without a restart (#6).
pub fn build_file_sth_cache(snapshot_path: &Path) -> Arc<dyn STHCache> {
    Arc::new(SnapshotFileSthCache::new(snapshot_path.to_path_buf()))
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

fn extract_bytes(map: &Map, key: &'static str) -> Result<Vec<u8>, AdmissionSnapshotError> {
    let bs =
        map.extract::<&str, ByteString>(key)
            .map_err(|e| match map.get::<&str, CBOR>(key) {
                None => AdmissionSnapshotError::MissingField(key),
                Some(_) => AdmissionSnapshotError::Structural(format!("field `{key}`: {e}")),
            })?;
    Ok(bs.data().to_vec())
}

fn extract_bytes32(map: &Map, key: &'static str) -> Result<[u8; 32], AdmissionSnapshotError> {
    let bytes = extract_bytes(map, key)?;
    if bytes.len() != 32 {
        return Err(AdmissionSnapshotError::WrongLength {
            field: key,
            got: bytes.len(),
            expected: 32,
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}
