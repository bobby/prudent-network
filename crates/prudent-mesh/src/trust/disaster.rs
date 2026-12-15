//! Disaster Mode trust configuration for Prudent Mesh (Phase 3D, ADR-0062).
//!
//! `CachedSnapshot` is a snapshot of admission state (status-list buckets +
//! Rekor STH) captured before the transparency log became unreachable.
//! When `TrustMode::Disaster` is active, the verifier checks incoming VC
//! revocation status against the snapshot rather than making live queries.
//!
//! # How disaster mode works in the mesh
//!
//! 1. Operator detects Rekor unreachability (> 72 h per `ADMISSION.md §14`).
//! 2. Operator calls [`CachedSnapshot::build_verifier`] with a
//!    pre-fetched [`CachedSnapshot`] to get a disaster-mode-enabled
//!    `Verifier`, then passes the config to the runner via
//!    [`crate::routing::runner::TreeRunner::enter_disaster_mode_with_config`].
//! 3. The runner flips `disaster_mode_active` to `1` in `/metrics`.
//!    New QUIC connections are accepted against the cached-snapshot verifier
//!    (by switching the `PeerEndpoint`'s trust mode — Phase 3D.1 hook).
//! 4. On Rekor recovery, the admission layer assembles a
//!    [`prudent_admission::disaster::build_batch`] envelope and the
//!    operator calls
//!    [`crate::routing::runner::TreeRunner::exit_disaster_mode_with_batch`],
//!    passing the signed envelope. The runner calls
//!    `ContentLogSubmitter::submit(envelope)`, bumps
//!    `retroactive_ingestions_completed`, and resets `disaster_mode_active`.
//!
//! # Lessons applied
//!
//! - **L7**: `CachedSnapshot::status_buckets` capped at
//!   [`MAX_CACHED_STATUS_BUCKETS`]. The cap is enforced at the runner's
//!   public boundary
//!   ([`crate::routing::runner::TreeRunner::enter_disaster_mode_with_config`])
//!   and inside [`CachedSnapshot::build_verifier`] — a snapshot with more
//!   buckets is rejected with [`DisasterModeError::TooManyCachedBuckets`]
//!   rather than iterated to exhaustion.
//! - **L11**: `enter_disaster_mode` / `exit_disaster_mode` each bump a
//!   discriminated metric; re-entry is rejected (not silently re-stamped);
//!   `ContentLogSubmitter::submit` errors bump
//!   `retroactive_ingestion_failures_total` (not just the absence of a
//!   success increment).
//! - **L26**: `now_ms` is always caller-supplied; no `SystemTime::now()`.

/// L7 cap on the number of status-list buckets in a [`CachedSnapshot`].
pub const MAX_CACHED_STATUS_BUCKETS: usize = 256;

use prudent_core::status_list::StatusListBucket;
use thiserror::Error;

#[cfg(feature = "admission-trust")]
use prudent_admission::transparency::ContentLogSubmitter;
#[cfg(feature = "admission-trust")]
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
#[cfg(feature = "admission-trust")]
use prudent_admission::verifier::{InMemoryStatusProvider, Verifier};
#[cfg(feature = "admission-trust")]
use std::sync::{Arc, LazyLock};

/// ADR-0065 selects the ordinary mesh peer scope during Disaster Mode.
#[cfg(feature = "admission-trust")]
pub(crate) static DISASTER_REQUIRED_SCOPE: LazyLock<prudent_core::capability::Scope> =
    LazyLock::new(|| {
        prudent_core::capability::Scope::admission("mesh.peer")
            .expect("mesh.peer is a valid admission scope")
    });

/// Discriminated errors raised by the Disaster Mode entry path.
///
/// Each variant maps to a specific operator-visible failure: an oversized
/// snapshot, an expired snapshot, or an attempt to re-enter disaster mode
/// while already active. Surfacing the variant lets the operator alert on
/// the specific cause rather than diffing two metrics (L11).
#[derive(Debug, Error, Eq, PartialEq)]
pub enum DisasterModeError {
    /// The supplied [`CachedSnapshot`] carries more than
    /// [`MAX_CACHED_STATUS_BUCKETS`] status-list buckets. L7 cap on
    /// operator-supplied data: refuse to seed an unbounded
    /// `InMemoryStatusProvider`.
    #[error("cached snapshot has {count} status buckets (max {max}); refusing to seed verifier")]
    TooManyCachedBuckets {
        /// Buckets present in the supplied snapshot.
        count: usize,
        /// Configured cap ([`MAX_CACHED_STATUS_BUCKETS`]).
        max: usize,
    },

    /// The fallback must have a deployment and preserve the live policy.
    #[error("disaster verifier requires the approved deployment and current authority policy")]
    AuthorityPolicyMismatch,
    /// The cached checkpoint must belong to the live verifier's pinned log.
    #[error("disaster snapshot checkpoint does not match the configured log")]
    CheckpointLogMismatch,

    /// The supplied [`CachedSnapshot`] is older than
    /// [`CachedSnapshot::MAX_AGE_MS`] at `now_ms`. The verifier must not
    /// admit VCs against a snapshot already past its 30-day window
    /// (`ADMISSION.md §14`).
    #[error(
        "cached snapshot is {age_ms} ms old at now_ms (max {max_age_ms} ms); refusing to enter disaster mode"
    )]
    SnapshotExpired {
        /// Age of the snapshot at the supplied `now_ms`.
        age_ms: u64,
        /// Configured maximum age ([`CachedSnapshot::MAX_AGE_MS`]).
        max_age_ms: u64,
    },

    /// `enter_disaster_mode*` was called while the runner is already in
    /// disaster mode. The caller must `exit_disaster_mode*` first; the
    /// runner refuses to silently overwrite `entered_at_ms` or the stored
    /// `ContentLogSubmitter`.
    #[error(
        "already in disaster mode (entered at {entered_at_ms} ms); exit first before re-entering"
    )]
    AlreadyInDisasterMode {
        /// `disaster_entered_at_ms` value on the runner at the time of the
        /// rejected re-entry.
        entered_at_ms: u64,
    },

    /// `attach_endpoint_trust_mode` was called with a different handle (or
    /// `None`) while the runner is mid-disaster *and* has already captured
    /// a `pre_disaster_trust_mode` for the currently-attached handle.
    ///
    /// Allowing the swap would either:
    /// - on a subsequent `exit_disaster_mode_with_batch`, write the captured
    ///   prior mode to a **different** endpoint (corrupting that endpoint's
    ///   trust state), or
    /// - on detach, strand the original endpoint in `Disaster` forever
    ///   because the runner can no longer reach it to restore.
    ///
    /// The caller must `exit_disaster_mode*` first, then re-attach.
    ///
    /// Phase 3E (ADR-0063) review follow-up.
    #[error(
        "cannot change/detach endpoint trust-mode handle while disaster mode is active with a captured prior; exit disaster mode first"
    )]
    EndpointHandleChangeForbidden,
}

/// A single status-list bucket captured in a [`CachedSnapshot`].
#[derive(Clone, Debug)]
pub struct CachedStatusBucket {
    /// URL identifying the bucket (matches `status_list_ref.url` in member VCs).
    pub url: String,
    /// The bucket data at snapshot time.
    pub bucket: StatusListBucket,
}

/// A cached Rekor Signed Tree Head (STH) from snapshot time.
///
/// Used to seed the disaster-mode verifier's STH cache so that VCs
/// whose transparency proofs reference the snapshotted tree remain
/// verifiable during the partition.
#[derive(Clone, Debug)]
pub struct CachedRekorSth {
    /// Full 32-byte C2SP checkpoint-key ID from validated verifier configuration.
    pub log_id: [u8; 32],
    /// Number of leaves in the log at snapshot time.
    pub tree_size: u64,
    /// Merkle root of the tree at snapshot time.
    pub root_hash: [u8; 32],
    /// Unix milliseconds when the STH was fetched.
    pub timestamp_ms: u64,
}

/// Cached snapshot of admission state for use during Disaster Mode.
///
/// Carries pre-fetched status-list buckets and a Rekor STH captured
/// before the transparency log went unreachable. The verifier accepts
/// VCs within the snapshot window and each consumed authority deadline
/// (ADMISSION §8 and ADR-0147).
#[derive(Clone, Debug)]
pub struct CachedSnapshot {
    /// Unix milliseconds when this snapshot was captured. The verifier
    /// rejects snapshots older than [`Self::MAX_AGE_MS`] (30 days).
    pub captured_at_ms: u64,
    /// Status-list buckets cached from the issuer's status provider.
    /// Capped at [`MAX_CACHED_STATUS_BUCKETS`] (L7).
    pub status_buckets: Vec<CachedStatusBucket>,
    /// Rekor STH cached at snapshot time. Without one, verification that
    /// requires an inclusion receipt reports missing checkpoint evidence.
    pub rekor_sth: Option<CachedRekorSth>,
}

impl CachedSnapshot {
    /// Maximum age of a `CachedSnapshot` in milliseconds (30 days).
    pub const MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

    /// Returns `true` if the snapshot is still within the 30-day window.
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        self.captured_at_ms
            .checked_add(Self::MAX_AGE_MS)
            .is_some_and(|end| self.captured_at_ms <= now_ms && now_ms < end)
    }

    /// Returns the age of the snapshot at `now_ms` in milliseconds.
    pub fn age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.captured_at_ms)
    }

    /// Build a disaster-mode `Verifier` from this snapshot.
    ///
    /// The returned verifier is pre-configured with:
    /// - An [`InMemoryStatusProvider`] seeded from `status_buckets`.
    /// - A separate [`MemorySTHCache`] seeded from `rekor_sth` with a fixed
    ///   snapshot freshness ceiling (ADR-0147).
    /// - The live verifier's deployment, root lineage, log and status age policy.
    ///
    /// Returns [`DisasterModeError::TooManyCachedBuckets`] when the
    /// snapshot carries more than [`MAX_CACHED_STATUS_BUCKETS`] entries
    /// (L7). The snapshot age window is NOT checked here — callers that
    /// also want age enforcement should validate `is_valid_at(now_ms)`
    /// first, or enter through
    /// [`crate::routing::runner::TreeRunner::enter_disaster_mode_with_config`]
    /// which performs both checks at the public boundary.
    #[cfg(feature = "admission-trust")]
    pub fn build_verifier(&self, live: &Verifier) -> Result<Arc<Verifier>, DisasterModeError> {
        if self.status_buckets.len() > MAX_CACHED_STATUS_BUCKETS {
            return Err(DisasterModeError::TooManyCachedBuckets {
                count: self.status_buckets.len(),
                max: MAX_CACHED_STATUS_BUCKETS,
            });
        }

        if live.admission_audience().is_none() {
            return Err(DisasterModeError::AuthorityPolicyMismatch);
        }
        let log_id = live.checkpoint_log_id();

        let status = Arc::new(InMemoryStatusProvider::new());
        for b in &self.status_buckets {
            status.insert(b.url.clone(), b.bucket.clone());
        }

        let sth_cache = Arc::new(MemorySTHCache::for_disaster_snapshot());
        if let Some(sth) = &self.rekor_sth {
            if LogId(sth.log_id) != log_id {
                return Err(DisasterModeError::CheckpointLogMismatch);
            }
            // `advance` can only fail on a non-monotonic / same-size-root
            // conflict against a pre-existing entry. The cache was just
            // constructed empty, so the first advance cannot collide; the
            // `.expect` is a regression guard, not a runtime branch.
            sth_cache
                .advance(
                    &log_id,
                    SignedCheckpoint {
                        origin: "disaster-snapshot".into(),
                        tree_size: sth.tree_size,
                        root_hash: sth.root_hash,
                        note_bytes: vec![],
                        observed_at: sth.timestamp_ms / 1_000,
                    },
                )
                .expect("freshly-constructed MemorySTHCache cannot reject first advance");
        }
        Ok(Arc::new(live.with_evidence_sources(status, sth_cache)))
    }
}

/// Configuration for entering Disaster Mode on a mesh node (Phase 3D.1).
///
/// Passed to
/// [`crate::routing::runner::TreeRunner::enter_disaster_mode_with_config`].
/// The runner stores the `batch_submitter` and fires it on
/// [`crate::routing::runner::TreeRunner::exit_disaster_mode_with_batch`].
///
/// Requires the `admission-trust` Cargo feature.
#[cfg(feature = "admission-trust")]
pub struct DisasterModeConfig {
    /// A `Verifier` pre-configured for disaster mode. Construct via
    /// [`CachedSnapshot::build_verifier`] using the live verifier. A custom
    /// verifier must preserve the live endpoint's configured authority policy.
    ///
    /// This verifier is used for new QUIC connections (via
    /// `TrustMode::Disaster`) while disaster mode is active.
    pub verifier: Arc<Verifier>,
    /// The snapshot metadata (used for age-validation and debug output).
    pub cached_snapshot: CachedSnapshot,
    /// Batch submitter for retroactive Rekor ingestion. Stored by the runner
    /// and called on `exit_disaster_mode_with_batch`. `None` means no
    /// retroactive submission (e.g., production deployments that handle it
    /// outside the mesh runner).
    pub batch_submitter: Option<Arc<dyn ContentLogSubmitter>>,
}
