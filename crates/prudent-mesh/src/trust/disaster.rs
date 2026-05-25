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
//! 2. Operator calls [`DisasterModeConfig::build_verifier`] with a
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
//!    `BatchSubmitter::submit(envelope)`, bumps
//!    `retroactive_ingestions_completed`, and resets `disaster_mode_active`.
//!
//! # Lessons applied
//!
//! - **L7**: `CachedSnapshot::status_buckets` capped at
//!   [`MAX_CACHED_STATUS_BUCKETS`] (decode-time check for
//!   operator-supplied snapshots).
//! - **L11**: `enter_disaster_mode` / `exit_disaster_mode` each bump a
//!   discriminated metric; no silent state changes.
//! - **L26**: `now_ms` is always caller-supplied; no `SystemTime::now()`.

/// L7 cap on the number of status-list buckets in a [`CachedSnapshot`].
pub const MAX_CACHED_STATUS_BUCKETS: usize = 256;

use prudent_core::status_list::StatusListBucket;

#[cfg(feature = "admission-trust")]
use std::sync::Arc;
#[cfg(feature = "admission-trust")]
use prudent_admission::disaster::BatchSubmitter;
#[cfg(feature = "admission-trust")]
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
#[cfg(feature = "admission-trust")]
use prudent_admission::verifier::{InMemoryStatusProvider, TrustedRoot, Verifier};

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
    /// 32-byte SHA-256 of the pinned Rekor log's public key.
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
/// VCs whose revocation check falls within the snapshot window (≤ 30 days
/// per `ADMISSION.md §14`).
#[derive(Clone, Debug)]
pub struct CachedSnapshot {
    /// Unix milliseconds when this snapshot was captured. The verifier
    /// rejects snapshots older than [`Self::MAX_AGE_MS`] (30 days).
    pub captured_at_ms: u64,
    /// Status-list buckets cached from the issuer's status provider.
    /// Capped at [`MAX_CACHED_STATUS_BUCKETS`] (L7).
    pub status_buckets: Vec<CachedStatusBucket>,
    /// Rekor STH cached at snapshot time. `None` if no STH was available
    /// (acceptance falls back to operator-bypassed Rekor check, which the
    /// `MemorySTHCache` in disaster mode permits for VCs without proofs).
    pub rekor_sth: Option<CachedRekorSth>,
}

impl CachedSnapshot {
    /// Maximum age of a `CachedSnapshot` in milliseconds (30 days).
    pub const MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

    /// Returns `true` if the snapshot is still within the 30-day window.
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.captured_at_ms) <= Self::MAX_AGE_MS
    }

    /// Returns the age of the snapshot at `now_ms` in milliseconds.
    pub fn age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.captured_at_ms)
    }

    /// Build a disaster-mode `Verifier` from this snapshot.
    ///
    /// The returned verifier is pre-configured with:
    /// - An [`InMemoryStatusProvider`] seeded from `status_buckets`.
    /// - A [`MemorySTHCache`] seeded from `rekor_sth` and flipped to
    ///   `disaster_mode = true` (extends 24-hour staleness ceiling to 30
    ///   days per `ADMISSION.md §14`).
    /// - The supplied `trusted_roots` and `log_id`.
    ///
    /// Callers must validate `self.is_valid_at(now_ms)` before calling this
    /// method; this function does not enforce the age window (the verifier's
    /// internal STH-staleness check does, but only for individual VC proofs,
    /// not for the snapshot itself).
    #[cfg(feature = "admission-trust")]
    pub fn build_verifier(&self, trusted_roots: Vec<TrustedRoot>, log_id: LogId) -> Arc<Verifier> {
        let status = Arc::new(InMemoryStatusProvider::new());
        for b in &self.status_buckets {
            status.insert(b.url.clone(), b.bucket.clone());
        }

        let sth_cache = Arc::new(MemorySTHCache::new());
        if let Some(sth) = &self.rekor_sth {
            let _ = sth_cache.advance(
                &LogId(sth.log_id),
                SignedCheckpoint {
                    origin: "disaster-snapshot".into(),
                    tree_size: sth.tree_size,
                    root_hash: sth.root_hash,
                    note_bytes: vec![],
                    observed_at: sth.timestamp_ms / 1_000,
                },
            );
        }
        // Flip into disaster mode so the 30-day staleness window applies.
        sth_cache.set_disaster_mode(true);

        Arc::new(Verifier::new(
            trusted_roots,
            status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
            sth_cache as Arc<dyn STHCache>,
            log_id,
        ))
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
    /// [`CachedSnapshot::build_verifier`] or supply a custom one.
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
    pub batch_submitter: Option<Arc<dyn BatchSubmitter>>,
}
