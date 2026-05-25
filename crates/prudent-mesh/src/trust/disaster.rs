//! Disaster Mode trust configuration for Prudent Mesh (Phase 3D, ADR-0062).
//!
//! `CachedSnapshot` is a snapshot of admission state (status-list buckets +
//! Rekor STH) captured before the transparency log became unreachable.
//! When `TrustMode::Disaster` is active, the verifier checks incoming VC
//! revocation status against the snapshot rather than making live queries.
//!
//! This file is a stub for Phase 3A. Full implementation lands in 3D.0.

/// Cached snapshot of admission state for use during Disaster Mode.
///
/// Carries pre-fetched status-list buckets and a Rekor STH captured
/// before the transparency log went unreachable. The verifier accepts
/// VCs whose revocation check falls within the snapshot window (≤ 30 days
/// per `ADMISSION.md §14`).
///
/// Full implementation: Phase 3D.0 (ADR-0062).
#[derive(Clone, Debug)]
pub struct CachedSnapshot {
    /// Unix milliseconds when this snapshot was captured. The verifier
    /// rejects snapshots older than 30 days (2_592_000_000 ms).
    pub captured_at_ms: u64,
}

impl CachedSnapshot {
    /// Maximum age of a `CachedSnapshot` in milliseconds (30 days).
    pub const MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

    /// Returns `true` if the snapshot is still within the 30-day window.
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.captured_at_ms) <= Self::MAX_AGE_MS
    }
}
