//! Signed Tree Head (STH) cache for the Rekor v2 client.
//!
//! Caches the most-recently-fetched signed checkpoint per log,
//! enforcing monotonic-advance (`tree_size` strictly non-decreasing)
//! at insert time. Freshness is governed by a 24h nominal TTL and a
//! 30d disaster TTL — the latter is selected by a per-instance
//! `disaster_mode` flag the verifier flips when Disaster Mode is
//! declared (`ADMISSION.md §10`).
//!
//! # What this cache does NOT do (Phase-1A scope)
//!
//! - No consistency-proof check between the previously-cached STH and
//!   the new STH. Trusts monotonic advance + the Rekor log's
//!   signature. Phase 1D adds the proof check.
//! - No witness cosignature quorum. Phase 1D adds N-of-M witness
//!   verification per `ADMISSION.md §3.4`.
//! - No multi-log federation. The cache is keyed by `LogId` so the
//!   surface accommodates federation, but the verifier is
//!   single-log-aware.
//!
//! # L11 visibility
//!
//! `cache_stats()` returns the count + capacity so the verifier can
//! surface cache-miss patterns to operators. Every silent-drop path
//! (stale advance rejected, expired entry returned) becomes an error
//! or stat counter rather than vanishing.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use prudent_core::transparency::CheckpointRef;
use thiserror::Error;

use super::{proof::check_checkpoint_matches, RekorError};

/// Nominal STH cache TTL: 24 hours.
///
/// Matches the `ADMISSION.md §5.2` X-Site TC cache window and the
/// did:web resolver TTL. A verifier that hasn't refreshed an STH in
/// over 24h must fetch a new one before accepting fresh inclusion
/// proofs.
pub const NOMINAL_TTL_SECS: u64 = 24 * 60 * 60;

/// Disaster-mode STH cache TTL: 30 days.
///
/// Per `ADMISSION.md §10` Disaster Mode, transparency-log
/// connectivity is presumed lost; verifiers fall back to extended
/// caching so credentials issued before the partition continue to
/// validate.
pub const DISASTER_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Full C2SP log-key identifier: SHA-256(name || newline ||
/// algorithm-prefixed key bytes), derived by PinnedContentLog from validated
/// verifier configuration. A detached ContentInclusion references this ID.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LogId(pub [u8; 32]);

impl LogId {
    /// Construct a `LogId` from a 32-byte SHA-256 digest.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// A successfully-verified signed checkpoint plus the wall-clock time
/// the cache observed it.
///
/// `note_bytes` preserves the original `signed_note` envelope so a
/// downstream consumer can persist + re-verify offline. The
/// `origin / tree_size / root_hash` fields are extracted from the
/// verified note body for O(1) cache lookups.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedCheckpoint {
    /// The C2SP "origin" — typically the log's base URL or DNS name.
    pub origin: String,
    /// The number of entries the log has committed to at this STH.
    pub tree_size: u64,
    /// SHA-256 Merkle root over those entries.
    pub root_hash: [u8; 32],
    /// Raw `signed_note` bytes (the wire format Rekor returned).
    /// Capped at [`super::proof::MAX_CHECKPOINT_BYTES`] at the verify
    /// boundary.
    pub note_bytes: Vec<u8>,
    /// Unix seconds when the cache observed this STH. The TTL window
    /// is measured against this, not against any timestamp embedded
    /// in the checkpoint body — that lets the verifier and the log
    /// disagree about wall-clock without invalidating fresh STHs.
    pub observed_at: u64,
}

/// Errors returned by `STHCache::advance`.
#[derive(Debug, Error)]
pub enum STHError {
    /// This store accepts advancement only through authenticated proof ingestion.
    #[error("checkpoint advancement requires its signed note and consistency proof")]
    ProofRequired,
    /// New STH's `tree_size` was strictly less than the cached entry's.
    /// Rekor v2 logs are append-only; a downward advance is a split-
    /// view / rollback / oracle failure. Reject with L11 visibility.
    #[error("non-monotonic STH advance: new tree_size {new} < cached tree_size {cached}")]
    NonMonotonicAdvance { new: u64, cached: u64 },

    /// New STH had the same `tree_size` as the cached entry but the
    /// `root_hash` differed. Indicates either a buggy log or a split-
    /// view attack. Reject with L11 visibility.
    #[error("STH same-size split: tree_size {tree_size} root_hash differs from cached")]
    SameSizeRootMismatch { tree_size: u64 },

    /// A forward checkpoint cannot move the last observation time backward.
    #[error("checkpoint observation time regressed from {cached} to {new}")]
    ObservationTimeRegression { new: u64, cached: u64 },
}

/// Cache-stat snapshot for L11 operator visibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheStats {
    pub entries: usize,
    pub disaster_mode: bool,
}

/// Result of an [`STHCache::lookup`] call.
///
/// Distinguishes the two cache-miss reasons the verifier (1A.5) needs
/// to surface differently per L11: an expired entry signals "log
/// connectivity recently lost — refresh and retry" whereas a missing
/// entry signals "never observed this log — first-fetch path."
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum STHLookup {
    /// A non-expired STH and its exclusive freshness deadline in epoch ms.
    /// Capture this deadline; later refresh cannot extend a prior decision.
    Fresh(SignedCheckpoint, u64),
    /// Future observation or unrepresentable millisecond freshness deadline.
    InvalidTime,
    /// A cached STH exists but has expired against the active TTL.
    /// The cached entry is not auto-evicted; the next successful
    /// `advance()` will replace it.
    Stale,
    /// No STH has ever been observed for the log.
    Missing,
    /// The configured checkpoint store could not return an authenticated record.
    Unavailable,
}

impl STHLookup {
    pub(super) fn require_fresh(self) -> Result<(SignedCheckpoint, u64), RekorError> {
        match self {
            Self::Fresh(checkpoint, deadline) => Ok((checkpoint, deadline)),
            Self::InvalidTime => Err(RekorError::STHTimeInvalid),
            Self::Stale => Err(RekorError::STHStale),
            Self::Missing => Err(RekorError::NoCachedSTH),
            Self::Unavailable => Err(RekorError::STHUnavailable),
        }
    }
}

/// The exact consumed checkpoint carries its own half-open deadline (ADR-0103).
pub(crate) fn checkpoint_window(
    entry: SignedCheckpoint,
    now_secs: u64,
    ttl_secs: u64,
) -> STHLookup {
    let Some(deadline_ms) = entry
        .observed_at
        .checked_add(ttl_secs)
        .and_then(|s| s.checked_mul(1000))
    else {
        return STHLookup::InvalidTime;
    };
    if now_secs < entry.observed_at {
        return STHLookup::InvalidTime;
    }
    if now_secs >= deadline_ms / 1000 {
        STHLookup::Stale
    } else {
        STHLookup::Fresh(entry, deadline_ms)
    }
}

/// Trait the verifier consumes to look up + advance an STH per log.
///
/// The surface is small so a future implementation backing onto disk
/// or an external KV store can replace [`MemorySTHCache`] without
/// touching verifier code.
pub trait STHCache: Send + Sync {
    /// Look up the STH for the given log, distinguishing "expired"
    /// from "never fetched" per L11.
    ///
    /// Returns [`STHLookup::Fresh`] if a non-expired entry exists,
    /// [`STHLookup::Stale`] if a cached entry has aged past the
    /// active TTL (nominal vs. disaster), and [`STHLookup::Missing`]
    /// if no entry has ever been observed. Expired entries are NOT
    /// auto-evicted; the next successful `advance()` replaces them.
    ///
    /// The verifier (1A.5) uses the discriminator to decide whether
    /// to attempt a refresh (`Stale` → fetch + retry) or to surface a
    /// hard error (`Missing` → first-fetch path).
    fn lookup(&self, log: &LogId, now_secs: u64) -> STHLookup;

    /// Authenticate a receipt's exact size and root and return its authority
    /// deadline. An implementation may accept an older root only with a
    /// verified chain of consistency proofs to its fresh authenticated head.
    fn receipt_deadline(
        &self,
        log: &LogId,
        reference: &CheckpointRef,
        now_secs: u64,
    ) -> Result<u64, RekorError> {
        let (head, deadline) = self.lookup(log, now_secs).require_fresh()?;
        check_checkpoint_matches(reference, head.tree_size, &head.root_hash)?;
        Ok(deadline)
    }

    /// Point-query convenience over [`STHCache::lookup`].
    ///
    /// Returns the cached STH only when it is fresh against the active
    /// TTL. Use [`STHCache::lookup`] when the "stale vs. never fetched"
    /// distinction matters.
    fn latest(&self, log: &LogId, now_secs: u64) -> Option<SignedCheckpoint> {
        match self.lookup(log, now_secs) {
            STHLookup::Fresh(s, _) => Some(s),
            STHLookup::Stale
            | STHLookup::Missing
            | STHLookup::InvalidTime
            | STHLookup::Unavailable => None,
        }
    }

    /// Insert a new STH for the log, enforcing monotonic advance.
    ///
    /// Returns `Ok(())` on first-insert OR on a valid forward advance.
    /// Returns `Err(STHError::NonMonotonicAdvance)` if `tree_size`
    /// would decrease, or `Err(STHError::SameSizeRootMismatch)` if
    /// `tree_size` matches but `root_hash` differs.
    ///
    /// Re-observing the same tree size and root preserves the original
    /// observation time. A larger checkpoint requires a nonregressing clock.
    fn advance(&self, log: &LogId, new: SignedCheckpoint) -> Result<(), STHError>;

    /// Snapshot of operator-visible cache state.
    fn cache_stats(&self) -> CacheStats;

    /// Toggle the disaster-TTL behaviour. Once `true`, `latest()`
    /// returns STHs up to 30d old; once `false`, it falls back to 24h.
    fn set_disaster_mode(&self, on: bool);
}

/// Process-local STH cache backed by a `HashMap`.
///
/// Suitable for the verifier's in-memory operation. A daemon-style
/// admission gateway that wants STHs to survive restart should
/// implement [`STHCache`] over RocksDB / SQLite / etc.
#[derive(Debug)]
pub struct MemorySTHCache {
    inner: Mutex<HashMap<LogId, SignedCheckpoint>>,
    disaster_mode: AtomicBool,
}

impl MemorySTHCache {
    /// Construct an empty cache, disaster mode off.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            disaster_mode: AtomicBool::new(false),
        }
    }

    fn ttl_secs(&self) -> u64 {
        if self.disaster_mode.load(Ordering::Acquire) {
            DISASTER_TTL_SECS
        } else {
            NOMINAL_TTL_SECS
        }
    }
}

impl Default for MemorySTHCache {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn observation_advances(
    existing: &SignedCheckpoint,
    new: &SignedCheckpoint,
) -> Result<bool, STHError> {
    if new.tree_size < existing.tree_size {
        return Err(STHError::NonMonotonicAdvance {
            new: new.tree_size,
            cached: existing.tree_size,
        });
    }
    if new.tree_size == existing.tree_size {
        if new.root_hash != existing.root_hash {
            return Err(STHError::SameSizeRootMismatch {
                tree_size: new.tree_size,
            });
        }
        return Ok(false);
    }
    if new.observed_at < existing.observed_at {
        return Err(STHError::ObservationTimeRegression {
            new: new.observed_at,
            cached: existing.observed_at,
        });
    }
    Ok(true)
}

impl STHCache for MemorySTHCache {
    fn lookup(&self, log: &LogId, now_secs: u64) -> STHLookup {
        let ttl = self.ttl_secs();
        let guard = self.inner.lock().expect("STH cache mutex poisoned");
        let Some(entry) = guard.get(log) else {
            return STHLookup::Missing;
        };
        checkpoint_window(entry.clone(), now_secs, ttl)
    }

    fn advance(&self, log: &LogId, new: SignedCheckpoint) -> Result<(), STHError> {
        let mut guard = self.inner.lock().expect("STH cache mutex poisoned");
        if let Some(existing) = guard.get(log) {
            if !observation_advances(existing, &new)? {
                return Ok(());
            }
        }
        guard.insert(*log, new);
        Ok(())
    }

    fn cache_stats(&self) -> CacheStats {
        let guard = self.inner.lock().expect("STH cache mutex poisoned");
        CacheStats {
            entries: guard.len(),
            disaster_mode: self.disaster_mode.load(Ordering::Acquire),
        }
    }

    fn set_disaster_mode(&self, on: bool) {
        self.disaster_mode.store(on, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sth(tree_size: u64, root_hash_byte: u8, observed_at: u64) -> SignedCheckpoint {
        SignedCheckpoint {
            origin: "test-log".into(),
            tree_size,
            root_hash: [root_hash_byte; 32],
            note_bytes: vec![],
            observed_at,
        }
    }

    const LOG: LogId = LogId([0xAB; 32]);

    #[test]
    fn latest_returns_none_when_empty() {
        let c = MemorySTHCache::new();
        assert!(c.latest(&LOG, 0).is_none());
    }

    #[test]
    fn lookup_distinguishes_missing_from_stale() {
        let c = MemorySTHCache::new();
        // Never observed → Missing.
        assert_eq!(c.lookup(&LOG, 0), STHLookup::Missing);

        // After advance, fresh until TTL elapses.
        c.advance(&LOG, sth(5, 0x11, 0)).unwrap();
        assert!(matches!(
            c.lookup(&LOG, NOMINAL_TTL_SECS - 1),
            STHLookup::Fresh(..)
        ));

        // Past nominal TTL → Stale (NOT Missing). Distinguishes
        // "log connectivity recently lost — refresh and retry" from
        // "never observed this log — first-fetch path" per L11.
        assert_eq!(c.lookup(&LOG, NOMINAL_TTL_SECS + 1), STHLookup::Stale);
    }

    #[test]
    fn lookup_disaster_mode_extends_freshness() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 0)).unwrap();
        assert_eq!(c.lookup(&LOG, NOMINAL_TTL_SECS + 1), STHLookup::Stale);
        c.set_disaster_mode(true);
        assert!(matches!(
            c.lookup(&LOG, NOMINAL_TTL_SECS + 1),
            STHLookup::Fresh(..)
        ));
        assert_eq!(c.lookup(&LOG, DISASTER_TTL_SECS + 1), STHLookup::Stale);
    }

    #[test]
    fn advance_then_latest_round_trips() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 100)).unwrap();
        let got = c.latest(&LOG, 100).expect("cached");
        assert_eq!(got.tree_size, 5);
        assert_eq!(got.root_hash, [0x11; 32]);
    }

    #[test]
    fn forward_advance_replaces_cached() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 100)).unwrap();
        c.advance(&LOG, sth(10, 0x22, 200)).unwrap();
        let got = c.latest(&LOG, 200).unwrap();
        assert_eq!(got.tree_size, 10);
        assert_eq!(got.root_hash, [0x22; 32]);
    }

    #[test]
    fn same_checkpoint_keeps_original_observation_and_expiry() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 100)).unwrap();
        c.advance(&LOG, sth(5, 0x11, 500)).unwrap();
        let got = c.latest(&LOG, 500).unwrap();
        assert_eq!(got.observed_at, 100);
        assert_eq!(c.lookup(&LOG, 100 + NOMINAL_TTL_SECS), STHLookup::Stale);
    }

    #[test]
    fn later_tree_with_regressed_observation_time_preserves_existing_entry() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 200)).unwrap();
        assert!(matches!(
            c.advance(&LOG, sth(6, 0x12, 199)),
            Err(STHError::ObservationTimeRegression {
                new: 199,
                cached: 200
            })
        ));
        assert_eq!(c.latest(&LOG, 200).unwrap().tree_size, 5);
    }

    #[test]
    fn non_monotonic_advance_rejected() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(10, 0x22, 100)).unwrap();
        let err = c.advance(&LOG, sth(5, 0x11, 200)).unwrap_err();
        assert!(matches!(
            err,
            STHError::NonMonotonicAdvance { new: 5, cached: 10 }
        ));
        // Cached entry not corrupted.
        assert_eq!(c.latest(&LOG, 200).unwrap().tree_size, 10);
    }

    #[test]
    fn same_size_different_root_rejected() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 100)).unwrap();
        let err = c.advance(&LOG, sth(5, 0x22, 200)).unwrap_err();
        assert!(matches!(
            err,
            STHError::SameSizeRootMismatch { tree_size: 5 }
        ));
    }

    #[test]
    fn nominal_ttl_expires_after_24h() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 0)).unwrap();
        assert!(c.latest(&LOG, NOMINAL_TTL_SECS - 1).is_some());
        assert!(c.latest(&LOG, NOMINAL_TTL_SECS).is_none());
        assert!(c.latest(&LOG, NOMINAL_TTL_SECS + 1).is_none());
    }

    #[test]
    fn disaster_ttl_extends_window() {
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 0)).unwrap();
        // After nominal expiry, normally None …
        assert!(c.latest(&LOG, NOMINAL_TTL_SECS + 1).is_none());
        // … but in disaster mode, still cached up to 30d.
        c.set_disaster_mode(true);
        assert!(c.latest(&LOG, NOMINAL_TTL_SECS + 1).is_some());
        assert!(c.latest(&LOG, DISASTER_TTL_SECS - 1).is_some());
        assert!(c.latest(&LOG, DISASTER_TTL_SECS).is_none());
        assert!(c.latest(&LOG, DISASTER_TTL_SECS + 1).is_none());
    }

    #[test]
    fn cache_stats_reports_entries() {
        let c = MemorySTHCache::new();
        assert_eq!(
            c.cache_stats(),
            CacheStats {
                entries: 0,
                disaster_mode: false
            }
        );
        c.advance(&LOG, sth(5, 0x11, 0)).unwrap();
        assert_eq!(
            c.cache_stats(),
            CacheStats {
                entries: 1,
                disaster_mode: false
            }
        );
        c.set_disaster_mode(true);
        assert!(c.cache_stats().disaster_mode);
    }

    #[test]
    fn multi_log_isolation() {
        let c = MemorySTHCache::new();
        let log_a = LogId([0xAA; 32]);
        let log_b = LogId([0xBB; 32]);
        c.advance(&log_a, sth(5, 0x11, 100)).unwrap();
        c.advance(&log_b, sth(10, 0x22, 100)).unwrap();
        assert_eq!(c.latest(&log_a, 100).unwrap().tree_size, 5);
        assert_eq!(c.latest(&log_b, 100).unwrap().tree_size, 10);
        // Non-monotonic on log_b doesn't affect log_a.
        c.advance(&log_b, sth(15, 0x33, 200)).unwrap();
        assert_eq!(c.latest(&log_a, 200).unwrap().tree_size, 5);
        assert_eq!(c.latest(&log_b, 200).unwrap().tree_size, 15);
    }

    #[test]
    fn future_observation_and_deadline_overflow_are_not_fresh() {
        // A future local observation cannot establish freshness.
        let c = MemorySTHCache::new();
        c.advance(&LOG, sth(5, 0x11, 1000)).unwrap();
        assert_eq!(c.lookup(&LOG, 500), STHLookup::InvalidTime);
        assert!(c.latest(&LOG, 500).is_none());
        c.advance(&LOG, sth(6, 0x12, u64::MAX)).unwrap();
        assert_eq!(c.lookup(&LOG, u64::MAX), STHLookup::InvalidTime);
    }
}
