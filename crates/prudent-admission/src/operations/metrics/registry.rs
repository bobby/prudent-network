//! Typed metrics registry (Phase 1D.5 / ADR-0036).
//!
//! Holds counters + gauges for the operator-dashboard surface per
//! `ROADMAP §5.1`: "VC issuance/revocation rate, partition events,
//! Disaster Mode state." Plus a small set of operationally useful
//! counters surfaced by Phase 1D.3/1D.4 (`discovery_fetches`,
//! `snapshot_signings`) so operators see the federation + signer
//! activity alongside the issuance flow.
//!
//! # Typed methods, not a generic key-value bag
//!
//! Each metric has its own `inc_*` / `set_*` / `get_*` method on
//! `MetricsRegistry`. A future metric requires a code change rather
//! than a magic string — keeps L11 visibility honest (no silent
//! "this metric is never recorded" / "this metric is recorded under
//! the wrong name" drift) and lets the text-format emitter
//! enumerate every metric at compile time.
//!
//! # Concurrency
//!
//! `MetricsRegistry` is `Send + Sync`; share across tokio tasks via
//! `Arc<MetricsRegistry>`. Counters use `AtomicU64` with
//! `Relaxed` ordering (the metrics surface doesn't need
//! cross-thread happens-before guarantees — scrapes always reflect
//! a recent enough snapshot). Disaster-mode state is a small enum
//! stored via `AtomicU8`.

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

/// Disaster Mode state per `ADMISSION.md §10`. Numeric encoding
/// matches the Prometheus gauge value emitted by
/// [`super::format::render`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DisasterModeState {
    /// Normal operation; the federation transparency log is
    /// reachable + officer credentials are not in use.
    Normal = 0,
    /// Disaster Mode declared; the local quorum is issuing
    /// short-validity credentials independent of the federation
    /// transparency log.
    Declared = 1,
    /// Resuming normal operation; the local quorum has paused
    /// issuance and is replaying its append-only log to the
    /// transparency log for reconciliation.
    Resuming = 2,
}

impl DisasterModeState {
    fn from_u8(v: u8) -> Self {
        // The only public mutator (`set_disaster_mode`) takes the
        // enum, so an out-of-range value only escapes through a
        // future variant added without a discriminant bump. Catch
        // that under `cargo test` while keeping the production
        // fallback safe (Normal → operators see "0" and investigate).
        debug_assert!(v <= 2, "DisasterModeState::from_u8 out of range: {v}");
        match v {
            0 => Self::Normal,
            1 => Self::Declared,
            2 => Self::Resuming,
            _ => Self::Normal,
        }
    }
}

/// Typed counters + gauges (Phase 1D.5).
///
/// Construct via [`MetricsRegistry::new`] + share across tokio
/// tasks. Every increment / set is wait-free (`AtomicU64` relaxed
/// ops); every read is a single atomic load.
#[derive(Debug)]
pub struct MetricsRegistry {
    // Counters — strictly increasing.
    vc_issuance_total: AtomicU64,
    vc_revocation_total: AtomicU64,
    partition_events_total: AtomicU64,
    discovery_fetches_total: AtomicU64,
    snapshot_signings_total: AtomicU64,
    // Self-instrumented: dropped scrape connections (timeout,
    // oversized request, write failure, accept() error). Operators
    // alert on non-zero rate-of-change — a healthy scrape pipeline
    // should stay flat at 0 in steady state.
    scrape_errors_total: AtomicU64,
    // Gauge — small-range enum stored as u8.
    disaster_mode_state: AtomicU8,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    /// Construct a fresh registry with every counter at 0 and
    /// disaster-mode state set to `Normal`.
    pub fn new() -> Self {
        Self {
            vc_issuance_total: AtomicU64::new(0),
            vc_revocation_total: AtomicU64::new(0),
            partition_events_total: AtomicU64::new(0),
            discovery_fetches_total: AtomicU64::new(0),
            snapshot_signings_total: AtomicU64::new(0),
            scrape_errors_total: AtomicU64::new(0),
            disaster_mode_state: AtomicU8::new(DisasterModeState::Normal as u8),
        }
    }

    /// Increment the `vc_issuance_total` counter. Call from the
    /// OID4VCI issuer after a successful credential build.
    pub fn inc_vc_issuance(&self) {
        self.vc_issuance_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the `vc_revocation_total` counter. Call from the
    /// status-list mutation flow after a successful revocation.
    pub fn inc_vc_revocation(&self) {
        self.vc_revocation_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the `partition_events_total` counter. Call from
    /// any path that detects a federation partition signal — Rekor
    /// mirror unreachable, did:web resolver failures past a
    /// threshold, status-list provider 5xx, etc. Operators alert
    /// on rate-of-change here.
    pub fn inc_partition_event(&self) {
        self.partition_events_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the `discovery_fetches_total` counter. Call from
    /// the [`crate::discovery::BundleFetcher`] HTTPS impl (and
    /// optionally from tests) once per attempted bundle fetch.
    pub fn inc_discovery_fetch(&self) {
        self.discovery_fetches_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the `snapshot_signings_total` counter. Call from
    /// the [`super::super::snapshot_signer::SnapshotSigner`]
    /// `maybe_sign` / `force_sign` paths after a successful sign.
    pub fn inc_snapshot_signing(&self) {
        self.snapshot_signings_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the `scrape_errors_total` counter. Called by the
    /// [`super::scrape::MetricsServer`] on any infrastructure-level
    /// scrape failure (request read timeout, oversized request,
    /// response write timeout / I/O error, `accept()` error). NOT
    /// bumped on valid-but-rejected requests (404 / 405) — those
    /// are normal HTTP semantics, not pipeline failures.
    ///
    /// Self-instrumentation: the metrics module is its own caller
    /// here, so the registry's API stays typed end-to-end (L11).
    pub fn inc_scrape_error(&self) {
        self.scrape_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Set the Disaster Mode gauge. Call from the disaster
    /// declaration / resume / clear transitions.
    pub fn set_disaster_mode(&self, state: DisasterModeState) {
        self.disaster_mode_state.store(state as u8, Ordering::Relaxed);
    }

    // --- read-side accessors for the format emitter + tests ---

    pub fn vc_issuance_total(&self) -> u64 {
        self.vc_issuance_total.load(Ordering::Relaxed)
    }
    pub fn vc_revocation_total(&self) -> u64 {
        self.vc_revocation_total.load(Ordering::Relaxed)
    }
    pub fn partition_events_total(&self) -> u64 {
        self.partition_events_total.load(Ordering::Relaxed)
    }
    pub fn discovery_fetches_total(&self) -> u64 {
        self.discovery_fetches_total.load(Ordering::Relaxed)
    }
    pub fn snapshot_signings_total(&self) -> u64 {
        self.snapshot_signings_total.load(Ordering::Relaxed)
    }
    pub fn scrape_errors_total(&self) -> u64 {
        self.scrape_errors_total.load(Ordering::Relaxed)
    }
    pub fn disaster_mode_state(&self) -> DisasterModeState {
        DisasterModeState::from_u8(self.disaster_mode_state.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn fresh_registry_is_zero_and_normal() {
        let r = MetricsRegistry::new();
        assert_eq!(r.vc_issuance_total(), 0);
        assert_eq!(r.vc_revocation_total(), 0);
        assert_eq!(r.partition_events_total(), 0);
        assert_eq!(r.discovery_fetches_total(), 0);
        assert_eq!(r.snapshot_signings_total(), 0);
        assert_eq!(r.scrape_errors_total(), 0);
        assert_eq!(r.disaster_mode_state(), DisasterModeState::Normal);
    }

    #[test]
    fn counters_increment_and_persist() {
        let r = MetricsRegistry::new();
        r.inc_vc_issuance();
        r.inc_vc_issuance();
        r.inc_vc_revocation();
        r.inc_partition_event();
        r.inc_partition_event();
        r.inc_partition_event();
        r.inc_discovery_fetch();
        r.inc_snapshot_signing();
        r.inc_scrape_error();
        r.inc_scrape_error();
        assert_eq!(r.vc_issuance_total(), 2);
        assert_eq!(r.vc_revocation_total(), 1);
        assert_eq!(r.partition_events_total(), 3);
        assert_eq!(r.discovery_fetches_total(), 1);
        assert_eq!(r.snapshot_signings_total(), 1);
        assert_eq!(r.scrape_errors_total(), 2);
    }

    #[test]
    fn gauge_set_and_read_round_trips_every_variant() {
        let r = MetricsRegistry::new();
        for state in [
            DisasterModeState::Normal,
            DisasterModeState::Declared,
            DisasterModeState::Resuming,
        ] {
            r.set_disaster_mode(state);
            assert_eq!(r.disaster_mode_state(), state);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_increments_sum_correctly() {
        // 16 tasks × 100 increments each = 1_600 total. Atomic
        // counters must reflect every increment.
        let r = Arc::new(MetricsRegistry::new());
        const N_TASKS: usize = 16;
        const PER_TASK: u64 = 100;
        let mut handles = Vec::with_capacity(N_TASKS);
        for _ in 0..N_TASKS {
            let r = r.clone();
            handles.push(tokio::spawn(async move {
                for _ in 0..PER_TASK {
                    r.inc_vc_issuance();
                }
            }));
        }
        for h in handles {
            h.await.expect("task");
        }
        assert_eq!(r.vc_issuance_total(), (N_TASKS as u64) * PER_TASK);
    }
}
