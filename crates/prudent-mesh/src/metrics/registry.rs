//! Typed mesh-runtime metrics registry (Phase 2B.4, ADR-0045).
//!
//! Follows the same shape as
//! `prudent_admission::operations::metrics::MetricsRegistry` (Phase
//! 1D.5 / ADR-0036): each metric has its own `inc_*` / `get_*`
//! method on [`MeshMetrics`] (no stringly-typed key-value bag).
//! That keeps L11 visibility honest — a future metric requires a
//! code change rather than a magic string, and the text-format
//! emitter enumerates every metric at compile time.

use core::sync::atomic::{AtomicU64, Ordering};

/// Forwarding-decision outcome the runner records on every
/// `TreeRunner::pick_next_hop` call. Mirrors the
/// [`crate::routing::forward::ForwardingDecision`] discriminator
/// for the metrics side (L11).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardingOutcome {
    Local,
    Forward,
    Drop,
}

/// Rejection kind the runner records when the election state
/// machine refuses an inbound [`prudent_core::routing::RootAnnouncement`].
/// Mirrors [`crate::routing::election::ElectionRejection`] for the
/// metrics side; the explicit enum lives in `metrics` rather than
/// taking a `&ElectionRejection` so the metric surface can evolve
/// independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootAnnouncementRejectionKind {
    AnnouncementTooOld,
    AnnouncementInFuture,
    KeysetThumbprintMismatch,
    StaleSequence,
    WorseCandidate,
    EpochIdReplay,
}

/// Operator-metrics registry for `prudent-mesh`.
///
/// Construct one per node at spawn time; share across the
/// runner's event-loop + tick tasks via `Arc<MeshMetrics>`.
/// Counters use `AtomicU64` with `Relaxed` ordering — scrape
/// reads always reflect a recent-enough snapshot; we don't need
/// cross-thread happens-before.
#[derive(Debug, Default)]
pub struct MeshMetrics {
    // Election + RootAnnouncement counters.
    root_elections_initiated: AtomicU64,
    root_announcements_accepted: AtomicU64,
    root_announcements_rejected_too_old: AtomicU64,
    root_announcements_rejected_future: AtomicU64,
    root_announcements_rejected_keyset_mismatch: AtomicU64,
    root_announcements_rejected_stale_sequence: AtomicU64,
    root_announcements_rejected_worse_candidate: AtomicU64,
    root_announcements_rejected_epoch_replay: AtomicU64,
    /// Counts how many times the per-root accept-and-flood
    /// rate-limit (`MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW`, ADR-0042
    /// §Implementation notes) suppressed a fanout flood.
    root_announcement_flood_rate_limited: AtomicU64,
    /// Counts how many times the root-grinding detector observed
    /// more than 10 re-elections per hour for a single claimed
    /// root and emitted an operator alert (`MESH_ROUTING §6.4`).
    root_grinding_alerts: AtomicU64,

    // PeerAdvertisement + peer-table counters.
    peer_advertisements_emitted: AtomicU64,
    peer_advertisements_accepted: AtomicU64,
    peer_table_inserted: AtomicU64,
    peer_table_refreshed: AtomicU64,
    /// Per ADR-0043 amendment: insert-time admission control
    /// refuses new thumbprints when the table is at MAX_PEERS.
    /// Sustained increment indicates either organic growth past
    /// MAX_PEERS or a flood attempt.
    peer_table_full_refused: AtomicU64,
    /// Entries removed by the runner's periodic `prune_stale`.
    peer_table_stale_pruned: AtomicU64,
    /// PeerUp events suppressed because `direct_peers` was at
    /// MAX_DIRECT_PEERS (2B.1 review followup, L7 cap).
    direct_peer_cap_dropped: AtomicU64,

    // Forwarding counters.
    forwarding_local: AtomicU64,
    forwarding_forward: AtomicU64,
    forwarding_drop: AtomicU64,
    /// Counts how many forwarding decisions resulted in snake
    /// (XOR-distance) rather than greedy (tree-distance). When
    /// this stays high relative to total Forwards, operators
    /// should suspect spanning-tree health (placeholder
    /// `self_tree_coord`, churn, or partition).
    forwarding_snake_fallback: AtomicU64,

    // Tick counters.
    /// Ticks that returned `InitiateReElection` from the state
    /// machine (counted alongside `root_elections_initiated` so
    /// operators can correlate). `inc_root_election_initiated` is
    /// the canonical "election fired" counter; this redundant
    /// counter exists so the tick-task hot path doesn't have to
    /// distinguish (it's a single increment from the same code
    /// path).
    ticks_elapsed: AtomicU64,
    ticks_rejected: AtomicU64,
}

impl MeshMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn arc() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::new())
    }

    // --- election + RootAnnouncement ----------------------------------

    pub fn inc_root_election_initiated(&self) {
        self.root_elections_initiated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_root_announcement_accepted(&self) {
        self.root_announcements_accepted
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_root_announcement_rejected(&self, kind: RootAnnouncementRejectionKind) {
        let counter = match kind {
            RootAnnouncementRejectionKind::AnnouncementTooOld => {
                &self.root_announcements_rejected_too_old
            }
            RootAnnouncementRejectionKind::AnnouncementInFuture => {
                &self.root_announcements_rejected_future
            }
            RootAnnouncementRejectionKind::KeysetThumbprintMismatch => {
                &self.root_announcements_rejected_keyset_mismatch
            }
            RootAnnouncementRejectionKind::StaleSequence => {
                &self.root_announcements_rejected_stale_sequence
            }
            RootAnnouncementRejectionKind::WorseCandidate => {
                &self.root_announcements_rejected_worse_candidate
            }
            RootAnnouncementRejectionKind::EpochIdReplay => {
                &self.root_announcements_rejected_epoch_replay
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_root_announcement_flood_rate_limited(&self) {
        self.root_announcement_flood_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_root_grinding_alert(&self) {
        self.root_grinding_alerts.fetch_add(1, Ordering::Relaxed);
    }

    // --- PeerAdvertisement + peer-table -------------------------------

    pub fn inc_peer_advertisement_emitted(&self) {
        self.peer_advertisements_emitted
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_advertisement_accepted(&self) {
        self.peer_advertisements_accepted
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_table_inserted(&self) {
        self.peer_table_inserted.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_table_refreshed(&self) {
        self.peer_table_refreshed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_table_full_refused(&self) {
        self.peer_table_full_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_peer_table_stale_pruned(&self, n: u64) {
        self.peer_table_stale_pruned.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_direct_peer_cap_dropped(&self) {
        self.direct_peer_cap_dropped.fetch_add(1, Ordering::Relaxed);
    }

    // --- forwarding ---------------------------------------------------

    pub fn inc_forwarding(&self, outcome: ForwardingOutcome) {
        let counter = match outcome {
            ForwardingOutcome::Local => &self.forwarding_local,
            ForwardingOutcome::Forward => &self.forwarding_forward,
            ForwardingOutcome::Drop => &self.forwarding_drop,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_forwarding_snake_fallback(&self) {
        self.forwarding_snake_fallback
            .fetch_add(1, Ordering::Relaxed);
    }

    // --- ticks --------------------------------------------------------

    pub fn inc_tick_elapsed(&self) {
        self.ticks_elapsed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tick_rejected(&self) {
        self.ticks_rejected.fetch_add(1, Ordering::Relaxed);
    }

    // --- getters (alphabetised for the format renderer) ---------------

    pub fn direct_peer_cap_dropped_total(&self) -> u64 {
        self.direct_peer_cap_dropped.load(Ordering::Relaxed)
    }
    pub fn forwarding_drop_total(&self) -> u64 {
        self.forwarding_drop.load(Ordering::Relaxed)
    }
    pub fn forwarding_forward_total(&self) -> u64 {
        self.forwarding_forward.load(Ordering::Relaxed)
    }
    pub fn forwarding_local_total(&self) -> u64 {
        self.forwarding_local.load(Ordering::Relaxed)
    }
    pub fn forwarding_snake_fallback_total(&self) -> u64 {
        self.forwarding_snake_fallback.load(Ordering::Relaxed)
    }
    pub fn peer_advertisements_accepted_total(&self) -> u64 {
        self.peer_advertisements_accepted.load(Ordering::Relaxed)
    }
    pub fn peer_advertisements_emitted_total(&self) -> u64 {
        self.peer_advertisements_emitted.load(Ordering::Relaxed)
    }
    pub fn peer_table_full_refused_total(&self) -> u64 {
        self.peer_table_full_refused.load(Ordering::Relaxed)
    }
    pub fn peer_table_inserted_total(&self) -> u64 {
        self.peer_table_inserted.load(Ordering::Relaxed)
    }
    pub fn peer_table_refreshed_total(&self) -> u64 {
        self.peer_table_refreshed.load(Ordering::Relaxed)
    }
    pub fn peer_table_stale_pruned_total(&self) -> u64 {
        self.peer_table_stale_pruned.load(Ordering::Relaxed)
    }
    pub fn root_announcement_flood_rate_limited_total(&self) -> u64 {
        self.root_announcement_flood_rate_limited
            .load(Ordering::Relaxed)
    }
    pub fn root_announcements_accepted_total(&self) -> u64 {
        self.root_announcements_accepted.load(Ordering::Relaxed)
    }
    pub fn root_announcements_rejected_total(&self, kind: RootAnnouncementRejectionKind) -> u64 {
        let counter = match kind {
            RootAnnouncementRejectionKind::AnnouncementTooOld => {
                &self.root_announcements_rejected_too_old
            }
            RootAnnouncementRejectionKind::AnnouncementInFuture => {
                &self.root_announcements_rejected_future
            }
            RootAnnouncementRejectionKind::KeysetThumbprintMismatch => {
                &self.root_announcements_rejected_keyset_mismatch
            }
            RootAnnouncementRejectionKind::StaleSequence => {
                &self.root_announcements_rejected_stale_sequence
            }
            RootAnnouncementRejectionKind::WorseCandidate => {
                &self.root_announcements_rejected_worse_candidate
            }
            RootAnnouncementRejectionKind::EpochIdReplay => {
                &self.root_announcements_rejected_epoch_replay
            }
        };
        counter.load(Ordering::Relaxed)
    }
    pub fn root_elections_initiated_total(&self) -> u64 {
        self.root_elections_initiated.load(Ordering::Relaxed)
    }
    pub fn root_grinding_alerts_total(&self) -> u64 {
        self.root_grinding_alerts.load(Ordering::Relaxed)
    }
    pub fn ticks_elapsed_total(&self) -> u64 {
        self.ticks_elapsed.load(Ordering::Relaxed)
    }
    pub fn ticks_rejected_total(&self) -> u64 {
        self.ticks_rejected.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_zero() {
        let m = MeshMetrics::new();
        assert_eq!(m.root_elections_initiated_total(), 0);
        assert_eq!(m.forwarding_forward_total(), 0);
        assert_eq!(m.peer_table_full_refused_total(), 0);
    }

    #[test]
    fn increments_are_isolated_by_kind() {
        let m = MeshMetrics::new();
        m.inc_root_announcement_rejected(RootAnnouncementRejectionKind::StaleSequence);
        m.inc_root_announcement_rejected(RootAnnouncementRejectionKind::StaleSequence);
        m.inc_root_announcement_rejected(RootAnnouncementRejectionKind::EpochIdReplay);
        assert_eq!(
            m.root_announcements_rejected_total(RootAnnouncementRejectionKind::StaleSequence),
            2
        );
        assert_eq!(
            m.root_announcements_rejected_total(RootAnnouncementRejectionKind::EpochIdReplay),
            1
        );
        assert_eq!(
            m.root_announcements_rejected_total(RootAnnouncementRejectionKind::WorseCandidate),
            0
        );
    }

    #[test]
    fn forwarding_outcomes_are_isolated() {
        let m = MeshMetrics::new();
        m.inc_forwarding(ForwardingOutcome::Local);
        m.inc_forwarding(ForwardingOutcome::Forward);
        m.inc_forwarding(ForwardingOutcome::Forward);
        m.inc_forwarding(ForwardingOutcome::Drop);
        assert_eq!(m.forwarding_local_total(), 1);
        assert_eq!(m.forwarding_forward_total(), 2);
        assert_eq!(m.forwarding_drop_total(), 1);
    }

    #[test]
    fn add_peer_table_stale_pruned_accumulates() {
        let m = MeshMetrics::new();
        m.add_peer_table_stale_pruned(0);
        m.add_peer_table_stale_pruned(7);
        m.add_peer_table_stale_pruned(3);
        assert_eq!(m.peer_table_stale_pruned_total(), 10);
    }
}
