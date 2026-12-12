//! Per-peer reconciliation-state shapes (Phase 2D.0 + 2D.4, ADR-0055).
//!
//! The full schedule + exponential-backoff state machine lands in
//! Phase 2D.4 per `MESH_ROUTING.md §6.3`.

use prudent_core::identity::PubkeyThumbprint;

use super::transition::PinSketchFailureReason;

/// Baseline anti-entropy interval per `MESH_ROUTING.md §6.3`.
pub const BASELINE_INTERVAL_MS: u64 = 30_000;

/// Time allowed for a complete PinSketch and Negentropy attempt.
pub const RECONCILIATION_TIMEOUT_MS: u64 = 30_000;

/// Maximum baseline jitter in milliseconds (±5 s).
pub const BASELINE_JITTER_MAX_MS: u32 = 5_000;

/// Minimum time between reconciliation attempts with the same peer
/// per `MESH_ROUTING.md §6.4` (DoS rate limit).
pub const MIN_RECONCILIATION_INTERVAL_MS: u64 = 30_000;

/// Backoff cascade durations in milliseconds per `MESH_ROUTING.md §6.3`.
///
/// Indexed by `backoff_cascade_index` (0-based). Values are
/// 1 min, 2 min, 5 min, 15 min, 30 min. Index ≥ 5 clamps to 30 min.
pub const BACKOFF_CASCADE_MS: [u64; 5] = [
    60_000,    // 1 min
    120_000,   // 2 min
    300_000,   // 5 min
    900_000,   // 15 min
    1_800_000, // 30 min
];

/// Reconciliation phase for a single peer.
///
/// Drives the engine's "out of phase" rejection logic
/// ([`crate::aem::error::AemRejection::OutOfPhase`]): inbound
/// `PinSketchReceived` / `NegentropyFrame` / `PinSketchFailure`
/// inputs require the corresponding inflight phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulePhase {
    /// No reconciliation cycle is in flight for this peer.
    Idle,
    /// A PinSketch cycle is in flight and awaiting a peer sketch.
    PinSketchInflight,
    /// A Negentropy cycle is in flight (post-fallback); awaiting
    /// NegentropyFrame from the peer.
    NegentropyInflight,
    /// Most recent cycle failed; cycle is in exponential-backoff
    /// cooldown. New baseline/expedited ticks are suppressed until
    /// the cooldown elapses. (Full cooldown timing lives in 2D.4.)
    Backoff,
}

/// Per-peer state the engine maintains in its `peer_state` map.
///
/// Fields are pub for direct access from the engine; the schedule +
/// backoff logic in 2D.4 will reshape this into a struct with
/// invariants — the 2D.0 shape is a minimal placeholder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerReconciliationState {
    /// The peer this state corresponds to.
    pub peer: PubkeyThumbprint,
    /// Current phase.
    pub phase: SchedulePhase,
    /// 16-byte cycle identifier for the most recent in-flight cycle.
    /// `None` when `phase == Idle`.
    pub current_cycle_id: Option<[u8; 16]>,
    /// Wall-clock ms at which the last cycle completed (success OR
    /// fallback termination).
    pub last_completed_at_ms: Option<u64>,
    /// Wall-clock ms at which the engine should fire the next
    /// baseline cycle. Populated by the schedule layer in 2D.4;
    /// `None` in 2D.0's placeholder pending caller-driven ticks.
    pub next_scheduled_at_ms: Option<u64>,
    /// Number of consecutive backoff cycles since the last
    /// successful completion (drives the 1/2/5/15/30 min cascade
    /// per `MESH_ROUTING §6.3`).
    pub backoff_cascade_index: u8,
    /// Most recent failure reason, if the current `phase == Backoff`.
    pub last_failure_reason: Option<PinSketchFailureReason>,
    /// Wall-clock ms at which the last reconciliation cycle was
    /// initiated with this peer.  Drives the per-peer 30 s rate
    /// floor per `MESH_ROUTING.md §6.4`.
    pub last_reconciliation_attempt_at_ms: Option<u64>,
}

impl PeerReconciliationState {
    pub(crate) fn cycle_deadline(&self) -> Option<u64> {
        match self.phase {
            SchedulePhase::PinSketchInflight | SchedulePhase::NegentropyInflight => self
                .last_reconciliation_attempt_at_ms
                .map(|started| started.saturating_add(RECONCILIATION_TIMEOUT_MS)),
            SchedulePhase::Idle | SchedulePhase::Backoff => None,
        }
    }

    /// Construct an Idle entry for a freshly-tracked peer.
    pub fn new_idle(peer: PubkeyThumbprint) -> Self {
        Self {
            peer,
            phase: SchedulePhase::Idle,
            current_cycle_id: None,
            last_completed_at_ms: None,
            next_scheduled_at_ms: None,
            backoff_cascade_index: 0,
            last_failure_reason: None,
            last_reconciliation_attempt_at_ms: None,
        }
    }
}
