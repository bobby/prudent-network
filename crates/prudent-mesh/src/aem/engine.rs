//! `ReconciliationEngine` — pure state machine driving the §6
//! anti-entropy protocol (Phase 2D.0, ADR-0055).
//!
//! Pure-function style, mirroring
//! [`crate::routing::election::ElectionState`]: no I/O, no clock,
//! no async. The engine takes `now_ms: u64` on every `step()` call;
//! all non-determinism is caller-supplied per L26.
//!
//! Algorithm integration is deferred to later sub-batches:
//!
//! - **PinSketch (2D.1)** — fills the `SendPinSketch` output with
//!   actual sketch bytes; processes `PinSketchReceived` via the
//!   `minisketch-rs` decoder.
//! - **Negentropy (2D.3)** — fills the `SendNegentropyFrame` output;
//!   processes `NegentropyFrame` via the `rbsr` crate.
//!
//! The 2D.0 engine emits *empty* `SendPinSketch` / `SendNegentropyFrame`
//! outputs whose bytes-vec is empty — the contract is "the engine
//! has decided this peer should send a frame of this kind; the
//! algorithm layer plugs in the actual bytes." This keeps the
//! engine boundary stable across 2D.1 + 2D.3.

use std::collections::BTreeMap;

use lru::LruCache;
use std::num::NonZeroUsize;

use prudent_core::identity::PubkeyThumbprint;

use super::error::{AemRejection, FrameKind, PhaseKind};
use super::schedule::{
    PeerReconciliationState, SchedulePhase, BACKOFF_CASCADE_MS, BASELINE_INTERVAL_MS,
    BASELINE_JITTER_MAX_MS, MIN_RECONCILIATION_INTERVAL_MS,
};
use super::transition::PinSketchFailureReason;

/// L7 cap on the engine's per-peer state table.
///
/// Matches `prudent_mesh::peer::table::MAX_PEERS = 4096` — the engine
/// tracks at most one reconciliation-state entry per peer in the
/// peer-table.
pub const MAX_TRACKED_PEERS: usize = 4096;

/// L7 cap on the engine's "recently completed cycles" LRU.
///
/// Used to suppress duplicate `CycleCompleted` events when a delayed
/// frame arrives after the cycle resolved through another path.
pub const MAX_RECENTLY_COMPLETED: usize = 1024;

/// `MESH_ROUTING.md §6.4` demerit threshold — peers with this many
/// or more "destination unreachable" replies within the 60-second
/// observation window are demerited.
///
/// Whichever-fires-first with the 5% percentage from ADR-0055; the
/// absolute count guards against low-volume amplification (an
/// attacker that produces 49 unreachable replies + 0 successes
/// would underflow the 5% threshold but exceed the absolute floor
/// if it were lower than 50).
pub const DEMERIT_ABSOLUTE_THRESHOLD: u32 = 50;

/// `MESH_ROUTING.md §6.4` sustained-demerit-to-disconnect threshold.
///
/// Once a peer's demerit state has been "demerited" for this many
/// consecutive observation windows (60-second buckets), the engine
/// emits `DisconnectPeer` and the transport layer closes the
/// underlying QUIC connection.
///
/// 5 minutes / 60 seconds = 5 windows.
pub const SUSTAINED_DEMERIT_WINDOWS: u8 = 5;

/// `MESH_ROUTING.md §6.4` maximum simultaneous anti-entropy sessions.
///
/// The engine rejects new baseline/expedited cycles when this many
/// peers are already in `PinSketchInflight` or `NegentropyInflight`.
pub const MAX_SIMULTANEOUS_SESSIONS: usize = 1_000;

/// Engine inputs (L11-discriminated).
///
/// The engine consumes one input per `step()` call and returns an
/// `AemOutput` event. Inputs are caller-supplied — there's no
/// internal clock, no internal randomness, no internal I/O.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AemInput<'a> {
    /// Periodic tick. Retires all due attempts or starts the earliest
    /// due baseline attempt for an idle peer or a peer out of backoff.
    /// When the tick retires attempts, the caller may tick again at
    /// the same time to start a due baseline attempt.
    ///
    /// `baseline_jitter_ms` is caller-supplied per L26; clamped to
    /// `0..=BASELINE_JITTER_MAX_MS` by the engine.
    ///
    /// `now_ms` is taken from the outer `step(now_ms)` parameter, not
    /// duplicated here, to prevent caller bugs from passing mismatched
    /// values.
    Tick { baseline_jitter_ms: u32 },

    /// New thumbprint observed via PeerAdvertisement. Engine
    /// schedules an expedited cycle with the advertising peer per
    /// ADR-0055 §6.3 (100–500 ms jitter, per-peer coalesce).
    ///
    /// `jitter_ms` is caller-supplied (L26 — typically sourced from
    /// `OsRng::gen_range(100..500)` in production; from a seeded
    /// ChaCha20Rng in tests).
    PeerAdvertisementNewThumb {
        peer: PubkeyThumbprint,
        jitter_ms: u32,
    },

    /// Inbound PinSketch from a peer. Algorithm-level decoding
    /// plugs in 2D.1; in 2D.0 the engine validates phase
    /// (`PinSketchInflight` expected) and surfaces the bytes for
    /// the algorithm layer to process.
    PinSketchReceived {
        from: PubkeyThumbprint,
        sketch_bytes: &'a [u8],
    },

    /// The local reconciler failed to decode this peer’s sketch.
    PinSketchFailure {
        from: PubkeyThumbprint,
        reason: PinSketchFailureReason,
    },

    /// Inbound Negentropy frame. Algorithm-level processing plugs
    /// in 2D.3.
    NegentropyFrame {
        from: PubkeyThumbprint,
        frame: &'a [u8],
    },

    /// The current reconciliation cycle with this peer has failed
    /// (e.g. Negentropy returned `ReconcilerStep::Failed`). The
    /// engine transitions the peer to `Backoff` with an exponential
    /// cooldown per `MESH_ROUTING §6.3`.
    CycleFailed { peer: PubkeyThumbprint },

    /// Peer demerit observation per `MESH_ROUTING §6.4`. Caller
    /// supplies the absolute count of "destination unreachable"
    /// replies observed in the most recent 60-second window. The
    /// engine's `DEMERIT_ABSOLUTE_THRESHOLD` + the percentage
    /// threshold (calculated at the call site by 2D.5) drive the
    /// `DemeritPeer` / `DisconnectPeer` emissions.
    PeerDemerit {
        peer: PubkeyThumbprint,
        unreachable_replies_in_window: u32,
    },
}

/// Engine outputs (L11-discriminated, `#[must_use]`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum AemOutput {
    /// No state change.
    NoChange,
    /// Engine has decided to initiate a baseline reconciliation
    /// cycle with this peer. Caller invokes the PinSketch
    /// algorithm layer to build the actual sketch bytes (2D.1).
    InitiateBaseline {
        peer: PubkeyThumbprint,
        cycle_id: [u8; 16],
    },
    /// Engine has decided to initiate an expedited reconciliation
    /// cycle with this peer. `fire_at_ms` is `now_ms +
    /// jitter_ms` — caller stages it on the scheduler.
    InitiateExpedited {
        peer: PubkeyThumbprint,
        fire_at_ms: u64,
        cycle_id: [u8; 16],
    },
    /// Engine has decided this peer's current cycle should
    /// transition from PinSketch to Negentropy fallback (§6.2).
    /// Caller invokes the Negentropy algorithm layer to build the
    /// first Negentropy frame (2D.3).
    BeginNegentropyFallback {
        peer: PubkeyThumbprint,
        cycle_id: [u8; 16],
        reason: PinSketchFailureReason,
    },
    /// Peer is demerited; the forwarding layer should deprioritise
    /// it.
    DemeritPeer { peer: PubkeyThumbprint },
    /// Sustained demerit; transport layer should disconnect.
    DisconnectPeer { peer: PubkeyThumbprint },
    /// Cycle completed successfully — PinSketch decoded, or
    /// Negentropy converged. Caller materialises the diff against
    /// membership state.
    CycleCompleted {
        peer: PubkeyThumbprint,
        cycle_id: [u8; 16],
    },
    /// Attempts that reached their deadline and entered backoff.
    CyclesTimedOut { peers: Vec<PubkeyThumbprint> },
    /// Input rejected (L11-discriminated cause).
    Rejected(AemRejection),
}

/// Pure reconciliation-state machine.
///
/// Construct one per node; share across the runner's event-loop +
/// tick tasks via `Arc<Mutex<ReconciliationEngine>>`. The engine
/// holds no I/O resources — it's pure data.
#[derive(Debug)]
pub struct ReconciliationEngine {
    self_thumb: PubkeyThumbprint,
    peer_state: BTreeMap<PubkeyThumbprint, PeerReconciliationState>,
    /// Recently-completed cycles. Suppresses duplicate
    /// `CycleCompleted` events when delayed inputs arrive after a
    /// cycle has already resolved.
    recently_completed: LruCache<(PubkeyThumbprint, [u8; 16]), ()>,
    /// Sustained-demerit counter per peer. Reset to zero on the
    /// first non-demerit-triggering observation.
    sustained_demerit: BTreeMap<PubkeyThumbprint, u8>,
    /// Monotonically-increasing cycle counter.
    cycle_id_counter: u64,
    /// 8-byte nonce mixed into every cycle ID via XOR.  Production
    /// callers MUST supply a nonzero nonce (e.g. the first 8 bytes of
    /// a UUIDv7 or a `NonceMaterial` derivation).  The `new()`
    /// constructor uses all-zeroes for tests; `with_nonce_seed()`
    /// exists for production.
    cycle_id_nonce: [u8; 8],
    /// Number of peers currently in `PinSketchInflight` or
    /// `NegentropyInflight`.  Guards `MAX_SIMULTANEOUS_SESSIONS`.
    inflight_session_count: usize,
}

impl ReconciliationEngine {
    /// Construct a fresh engine (test convenience — zero nonce seed).
    pub fn new(self_thumb: PubkeyThumbprint) -> Self {
        Self::with_nonce_seed(self_thumb, [0u8; 8])
    }

    /// Construct an engine with a caller-supplied nonce seed.
    ///
    /// `cycle_id_nonce` is XORed into every minted cycle ID so that
    /// cycle IDs are unpredictable without knowing the nonce.
    pub fn with_nonce_seed(self_thumb: PubkeyThumbprint, cycle_id_nonce: [u8; 8]) -> Self {
        Self {
            self_thumb,
            peer_state: BTreeMap::new(),
            recently_completed: LruCache::new(
                NonZeroUsize::new(MAX_RECENTLY_COMPLETED).expect("MAX_RECENTLY_COMPLETED nonzero"),
            ),
            sustained_demerit: BTreeMap::new(),
            cycle_id_counter: 0,
            cycle_id_nonce,
            inflight_session_count: 0,
        }
    }

    /// Borrow the engine's `self_thumb`.
    pub fn self_thumb(&self) -> PubkeyThumbprint {
        self.self_thumb
    }

    /// Borrow a peer's reconciliation state.
    pub fn peer_state(&self, peer: PubkeyThumbprint) -> Option<&PeerReconciliationState> {
        self.peer_state.get(&peer)
    }

    /// Number of peers currently tracked.
    pub fn tracked_peer_count(&self) -> usize {
        self.peer_state.len()
    }

    /// Process one input. Returns the resulting `AemOutput` event.
    pub fn step(&mut self, input: AemInput<'_>, now_ms: u64) -> AemOutput {
        match input {
            AemInput::Tick { baseline_jitter_ms } => self.step_tick(now_ms, baseline_jitter_ms),
            AemInput::PeerAdvertisementNewThumb { peer, jitter_ms } => {
                self.step_new_thumb(peer, jitter_ms, now_ms)
            }
            AemInput::PinSketchReceived { from, .. } => {
                if let Some(timeout) = self.timeout_if_due(from, now_ms) {
                    return timeout;
                }
                self.step_pinsketch_received(from)
            }
            AemInput::PinSketchFailure { from, reason } => {
                self.step_pinsketch_failure(from, reason)
            }
            AemInput::NegentropyFrame { from, .. } => {
                if let Some(timeout) = self.timeout_if_due(from, now_ms) {
                    return timeout;
                }
                self.step_negentropy_frame(from)
            }
            AemInput::CycleFailed { peer } => self.step_cycle_failed(peer, now_ms),
            AemInput::PeerDemerit {
                peer,
                unreachable_replies_in_window,
            } => self.step_peer_demerit(peer, unreachable_replies_in_window),
        }
    }

    // --- per-input handlers -----------------------------------------

    fn timeout_if_due(&mut self, peer: PubkeyThumbprint, now_ms: u64) -> Option<AemOutput> {
        let state = self.peer_state.get_mut(&peer)?;
        if now_ms < state.cycle_deadline()? {
            return None;
        }
        self.inflight_session_count -= 1;
        enter_backoff(state, now_ms);
        Some(AemOutput::CyclesTimedOut { peers: vec![peer] })
    }

    fn step_tick(&mut self, now_ms: u64, baseline_jitter_ms: u32) -> AemOutput {
        let mut timed_out = Vec::new();
        for (&peer, state) in &mut self.peer_state {
            if state
                .cycle_deadline()
                .is_some_and(|deadline| deadline <= now_ms)
            {
                enter_backoff(state, now_ms);
                timed_out.push(peer);
            }
        }
        if !timed_out.is_empty() {
            self.inflight_session_count -= timed_out.len();
            return AemOutput::CyclesTimedOut { peers: timed_out };
        }

        let peer = self
            .peer_state
            .iter()
            .filter(|(_, state)| {
                matches!(state.phase, SchedulePhase::Idle | SchedulePhase::Backoff)
            })
            .filter_map(|(&peer, state)| {
                let due = state.next_scheduled_at_ms?;
                (due <= now_ms).then_some((peer, due))
            })
            .min_by_key(|&(_, due)| due)
            .map(|(peer, _)| peer);

        let Some(peer) = peer else {
            return AemOutput::NoChange;
        };
        // 2D.5: rate-limit check.
        if let Some(last) = self
            .peer_state
            .get(&peer)
            .unwrap()
            .last_reconciliation_attempt_at_ms
        {
            let elapsed = now_ms.saturating_sub(last);
            if elapsed < MIN_RECONCILIATION_INTERVAL_MS {
                let retry_after = MIN_RECONCILIATION_INTERVAL_MS - elapsed;
                let state = self.peer_state.get_mut(&peer).unwrap();
                state.next_scheduled_at_ms = Some(now_ms.saturating_add(retry_after));
                return AemOutput::Rejected(AemRejection::RateLimited {
                    retry_after_ms: retry_after,
                });
            }
        }
        // 2D.5: session-cap check.
        if self.inflight_session_count >= MAX_SIMULTANEOUS_SESSIONS {
            let state = self.peer_state.get_mut(&peer).unwrap();
            state.next_scheduled_at_ms = Some(now_ms.saturating_add(BASELINE_INTERVAL_MS));
            return AemOutput::Rejected(AemRejection::SimultaneousSessionsAtCap {
                cap: MAX_SIMULTANEOUS_SESSIONS,
            });
        }
        let cycle_id = self.mint_cycle_id();
        let state = self.peer_state.get_mut(&peer).unwrap();
        state.phase = SchedulePhase::PinSketchInflight;
        state.current_cycle_id = Some(cycle_id);
        state.last_reconciliation_attempt_at_ms = Some(now_ms);
        let jitter = (baseline_jitter_ms as u64).clamp(0, BASELINE_JITTER_MAX_MS as u64);
        state.next_scheduled_at_ms = Some(now_ms.saturating_add(BASELINE_INTERVAL_MS + jitter));
        self.inflight_session_count += 1;
        AemOutput::InitiateBaseline { peer, cycle_id }
    }

    fn step_new_thumb(&mut self, peer: PubkeyThumbprint, jitter_ms: u32, now_ms: u64) -> AemOutput {
        // Capacity guard.
        if !self.peer_state.contains_key(&peer) && self.peer_state.len() >= MAX_TRACKED_PEERS {
            return AemOutput::Rejected(AemRejection::PeerStateAtCapacity {
                cap: MAX_TRACKED_PEERS,
            });
        }

        // Per-peer coalesce check (read-only borrow).
        if let Some(state) = self.peer_state.get(&peer) {
            match state.phase {
                SchedulePhase::PinSketchInflight | SchedulePhase::NegentropyInflight => {
                    // Cycle already in flight — coalesce, no new emit.
                    return AemOutput::NoChange;
                }
                SchedulePhase::Backoff
                    if state
                        .next_scheduled_at_ms
                        .is_some_and(|retry| now_ms < retry) =>
                {
                    return AemOutput::NoChange;
                }
                SchedulePhase::Idle | SchedulePhase::Backoff => {}
            }
        }

        // 2D.5: rate-limit check.
        if let Some(last) = self
            .peer_state
            .get(&peer)
            .and_then(|s| s.last_reconciliation_attempt_at_ms)
        {
            let elapsed = now_ms.saturating_sub(last);
            if elapsed < MIN_RECONCILIATION_INTERVAL_MS {
                let retry_after = MIN_RECONCILIATION_INTERVAL_MS - elapsed;
                return AemOutput::Rejected(AemRejection::RateLimited {
                    retry_after_ms: retry_after,
                });
            }
        }

        // 2D.5: session-cap check.
        if self.inflight_session_count >= MAX_SIMULTANEOUS_SESSIONS {
            return AemOutput::Rejected(AemRejection::SimultaneousSessionsAtCap {
                cap: MAX_SIMULTANEOUS_SESSIONS,
            });
        }

        // Cap the jitter to the spec range (100..500 ms per
        // ADR-0055). A caller passing a value outside this range
        // gets clamped rather than rejected — the engine prefers
        // to take the work over surfacing an error for what's
        // arguably a configuration choice.
        let jitter_capped = jitter_ms.clamp(100, 500) as u64;
        let fire_at_ms = now_ms.saturating_add(jitter_capped);
        let cycle_id = self.mint_cycle_id();

        let entry = self
            .peer_state
            .entry(peer)
            .or_insert_with(|| PeerReconciliationState::new_idle(peer));
        entry.phase = SchedulePhase::PinSketchInflight;
        entry.current_cycle_id = Some(cycle_id);
        entry.last_reconciliation_attempt_at_ms = Some(now_ms);
        entry.next_scheduled_at_ms = Some(fire_at_ms);
        self.inflight_session_count += 1;

        AemOutput::InitiateExpedited {
            peer,
            fire_at_ms,
            cycle_id,
        }
    }

    fn step_pinsketch_received(&mut self, from: PubkeyThumbprint) -> AemOutput {
        let state = match self.peer_state.get(&from) {
            Some(s) => s,
            None => {
                return AemOutput::Rejected(AemRejection::OutOfPhase {
                    frame_kind: FrameKind::PinSketch,
                    phase: PhaseKind::Idle,
                });
            }
        };
        match state.phase {
            SchedulePhase::PinSketchInflight => {
                // 2D.1 plugs the algorithm-side decoder here. For
                // 2D.0, the engine simply records that a frame was
                // received in the expected phase — the algorithm-
                // level outcome (decode success vs. failure) comes
                // via subsequent `PinSketchFailure` or completion
                // signals from the caller.
                AemOutput::NoChange
            }
            other => AemOutput::Rejected(AemRejection::OutOfPhase {
                frame_kind: FrameKind::PinSketch,
                phase: phase_kind(other),
            }),
        }
    }

    fn step_pinsketch_failure(
        &mut self,
        from: PubkeyThumbprint,
        reason: PinSketchFailureReason,
    ) -> AemOutput {
        let state = match self.peer_state.get_mut(&from) {
            Some(s) => s,
            None => {
                return AemOutput::Rejected(AemRejection::OutOfPhase {
                    frame_kind: FrameKind::PinSketchFailure,
                    phase: PhaseKind::Idle,
                });
            }
        };
        match state.phase {
            SchedulePhase::PinSketchInflight => {
                // Switch this peer to Negentropy for the in-flight cycle.
                let cycle_id = state.current_cycle_id.unwrap_or([0u8; 16]);
                state.phase = SchedulePhase::NegentropyInflight;
                state.last_failure_reason = Some(reason);
                AemOutput::BeginNegentropyFallback {
                    peer: from,
                    cycle_id,
                    reason,
                }
            }
            other => AemOutput::Rejected(AemRejection::OutOfPhase {
                frame_kind: FrameKind::PinSketchFailure,
                phase: phase_kind(other),
            }),
        }
    }

    fn step_negentropy_frame(&mut self, from: PubkeyThumbprint) -> AemOutput {
        let state = match self.peer_state.get(&from) {
            Some(s) => s,
            None => {
                return AemOutput::Rejected(AemRejection::OutOfPhase {
                    frame_kind: FrameKind::NegentropyFrame,
                    phase: PhaseKind::Idle,
                });
            }
        };
        match state.phase {
            SchedulePhase::NegentropyInflight => {
                // 2D.3 plugs the algorithm-side processing here.
                AemOutput::NoChange
            }
            other => AemOutput::Rejected(AemRejection::OutOfPhase {
                frame_kind: FrameKind::NegentropyFrame,
                phase: phase_kind(other),
            }),
        }
    }

    fn step_cycle_failed(&mut self, peer: PubkeyThumbprint, now_ms: u64) -> AemOutput {
        let state = match self.peer_state.get_mut(&peer) {
            Some(s) => s,
            None => {
                return AemOutput::Rejected(AemRejection::OutOfPhase {
                    frame_kind: FrameKind::NegentropyFrame,
                    phase: PhaseKind::Idle,
                });
            }
        };
        match state.phase {
            SchedulePhase::NegentropyInflight => {
                self.inflight_session_count -= 1;
                enter_backoff(state, now_ms);
                AemOutput::NoChange
            }
            other => AemOutput::Rejected(AemRejection::OutOfPhase {
                frame_kind: FrameKind::NegentropyFrame,
                phase: phase_kind(other),
            }),
        }
    }

    fn step_peer_demerit(
        &mut self,
        peer: PubkeyThumbprint,
        unreachable_replies_in_window: u32,
    ) -> AemOutput {
        if !self.peer_state.contains_key(&peer) {
            return AemOutput::Rejected(AemRejection::UnknownPeerForDemerit);
        }
        if unreachable_replies_in_window >= DEMERIT_ABSOLUTE_THRESHOLD {
            let count = self.sustained_demerit.entry(peer).or_insert(0);
            *count = count.saturating_add(1);
            if *count >= SUSTAINED_DEMERIT_WINDOWS {
                return AemOutput::DisconnectPeer { peer };
            }
            return AemOutput::DemeritPeer { peer };
        }
        // Threshold not crossed — reset sustained counter.
        self.sustained_demerit.remove(&peer);
        AemOutput::NoChange
    }

    // --- helpers ----------------------------------------------------

    /// Mint a cycle ID from `counter XOR nonce`.
    ///
    /// The counter is monotonic but the XOR with the nonce makes the
    /// resulting ID unpredictable to an observer that doesn't know the
    /// nonce. The remaining 8 bytes are zero (reserved for future
    /// expansion, e.g. timestamp or additional entropy).
    fn mint_cycle_id(&mut self) -> [u8; 16] {
        self.cycle_id_counter = self.cycle_id_counter.saturating_add(1);
        let counter = self.cycle_id_counter.to_be_bytes();
        let mut bytes = [0u8; 16];
        for i in 0..8 {
            bytes[i] = counter[i] ^ self.cycle_id_nonce[i];
        }
        bytes
    }

    /// Test helper: mark a peer's current cycle complete.
    ///
    /// **DO NOT CALL FROM PRODUCTION CODE.** This exists only to let
    /// tests drive the Idle → … → Completed flow without needing the
    /// full algorithm layer.
    #[doc(hidden)]
    pub fn force_complete_cycle(&mut self, peer: PubkeyThumbprint, now_ms: u64) -> AemOutput {
        // 2D.5: check phase before mutable borrow.
        let was_inflight = matches!(
            self.peer_state.get(&peer).map(|s| s.phase),
            Some(SchedulePhase::PinSketchInflight | SchedulePhase::NegentropyInflight)
        );
        let state = match self.peer_state.get_mut(&peer) {
            Some(s) => s,
            None => {
                return AemOutput::Rejected(AemRejection::OutOfPhase {
                    frame_kind: FrameKind::PinSketch,
                    phase: PhaseKind::Idle,
                });
            }
        };
        let cycle_id = state.current_cycle_id.unwrap_or([0u8; 16]);
        if self.recently_completed.contains(&(peer, cycle_id)) {
            return AemOutput::NoChange;
        }
        if was_inflight {
            self.inflight_session_count = self.inflight_session_count.saturating_sub(1);
        }
        state.phase = SchedulePhase::Idle;
        state.current_cycle_id = None;
        state.last_completed_at_ms = Some(now_ms);
        state.backoff_cascade_index = 0;
        state.last_failure_reason = None;
        state.next_scheduled_at_ms = Some(now_ms.saturating_add(BASELINE_INTERVAL_MS));
        self.recently_completed.put((peer, cycle_id), ());
        AemOutput::CycleCompleted { peer, cycle_id }
    }

    /// Test helper: mark a peer's current cycle as failed.
    ///
    /// **DO NOT CALL FROM PRODUCTION CODE.**
    #[doc(hidden)]
    pub fn force_fail_cycle(&mut self, peer: PubkeyThumbprint, now_ms: u64) -> AemOutput {
        let state = match self.peer_state.get_mut(&peer) {
            Some(s) => s,
            None => {
                return AemOutput::Rejected(AemRejection::OutOfPhase {
                    frame_kind: FrameKind::NegentropyFrame,
                    phase: PhaseKind::Idle,
                });
            }
        };
        match state.phase {
            SchedulePhase::PinSketchInflight | SchedulePhase::NegentropyInflight => {
                self.inflight_session_count -= 1;
                enter_backoff(state, now_ms);
                AemOutput::NoChange
            }
            other => AemOutput::Rejected(AemRejection::OutOfPhase {
                frame_kind: FrameKind::NegentropyFrame,
                phase: phase_kind(other),
            }),
        }
    }
}

fn enter_backoff(state: &mut PeerReconciliationState, now_ms: u64) {
    let index = usize::from(state.backoff_cascade_index).min(BACKOFF_CASCADE_MS.len() - 1);
    state.backoff_cascade_index = state.backoff_cascade_index.saturating_add(1);
    state.phase = SchedulePhase::Backoff;
    state.current_cycle_id = None;
    state.next_scheduled_at_ms = Some(now_ms.saturating_add(BACKOFF_CASCADE_MS[index]));
}

fn phase_kind(p: SchedulePhase) -> PhaseKind {
    match p {
        SchedulePhase::Idle => PhaseKind::Idle,
        SchedulePhase::PinSketchInflight => PhaseKind::PinSketchInflight,
        SchedulePhase::NegentropyInflight => PhaseKind::NegentropyInflight,
        SchedulePhase::Backoff => PhaseKind::Backoff,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thumb(byte: u8) -> PubkeyThumbprint {
        let mut a = [0u8; 32];
        a[0] = byte;
        PubkeyThumbprint(a)
    }

    fn me() -> PubkeyThumbprint {
        thumb(0xAA)
    }

    fn peer_a() -> PubkeyThumbprint {
        thumb(0x01)
    }

    fn peer_b() -> PubkeyThumbprint {
        thumb(0x02)
    }

    #[test]
    fn tick_in_isolation_is_no_change() {
        let mut e = ReconciliationEngine::new(me());
        assert_eq!(
            e.step(
                AemInput::Tick {
                    baseline_jitter_ms: 0
                },
                0
            ),
            AemOutput::NoChange
        );
    }

    #[test]
    fn new_thumb_schedules_expedited_cycle() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 250,
            },
            now,
        );
        match out {
            AemOutput::InitiateExpedited {
                peer,
                fire_at_ms,
                cycle_id: _,
            } => {
                assert_eq!(peer, peer_a());
                assert_eq!(fire_at_ms, now + 250);
            }
            other => panic!("expected InitiateExpedited, got {other:?}"),
        }
        // State updated.
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.phase, SchedulePhase::PinSketchInflight);
        assert!(state.current_cycle_id.is_some());
    }

    #[test]
    fn new_thumb_coalesces_when_cycle_already_inflight() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        // Second observation for the same peer while inflight → no change.
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 300,
            },
            now + 50,
        );
        assert_eq!(out, AemOutput::NoChange);
    }

    #[test]
    fn jitter_below_floor_clamps_to_100() {
        let mut e = ReconciliationEngine::new(me());
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 10,
            },
            1000,
        );
        match out {
            AemOutput::InitiateExpedited { fire_at_ms, .. } => {
                assert_eq!(fire_at_ms, 1000 + 100);
            }
            other => panic!("expected InitiateExpedited, got {other:?}"),
        }
    }

    #[test]
    fn jitter_above_ceiling_clamps_to_500() {
        let mut e = ReconciliationEngine::new(me());
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 10_000,
            },
            1000,
        );
        match out {
            AemOutput::InitiateExpedited { fire_at_ms, .. } => {
                assert_eq!(fire_at_ms, 1000 + 500);
            }
            other => panic!("expected InitiateExpedited, got {other:?}"),
        }
    }

    #[test]
    fn pinsketch_failure_transitions_to_negentropy_fallback() {
        let mut e = ReconciliationEngine::new(me());
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            1000,
        );
        // Now signal a PinSketch failure from peer_a.
        let out = e.step(
            AemInput::PinSketchFailure {
                from: peer_a(),
                reason: PinSketchFailureReason::CapacityExceeded,
            },
            2000,
        );
        match out {
            AemOutput::BeginNegentropyFallback { peer, reason, .. } => {
                assert_eq!(peer, peer_a());
                assert_eq!(reason, PinSketchFailureReason::CapacityExceeded);
            }
            other => panic!("expected BeginNegentropyFallback, got {other:?}"),
        }
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.phase, SchedulePhase::NegentropyInflight);
        assert_eq!(
            state.last_failure_reason,
            Some(PinSketchFailureReason::CapacityExceeded),
        );
    }

    #[test]
    fn pinsketch_failure_for_idle_peer_is_rejected_out_of_phase() {
        let mut e = ReconciliationEngine::new(me());
        let out = e.step(
            AemInput::PinSketchFailure {
                from: peer_a(),
                reason: PinSketchFailureReason::CapacityExceeded,
            },
            1000,
        );
        match out {
            AemOutput::Rejected(AemRejection::OutOfPhase {
                frame_kind: FrameKind::PinSketchFailure,
                phase: PhaseKind::Idle,
            }) => {}
            other => panic!("expected OutOfPhase rejection, got {other:?}"),
        }
    }

    #[test]
    fn pinsketch_received_for_idle_peer_is_rejected_out_of_phase() {
        let mut e = ReconciliationEngine::new(me());
        let out = e.step(
            AemInput::PinSketchReceived {
                from: peer_a(),
                sketch_bytes: &[1, 2, 3],
            },
            1000,
        );
        assert!(matches!(
            out,
            AemOutput::Rejected(AemRejection::OutOfPhase {
                frame_kind: FrameKind::PinSketch,
                phase: PhaseKind::Idle,
            }),
        ));
    }

    #[test]
    fn negentropy_frame_for_pinsketch_inflight_peer_is_rejected_out_of_phase() {
        let mut e = ReconciliationEngine::new(me());
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            1000,
        );
        let out = e.step(
            AemInput::NegentropyFrame {
                from: peer_a(),
                frame: &[],
            },
            2000,
        );
        match out {
            AemOutput::Rejected(AemRejection::OutOfPhase {
                frame_kind: FrameKind::NegentropyFrame,
                phase: PhaseKind::PinSketchInflight,
            }) => {}
            other => panic!("expected OutOfPhase rejection, got {other:?}"),
        }
    }

    #[test]
    fn peer_demerit_below_threshold_returns_no_change_and_resets_counter() {
        let mut e = ReconciliationEngine::new(me());
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            1000,
        );
        // First demerit above threshold.
        let _ = e.step(
            AemInput::PeerDemerit {
                peer: peer_a(),
                unreachable_replies_in_window: 60,
            },
            2000,
        );
        // Now a below-threshold observation: counter resets.
        let out = e.step(
            AemInput::PeerDemerit {
                peer: peer_a(),
                unreachable_replies_in_window: 10,
            },
            3000,
        );
        assert_eq!(out, AemOutput::NoChange);
    }

    #[test]
    fn peer_demerit_for_unknown_peer_is_rejected() {
        let mut e = ReconciliationEngine::new(me());
        let out = e.step(
            AemInput::PeerDemerit {
                peer: peer_a(),
                unreachable_replies_in_window: 100,
            },
            1000,
        );
        assert_eq!(
            out,
            AemOutput::Rejected(AemRejection::UnknownPeerForDemerit),
        );
    }

    #[test]
    fn peer_demerit_sustained_disconnects_at_five_windows() {
        let mut e = ReconciliationEngine::new(me());
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            1000,
        );
        // First 4 above-threshold windows: DemeritPeer.
        for window in 0..(SUSTAINED_DEMERIT_WINDOWS - 1) {
            let out = e.step(
                AemInput::PeerDemerit {
                    peer: peer_a(),
                    unreachable_replies_in_window: 75,
                },
                2000 + window as u64 * 60_000,
            );
            assert_eq!(out, AemOutput::DemeritPeer { peer: peer_a() });
        }
        // 5th above-threshold window: DisconnectPeer.
        let out = e.step(
            AemInput::PeerDemerit {
                peer: peer_a(),
                unreachable_replies_in_window: 75,
            },
            2000 + 5 * 60_000,
        );
        assert_eq!(out, AemOutput::DisconnectPeer { peer: peer_a() });
    }

    #[test]
    fn force_complete_cycle_returns_to_idle() {
        let mut e = ReconciliationEngine::new(me());
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            1000,
        );
        let out = e.force_complete_cycle(peer_a(), 2000);
        match out {
            AemOutput::CycleCompleted { peer, .. } => assert_eq!(peer, peer_a()),
            other => panic!("expected CycleCompleted, got {other:?}"),
        }
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.phase, SchedulePhase::Idle);
        assert!(state.current_cycle_id.is_none());
        assert_eq!(state.last_completed_at_ms, Some(2000));
    }

    #[test]
    fn distinct_peers_get_distinct_state_entries() {
        let mut e = ReconciliationEngine::new(me());
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            1000,
        );
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_b(),
                jitter_ms: 300,
            },
            1100,
        );
        assert_eq!(e.tracked_peer_count(), 2);
        assert_eq!(
            e.peer_state(peer_a()).unwrap().phase,
            SchedulePhase::PinSketchInflight,
        );
        assert_eq!(
            e.peer_state(peer_b()).unwrap().phase,
            SchedulePhase::PinSketchInflight,
        );
    }

    // --- 2D.4 schedule + backoff tests --------------------------------

    #[test]
    fn tick_fires_baseline_for_idle_peer() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        // Track peer via expedited, complete it, leaving Idle with schedule.
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        let _ = e.force_complete_cycle(peer_a(), now + 500);

        // Tick before schedule → NoChange.
        assert_eq!(
            e.step(
                AemInput::Tick {
                    baseline_jitter_ms: 0,
                },
                now + 500 + BASELINE_INTERVAL_MS - 1,
            ),
            AemOutput::NoChange,
        );

        // Tick at schedule → InitiateBaseline.
        let out = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 0,
            },
            now + 500 + BASELINE_INTERVAL_MS,
        );
        match out {
            AemOutput::InitiateBaseline { peer, cycle_id: _ } => {
                assert_eq!(peer, peer_a());
            }
            other => panic!("expected InitiateBaseline, got {other:?}"),
        }
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.phase, SchedulePhase::PinSketchInflight);
    }

    #[test]
    fn tick_skips_inflight_peer_with_past_expedited_schedule() {
        let mut engine = ReconciliationEngine::new(me());
        let now = 1_000_000;
        let _ = engine.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_b(),
                jitter_ms: 200,
            },
            now - 20_000,
        );
        let _ = engine.force_complete_cycle(peer_b(), now - 20_000);
        let _ = engine.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );

        assert!(matches!(
            engine.step(AemInput::Tick { baseline_jitter_ms: 0 }, now + 10_000),
            AemOutput::InitiateBaseline { peer, .. } if peer == peer_b()
        ));
        assert_eq!(
            engine.peer_state(peer_a()).unwrap().phase,
            SchedulePhase::PinSketchInflight
        );
    }

    #[test]
    fn tick_retires_all_due_attempts_and_releases_slots() {
        use super::super::schedule::RECONCILIATION_TIMEOUT_MS;

        let mut engine = ReconciliationEngine::new(me());
        let start = 100;
        for peer in [peer_a(), peer_b()] {
            let _ = engine.step(
                AemInput::PeerAdvertisementNewThumb {
                    peer,
                    jitter_ms: 200,
                },
                start,
            );
        }
        let tick = AemInput::Tick {
            baseline_jitter_ms: 0,
        };
        let deadline = start + RECONCILIATION_TIMEOUT_MS;
        assert_eq!(engine.step(tick.clone(), deadline - 1), AemOutput::NoChange);
        assert_eq!(engine.inflight_session_count, 2);
        assert_eq!(
            engine.step(tick.clone(), deadline),
            AemOutput::CyclesTimedOut {
                peers: vec![peer_a(), peer_b()]
            },
        );
        assert_eq!(engine.inflight_session_count, 0);
        assert_eq!(engine.step(tick.clone(), deadline), AemOutput::NoChange);
        let retry = deadline + BACKOFF_CASCADE_MS[0];
        assert_eq!(
            engine.step(
                AemInput::PeerAdvertisementNewThumb {
                    peer: peer_a(),
                    jitter_ms: 200
                },
                retry - 1
            ),
            AemOutput::NoChange,
        );
        assert!(
            matches!(engine.step(tick, retry), AemOutput::InitiateBaseline { peer, .. } if peer == peer_a())
        );
    }

    #[test]
    fn negentropy_reply_cannot_extend_the_initial_deadline() {
        use super::super::schedule::RECONCILIATION_TIMEOUT_MS;

        let mut engine = ReconciliationEngine::new(me());
        let peer = peer_a();
        let _ = engine.step(
            AemInput::PeerAdvertisementNewThumb {
                peer,
                jitter_ms: 200,
            },
            0,
        );
        let deadline = RECONCILIATION_TIMEOUT_MS;
        assert!(matches!(
            engine.step(
                AemInput::PinSketchFailure {
                    from: peer,
                    reason: PinSketchFailureReason::DecodeError,
                },
                deadline - 1
            ),
            AemOutput::BeginNegentropyFallback { .. }
        ));
        let reply = AemInput::NegentropyFrame {
            from: peer,
            frame: &[],
        };
        assert_eq!(
            engine.step(reply.clone(), deadline - 1),
            AemOutput::NoChange
        );
        assert_eq!(
            engine.step(reply, deadline),
            AemOutput::CyclesTimedOut { peers: vec![peer] }
        );
        assert_eq!(
            engine.peer_state(peer).unwrap().phase,
            SchedulePhase::Backoff
        );
        assert_eq!(engine.inflight_session_count, 0);
    }

    #[test]
    fn tick_fires_backoff_peer_when_cooldown_expires() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        // Start and fail a cycle.
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        let _ = e.force_fail_cycle(peer_a(), now + 500);
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.phase, SchedulePhase::Backoff);
        let scheduled = state.next_scheduled_at_ms.unwrap();

        // Tick before cooldown → NoChange.
        assert_eq!(
            e.step(
                AemInput::Tick {
                    baseline_jitter_ms: 0,
                },
                scheduled - 1,
            ),
            AemOutput::NoChange,
        );

        // Tick at cooldown expiry → InitiateBaseline.
        let out = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 0,
            },
            scheduled,
        );
        assert!(
            matches!(out, AemOutput::InitiateBaseline { peer, .. } if peer == peer_a()),
            "expected InitiateBaseline after backoff expiry, got {out:?}"
        );
    }

    #[test]
    fn cycle_failed_for_inflight_peer_enters_backoff() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        // Simulate PinSketch failure → NegentropyInflight.
        let _ = e.step(
            AemInput::PinSketchFailure {
                from: peer_a(),
                reason: PinSketchFailureReason::CapacityExceeded,
            },
            now + 300,
        );

        // Cycle fails while in NegentropyInflight.
        let out = e.step(AemInput::CycleFailed { peer: peer_a() }, now + 1_000);
        assert_eq!(out, AemOutput::NoChange);
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.phase, SchedulePhase::Backoff);
        assert_eq!(state.backoff_cascade_index, 1);
        assert_eq!(
            state.next_scheduled_at_ms,
            Some(now + 1_000 + BACKOFF_CASCADE_MS[0]),
        );
    }

    #[test]
    fn cycle_failed_for_idle_peer_is_rejected() {
        let mut e = ReconciliationEngine::new(me());
        let out = e.step(AemInput::CycleFailed { peer: peer_a() }, 1000);
        assert!(
            matches!(
                out,
                AemOutput::Rejected(AemRejection::OutOfPhase {
                    frame_kind: FrameKind::NegentropyFrame,
                    phase: PhaseKind::Idle,
                })
            ),
            "expected OutOfPhase rejection, got {out:?}"
        );
    }

    #[test]
    fn force_fail_cycle_applies_backoff_cascade() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        // First failure.
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        let _ = e.force_fail_cycle(peer_a(), now + 500);
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.backoff_cascade_index, 1);
        assert_eq!(state.phase, SchedulePhase::Backoff);
        let t1 = state.next_scheduled_at_ms.unwrap();
        assert_eq!(t1, now + 500 + BACKOFF_CASCADE_MS[0]);

        // Backoff expires, tick fires baseline, fail again.
        let _ = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 0,
            },
            t1,
        );
        let _ = e.force_fail_cycle(peer_a(), t1 + 1_000);
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.backoff_cascade_index, 2);
        assert_eq!(
            state.next_scheduled_at_ms,
            Some(t1 + 1_000 + BACKOFF_CASCADE_MS[1]),
        );

        // Third failure.
        let t2 = state.next_scheduled_at_ms.unwrap();
        let _ = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 0,
            },
            t2,
        );
        let _ = e.force_fail_cycle(peer_a(), t2 + 1_000);
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.backoff_cascade_index, 3);
        assert_eq!(
            state.next_scheduled_at_ms,
            Some(t2 + 1_000 + BACKOFF_CASCADE_MS[2]),
        );
    }

    #[test]
    fn backoff_cascade_clamps_at_max_index() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );

        // Fail 6 times (index 0..5).
        for (i, _) in BACKOFF_CASCADE_MS
            .iter()
            .enumerate()
            .chain(std::iter::once((BACKOFF_CASCADE_MS.len(), &0)))
            .take(6)
        {
            let t = now + i as u64 * 10_000;
            let _ = e.force_fail_cycle(peer_a(), t);
            let state = e.peer_state(peer_a()).unwrap();
            assert_eq!(state.backoff_cascade_index, (i + 1).min(255) as u8);
            let expected_ms = BACKOFF_CASCADE_MS
                .get(i)
                .copied()
                .unwrap_or_else(|| *BACKOFF_CASCADE_MS.last().unwrap());
            assert_eq!(
                state.next_scheduled_at_ms,
                Some(t + expected_ms),
                "backoff mismatch at failure {i}"
            );

            // Advance to backoff expiry and fire baseline for next failure.
            if i < 5 {
                let expiry = state.next_scheduled_at_ms.unwrap();
                let _ = e.step(
                    AemInput::Tick {
                        baseline_jitter_ms: 0,
                    },
                    expiry,
                );
            }
        }
    }

    #[test]
    fn success_resets_backoff_cascade() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        let _ = e.force_fail_cycle(peer_a(), now + 500);
        assert_eq!(e.peer_state(peer_a()).unwrap().backoff_cascade_index, 1);

        // Backoff expires, baseline fires, then succeed.
        let t = e
            .peer_state(peer_a())
            .unwrap()
            .next_scheduled_at_ms
            .unwrap();
        let _ = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 0,
            },
            t,
        );
        let _ = e.force_complete_cycle(peer_a(), t + 1_000);
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(state.backoff_cascade_index, 0);
        assert_eq!(state.phase, SchedulePhase::Idle);
    }

    #[test]
    fn baseline_jitter_is_clamped() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        let _ = e.force_complete_cycle(peer_a(), now + 500);

        // Jitter above max is clamped.
        let tick_now = now + 500 + BASELINE_INTERVAL_MS;
        let out = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 10_000,
            },
            tick_now,
        );
        assert!(matches!(out, AemOutput::InitiateBaseline { .. }));
        let state = e.peer_state(peer_a()).unwrap();
        assert_eq!(
            state.next_scheduled_at_ms,
            Some(tick_now + BASELINE_INTERVAL_MS + BASELINE_JITTER_MAX_MS as u64),
        );
    }

    #[test]
    fn tick_picks_earliest_scheduled_peer() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        // Track two peers, complete both so they go Idle with schedules.
        for peer in [peer_a(), peer_b()] {
            let _ = e.step(
                AemInput::PeerAdvertisementNewThumb {
                    peer,
                    jitter_ms: 200,
                },
                now,
            );
            let _ = e.force_complete_cycle(peer, now + 500);
        }

        // Manually set peer_b's schedule earlier than peer_a's.
        // Also back-date last_reconciliation_attempt_at_ms so the 30 s
        // rate limit doesn't block the test.
        if let Some(state) = e.peer_state.get_mut(&peer_b()) {
            state.next_scheduled_at_ms = Some(now + 600);
            state.last_reconciliation_attempt_at_ms = Some(now - MIN_RECONCILIATION_INTERVAL_MS);
        }
        if let Some(state) = e.peer_state.get_mut(&peer_a()) {
            state.next_scheduled_at_ms = Some(now + 700);
            state.last_reconciliation_attempt_at_ms = Some(now - MIN_RECONCILIATION_INTERVAL_MS);
        }

        // Tick at t=650 should fire peer_b first (earliest).
        let out = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 0,
            },
            now + 650,
        );
        match out {
            AemOutput::InitiateBaseline { peer, .. } => assert_eq!(peer, peer_b()),
            other => panic!("expected InitiateBaseline, got {other:?}"),
        }
    }

    // --- 2D.5 rate limit + session cap tests --------------------------

    #[test]
    fn expedited_cycle_respects_rate_limit() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        // First expedited cycle succeeds.
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        assert!(matches!(out, AemOutput::InitiateExpedited { .. }));

        // Complete it.
        let _ = e.force_complete_cycle(peer_a(), now + 500);

        // Second expedited cycle within 30 s is rate-limited.
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now + 1_000,
        );
        assert!(
            matches!(out, AemOutput::Rejected(AemRejection::RateLimited { .. })),
            "expected RateLimited, got {out:?}"
        );
    }

    #[test]
    fn tick_respects_rate_limit() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        // Start and complete a cycle.
        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        let _ = e.force_complete_cycle(peer_a(), now + 500);

        // Set schedule in the past so tick would fire, but rate limit blocks.
        if let Some(state) = e.peer_state.get_mut(&peer_a()) {
            state.next_scheduled_at_ms = Some(now + 600);
        }

        let out = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 0,
            },
            now + 600,
        );
        assert!(
            matches!(out, AemOutput::Rejected(AemRejection::RateLimited { .. })),
            "expected RateLimited, got {out:?}"
        );
    }

    #[test]
    fn rate_limit_expires_after_30_seconds() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        let _ = e.force_complete_cycle(peer_a(), now + 500);

        // Advance past the 30 s rate-limit window.
        if let Some(state) = e.peer_state.get_mut(&peer_a()) {
            state.next_scheduled_at_ms = Some(now + 500 + BASELINE_INTERVAL_MS);
            state.last_reconciliation_attempt_at_ms = Some(now);
        }

        let out = e.step(
            AemInput::Tick {
                baseline_jitter_ms: 0,
            },
            now + 500 + BASELINE_INTERVAL_MS,
        );
        // Should succeed because elapsed >= 30_000 ms.
        assert!(
            matches!(out, AemOutput::InitiateBaseline { .. }),
            "expected InitiateBaseline after rate-limit expiry, got {out:?}"
        );
    }

    #[test]
    fn session_cap_rejects_new_cycles() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        // Start MAX_SIMULTANEOUS_SESSIONS cycles without completing.
        // Use distinct thumbprints (u8 wraps at 256, so spread across
        // multiple bytes).
        for i in 0..MAX_SIMULTANEOUS_SESSIONS {
            let mut a = [0u8; 32];
            a[0] = (i & 0xFF) as u8;
            a[1] = ((i >> 8) & 0xFF) as u8;
            let p = PubkeyThumbprint(a);
            let out = e.step(
                AemInput::PeerAdvertisementNewThumb {
                    peer: p,
                    jitter_ms: 200,
                },
                now,
            );
            assert!(
                matches!(out, AemOutput::InitiateExpedited { .. }),
                "iteration {i} should succeed"
            );
        }

        // One more should be rejected at the session cap.
        let mut a = [0u8; 32];
        a[0] = (MAX_SIMULTANEOUS_SESSIONS & 0xFF) as u8;
        a[1] = ((MAX_SIMULTANEOUS_SESSIONS >> 8) & 0xFF) as u8;
        let p = PubkeyThumbprint(a);
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: p,
                jitter_ms: 200,
            },
            now,
        );
        assert!(
            matches!(
                out,
                AemOutput::Rejected(AemRejection::SimultaneousSessionsAtCap { .. })
            ),
            "expected SimultaneousSessionsAtCap, got {out:?}"
        );
    }

    #[test]
    fn session_cap_frees_after_completion() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        // Start MAX_SIMULTANEOUS_SESSIONS cycles.
        let mut peers = Vec::new();
        for i in 0..MAX_SIMULTANEOUS_SESSIONS {
            let mut a = [0u8; 32];
            a[0] = (i & 0xFF) as u8;
            a[1] = ((i >> 8) & 0xFF) as u8;
            let p = PubkeyThumbprint(a);
            peers.push(p);
            let _ = e.step(
                AemInput::PeerAdvertisementNewThumb {
                    peer: p,
                    jitter_ms: 200,
                },
                now,
            );
        }

        // Complete the first one.
        let _ = e.force_complete_cycle(peers[0], now + 500);

        // Now a new peer should succeed.
        let mut a = [0u8; 32];
        a[0] = (MAX_SIMULTANEOUS_SESSIONS & 0xFF) as u8;
        a[1] = ((MAX_SIMULTANEOUS_SESSIONS >> 8) & 0xFF) as u8;
        let p = PubkeyThumbprint(a);
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: p,
                jitter_ms: 200,
            },
            now + 1_000,
        );
        assert!(
            matches!(out, AemOutput::InitiateExpedited { .. }),
            "expected InitiateExpedited after freeing a slot, got {out:?}"
        );
    }

    #[test]
    fn rate_limit_retry_after_is_accurate() {
        let mut e = ReconciliationEngine::new(me());
        let now = 1_000_000u64;

        let _ = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now,
        );
        let _ = e.force_complete_cycle(peer_a(), now + 500);

        // Try again 10_000 ms after completion — elapsed since last
        // attempt = 10_500 ms, so retry_after = 19_500 ms.
        let out = e.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: peer_a(),
                jitter_ms: 200,
            },
            now + 500 + 10_000,
        );
        match out {
            AemOutput::Rejected(AemRejection::RateLimited { retry_after_ms }) => {
                assert_eq!(retry_after_ms, 19_500);
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
    }
}
