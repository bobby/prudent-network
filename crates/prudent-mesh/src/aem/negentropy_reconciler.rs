//! `NegentropyReconciler` — the [`Reconciler`] implementation for the
//! `MESH_ROUTING.md §6.2` Negentropy fallback reconciliation path
//! (Phase 2D.3, ADR-0055).
//!
//! Wraps the `rbsr` crate to drive multi-round range-based set
//! reconciliation. Each cycle is stateful: the initiator stores its
//! `rbsr::Reconciler` in `active_cycles` so
//! that subsequent inbound frames can be matched to the correct
//! in-flight reconciler.
//!
//! # Elements
//!
//! Elements are full 32-byte [`PubkeyThumbprint`]s — no truncation
//! (contrast PinSketch's 64-bit truncated form per L9). The
//! `timestamp` field of every [`rbsr::Item`] is `0` because the
//! membership set does not carry a natural ordering key; the
//! algorithm partitions by the lexicographic order of the ID itself.
//!
//! # Multi-round state
//!
//! The [`Reconciler`] trait uses `&self` methods, so per-peer cycle
//! state is held inside a [`std::sync::Mutex`]. The runner calls
//! `initiate()` once, then `step_inbound()` for each round until
//! `Done` or `Failed`.
//!
//! # Thread safety
//!
//! `Send + Sync + 'static` per the [`Reconciler`] trait bound.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use prudent_core::identity::PubkeyThumbprint;

use super::reconciler::{Reconciler, ReconcilerStep};
use super::schedule::PeerReconciliationState;

/// Maximum number of elements that may be inserted in a single
/// `insert` call (L7 corollary — cap caller-controlled iteration).
pub const MAX_INSERT_BATCH: usize = 4096;

/// Discriminated failure reasons surfaced by the Negentropy reconciler.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NegentropyFailureReason {
    /// Inbound frame could not be decoded (truncated, invalid varint,
    /// oversized field, etc.).
    DecodeError,
    /// Peer sent a version byte this implementation does not support.
    VersionMismatch,
    /// A frame exceeded the configured size limit.
    FrameSizeExceeded,
    /// An invariant was violated (e.g. `AlreadyInitiated` on a fresh
    /// reconciler, or `FrameSizeTooSmall` at construction time).
    InternalError,
}

/// Negentropy (RBSR / V1) algorithm implementation of the
/// [`Reconciler`] trait.
///
/// Holds the local membership set and an in-flight cycle table.
/// Stateless between cycles — each converged or failed cycle is
/// removed from `active_cycles` so memory does not grow without bound.
pub struct NegentropyReconciler {
    /// Local membership elements (full 32-byte pubkey thumbprints).
    local_elements: BTreeSet<PubkeyThumbprint>,
    /// Per-peer in-flight reconcilers.  An entry exists from the
    /// first `initiate()` / responder `step_inbound()` until the
    /// cycle returns `Done` or `Failed`.
    ///
    /// # SAFETY — sync Mutex in an async context
    ///
    /// `std::sync::Mutex` is used because the `Reconciler` trait
    /// requires `step_inbound` to be synchronous (`&self`). The lock
    /// is only held for the duration of a single synchronous
    /// `rbsr::Reconciler` operation — never across an `.await` point.
    /// Future code MUST NOT add any `.await` inside the critical
    /// section or deadlock will result.
    ///
    /// TODO(2D.6): consider moving per-peer cycle state to the runner
    /// so the reconciler is truly stateless, matching `PinSketchReconciler`.
    active_cycles: Mutex<BTreeMap<PubkeyThumbprint, rbsr::Reconciler<rbsr::VecStorage>>>,
}

impl NegentropyReconciler {
    /// Construct an empty reconciler.
    pub fn new() -> Self {
        Self {
            local_elements: BTreeSet::new(),
            active_cycles: Mutex::new(BTreeMap::new()),
        }
    }

    /// Insert a batch of elements into the local set.
    ///
    /// # Panics
    ///
    /// Panics if the iterator yields more than [`MAX_INSERT_BATCH`]
    /// elements (L7 corollary).
    pub fn insert(&mut self, elements: impl IntoIterator<Item = PubkeyThumbprint>) {
        let batch: Vec<PubkeyThumbprint> =
            elements.into_iter().take(MAX_INSERT_BATCH + 1).collect();
        assert!(
            batch.len() <= MAX_INSERT_BATCH,
            "insert batch exceeds MAX_INSERT_BATCH ({MAX_INSERT_BATCH})"
        );
        self.local_elements.extend(batch);
    }

    /// Remove elements from the local set (peer departed, expiry).
    pub fn remove(&mut self, elements: &BTreeSet<PubkeyThumbprint>) {
        for e in elements {
            self.local_elements.remove(e);
        }
    }

    /// Discard unfinished algorithm state for the peer's expired attempt.
    pub fn discard_cycle(&self, peer: PubkeyThumbprint) {
        self.active_cycles.lock().unwrap().remove(&peer);
    }

    /// Current local element count.
    pub fn len(&self) -> usize {
        self.local_elements.len()
    }

    /// Returns `true` if the local element set is empty.
    pub fn is_empty(&self) -> bool {
        self.local_elements.is_empty()
    }

    /// Build an [`rbsr::VecStorage`] from the current local set.
    ///
    /// All timestamps are `0` — ordering is purely by the 32-byte ID.
    fn build_storage(&self) -> rbsr::VecStorage {
        let mut storage = rbsr::VecStorage::new();
        for thumb in &self.local_elements {
            storage
                .insert(rbsr::Item::new(0, thumb.into_bytes()))
                .unwrap();
        }
        storage.seal();
        storage
    }
}

impl Default for NegentropyReconciler {
    fn default() -> Self {
        Self::new()
    }
}

impl Reconciler for NegentropyReconciler {
    type Frame = Vec<u8>;
    type Failure = NegentropyFailureReason;

    fn initiate(&self, peer_state: &PeerReconciliationState) -> Self::Frame {
        let storage = self.build_storage();
        let mut reconciler = rbsr::Reconciler::new(storage, 0).unwrap();
        let bytes = reconciler.initiate().unwrap();

        let mut cycles = self.active_cycles.lock().unwrap();
        cycles.insert(peer_state.peer, reconciler);

        bytes
    }

    fn step_inbound(
        &self,
        peer_state: &PeerReconciliationState,
        frame: &Self::Frame,
    ) -> ReconcilerStep<Self::Frame, Self::Failure> {
        let mut cycles = self.active_cycles.lock().unwrap();

        match cycles.remove(&peer_state.peer) {
            Some(mut reconciler) => {
                // Initiator continuation — reconcile the peer's reply.
                let outcome = match reconciler.reconcile(frame) {
                    Ok(o) => o,
                    Err(e) => {
                        return ReconcilerStep::Failed {
                            reason: map_rbsr_error(e),
                        };
                    }
                };
                match outcome {
                    rbsr::Outcome::NeedRound { reply, .. } => {
                        cycles.insert(peer_state.peer, reconciler);
                        ReconcilerStep::Continue { reply }
                    }
                    rbsr::Outcome::Done { .. } => ReconcilerStep::Done,
                    rbsr::Outcome::VersionDowngrade { .. } => ReconcilerStep::Failed {
                        reason: NegentropyFailureReason::VersionMismatch,
                    },
                    _ => ReconcilerStep::Failed {
                        reason: NegentropyFailureReason::InternalError,
                    },
                }
            }
            None => {
                // Responder start — first inbound frame for this peer.
                let storage = self.build_storage();
                let mut reconciler = rbsr::Reconciler::new(storage, 0).unwrap();
                let outcome = match reconciler.reconcile(frame) {
                    Ok(o) => o,
                    Err(e) => {
                        return ReconcilerStep::Failed {
                            reason: map_rbsr_error(e),
                        };
                    }
                };
                match outcome {
                    rbsr::Outcome::NeedRound { reply, .. } => {
                        cycles.insert(peer_state.peer, reconciler);
                        ReconcilerStep::Continue { reply }
                    }
                    rbsr::Outcome::Done { .. } => ReconcilerStep::Done,
                    rbsr::Outcome::VersionDowngrade { .. } => ReconcilerStep::Failed {
                        reason: NegentropyFailureReason::VersionMismatch,
                    },
                    _ => ReconcilerStep::Failed {
                        reason: NegentropyFailureReason::InternalError,
                    },
                }
            }
        }
    }
}

fn map_rbsr_error(e: rbsr::Error) -> NegentropyFailureReason {
    match e {
        rbsr::Error::Truncated
        | rbsr::Error::InvalidVarint
        | rbsr::Error::OversizedPrefix
        | rbsr::Error::OversizedIdList { .. }
        | rbsr::Error::OversizedRange { .. } => NegentropyFailureReason::DecodeError,
        rbsr::Error::UnsupportedVersion { .. } => NegentropyFailureReason::VersionMismatch,
        rbsr::Error::FrameSizeTooSmall | rbsr::Error::FrameSizeTooLarge => {
            NegentropyFailureReason::InternalError
        }
        rbsr::Error::NotInitiator | rbsr::Error::AlreadyInitiated => {
            NegentropyFailureReason::InternalError
        }
        _ => NegentropyFailureReason::InternalError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_empty_storage_initiate() {
        let reconciler = NegentropyReconciler::new();
        let peer_state = PeerReconciliationState::new_idle(PubkeyThumbprint([0u8; 32]));
        let msg = reconciler.initiate(&peer_state);
        assert_eq!(msg[0], 0x61); // V1 version byte
    }

    #[test]
    fn identical_sets_converge_in_one_round() {
        let mut local_a = NegentropyReconciler::new();
        let mut local_b = NegentropyReconciler::new();

        for i in 0..100u8 {
            let thumb = PubkeyThumbprint([i; 32]);
            local_a.insert([thumb]);
            local_b.insert([thumb]);
        }

        let peer_a = PeerReconciliationState::new_idle(PubkeyThumbprint([0xff; 32]));
        let peer_b = PeerReconciliationState::new_idle(PubkeyThumbprint([0xfe; 32]));

        // A initiates
        let msg1 = local_a.initiate(&peer_a);

        // B responds — identical sets converge immediately to Done.
        let outcome1 = local_b.step_inbound(&peer_b, &msg1);
        assert_eq!(outcome1, ReconcilerStep::Done);
    }

    #[test]
    fn divergent_sets_find_differences() {
        let mut local_a = NegentropyReconciler::new();
        let mut local_b = NegentropyReconciler::new();

        for i in 0..50u8 {
            local_a.insert([PubkeyThumbprint([i; 32])]);
        }
        for i in 25..75u8 {
            local_b.insert([PubkeyThumbprint([i; 32])]);
        }

        let peer_a = PeerReconciliationState::new_idle(PubkeyThumbprint([0xff; 32]));
        let peer_b = PeerReconciliationState::new_idle(PubkeyThumbprint([0xfe; 32]));

        let mut msg = local_a.initiate(&peer_a);
        let mut turn = 0;

        loop {
            let outcome = if turn % 2 == 0 {
                local_b.step_inbound(&peer_b, &msg)
            } else {
                local_a.step_inbound(&peer_a, &msg)
            };

            match outcome {
                ReconcilerStep::Continue { reply } => {
                    msg = reply;
                    turn += 1;
                    if turn > 20 {
                        panic!("reconciliation did not converge in 20 rounds");
                    }
                }
                ReconcilerStep::Done => break,
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
    }

    #[test]
    fn malformed_frame_yields_decode_error() {
        let local = NegentropyReconciler::new();
        let peer = PeerReconciliationState::new_idle(PubkeyThumbprint([0u8; 32]));

        let outcome = local.step_inbound(&peer, &vec![0x61, 0x80]); // truncated varint
        assert!(
            matches!(
                outcome,
                ReconcilerStep::Failed {
                    reason: NegentropyFailureReason::DecodeError,
                }
            ),
            "expected DecodeError, got {outcome:?}"
        );
    }

    #[test]
    fn wrong_version_yields_version_mismatch() {
        let local = NegentropyReconciler::new();
        let peer = PeerReconciliationState::new_idle(PubkeyThumbprint([0u8; 32]));

        let outcome = local.step_inbound(&peer, &vec![0x60]); // V0, not V1
        assert!(
            matches!(
                outcome,
                ReconcilerStep::Failed {
                    reason: NegentropyFailureReason::VersionMismatch,
                }
            ),
            "expected VersionMismatch, got {outcome:?}"
        );
    }
}
