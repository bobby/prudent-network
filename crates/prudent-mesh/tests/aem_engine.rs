//! Multi-step integration tests for the `ReconciliationEngine`
//! state machine (Phase 2D.0, ADR-0055).
//!
//! Unit tests in `src/aem/engine.rs` cover the per-input transitions
//! in isolation. This file exercises **multi-step sequences** the
//! production runner will drive — Idle → PinSketch → Failure →
//! Negentropy → Completed and the variants thereof.
//!
//! L27 negative invariants: every positive transition assertion is
//! paired with a check that no spurious `Rejected` events fired and
//! that distinct-peer state stayed isolated.

use prudent_core::identity::PubkeyThumbprint;
use prudent_mesh::aem::{
    AemInput, AemOutput, AemRejection, FrameKind, PhaseKind, PinSketchFailureReason,
    ReconciliationEngine, SchedulePhase, SUSTAINED_DEMERIT_WINDOWS,
};

fn thumb(byte: u8) -> PubkeyThumbprint {
    let mut a = [0u8; 32];
    a[0] = byte;
    PubkeyThumbprint(a)
}

fn me() -> PubkeyThumbprint {
    thumb(0xAA)
}

/// Full Idle → PinSketch → Failure → Negentropy → Completed
/// transition through a single peer's lifecycle.
#[test]
fn full_pinsketch_failure_to_negentropy_completed_path() {
    let mut engine = ReconciliationEngine::new(me());
    let peer = thumb(0x01);
    let now = 1_000_000u64;

    // Step 1 — Idle → PinSketchInflight via new-thumb expedited.
    let out = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer,
            jitter_ms: 250,
        },
        now,
    );
    let expedited_cycle_id = match out {
        AemOutput::InitiateExpedited {
            peer: p,
            fire_at_ms,
            cycle_id,
        } => {
            assert_eq!(p, peer);
            assert_eq!(fire_at_ms, now + 250);
            cycle_id
        }
        other => panic!("step 1 expected InitiateExpedited, got {other:?}"),
    };
    assert_eq!(
        engine.peer_state(peer).unwrap().phase,
        SchedulePhase::PinSketchInflight,
    );

    // Step 2 — Peer signals PinSketch decode failure
    // (CapacityExceeded). Engine transitions to NegentropyInflight.
    let out = engine.step(
        AemInput::PinSketchFailure {
            from: peer,
            reason: PinSketchFailureReason::CapacityExceeded,
        },
        now + 500,
    );
    match out {
        AemOutput::BeginNegentropyFallback {
            peer: p,
            cycle_id,
            reason,
        } => {
            assert_eq!(p, peer);
            assert_eq!(cycle_id, expedited_cycle_id);
            assert_eq!(reason, PinSketchFailureReason::CapacityExceeded);
        }
        other => panic!("step 2 expected BeginNegentropyFallback, got {other:?}"),
    }
    assert_eq!(
        engine.peer_state(peer).unwrap().phase,
        SchedulePhase::NegentropyInflight,
    );

    // Step 3 — Negentropy converges (driven by the algorithm layer
    // in 2D.3; here we force-complete via the test helper). Engine
    // returns to Idle.
    let out = engine.force_complete_cycle(peer, now + 1_000);
    match out {
        AemOutput::CycleCompleted { peer: p, cycle_id } => {
            assert_eq!(p, peer);
            assert_eq!(cycle_id, expedited_cycle_id);
        }
        other => panic!("step 3 expected CycleCompleted, got {other:?}"),
    }
    let final_state = engine.peer_state(peer).unwrap();
    assert_eq!(final_state.phase, SchedulePhase::Idle);
    assert!(final_state.current_cycle_id.is_none());
    assert_eq!(final_state.last_completed_at_ms, Some(now + 1_000));
}

/// Clean PinSketch success path: Idle → PinSketchInflight → Completed
/// (no failure, no Negentropy fallback).
#[test]
fn full_pinsketch_clean_success_path() {
    let mut engine = ReconciliationEngine::new(me());
    let peer = thumb(0x02);
    let now = 1_000_000u64;

    let _ = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer,
            jitter_ms: 300,
        },
        now,
    );
    // PinSketch frame arrives (algorithm-side decoding is 2D.1 work;
    // engine just validates phase).
    let out = engine.step(
        AemInput::PinSketchReceived {
            from: peer,
            sketch_bytes: &[0xAA; 64],
        },
        now + 350,
    );
    assert_eq!(out, AemOutput::NoChange);

    // Algorithm reports success → engine completes the cycle.
    let out = engine.force_complete_cycle(peer, now + 500);
    assert!(matches!(out, AemOutput::CycleCompleted { .. }));
    assert_eq!(engine.peer_state(peer).unwrap().phase, SchedulePhase::Idle);
}

/// Distinct peers maintain independent reconciliation states.
#[test]
fn distinct_peers_have_independent_state() {
    let mut engine = ReconciliationEngine::new(me());
    let p1 = thumb(0x01);
    let p2 = thumb(0x02);
    let p3 = thumb(0x03);

    let _ = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: p1,
            jitter_ms: 200,
        },
        1000,
    );
    let _ = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: p2,
            jitter_ms: 250,
        },
        1100,
    );
    let _ = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: p3,
            jitter_ms: 300,
        },
        1200,
    );
    assert_eq!(engine.tracked_peer_count(), 3);

    // p1 → fallback to Negentropy.
    let _ = engine.step(
        AemInput::PinSketchFailure {
            from: p1,
            reason: PinSketchFailureReason::CapacityExceeded,
        },
        2000,
    );
    // p2 → cleanly completes.
    let _ = engine.force_complete_cycle(p2, 2100);
    // p3 → stays in PinSketchInflight.

    assert_eq!(
        engine.peer_state(p1).unwrap().phase,
        SchedulePhase::NegentropyInflight,
    );
    assert_eq!(engine.peer_state(p2).unwrap().phase, SchedulePhase::Idle);
    assert_eq!(
        engine.peer_state(p3).unwrap().phase,
        SchedulePhase::PinSketchInflight,
    );
}

/// Expedited-trigger coalescing: multiple new-thumb observations
/// for the same peer while a cycle is inflight produce ONE
/// `InitiateExpedited`, not N (per ADR-0055 §6.3).
#[test]
fn expedited_triggers_coalesce_per_peer() {
    let mut engine = ReconciliationEngine::new(me());
    let peer = thumb(0x01);

    let initial = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer,
            jitter_ms: 200,
        },
        1000,
    );
    assert!(matches!(initial, AemOutput::InitiateExpedited { .. }));

    // 4 more observations while inflight → all NoChange (coalesce).
    for i in 1..=4 {
        let out = engine.step(
            AemInput::PeerAdvertisementNewThumb {
                peer,
                jitter_ms: 200 + i * 10,
            },
            1000 + i as u64 * 50,
        );
        assert_eq!(out, AemOutput::NoChange, "coalesce iteration {i}");
    }
}

/// Out-of-phase rejection: every algorithm frame variant rejects
/// when the peer state's phase doesn't match.
#[test]
fn every_out_of_phase_combination_is_rejected() {
    let mut engine = ReconciliationEngine::new(me());
    let peer = thumb(0x01);

    // PinSketchReceived for an unknown peer.
    assert!(matches!(
        engine.step(
            AemInput::PinSketchReceived {
                from: peer,
                sketch_bytes: &[],
            },
            1000,
        ),
        AemOutput::Rejected(AemRejection::OutOfPhase {
            frame_kind: FrameKind::PinSketch,
            phase: PhaseKind::Idle,
        }),
    ));

    // PinSketchFailure for an unknown peer.
    assert!(matches!(
        engine.step(
            AemInput::PinSketchFailure {
                from: peer,
                reason: PinSketchFailureReason::DecodeError,
            },
            1000,
        ),
        AemOutput::Rejected(AemRejection::OutOfPhase {
            frame_kind: FrameKind::PinSketchFailure,
            phase: PhaseKind::Idle,
        }),
    ));

    // NegentropyFrame for an unknown peer.
    assert!(matches!(
        engine.step(
            AemInput::NegentropyFrame {
                from: peer,
                frame: &[],
            },
            1000,
        ),
        AemOutput::Rejected(AemRejection::OutOfPhase {
            frame_kind: FrameKind::NegentropyFrame,
            phase: PhaseKind::Idle,
        }),
    ));

    // After scheduling expedited (peer now PinSketchInflight):
    // Negentropy frame arrives prematurely.
    let _ = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer,
            jitter_ms: 200,
        },
        2000,
    );
    assert!(matches!(
        engine.step(
            AemInput::NegentropyFrame {
                from: peer,
                frame: &[],
            },
            2500,
        ),
        AemOutput::Rejected(AemRejection::OutOfPhase {
            frame_kind: FrameKind::NegentropyFrame,
            phase: PhaseKind::PinSketchInflight,
        }),
    ));

    // After fallback (peer now NegentropyInflight):
    // PinSketch frame is rejected.
    let _ = engine.step(
        AemInput::PinSketchFailure {
            from: peer,
            reason: PinSketchFailureReason::CapacityExceeded,
        },
        3000,
    );
    assert!(matches!(
        engine.step(
            AemInput::PinSketchReceived {
                from: peer,
                sketch_bytes: &[],
            },
            3500,
        ),
        AemOutput::Rejected(AemRejection::OutOfPhase {
            frame_kind: FrameKind::PinSketch,
            phase: PhaseKind::NegentropyInflight,
        }),
    ));
}

/// Demerit threshold → DemeritPeer, sustained → DisconnectPeer.
/// Cross-checks the SUSTAINED_DEMERIT_WINDOWS constant.
#[test]
fn sustained_demerit_disconnects_after_five_windows() {
    let mut engine = ReconciliationEngine::new(me());
    let peer = thumb(0x01);
    let _ = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer,
            jitter_ms: 200,
        },
        1000,
    );

    let mut outputs = Vec::new();
    for w in 0..SUSTAINED_DEMERIT_WINDOWS {
        outputs.push(engine.step(
            AemInput::PeerDemerit {
                peer,
                unreachable_replies_in_window: 100,
            },
            2000 + w as u64 * 60_000,
        ));
    }

    // First N-1 are DemeritPeer; last is DisconnectPeer.
    for (i, out) in outputs
        .iter()
        .take(SUSTAINED_DEMERIT_WINDOWS as usize - 1)
        .enumerate()
    {
        assert_eq!(*out, AemOutput::DemeritPeer { peer }, "window {i}");
    }
    assert_eq!(
        outputs.last(),
        Some(&AemOutput::DisconnectPeer { peer }),
        "final window must Disconnect",
    );
}

/// Demerit counter resets on a below-threshold observation, so the
/// 5-window sustained-disconnect doesn't fire spuriously over a
/// long, low-intensity baseline.
#[test]
fn demerit_counter_resets_after_below_threshold() {
    let mut engine = ReconciliationEngine::new(me());
    let peer = thumb(0x01);
    let _ = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer,
            jitter_ms: 200,
        },
        1000,
    );

    // 4 above-threshold windows (would trigger Disconnect on 5).
    for w in 0..(SUSTAINED_DEMERIT_WINDOWS - 1) {
        let out = engine.step(
            AemInput::PeerDemerit {
                peer,
                unreachable_replies_in_window: 100,
            },
            2000 + w as u64 * 60_000,
        );
        assert_eq!(out, AemOutput::DemeritPeer { peer });
    }
    // 5th window: BELOW threshold. Counter resets.
    let out = engine.step(
        AemInput::PeerDemerit {
            peer,
            unreachable_replies_in_window: 5,
        },
        2000 + 4 * 60_000,
    );
    assert_eq!(out, AemOutput::NoChange);

    // Now another above-threshold window: DemeritPeer (counter
    // restarted from 1, not 5).
    let out = engine.step(
        AemInput::PeerDemerit {
            peer,
            unreachable_replies_in_window: 100,
        },
        2000 + 5 * 60_000,
    );
    assert_eq!(out, AemOutput::DemeritPeer { peer });
}

/// L27 negative-invariant: a fully-tracked clean reconciliation
/// lifecycle never emits a `Rejected` event.
#[test]
fn clean_lifecycle_produces_no_rejected_events() {
    let mut engine = ReconciliationEngine::new(me());
    let peer = thumb(0x01);
    let now = 1_000_000u64;

    let mut outputs = Vec::new();
    outputs.push(engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer,
            jitter_ms: 200,
        },
        now,
    ));
    outputs.push(engine.step(
        AemInput::PinSketchReceived {
            from: peer,
            sketch_bytes: &[],
        },
        now + 200,
    ));
    outputs.push(engine.force_complete_cycle(peer, now + 300));

    for (i, out) in outputs.iter().enumerate() {
        assert!(
            !matches!(out, AemOutput::Rejected(_)),
            "step {i} produced unexpected Rejected: {out:?}",
        );
    }
}
