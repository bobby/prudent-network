//! 2-node PinSketch convergence integration tests (Phase 2D.1).
//!
//! Exercises the full `ReconciliationEngine` + `PinSketchReconciler`
//! pipeline: two simulated nodes with different element sets drive a
//! PinSketch reconciliation cycle end-to-end, verifying that the
//! sketch decodes successfully and that the engine transitions back
//! to `Idle` on completion.
//!
//! L27 negative invariants: every positive assertion is paired with
//! a check that no spurious `Rejected` events fired and that distinct-
//! peer state stayed isolated.

use prudent_core::identity::PubkeyThumbprint;
use prudent_mesh::aem::{
    AemInput, AemOutput, PinSketchReconciler, Reconciler, ReconcilerStep, ReconciliationEngine,
    SchedulePhase,
};

fn thumb(byte: u8) -> PubkeyThumbprint {
    let mut a = [0u8; 32];
    a[0] = byte;
    PubkeyThumbprint(a)
}

fn node_a() -> PubkeyThumbprint {
    thumb(0xA1)
}

fn node_b() -> PubkeyThumbprint {
    thumb(0xB1)
}

/// Two nodes with partially overlapping sets converge in a single
/// PinSketch cycle. Node A initiates; Node B receives, merges,
/// decodes, and reports success.
#[test]
fn two_node_partial_overlap_converges() {
    // --- Setup ---
    let mut engine_a = ReconciliationEngine::new(node_a());
    let mut engine_b = ReconciliationEngine::new(node_b());

    let mut rec_a = PinSketchReconciler::new();
    rec_a.insert([1u64, 2, 3, 4, 5]);

    let mut rec_b = PinSketchReconciler::new();
    rec_b.insert([1u64, 2, 3, 6, 7]);

    let now = 1_000_000u64;

    // --- Step 1: Node B observes a new-thumb advertisement for A ---
    let out = engine_b.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_a(),
            jitter_ms: 200,
        },
        now,
    );
    match out {
        AemOutput::InitiateExpedited {
            peer,
            fire_at_ms,
            cycle_id: _,
        } => {
            assert_eq!(peer, node_a());
            assert_eq!(fire_at_ms, now + 200);
        }
        other => panic!("step 1 expected InitiateExpedited, got {other:?}"),
    }
    assert_eq!(
        engine_b.peer_state(node_a()).unwrap().phase,
        SchedulePhase::PinSketchInflight,
    );

    // --- Step 2: B's reconciler builds a PinSketch frame for A ---
    let peer_state = engine_b.peer_state(node_a()).unwrap().clone();
    let sketch_frame = rec_b.initiate(&peer_state);
    assert!(!sketch_frame.is_empty());

    // --- Step 3: A receives the sketch (engine validates phase first) ---
    // A must also be tracking B for the inbound sketch to be valid.
    let _ = engine_a.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_b(),
            jitter_ms: 200,
        },
        now,
    );
    let out = engine_a.step(
        AemInput::PinSketchReceived {
            from: node_b(),
            sketch_bytes: &sketch_frame,
        },
        now + 300,
    );
    assert_eq!(out, AemOutput::NoChange);

    // --- Step 4: A's reconciler processes B's sketch ---
    let peer_state_a = engine_a.peer_state(node_b()).unwrap().clone();
    let result = rec_a.step_inbound(&peer_state_a, &sketch_frame);
    assert!(
        matches!(result, ReconcilerStep::Done),
        "expected Done, got {result:?}"
    );

    // --- Step 5: A's engine completes the cycle ---
    let out = engine_a.force_complete_cycle(node_b(), now + 400);
    assert!(matches!(out, AemOutput::CycleCompleted { .. }));
    assert_eq!(
        engine_a.peer_state(node_b()).unwrap().phase,
        SchedulePhase::Idle,
    );
}

/// Two nodes with identical element sets converge immediately —
/// the sketch decodes zero differences.
#[test]
fn two_node_identical_sets_converge() {
    let mut engine_a = ReconciliationEngine::new(node_a());
    let mut engine_b = ReconciliationEngine::new(node_b());

    let mut rec_a = PinSketchReconciler::new();
    rec_a.insert([10u64, 20, 30]);

    let mut rec_b = PinSketchReconciler::new();
    rec_b.insert([10u64, 20, 30]);

    let now = 2_000_000u64;

    // B schedules expedited cycle with A.
    let _ = engine_b.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_a(),
            jitter_ms: 300,
        },
        now,
    );
    let peer_state = engine_b.peer_state(node_a()).unwrap().clone();
    let frame = rec_b.initiate(&peer_state);

    // A receives.
    let _ = engine_a.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_b(),
            jitter_ms: 200,
        },
        now,
    );
    let _ = engine_a.step(
        AemInput::PinSketchReceived {
            from: node_b(),
            sketch_bytes: &frame,
        },
        now + 350,
    );

    let ps = engine_a.peer_state(node_b()).unwrap().clone();
    let result = rec_a.step_inbound(&ps, &frame);
    assert!(
        matches!(result, ReconcilerStep::Done),
        "identical sets should converge"
    );

    let out = engine_a.force_complete_cycle(node_b(), now + 500);
    assert!(matches!(out, AemOutput::CycleCompleted { .. }));
}

/// Two nodes with completely disjoint (non-overlapping) sets still
/// converge because the difference (6 elements) is well within the
/// default capacity of 128.
#[test]
fn two_node_disjoint_sets_converge() {
    let mut engine_a = ReconciliationEngine::new(node_a());
    let mut engine_b = ReconciliationEngine::new(node_b());

    let mut rec_a = PinSketchReconciler::new();
    rec_a.insert([100u64, 200, 300]);

    let mut rec_b = PinSketchReconciler::new();
    rec_b.insert([400u64, 500, 600]);

    let now = 3_000_000u64;

    let _ = engine_b.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_a(),
            jitter_ms: 200,
        },
        now,
    );
    let ps = engine_b.peer_state(node_a()).unwrap().clone();
    let frame = rec_b.initiate(&ps);

    let _ = engine_a.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_b(),
            jitter_ms: 200,
        },
        now,
    );
    let _ = engine_a.step(
        AemInput::PinSketchReceived {
            from: node_b(),
            sketch_bytes: &frame,
        },
        now + 300,
    );

    let ps_a = engine_a.peer_state(node_b()).unwrap().clone();
    let result = rec_a.step_inbound(&ps_a, &frame);
    assert!(
        matches!(result, ReconcilerStep::Done),
        "disjoint sets within capacity should converge, got {result:?}"
    );
}

/// Full PinSketch success → engine CycleCompleted path. The
/// reconciler returns `Done`, the runner calls `force_complete_cycle`,
/// and the engine transitions back to `Idle`.
#[test]
fn full_pinsketch_cycle_completes_cleanly() {
    let mut engine_a = ReconciliationEngine::new(node_a());
    let mut engine_b = ReconciliationEngine::new(node_b());

    let mut rec_a = PinSketchReconciler::new();
    rec_a.insert([1u64, 2, 3, 4, 5]);

    let mut rec_b = PinSketchReconciler::new();
    rec_b.insert([1u64, 2, 3, 6, 7]);

    let now = 4_000_000u64;

    // B initiates.
    let out = engine_b.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_a(),
            jitter_ms: 200,
        },
        now,
    );
    assert!(matches!(out, AemOutput::InitiateExpedited { .. }));

    let ps = engine_b.peer_state(node_a()).unwrap().clone();
    let frame = rec_b.initiate(&ps);

    // A receives the sketch.
    let _ = engine_a.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_b(),
            jitter_ms: 200,
        },
        now,
    );
    let out = engine_a.step(
        AemInput::PinSketchReceived {
            from: node_b(),
            sketch_bytes: &frame,
        },
        now + 300,
    );
    // Engine accepts the in-phase input.
    assert_eq!(out, AemOutput::NoChange);

    // A's reconciler succeeds.
    let ps_a = engine_a.peer_state(node_b()).unwrap().clone();
    let result = rec_a.step_inbound(&ps_a, &frame);
    assert!(
        matches!(result, ReconcilerStep::Done),
        "reconciler should converge"
    );

    // Engine completes the cycle.
    let out = engine_a.force_complete_cycle(node_b(), now + 400);
    assert!(matches!(out, AemOutput::CycleCompleted { .. }));
    assert_eq!(
        engine_a.peer_state(node_b()).unwrap().phase,
        SchedulePhase::Idle,
    );
}

/// L27 negative invariant: a clean two-node convergence cycle never
/// emits a `Rejected` event for either peer.
#[test]
fn clean_convergence_no_rejected_events() {
    let mut engine_a = ReconciliationEngine::new(node_a());
    let mut engine_b = ReconciliationEngine::new(node_b());

    let mut rec_a = PinSketchReconciler::new();
    rec_a.insert([1u64, 2, 3]);

    let mut rec_b = PinSketchReconciler::new();
    rec_b.insert([1u64, 2, 4]);

    let now = 5_000_000u64;

    let b_outputs = [engine_b.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_a(),
            jitter_ms: 200,
        },
        now,
    )];
    let ps = engine_b.peer_state(node_a()).unwrap().clone();
    let frame = rec_b.initiate(&ps);

    let a_outputs = [
        engine_a.step(
            AemInput::PeerAdvertisementNewThumb {
                peer: node_b(),
                jitter_ms: 200,
            },
            now,
        ),
        engine_a.step(
            AemInput::PinSketchReceived {
                from: node_b(),
                sketch_bytes: &frame,
            },
            now + 300,
        ),
        engine_a.force_complete_cycle(node_b(), now + 400),
    ];

    for (i, out) in a_outputs.iter().enumerate() {
        assert!(
            !matches!(out, AemOutput::Rejected(_)),
            "node A step {i} produced unexpected Rejected: {out:?}",
        );
    }
    for out in &b_outputs {
        assert!(
            !matches!(out, AemOutput::Rejected(_)),
            "node B produced unexpected Rejected: {out:?}",
        );
    }
}

/// Each node can independently track multiple peers. A reconciling
/// with B doesn't perturb A's state for C.
#[test]
fn independent_peer_state_under_convergence() {
    let mut engine_a = ReconciliationEngine::new(node_a());
    let node_c = thumb(0xC1);

    let mut rec_a = PinSketchReconciler::new();
    rec_a.insert([1u64, 2, 3]);
    let mut rec_b = PinSketchReconciler::new();
    rec_b.insert([1u64, 2, 4]);

    let now = 6_000_000u64;

    // A tracks both B and C.
    let _ = engine_a.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_b(),
            jitter_ms: 200,
        },
        now,
    );
    let _ = engine_a.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_c,
            jitter_ms: 200,
        },
        now,
    );

    // B's sketch arrives; A processes it. Build B's frame from a
    // standalone reconciler (simulating what B would send).
    let mut rec_b_standalone = PinSketchReconciler::new();
    rec_b_standalone.insert([1u64, 2, 4]);
    // We don't have B's actual engine; build frame manually.
    let mut engine_b_2 = ReconciliationEngine::new(node_b());
    let _ = engine_b_2.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: node_a(),
            jitter_ms: 200,
        },
        now,
    );
    let ps_b_from_b = engine_b_2.peer_state(node_a()).unwrap().clone();
    let frame = rec_b_standalone.initiate(&ps_b_from_b);

    let _ = engine_a.step(
        AemInput::PinSketchReceived {
            from: node_b(),
            sketch_bytes: &frame,
        },
        now + 300,
    );

    // C is still in PinSketchInflight, unaffected.
    assert_eq!(
        engine_a.peer_state(node_c).unwrap().phase,
        SchedulePhase::PinSketchInflight,
    );
    assert_eq!(
        engine_a.peer_state(node_b()).unwrap().phase,
        SchedulePhase::PinSketchInflight,
    );

    // Complete B's cycle.
    let ps_a_for_b = engine_a.peer_state(node_b()).unwrap().clone();
    let result = rec_a.step_inbound(&ps_a_for_b, &frame);
    assert!(matches!(result, ReconcilerStep::Done));
    let _ = engine_a.force_complete_cycle(node_b(), now + 400);

    // B is Idle; C still PinSketchInflight.
    assert_eq!(
        engine_a.peer_state(node_b()).unwrap().phase,
        SchedulePhase::Idle
    );
    assert_eq!(
        engine_a.peer_state(node_c).unwrap().phase,
        SchedulePhase::PinSketchInflight,
    );
}

/// PinSketch wire-type round-trip: encode to dCBOR, decode back,
/// feed the decoded sketch bytes into a reconciler. Verifies that
/// the wire format survives a full encode/decode cycle and produces
/// bytes the algorithm layer accepts.
#[test]
fn wire_type_round_trip_to_reconciler() {
    use prudent_mesh::aem::PinSketch;

    let mut rec = PinSketchReconciler::new();
    rec.insert([42u64, 43, 44]);

    let state = prudent_mesh::aem::PeerReconciliationState::new_idle(node_a());
    let raw_frame = rec.initiate(&state);

    // Encode as wire type.
    let bits = 7u8; // DEFAULT_PINSKETCH_BITS = 7
    let ps = PinSketch {
        bits,
        sketch_bytes: raw_frame.clone(),
    };
    let encoded = ps.encode_payload();

    // Decode back.
    let decoded = PinSketch::decode_payload(&encoded).unwrap();
    assert_eq!(decoded.bits, bits);
    assert_eq!(decoded.sketch_bytes, raw_frame);

    // Feed decoded bytes to a second reconciler — should converge.
    let mut rec2 = PinSketchReconciler::new();
    rec2.insert([42u64, 43, 44]);
    let state2 = prudent_mesh::aem::PeerReconciliationState::new_idle(node_b());
    let result = rec2.step_inbound(&state2, &decoded.sketch_bytes);
    assert!(
        matches!(result, ReconcilerStep::Done),
        "wire-type round-trip should produce reconciler-valid bytes"
    );
}
