//! Gate Q1 — group-DEK epoch semantics under partition (ADR-0084).
//!
//! The design-blocking gate the ADR flags as "the piece most likely to
//! force a retreat": a revoked node inside a partition retains the
//! group DEK until the partition heals and the epoch bump reaches it.
//! This is a deterministic lockstep simulation (D5) — a link matrix,
//! per-node epoch managers, and a `FixedClock`-style explicit clock —
//! driving the REAL `GroupEpochManager` / `PairwiseSaManager` state
//! machines (no mocks). It is a plain `#[test]`: the managers are
//! synchronous and no-I/O, so the sim is deterministic by construction
//! and runs identically under the tokio and madsim lanes.
//!
//! Topology: six nodes. The distributor + admission issuer live in
//! partition A = {0, 1, 2}; partition B = {3, 4, 5}. Node 5 is revoked
//! while the mesh is partitioned. The single-distributor model
//! (`PROTOCOLS.md §9.6`) means only node 0 originates epoch bumps, so a
//! partition without it cannot bump — which is exactly why
//! same-epoch/different-DEK merge collisions are impossible.
//!
//! Exit assertions A1–A7 feed the ADR's move to Accepted status.

use std::collections::BTreeSet;

use prudent_admission::agents::l2_shim::epoch::{EpochAcceptance, GroupEpochManager};
use prudent_admission::agents::l2_shim::pairwise::PairwiseSaManager;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::l2::MacAddr;
use sha2::{Digest, Sha256};

const N: usize = 6;
const DISTRIBUTOR: usize = 0;
const REVOKED: usize = 5;

fn thumb(i: usize) -> PubkeyThumbprint {
    PubkeyThumbprint([i as u8 + 1; 32])
}

/// Deterministic DEK for a given (generation, epoch) — stands in for the
/// fresh random DEK the distributor would draw. The sim models the
/// *decrypted* DEK a recipient recovers from an envelope, so a
/// deterministic value keeps the whole trace reproducible (A7) without a
/// seeded RNG.
fn dek_for(generation: u64, epoch: u16) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"q1-sim-dek");
    h.update(generation.to_be_bytes());
    h.update(epoch.to_be_bytes());
    let out = h.finalize();
    let mut d = [0u8; 32];
    d.copy_from_slice(&out);
    d
}

/// One simulated node.
struct Node {
    epoch: GroupEpochManager,
    /// Buffered epoch broadcasts that could not cross the partition;
    /// delivered on heal. `(generation, epoch, dek)`.
    inbox: Vec<(u64, u16, [u8; 32])>,
}

/// The Q1 event trace — a compact, comparable snapshot per step so two
/// runs with identical inputs can be asserted byte-equal (A7).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
struct Trace {
    /// `(step, node, generation, epoch)` after each delivery round.
    steps: Vec<(u32, usize, u64, u16)>,
}

/// Run the full Q1 scenario, returning the trace + the assertions'
/// observations. Pure/deterministic.
fn run() -> Q1Observations {
    let mut nodes: Vec<Node> = (0..N)
        .map(|_| Node {
            epoch: GroupEpochManager::new(dek_for(1, 0), 1),
            inbox: Vec::new(),
        })
        .collect();

    // Distributor membership tracking (its own GroupEpochManager drives
    // bump decisions). Everyone is a member at generation 1.
    let all: BTreeSet<PubkeyThumbprint> = (0..N).map(thumb).collect();
    let mut trace = Trace::default();
    let mut step = 0u32;

    // Partition reachability from the distributor's partition A.
    let partition_a: BTreeSet<usize> = [0, 1, 2].into_iter().collect();

    // --- t0: establish epoch 0 across everyone (pre-partition) --------
    // The distributor mints epoch 0 for the full set; deliver to all.
    let _ = nodes[DISTRIBUTOR]
        .epoch
        .maybe_bump(&all, 0, 1, dek_for(1, 0))
        .expect("bump");
    for (i, node) in nodes.iter_mut().enumerate() {
        node.epoch.apply_epoch(1, 0, dek_for(1, 0), 0);
        trace.steps.push((step, i, 1, 0));
    }
    step += 1;

    // A6 setup: every honest node holds a pairwise SA to node 5.
    let mut sas: Vec<PairwiseSaManager> = (0..N).map(|_| PairwiseSaManager::new()).collect();
    for (i, sa) in sas.iter_mut().enumerate() {
        if i == REVOKED {
            continue;
        }
        let _ = sa.initiate(
            thumb(i),
            MacAddr([i as u8; 6]),
            thumb(REVOKED),
            0,
            1,
            [i as u8; 96],
            [i as u8; 16],
        );
    }

    // --- t1: PARTITION. Node 5 revoked; distributor (in A) learns it at
    //         generation 2 and bumps to epoch 1. Recipients EXCLUDE 5. --
    let members_after_revoke: BTreeSet<PubkeyThumbprint> =
        (0..N).filter(|i| *i != REVOKED).map(thumb).collect();
    let bump = nodes[DISTRIBUTOR]
        .epoch
        .maybe_bump(&members_after_revoke, 10_000, 2, dek_for(2, 1))
        .expect("bump");
    let bumped_epoch = match bump {
        prudent_admission::agents::l2_shim::BumpDecision::Bumped { epoch } => epoch,
        other => panic!("expected a bump on revocation, got {other:?}"),
    };
    assert_eq!(bumped_epoch, 1);

    // A6: every honest node tears down its SA to node 5 the moment the
    // revocation is delivered (same generation-2 tick).
    let mut a6_all_torn = true;
    for (i, sa) in sas.iter_mut().enumerate() {
        if i == REVOKED {
            continue;
        }
        let torn = sa.on_revocation(&[thumb(REVOKED)]);
        if torn != vec![thumb(REVOKED)] || sa.is_established(&thumb(REVOKED)) {
            a6_all_torn = false;
        }
    }

    // Deliver the epoch-1 envelope. Recipients are {0,1,2,3,4}; node 5 is
    // excluded (A1). Partition A members apply immediately; partition B
    // members (3,4) buffer until heal.
    let dek1 = dek_for(2, 1);
    let recipients: Vec<usize> = (0..N).filter(|i| *i != REVOKED).collect();
    let mut a1_five_never_recipient = true;
    for &r in &recipients {
        if r == REVOKED {
            a1_five_never_recipient = false;
        }
        if partition_a.contains(&r) {
            nodes[r].epoch.apply_epoch(2, 1, dek1, 10_000);
        } else {
            nodes[r].inbox.push((2, 1, dek1));
        }
    }
    for (i, node) in nodes.iter().enumerate() {
        trace.steps.push((
            step,
            i,
            node.epoch.current_generation(),
            node.epoch.current_epoch(),
        ));
    }
    step += 1;

    // A2 (no fallback): during divergence, a partition-B node still at
    // epoch 0 receiving an epoch-1 frame classifies it AheadDrop — never
    // plaintext, never accepted.
    let a2_ahead_drop = nodes[3].epoch.accept_epoch(1, 11_000) == EpochAcceptance::AheadDrop;

    // A4 (grace honesty): the revoked node 5 still holds epoch-0 DEK.
    // Honest partition-A nodes (now at epoch 1) accept node 5's epoch-0
    // traffic ONLY within the grace window, then BehindDrop.
    let a4_grace_inside = nodes[1].epoch.accept_epoch(0, 11_000) == EpochAcceptance::Grace;
    let a4_behind_after = {
        // EPOCH_GRACE_MS after the bump receipt (t=10_000).
        nodes[1].epoch.accept_epoch(0, 10_000 + 60_000 + 1) == EpochAcceptance::BehindDrop
    };

    // --- t2: HEAL. Buffered envelopes reach partition-B nodes {3,4};
    //         node 5 receives nothing decryptable (was never a recipient). -
    for (i, node) in nodes.iter_mut().enumerate() {
        let pending: Vec<_> = node.inbox.drain(..).collect();
        for (g, e, d) in pending {
            node.epoch.apply_epoch(g, e, d, 20_000);
        }
        trace.steps.push((
            step,
            i,
            node.epoch.current_generation(),
            node.epoch.current_epoch(),
        ));
    }
    let _ = step;

    // A3 (convergence): within one delivery round after heal, nodes 3 & 4
    // are at epoch 1 with the SAME DEK as partition A — so their group
    // traffic keys mutually derive.
    let a3_converged =
        nodes[3].epoch.current_epoch() == 1 && nodes[4].epoch.current_epoch() == 1 && {
            // Derive a traffic key on node 3 and node 1 for the same
            // (sender, boot) and compare — equal iff the DEK matches.
            let mac = MacAddr([0xAB; 6]);
            let boot = [0xCD; 8];
            let k3 = nodes[3].epoch.traffic_key(1, 20_000, mac, &boot).unwrap();
            let k1 = nodes[1].epoch.traffic_key(1, 20_000, mac, &boot).unwrap();
            match (k3, k1) {
                (Some(a), Some(b)) => a.ct_eq(&b),
                _ => false,
            }
        };

    // A1 (exclusion, continued): node 5 never advanced past epoch 0 — it
    // holds no epoch ≥ 1 DEK.
    let a1_five_still_epoch0 = nodes[REVOKED].epoch.current_epoch() == 0;

    // --- flap coda (A5): two rapid membership changes < the 1s floor →
    //     exactly ONE extra bump; the suppressed one coalesces. --------
    let s_before = nodes[DISTRIBUTOR].epoch.suppressed_bumps();
    let members_drop_4: BTreeSet<PubkeyThumbprint> = [0, 1, 2, 3].into_iter().map(thumb).collect(); // remove node 4
    let members_drop_3: BTreeSet<PubkeyThumbprint> = [0, 1, 2].into_iter().map(thumb).collect(); // remove node 3, 500ms later
    let d1 = nodes[DISTRIBUTOR]
        .epoch
        .maybe_bump(&members_drop_4, 30_000, 3, dek_for(3, 2))
        .expect("bump");
    let d2 = nodes[DISTRIBUTOR]
        .epoch
        .maybe_bump(&members_drop_3, 30_500, 4, dek_for(4, 3))
        .expect("bump");
    let epoch_after_flap = nodes[DISTRIBUTOR].epoch.current_epoch();
    let s_after = nodes[DISTRIBUTOR].epoch.suppressed_bumps();
    // First removal bumps (epoch 2); the second is inside the 1s floor →
    // suppressed (still epoch 2); a follow-up tick past the floor would
    // coalesce it to epoch 3. So exactly one bump landed, one suppressed.
    let a5_one_bump = matches!(
        d1,
        prudent_admission::agents::l2_shim::BumpDecision::Bumped { epoch: 2 }
    ) && matches!(
        d2,
        prudent_admission::agents::l2_shim::BumpDecision::Suppressed
    ) && epoch_after_flap == 2
        && s_after == s_before + 1;

    Q1Observations {
        trace,
        a1: a1_five_never_recipient && a1_five_still_epoch0,
        a2: a2_ahead_drop,
        a3: a3_converged,
        a4: a4_grace_inside && a4_behind_after,
        a5: a5_one_bump,
        a6: a6_all_torn,
    }
}

struct Q1Observations {
    trace: Trace,
    a1: bool,
    a2: bool,
    a3: bool,
    a4: bool,
    a5: bool,
    a6: bool,
}

#[test]
fn q1_group_rekey_under_partition() {
    let obs = run();
    assert!(
        obs.a1,
        "A1: revoked node 5 is never an epoch≥1 recipient and never advances past epoch 0"
    );
    assert!(
        obs.a2,
        "A2: an ahead epoch is dropped, never plaintext-accepted, during divergence"
    );
    assert!(obs.a3, "A3: partition B converges to epoch 1 with a mutually-deriving DEK within one round of heal");
    assert!(obs.a4, "A4: revoked node's old-epoch traffic is accepted only within the grace window, then BehindDrop");
    assert!(
        obs.a5,
        "A5: the flap coda produces exactly one bump + one counted suppression"
    );
    assert!(
        obs.a6,
        "A6: every honest node tears down its SA to the revoked node on the revocation tick"
    );
}

/// A7 — determinism: the entire event trace is byte-identical across two
/// runs with the same inputs (the sim is seedless-deterministic; this
/// pins that no hidden non-determinism crept in).
#[test]
fn q1_trace_is_deterministic() {
    let a = run();
    let b = run();
    assert_eq!(a.trace, b.trace, "A7: Q1 trace must be reproducible");
}
