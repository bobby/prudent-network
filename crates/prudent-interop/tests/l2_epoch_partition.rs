//! Gate Q1 — group-DEK epoch semantics under partition (ADR-0084).
//!
//! The design-blocking gate the ADR flags as "the piece most likely to
//! force a retreat": a revoked node inside a partition retains the
//! group DEK until the partition heals and the epoch bump reaches it.
//! It drives the REAL `GroupEpochManager` / `PairwiseSaManager` state
//! machines (no mocks) through two complementary harnesses:
//!
//! 1. **`run()` — deterministic lockstep reference.** A single fixed
//!    delivery order with per-node epoch managers on an explicit clock.
//!    Pins the exact A1–A6 outcomes and, via `q1_trace_is_deterministic`
//!    (A7), that the event trace is byte-reproducible.
//!
//! 2. **`q1_group_rekey_under_partition` — a true `#[madsim::test]`.**
//!    The epoch-envelope propagation runs as independent, scheduler-
//!    interleaved tasks: each honest recipient's apply of the fresh
//!    epoch-1 envelope races a stale epoch-0 re-broadcast, and the
//!    runtime — not the test — picks the order. Under the madsim lane
//!    (`MADSIM_TEST_NUM` seeds + `MADSIM_TEST_CHECK_DETERMINISM`,
//!    ADR-0009) every seed explores a different interleaving. The
//!    single-distributor strictly-greater `apply_epoch` guard must make
//!    every honest node converge to the SAME `(generation, epoch, DEK)`
//!    regardless of order — the interleaving-independence that makes
//!    same-epoch/different-DEK merge collisions impossible. Under the
//!    tokio lane it stays a functional smoke test.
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

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn q1_group_rekey_under_partition() {
    // (a) Deterministic lockstep reference — pins the exact A1–A6 outcomes.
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

    // (b) The same invariants under concurrent, scheduler-interleaved
    //     delivery — the madsim lane explores a fresh order per seed.
    concurrent_convergence_under_interleaving().await;
}

/// Re-checks the Q1 convergence invariants (A1–A3) under *concurrent*
/// envelope delivery, where the runtime — not the test — chooses the
/// apply order. Each honest recipient's apply of the fresh epoch-1
/// envelope races a stale epoch-0 re-broadcast; the single-distributor
/// strictly-greater `apply_epoch` guard must converge every honest node
/// to the same `(generation, epoch, DEK)` regardless of order, while the
/// revoked node — which receives nothing decryptable — never advances
/// past epoch 0. Under the madsim lane (`MADSIM_TEST_NUM` seeds +
/// determinism self-check, ADR-0009) this is genuine multi-interleaving
/// coverage, not a single fixed order.
async fn concurrent_convergence_under_interleaving() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    // Fresh manager per node; epoch 0 established across everyone (t0).
    let mgrs: Vec<Arc<Mutex<GroupEpochManager>>> = (0..N)
        .map(|_| {
            let mut m = GroupEpochManager::new(dek_for(1, 0), 1);
            m.apply_epoch(1, 0, dek_for(1, 0), 0);
            Arc::new(Mutex::new(m))
        })
        .collect();

    let dek1 = dek_for(2, 1);
    let stale = dek_for(1, 0);

    // One interleaved delivery. The uniform 1 ms await makes every task
    // ready at the same simulated instant, so the madsim seed — not
    // channel FIFO — picks the apply order. No `.await` is held across
    // the lock, so the `std` Mutex never crosses a yield point.
    async fn deliver(
        m: Arc<Mutex<GroupEpochManager>>,
        generation: u64,
        epoch: u16,
        dek: [u8; 32],
        now_ms: u64,
    ) {
        tokio::time::sleep(Duration::from_millis(1)).await;
        m.lock()
            .expect("mgr mutex poisoned")
            .apply_epoch(generation, epoch, dek, now_ms);
    }

    // --- t1: partition A {0,1,2} gets the epoch-1 envelope, each racing a
    //         stale epoch-0 re-broadcast; B {3,4} buffered; node 5 gets
    //         nothing (never a recipient — A1). ------------------------
    let mut tasks = Vec::new();
    for i in [0usize, 1, 2] {
        tasks.push(tokio::spawn(deliver(mgrs[i].clone(), 2, 1, dek1, 10_000)));
        tasks.push(tokio::spawn(deliver(mgrs[i].clone(), 1, 0, stale, 10_050)));
    }
    for t in tasks {
        t.await.expect("t1 delivery task");
    }

    // A2 (no fallback), pre-heal: partition-B node 3 still at epoch 0
    // classifies an epoch-1 frame AheadDrop — never plaintext.
    assert_eq!(
        mgrs[3].lock().unwrap().accept_epoch(1, 11_000),
        EpochAcceptance::AheadDrop,
        "A2 (concurrent): an ahead epoch is dropped during divergence, never accepted"
    );

    // --- t2: HEAL. The buffered epoch-1 envelope reaches {3,4}, again
    //         racing a stale epoch-0 re-broadcast. --------------------
    let mut tasks = Vec::new();
    for i in [3usize, 4] {
        tasks.push(tokio::spawn(deliver(mgrs[i].clone(), 2, 1, dek1, 20_000)));
        tasks.push(tokio::spawn(deliver(mgrs[i].clone(), 1, 0, stale, 20_050)));
    }
    for t in tasks {
        t.await.expect("t2 delivery task");
    }

    // A1: the revoked node received nothing decryptable — still epoch 0.
    assert_eq!(
        mgrs[REVOKED].lock().unwrap().current_epoch(),
        0,
        "A1 (concurrent): the revoked node never advances past epoch 0"
    );

    // A3 + fleet convergence: every honest node reached (generation 2,
    // epoch 1) with the SAME DEK regardless of interleaving — proven by
    // deriving a shared group traffic key and comparing to node 1.
    let mac = MacAddr([0xAB; 6]);
    let boot = [0xCD; 8];
    let reference = mgrs[1]
        .lock()
        .unwrap()
        .traffic_key(1, 30_000, mac, &boot)
        .unwrap()
        .expect("node 1 holds an epoch-1 key");
    for i in [0usize, 2, 3, 4] {
        let g = mgrs[i].lock().unwrap();
        assert_eq!(
            g.current_generation(),
            2,
            "node {i} converged to generation 2"
        );
        assert_eq!(g.current_epoch(), 1, "node {i} converged to epoch 1");
        let k = g
            .traffic_key(1, 30_000, mac, &boot)
            .unwrap()
            .expect("converged node holds an epoch-1 key");
        assert!(
            k.ct_eq(&reference),
            "node {i}'s epoch-1 DEK converges to the fleet regardless of apply order"
        );
    }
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
