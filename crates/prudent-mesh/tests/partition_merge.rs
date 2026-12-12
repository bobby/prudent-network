//! Tier 2 (follow-up) — partition re-election with per-node clock skew,
//! and a characterization of the merge limitation.
//!
//! `partition_retract.rs` proves the production `TreeRunner` *retracts* an
//! unreachable root via the freshness timeout, but stops short of clean
//! re-election: a single `FixedClock` advanced in lockstep makes every
//! island node's freshness timeout fire at the same virtual instant,
//! producing a self-claim storm that churns epochs and converges only
//! slowly/raceily.
//!
//! This test removes that artifact by giving **each node its own
//! `FixedClock` advanced at a slightly different rate** (clock drift —
//! `FixedClock` is `Arc<AtomicU64>`, so separate `new()` instances are
//! independent). Staggered timeouts let the first-claimer's announcement
//! propagate before the next node times out. Combined with the runner's
//! unconditional `smaller_thumb` adoption (`election.rs`: a lower
//! thumbprint is adopted even in steady state), the island lex-min is the
//! stable attractor, so the strengthened post-partition assertion holds:
//!
//!   1. Connected fleet converges to the global lex-min.
//!   2. Partition → each island converges to ITS OWN lex-min.
//!
//! ## The merge limitation (characterized, not "fixed")
//!
//! Step 3 — spontaneous merge back to the global lex-min — does **not**
//! happen for stable-root partitions, and the second test characterizes
//! that. After the bridge heals, island B (on its higher local root)
//! hears the global-min's announcement, but the global-min root never
//! re-elected during the partition (it stayed root → `handle_tick`
//! refresh-only → reuses its original `epoch_id`), and island B *saw that
//! epoch during initial convergence*. So the epoch-replay defence
//! (`election.rs` `handle_root_announcement`: a different-thumb takeover
//! with a familiar `epoch_id` is `EpochIdReplay`-rejected) blocks
//! re-adoption — even though `smaller_thumb` is true. The global-min root
//! also never times out (it keeps refreshing), so it never mints a fresh
//! epoch to bypass the defence. Net: two merged partitions with stable
//! refreshing roots stay split in v1. This is a real protocol gap tracked
//! in issue #7; the freshness timeout heals *dead* roots, not
//! *partitioned-but-alive* ones that later re-merge.
//!
//! Drift is bounded well under `ROOT_ANNOUNCEMENT_MAX_AGE_MS` (60 s) so
//! cross-node announcements never read as too-old / in-future.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::{NonceMaterial, ROOT_TIMEOUT_MS};
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, RunnerSnapshot, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

struct Node {
    actor: NodeActor<TreeRunner>,
    thumb: PubkeyThumbprint,
    /// This node's private clock. Advancing it does not affect peers
    /// (each is an independent `Arc<AtomicU64>`), so per-node drift is
    /// real.
    clock: FixedClock,
}

fn nonce_factory(
    rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
) -> Arc<dyn Fn(u64) -> NonceMaterial + Send + Sync> {
    use rand_chacha::rand_core::TryRng as _;
    Arc::new(move |_now_ms| {
        let mut epoch_id = [0u8; 16];
        rng.lock()
            .expect("nonce rng poisoned")
            .try_fill_bytes(&mut epoch_id)
            .expect("ChaCha20Rng never fails");
        NonceMaterial {
            epoch_id,
            aem_jitter_ms: 0,
            advert_jitter_ms: 0,
        }
    })
}

const CLOCK_BASE_MS: u64 = 1_700_000_000_000;

fn spawn_node(
    idx: u32,
    top_seed: [u8; 32],
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    aggregator_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
) -> Node {
    let mut seed = top_seed;
    seed[0] ^= (idx & 0xFF) as u8;
    seed[1] ^= ((idx >> 8) & 0xFF) as u8;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();

    // Per-node clock — independent atomic, all starting at the same base.
    let clock = FixedClock::new(CLOCK_BASE_MS);

    let runner_cfg = RunnerConfig {
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        tick_interval: Duration::from_millis(20),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(20),
        root_refresh_interval: Duration::from_millis(20),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: None,
        election_mode: Default::default(),
        initial_authorized_roots: Vec::new(),
        aem_tick_interval: Duration::from_millis(50),
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);

    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 256;
    actor_cfg.report_interval = Duration::from_millis(50);
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);
    Node {
        actor,
        thumb,
        clock,
    }
}

async fn wire(nodes: &[Node], i: usize, j: usize) {
    let params = LinkKind::Loopback.default_params();
    let mailbox_j = nodes[j].actor.mailbox_tx();
    nodes[i]
        .actor
        .transport()
        .wire_link(
            nodes[j].thumb,
            mailbox_j,
            LinkKind::Loopback,
            params.clone(),
        )
        .await;
    let mailbox_i = nodes[i].actor.mailbox_tx();
    nodes[j]
        .actor
        .transport()
        .wire_link(nodes[i].thumb, mailbox_i, LinkKind::Loopback, params)
        .await;
}

async fn unwire(nodes: &[Node], i: usize, j: usize) {
    nodes[i].actor.transport().unwire_link(nodes[j].thumb).await;
    nodes[j].actor.transport().unwire_link(nodes[i].thumb).await;
}

fn elected(node: &Node) -> Option<PubkeyThumbprint> {
    node.actor
        .snapshot()
        .elected_root
        .map(|r| r.root_pubkey_thumbprint)
}

/// Advance each node's clock by `base + idx*skew` ms, then poll the
/// predicate. With `skew == 0` all clocks advance in lockstep (uniform);
/// with `skew > 0` higher-indexed nodes run faster, so freshness timeouts
/// fire in staggered order. Returns `true` once `pred` holds, or `false`
/// on poll-budget exhaustion.
async fn advance_until<F>(
    nodes: &[Node],
    base_ms: u64,
    skew_ms: u64,
    max_polls: usize,
    pred: F,
) -> bool
where
    F: Fn(&[Node]) -> bool,
{
    for _ in 0..max_polls {
        for (i, n) in nodes.iter().enumerate() {
            n.clock.advance(base_ms + (i as u64) * skew_ms);
        }
        if pred(nodes) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    pred(nodes)
}

fn all_elect(nodes: &[Node], subset: &[usize], target: PubkeyThumbprint) -> bool {
    subset.iter().all(|&i| elected(&nodes[i]) == Some(target))
}

fn min_thumb(nodes: &[Node], subset: &[usize]) -> PubkeyThumbprint {
    subset
        .iter()
        .map(|&i| nodes[i].thumb)
        .min()
        .expect("non-empty subset")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partition_reelects_to_island_lex_min_then_merge_stays_split() {
    let top_seed = [0x71; 32];
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        0x5_C0FFEE,
    )));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let nodes: Vec<Node> = (0..6)
        .map(|i| spawn_node(i, top_seed, nonce_rng.clone(), aggregator_tx.clone()))
        .collect();

    let group_a = [0usize, 1, 2];
    let group_b = [3usize, 4, 5];
    let all: Vec<usize> = (0..6).collect();

    // Full mesh within each triangle + one bridge A0↔B0.
    for g in [&group_a, &group_b] {
        wire(&nodes, g[0], g[1]).await;
        wire(&nodes, g[0], g[2]).await;
        wire(&nodes, g[1], g[2]).await;
    }
    wire(&nodes, 0, 3).await;

    let global_min = min_thumb(&nodes, &all);

    // 1. Connected → global lex-min. Uniform advance (no timeout race).
    assert!(
        advance_until(&nodes, 200, 0, 200, |n| all_elect(n, &all, global_min)).await,
        "initial convergence to global lex-min failed: {:?}",
        all.iter().map(|&i| elected(&nodes[i])).collect::<Vec<_>>()
    );

    // 2. Partition: sever the bridge. Advance with per-node SKEW past the
    //    freshness timeout so the losing island re-elects without a
    //    synchronized self-claim storm. Each island converges to ITS OWN
    //    lex-min (smaller_thumb adoption makes the island min the
    //    attractor).
    unwire(&nodes, 0, 3).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let min_a = min_thumb(&nodes, &group_a);
    let min_b = min_thumb(&nodes, &group_b);
    // Budget covers crossing ROOT_TIMEOUT (30s) at ~250ms/poll + margin.
    let polls = (ROOT_TIMEOUT_MS / 200 + 80) as usize;
    assert!(
        advance_until(&nodes, 250, 13, polls, |n| {
            all_elect(n, &group_a, min_a) && all_elect(n, &group_b, min_b)
        })
        .await,
        "post-partition islands did not each converge to their own lex-min:\n  \
         A (want {min_a:?}): {:?}\n  B (want {min_b:?}): {:?}",
        group_a
            .iter()
            .map(|&i| elected(&nodes[i]))
            .collect::<Vec<_>>(),
        group_b
            .iter()
            .map(|&i| elected(&nodes[i]))
            .collect::<Vec<_>>(),
    );

    // 3. Heal the bridge and CHARACTERIZE the merge limitation. With both
    //    islands holding stable, refreshing roots, the epoch-replay
    //    defence blocks re-adoption of the lower global-min root (its
    //    epoch is familiar to the other island from step 1) and neither
    //    root times out, so the fleet stays split. The island holding the
    //    global min keeps it; the other keeps its own (higher) min. If a
    //    future change heals merged partitions, the `!merged` assertion
    //    flips — update this characterization then (see the module header).
    assert_ne!(
        min_a, min_b,
        "test precondition: the two islands must have distinct mins"
    );
    let (loser, loser_min) = if min_a == global_min {
        (&group_b[..], min_b)
    } else {
        (&group_a[..], min_a)
    };

    wire(&nodes, 0, 3).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let merged = advance_until(&nodes, 200, 0, 150, |n| all_elect(n, &all, global_min)).await;
    assert!(
        !merged,
        "merge unexpectedly reconverged to the global lex-min {global_min:?} — the \
         epoch-replay limitation may have been fixed; update this characterization test"
    );
    assert!(
        all_elect(&nodes, loser, loser_min),
        "the global-min-less island did not hold its own re-elected root after merge: {:?}",
        loser
            .iter()
            .map(|&i| elected(&nodes[i]))
            .collect::<Vec<_>>()
    );

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
}
