//! Tier 2 — partition retracts an unreachable root (production `TreeRunner`).
//!
//! The keystone Yggdrasil-class property the Phase-0 stub provably
//! cannot express: the stub only retracts a root on node *death* (via
//! Goodbye flood driven by a direct `PeerDown`), so a link partition
//! leaves the now-unreachable root's rumor self-sustaining forever. The
//! production runner instead retracts a now-silent root via the
//! freshness timeout (`ROOT_TIMEOUT_MS`, ADR-0042). This test proves it:
//!
//!   1. Six nodes in two fully-meshed triangles bridged by one link
//!      converge to a single lex-min root (`MESH_ROUTING §3.4`).
//!   2. Sever the bridge → two islands. Advance the clock past
//!      `ROOT_TIMEOUT_MS`; every node in the island that LOST the
//!      original root drops it (elects something else) — the unreachable
//!      root is retracted.
//!
//! Built on `NodeActor<TreeRunner>` directly: the `prudent_sim::Fleet`
//! orchestrator takes one shared runner config, but each `TreeRunner`
//! needs its own secrets/keyset, so this mirrors `election_convergence.rs`'s
//! manual harness. Partition is driven at the transport layer via
//! `transport().unwire_link`.
//!
//! ## Why this stops at retraction (and what's deferred)
//!
//! Clean *island-lex-min re-election* and *merge-to-lex-min* are NOT
//! asserted here. With a single `FixedClock` advanced in lockstep, the
//! freshness timeout fires on every island node at the same virtual
//! instant; the runner's post-timeout election is first-claim-wins (not
//! lex-min — see the `await_any_non_excluded` note in
//! `election_convergence.rs`), so a meshed island can first-claim-SPLIT
//! and a merged fleet can keep two self-claimed roots that neither side
//! downgrades. Faithfully exercising re-election/merge convergence needs
//! per-node clock skew so timeouts stagger; that harness work is a
//! documented follow-up (see the Tier 2 closeout). Retraction of the
//! unreachable root is robust regardless, and is the property that
//! distinguishes the production runner from the stub.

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

fn spawn_node(
    idx: u32,
    top_seed: [u8; 32],
    clock: &FixedClock,
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    aggregator_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
) -> Node {
    let mut seed = top_seed;
    seed[0] ^= (idx & 0xFF) as u8;
    seed[1] ^= ((idx >> 8) & 0xFF) as u8;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();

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
    Node { actor, thumb }
}

/// Wire a bidirectional link between two nodes at the transport layer.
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

/// Sever both halves of the link between two nodes.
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

/// Poll until every node in `subset` (indices) agrees on a single root
/// AND that root is one of `allowed` (e.g. the subset's own members, so
/// a stale out-of-island root doesn't satisfy the wait before the
/// freshness timeout re-elects). Returns the agreed root, or `None` on
/// timeout. Advances the clock each poll so freshness windows track
/// wall-clock progress.
async fn await_agreed_root(
    nodes: &[Node],
    subset: &[usize],
    allowed: &[PubkeyThumbprint],
    clock: &FixedClock,
    timeout: Duration,
) -> Option<PubkeyThumbprint> {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        clock.advance(20);
        let first = elected(&nodes[subset[0]]);
        if let Some(root) = first {
            let unanimous = subset.iter().all(|&i| elected(&nodes[i]) == Some(root));
            if unanimous && allowed.contains(&root) {
                return Some(root);
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

/// Poll until every node in `subset` elects a root != `excluded`, or
/// time out. Advances the clock each poll so freshness windows progress.
async fn await_all_dropped(
    nodes: &[Node],
    subset: &[usize],
    excluded: PubkeyThumbprint,
    clock: &FixedClock,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        clock.advance(20);
        let all_dropped = subset
            .iter()
            .all(|&i| elected(&nodes[i]).is_some_and(|r| r != excluded));
        if all_dropped {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partition_retracts_unreachable_root() {
    let top_seed = [0x57; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xABCDEF)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    // Six nodes: triangle A = {0,1,2}, triangle B = {3,4,5}.
    let nodes: Vec<Node> = (0..6)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                nonce_rng.clone(),
                aggregator_tx.clone(),
            )
        })
        .collect();

    let group_a = [0usize, 1, 2];
    let group_b = [3usize, 4, 5];
    let all: Vec<usize> = (0..6).collect();
    let all_thumbs: Vec<PubkeyThumbprint> = nodes.iter().map(|n| n.thumb).collect();

    // Full mesh within each triangle.
    for g in [&group_a, &group_b] {
        wire(&nodes, g[0], g[1]).await;
        wire(&nodes, g[0], g[2]).await;
        wire(&nodes, g[1], g[2]).await;
    }
    // One bridge: A0 ↔ B0.
    wire(&nodes, 0, 3).await;

    // 1. Connected → one lex-min root (any node; the whole fleet is
    //    allowed). No timeout involved, so this is the clean lex-min path.
    let initial = await_agreed_root(&nodes, &all, &all_thumbs, &clock, Duration::from_secs(20))
        .await
        .unwrap_or_else(|| {
            panic!(
                "initial six-node convergence failed: {:?}",
                all.iter().map(|&i| elected(&nodes[i])).collect::<Vec<_>>()
            )
        });

    // Identify the island that does NOT contain the elected root — it is
    // the one that loses reachability to the root on partition.
    let a_thumbs: Vec<_> = group_a.iter().map(|&i| nodes[i].thumb).collect();
    let losing: &[usize] = if a_thumbs.contains(&initial) {
        &group_b
    } else {
        &group_a
    };

    // 2. Partition: sever the bridge, advance past the freshness timeout.
    //    The losing island must DROP the now-unreachable root — this is
    //    the property the stub cannot deliver (no death → no retraction).
    unwire(&nodes, 0, 3).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    clock.advance(ROOT_TIMEOUT_MS + 2_000);

    let retracted =
        await_all_dropped(&nodes, losing, initial, &clock, Duration::from_secs(40)).await;
    assert!(
        retracted,
        "losing island never retracted the unreachable root {initial:?}: {:?}",
        losing
            .iter()
            .map(|&i| elected(&nodes[i]))
            .collect::<Vec<_>>()
    );

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
    let _ = clock;
}
