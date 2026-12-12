//! Tier 2 (follow-up) — link flapping must not thrash the elected root.
//!
//! ADR-0042 option 1: **only a `RootAnnouncement` resets the freshness
//! timer** — not `PeerUp` / `PeerDown`. So churning a *redundant* link
//! (one whose loss does not partition the fleet) must leave the elected
//! root untouched: the root stays reachable via the surviving links, its
//! announcements keep arriving, and no node initiates a re-election.
//!
//! This is the robustness complement to `partition_retract.rs` (which
//! exercises a link loss that DOES partition). Here connectivity is never
//! lost, so the correct behaviour is "nothing happens" — the root is
//! rock-stable across many flaps. (A *cut* link is deliberately not
//! flapped: that would hit the stable-root merge limitation tracked in
//! issue #7, which is a different concern.)
//!
//! Built on `NodeActor<TreeRunner>` with a shared `FixedClock` advanced
//! in small steps (no timeout is wanted — the root must stay fresh
//! throughout).

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::NonceMaterial;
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

async fn await_all_elect(
    nodes: &[Node],
    target: PubkeyThumbprint,
    clock: &FixedClock,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        clock.advance(20);
        if nodes.iter().all(|n| elected(n) == Some(target)) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redundant_link_flapping_does_not_thrash_root() {
    let top_seed = [0x3F; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xF1A9)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    // Four nodes, full mesh — every single link is redundant (removing
    // any one leaves the graph connected).
    let nodes: Vec<Node> = (0..4)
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
    for i in 0..4 {
        for j in (i + 1)..4 {
            wire(&nodes, i, j).await;
        }
    }

    let global_min = nodes.iter().map(|n| n.thumb).min().unwrap();
    assert!(
        await_all_elect(&nodes, global_min, &clock, Duration::from_secs(15)).await,
        "initial convergence failed"
    );

    // Flap a link NOT incident to the root, so the root is never even
    // transiently isolated. Find two non-root nodes.
    let (x, y) = {
        let non_root: Vec<usize> = (0..4).filter(|&i| nodes[i].thumb != global_min).collect();
        (non_root[0], non_root[1])
    };

    // Repeatedly down/up the (x,y) link, advancing the clock in small
    // steps throughout so the root stays fresh. After every flap, every
    // node must STILL elect the global min — no thrash.
    for round in 0..12 {
        unwire(&nodes, x, y).await;
        for _ in 0..6 {
            clock.advance(20);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        wire(&nodes, x, y).await;
        for _ in 0..6 {
            clock.advance(20);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stable = nodes.iter().all(|n| elected(n) == Some(global_min));
        assert!(
            stable,
            "root changed during flap round {round}: {:?} (want all {global_min:?})",
            nodes.iter().map(elected).collect::<Vec<_>>()
        );
    }

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
    let _ = clock;
}
