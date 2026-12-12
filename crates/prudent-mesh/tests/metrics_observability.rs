//! Phase 2B.4 / ADR-0045: end-to-end check that the runner's
//! metrics surface increments at the expected decision points
//! during normal 3-node ring operation.
//!
//! Driven via the actor sim; verifies that after the runner has
//! had time to advertise + accept + forward, the metric counters
//! we care about are non-zero. We do NOT assert exact values
//! (timing-dependent under tokio); the assertion shape is "this
//! load-bearing counter saw activity".

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

struct Node {
    actor: NodeActor<TreeRunner>,
    thumb: PubkeyThumbprint,
    metrics: Arc<MeshMetrics>,
}

fn nonce_factory(
    rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
) -> Arc<dyn Fn(u64) -> NonceMaterial + Send + Sync> {
    use rand_chacha::rand_core::TryRng as _;
    Arc::new(move |_now_ms| {
        let mut epoch_id = [0u8; 16];
        rng.lock()
            .expect("nonce rng mutex poisoned")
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
    aggregator_tx: mpsc::Sender<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>,
) -> Node {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&top_seed);
    seed[0] ^= idx as u8;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let metrics = MeshMetrics::arc();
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
        metrics: Some(metrics.clone()),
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
        metrics,
    }
}

async fn wire_ring(nodes: &[Node]) {
    let params = LinkKind::Loopback.default_params();
    let n = nodes.len();
    for i in 0..n {
        let next = (i + 1) % n;
        if i == next {
            continue;
        }
        let next_thumb = nodes[next].thumb;
        let self_thumb = nodes[i].thumb;
        let mailbox_next = nodes[next].actor.mailbox_tx();
        nodes[i]
            .actor
            .transport()
            .wire_link(next_thumb, mailbox_next, LinkKind::Loopback, params.clone())
            .await;
        let mailbox_self = nodes[i].actor.mailbox_tx();
        nodes[next]
            .actor
            .transport()
            .wire_link(self_thumb, mailbox_self, LinkKind::Loopback, params.clone())
            .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runner_increments_load_bearing_metrics_under_normal_operation() {
    let top_seed = [0x4A; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xC0DE)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let nodes: Vec<Node> = (0..3)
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
    wire_ring(&nodes).await;

    // Let the ring run for ~150 ticks worth of wall time so the
    // periodic PeerAdvertisement + RootAnnouncement flows have
    // touched every counter we care about.
    for _ in 0..150 {
        clock.advance(20);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Exercise the forwarding API so the forwarding counters get
    // populated too.
    let thumbs: Vec<_> = nodes.iter().map(|n| n.thumb).collect();
    for from in nodes.iter() {
        for &dest in thumbs.iter() {
            let _ = from.actor.runner().pick_next_hop(dest).await;
        }
    }

    // Verify the metrics surface. Some counters (e.g.
    // root_announcements_accepted) accumulate only on
    // non-root nodes — the lex-min thumb node accepts no
    // smaller-thumb announcements. So we assert across the
    // fleet rather than on a specific node, and assert
    // per-node only for the counters every node touches.
    let sum_root_accepted: u64 = nodes
        .iter()
        .map(|n| n.metrics.root_announcements_accepted_total())
        .sum();
    let sum_pa_accepted: u64 = nodes
        .iter()
        .map(|n| n.metrics.peer_advertisements_accepted_total())
        .sum();
    let sum_pa_emitted: u64 = nodes
        .iter()
        .map(|n| n.metrics.peer_advertisements_emitted_total())
        .sum();
    let sum_ticks: u64 = nodes.iter().map(|n| n.metrics.ticks_elapsed_total()).sum();
    let sum_local: u64 = nodes
        .iter()
        .map(|n| n.metrics.forwarding_local_total())
        .sum();
    let sum_forward: u64 = nodes
        .iter()
        .map(|n| n.metrics.forwarding_forward_total())
        .sum();
    let sum_drop: u64 = nodes
        .iter()
        .map(|n| n.metrics.forwarding_drop_total())
        .sum();

    assert!(sum_ticks > 0, "tick tasks should have fired");
    assert!(
        sum_pa_emitted > 0,
        "fleet should have emitted PeerAdvertisements"
    );
    assert!(
        sum_pa_accepted > 0,
        "fleet should have accepted PeerAdvertisements"
    );
    assert!(
        sum_root_accepted > 0,
        "fleet should have accepted RootAnnouncements (non-root nodes accept the smaller-thumb root)",
    );
    assert_eq!(
        sum_local, 3,
        "exactly one Local per node from the dest=self pick"
    );
    assert!(
        sum_forward > 0,
        "non-self pick_next_hop should produce Forward",
    );
    assert_eq!(sum_drop, 0, "no Drop outcomes expected in a connected ring");

    // The grinding detector must NOT fire during normal operation:
    // same-root refreshes (the current root re-broadcasting every
    // ~30s) must not count as re-elections. Any non-zero value
    // here indicates the runner.rs fix regressed.
    let sum_grinding_alerts: u64 = nodes
        .iter()
        .map(|n| n.metrics.root_grinding_alerts_total())
        .sum();
    assert_eq!(
        sum_grinding_alerts, 0,
        "root-grinding alerts must not fire during normal ring operation \
         (same-root refreshes must not be observed by the grinding detector)",
    );

    // Render the Prometheus body for one node and verify it
    // parses + contains a recognisable counter line.
    let m0 = &nodes[0].metrics;
    let body = prudent_mesh::metrics::render(m0, "prudent_mesh");
    assert!(body.contains("# TYPE prudent_mesh_root_announcements_accepted_total counter"));
    assert!(body.contains("prudent_mesh_ticks_elapsed_total"));

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
    let _ = clock;
}
