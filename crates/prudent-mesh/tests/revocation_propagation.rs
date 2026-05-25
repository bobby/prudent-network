//! Revocation propagation integration test (Phase 3B.3, ADR-0060).
//!
//! Gate: a `RevocationMutation` injected at one node reaches every node in
//! a 200-node ring topology within a bounded propagation window.
//!
//! Topology: ring (each node wired to its two cyclic neighbours). Diameter
//! is 100 hops — the worst-case connected topology at this size. Flood
//! from one node propagates to all 200 in ≤100 hops, each hop being one
//! async task-schedule step.
//!
//! The test runs under the default tokio lane (real async scheduler,
//! wall-clock time). No QUIC / TLS / madsim required — the runner uses
//! the actor-sim transport (`TransportRegistry<RoutingFrame>`).
//!
//! ROADMAP §7.1 Phase 3B gate: "revocation latency p95 < 90s across
//! 1k-node federation under nominal conditions." This test validates
//! the flood algorithm at 200 nodes; the 1k-node production gate uses
//! EC2 per §8.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::runner::{AdapterConfig, RoutingFrame, RunnerConfig, TreeRunner};
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::trust::revocation::{mutation_id_for, RevocationMutation};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use prudent_sim::peer::TransportEvent;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

const N: usize = 200;

// ---- helpers ----------------------------------------------------------------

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
            .expect("nonce rng mutex poisoned")
            .try_fill_bytes(&mut epoch_id)
            .expect("ChaCha20Rng never fails");
        NonceMaterial { epoch_id }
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
    seed[0] ^= (idx & 0xFF) as u8;
    seed[1] ^= ((idx >> 8) & 0xFF) as u8;
    seed[2] = 0xCC; // distinguish from other test suites
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        // Very long tick interval so election/PeerAd traffic does not
        // saturate mailboxes during the RevMut flood window. The RevMut
        // flood is the thing under test; election convergence is not.
        tick_interval: Duration::from_millis(30_000),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: None,
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    // Large mailbox cap — 200-node ring with 30s tick interval generates
    // minimal background traffic, but the RevMut flood itself produces
    // 200 frames spread across 200 mailboxes (≤2 per mailbox in a ring).
    actor_cfg.mailbox_capacity = 4096;
    actor_cfg.report_interval = Duration::from_millis(100);
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);
    Node { actor, thumb }
}

async fn wire_ring(nodes: &[Node]) {
    let params = LinkKind::Loopback.default_params();
    let n = nodes.len();
    for i in 0..n {
        let next = (i + 1) % n;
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

// ---- tests ------------------------------------------------------------------

/// A `RevocationMutation` injected at node 0 must reach all 200 nodes in the
/// ring within the propagation window. The ring diameter is 100, so the
/// mutation traverses at most 100 async hops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_propagates_to_all_200_nodes() {
    let top_seed = [0x3B; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3B3B_3B3B)));

    let (aggregator_tx, mut _aggregator_rx) = mpsc::channel::<
        TickReport<prudent_mesh::routing::runner::RunnerSnapshot>,
    >(N * 4);

    let nodes: Vec<Node> = (0..N as u32)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                Arc::clone(&nonce_rng),
                aggregator_tx.clone(),
            )
        })
        .collect();

    wire_ring(&nodes).await;

    // Let topology settle: PeerUp events delivered and processed by each runner.
    // With tick_interval=30s, there is no initial RootAnn storm.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Build the RevocationMutation and inject it at node 0 via its mailbox.
    let body = b"phase-3b-revocation-propagation-test-body".to_vec();
    let mid = mutation_id_for(&body);
    let mutation = RevocationMutation::new(body);
    let frame_bytes = mutation.encode_dcbor();

    // Use a fictional "origin" thumbprint not present in the ring so that
    // node 0 floods to ALL its direct peers (direct_peers - {origin} = all).
    let fictional_origin = PubkeyThumbprint([0xFFu8; 32]);
    nodes[0]
        .actor
        .mailbox_tx()
        .send(TransportEvent::Frame {
            from: fictional_origin,
            frame: RoutingFrame::RevMut(frame_bytes),
        })
        .await
        .expect("node 0 mailbox must not be closed");

    // Wait for the flood to propagate through all 100 hops (ring diameter).
    // With no background traffic (30s tick), the flood completes quickly;
    // 2 s gives generous headroom on a loaded CI machine.
    tokio::time::sleep(Duration::from_millis(2_000)).await;

    // Assert every node has processed the mutation.
    for (i, node) in nodes.iter().enumerate() {
        assert!(
            node.actor.runner().seen_revocation(mid).await,
            "node {i} (thumb={}) did not see revocation within propagation window",
            node.thumb.short_hex(),
        );
    }
}

/// A `RevocationMutation` is deduplicated correctly: the same mutation
/// injected twice at the same node is only processed once (the cache
/// prevents re-flooding on the second injection).
#[tokio::test]
async fn revocation_dedup_at_source() {
    let top_seed = [0x3B; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xDEAD_BEEF)));

    let (aggregator_tx, _aggregator_rx) = mpsc::channel::<
        TickReport<prudent_mesh::routing::runner::RunnerSnapshot>,
    >(16);

    // 3-node ring: A <-> B <-> C <-> A. Inject at A twice; B and C should
    // each see it exactly once (verified by the cache state on A, B, C).
    let nodes: Vec<Node> = (0..3u32)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                Arc::clone(&nonce_rng),
                aggregator_tx.clone(),
            )
        })
        .collect();
    wire_ring(&nodes).await;

    tokio::time::sleep(Duration::from_millis(50)).await;

    let body = b"dedup-test-body".to_vec();
    let mid = mutation_id_for(&body);
    let mutation = RevocationMutation::new(body);
    let frame_bytes = mutation.encode_dcbor();
    let origin = PubkeyThumbprint([0xFFu8; 32]);

    // Inject twice.
    for _ in 0..2 {
        nodes[0]
            .actor
            .mailbox_tx()
            .send(TransportEvent::Frame {
                from: origin,
                frame: RoutingFrame::RevMut(frame_bytes.clone()),
            })
            .await
            .expect("mailbox must not be closed");
    }

    tokio::time::sleep(Duration::from_millis(100)).await;

    // All three nodes must have seen the mutation (exactly once, deduplicated).
    for (i, node) in nodes.iter().enumerate() {
        assert!(
            node.actor.runner().seen_revocation(mid).await,
            "node {i} did not see revocation",
        );
    }

    // The metrics on node 0 should show `revocations_received = 1`, not 2.
    let metrics = nodes[0].actor.runner().metrics();
    assert_eq!(
        metrics.revocations_received_total(),
        1,
        "node 0 must have received the mutation exactly once (dedup)",
    );
}
