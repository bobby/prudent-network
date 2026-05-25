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

use bytes::Bytes;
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
        election_mode: Default::default(),
        initial_authorized_roots: Vec::new(),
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
    let frame_bytes = Bytes::from(mutation.encode_dcbor());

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

    // Phase 3B follow-up — assert the fan-out shape so regressions in
    // flood targeting are caught even when propagation still succeeds.
    //
    // Ring-flood accounting under fictional-origin injection at node 0:
    //
    //   * Receive: node 0 receives 1 (from the fictional origin);
    //     every other node receives 1 (the first arrival of the wave).
    //     Total `revocations_received_total` across the ring = N.
    //
    //   * Forward: node 0 forwards to both neighbours → 2 forwards.
    //     Every other node has degree 2 and forwards once (to its
    //     non-sender neighbour). The two waves meet at the antipodal
    //     node; whichever wave arrives second there is dedup-dropped
    //     before forwarding. Expected total forwards ≈ N - 1 (the
    //     deduped-second-wave node consumes one forward "credit"),
    //     with ±2 slack for actor-scheduler interleaving on the
    //     meeting hop.
    //
    //   * Dedup drop: the two arcs converge at the antipodal node;
    //     that node receives once and dedup-drops once. Expected total
    //     dedup drops = 1, with +2 slack for any near-antipodal node
    //     where scheduler interleaving briefly inverts arrival order.
    let mut total_received: u64 = 0;
    let mut total_forwarded: u64 = 0;
    let mut total_dedup_dropped: u64 = 0;
    let mut total_rate_limited: u64 = 0;
    for node in nodes.iter() {
        let m = node.actor.runner().metrics();
        total_received += m.revocations_received_total();
        total_forwarded += m.revocations_forwarded_total();
        total_dedup_dropped += m.revocations_dedup_dropped_total();
        total_rate_limited += m.revocations_rate_limited_total();
    }
    assert_eq!(
        total_received, N as u64,
        "expected exactly N={N} fresh receptions across the ring, got {total_received}",
    );
    let lo = (N as u64).saturating_sub(3);
    let hi = N as u64 + 1;
    assert!(
        (lo..=hi).contains(&total_forwarded),
        "expected total forwards in [{lo}, {hi}], got {total_forwarded}",
    );
    assert!(
        total_dedup_dropped <= 3,
        "expected ≤3 dedup drops across the ring (only the antipodal meeting point), got {total_dedup_dropped}",
    );
    // No rate-limit triggers in a single-flood test.
    assert_eq!(
        total_rate_limited, 0,
        "single legitimate flood must not trip the per-source rate limiter",
    );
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
    let frame_bytes = Bytes::from(mutation.encode_dcbor());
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
    // And exactly one dedup-drop for the second injection.
    assert_eq!(
        metrics.revocations_dedup_dropped_total(),
        1,
        "node 0 must record the second injection as a dedup drop (L11 visibility)",
    );
}

/// Phase 3B follow-up: a single misbehaving source spraying distinct
/// `RevocationMutation`s past `MAX_REVMUTS_PER_WINDOW` is rate-limited
/// after the cap is reached. Each rejection bumps
/// `revocations_rate_limited_total`; no rejected mutation enters the
/// cache nor reaches any peer.
#[tokio::test]
async fn revocation_rate_limit_caps_per_source() {
    use prudent_mesh::trust::revocation::MAX_REVMUTS_PER_WINDOW;

    let top_seed = [0x3B; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xCAFE_F00D)));

    let (aggregator_tx, _aggregator_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(16);

    // 2-node ring is enough: only node 0 receives the flood. We do not
    // care about propagation here, only about the rate-limit behaviour
    // at the receive boundary.
    let nodes: Vec<Node> = (0..2u32)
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

    let origin = PubkeyThumbprint([0xFFu8; 32]);
    let n_send: u32 = MAX_REVMUTS_PER_WINDOW + 5;
    for i in 0..n_send {
        let body = format!("rate-limit-body-{i}").into_bytes();
        let mutation = RevocationMutation::new(body);
        let frame_bytes = Bytes::from(mutation.encode_dcbor());
        nodes[0]
            .actor
            .mailbox_tx()
            .send(TransportEvent::Frame {
                from: origin,
                frame: RoutingFrame::RevMut(frame_bytes),
            })
            .await
            .expect("mailbox must not be closed");
    }

    tokio::time::sleep(Duration::from_millis(200)).await;

    let m = nodes[0].actor.runner().metrics();
    assert_eq!(
        m.revocations_received_total() as u32,
        MAX_REVMUTS_PER_WINDOW,
        "node 0 must accept exactly the cap, no more",
    );
    assert_eq!(
        m.revocations_rate_limited_total() as u32,
        n_send - MAX_REVMUTS_PER_WINDOW,
        "node 0 must rate-limit the overage",
    );
}
