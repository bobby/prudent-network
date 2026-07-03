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
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{AdapterConfig, RoutingFrame, RunnerConfig, TreeRunner};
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
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(30_000),
        root_refresh_interval: Duration::from_millis(30_000),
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

/// Parametric ring-flood runner shared by the 200-node and 1k/5k/10k tests.
///
/// Spawns `n` nodes wired in a ring (diameter = n/2), injects a
/// `RevocationMutation` at node 0 from a fictional origin, polls until
/// every node has seen it (bailing at `propagation_budget` as the
/// regression deadline), then asserts the per-node receive/forward/dedup
/// counters add up to the expected ring-flood shape. The poll-then-assert
/// pattern means wall-clock under healthy conditions tracks real flood
/// time — a regression that doubles the flood is visible in the
/// `eprintln!` summary even when it stays inside the budget.
async fn run_ring_propagation(
    n: usize,
    seed_byte: u8,
    nonce_rng_seed: u64,
    settle_budget: Duration,
    propagation_budget: Duration,
) {
    let top_seed = [seed_byte; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        nonce_rng_seed,
    )));

    let (aggregator_tx, mut _aggregator_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(n * 4);

    let nodes: Vec<Node> = (0..n as u32)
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
    tokio::time::sleep(settle_budget).await;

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

    // Poll-until-all-seen with `propagation_budget` as the deadline.
    // Replaces the original blanket `sleep(propagation_budget)`; the
    // budget remains the regression bound, but the healthy path ends
    // as soon as the flood completes — wall-clock for the final
    // per-node assertions reflects real flood time, not the sleep,
    // so a regression that doubles the flood is visible in CI output
    // even while staying inside the budget.
    let poll_interval = if n >= 5000 {
        Duration::from_millis(1_000)
    } else if n >= 1000 {
        Duration::from_millis(250)
    } else {
        Duration::from_millis(100)
    };
    let start = std::time::Instant::now();
    let deadline = start + propagation_budget;
    let last_seen: usize = loop {
        let mut seen: usize = 0;
        for node in nodes.iter() {
            if node.actor.runner().seen_revocation(mid).await {
                seen += 1;
            }
        }
        if seen == n || std::time::Instant::now() >= deadline {
            break seen;
        }
        tokio::time::sleep(poll_interval).await;
    };
    eprintln!(
        "[revocation_propagation n={n}] flood reached {last_seen}/{n} after {:?} \
         (budget {:?}, poll {:?})",
        start.elapsed(),
        propagation_budget,
        poll_interval,
    );

    for (i, node) in nodes.iter().enumerate() {
        assert!(
            node.actor.runner().seen_revocation(mid).await,
            "node {i} (thumb={}) did not see revocation within propagation window",
            node.thumb.short_hex(),
        );
    }

    // Ring-flood accounting under fictional-origin injection at node 0:
    //
    //   * Receive: node 0 receives 1 (from the fictional origin);
    //     every other node receives 1 (the first arrival of the wave).
    //     Total `revocations_received_total` across the ring = n.
    //
    //   * Forward: node 0 forwards to both neighbours → 2 forwards.
    //     Every other node has degree 2 and forwards once (to its
    //     non-sender neighbour). The two waves meet at the antipodal
    //     node; whichever wave arrives second there is dedup-dropped
    //     before forwarding. Expected total forwards ≈ n - 1 (the
    //     deduped-second-wave node consumes one forward "credit"),
    //     with ±slack for actor-scheduler interleaving on the meeting
    //     hop — scales with √n to absorb worker-pool jitter at scale.
    //
    //   * Dedup drop: the two arcs converge at the antipodal node;
    //     that node receives once and dedup-drops once. Expected total
    //     dedup drops = 1, with slack for any near-antipodal node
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
    // Scheduler-jitter slack: ±3 at the original 200-node scale (preserves
    // the assertion sensitivity the test had before parametrisation); ±√n
    // at larger scales to absorb worker-pool interleaving at the antipodal
    // meeting point. Concrete values: n=200 → ±3, n=1000 → ±32,
    // n=5000 → ±71, n=10000 → ±100.
    let jitter: u64 = if n <= 200 {
        3
    } else {
        (n as f64).sqrt().ceil() as u64
    };
    assert_eq!(
        total_received, n as u64,
        "expected exactly n={n} fresh receptions across the ring, got {total_received}",
    );
    let lo = (n as u64).saturating_sub(jitter);
    let hi = n as u64 + 1;
    assert!(
        (lo..=hi).contains(&total_forwarded),
        "expected total forwards in [{lo}, {hi}] (n={n}, jitter=±{jitter}), got {total_forwarded}",
    );
    assert!(
        total_dedup_dropped <= jitter,
        "expected ≤{jitter} dedup drops across the ring (only the antipodal meeting point), got {total_dedup_dropped}",
    );
    assert_eq!(
        total_rate_limited, 0,
        "single legitimate flood must not trip the per-source rate limiter",
    );
}

/// A `RevocationMutation` injected at node 0 must reach all 200 nodes in the
/// ring within the propagation window. The ring diameter is 100, so the
/// mutation traverses at most 100 async hops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_propagates_to_all_200_nodes() {
    run_ring_propagation(
        N,
        0x3B,
        0x3B3B_3B3B,
        Duration::from_millis(50),
        Duration::from_millis(2_000),
    )
    .await;
}

/// 1k-node version of the propagation gate — Phase 3B's deferred
/// `1k-node production gate` per ROADMAP §7.1. Ring diameter is 500 hops;
/// the flood takes more wall-clock time and the worker-pool jitter at
/// the antipodal meeting point grows with √n.
///
/// Measured baseline (release build, M1 16 GB, `worker_threads = 8`):
/// - 30 s **propagation-budget ceiling**; healthy-run wall-clock tracks
///   real flood time via the poll-until-all-seen loop and is well under
///   the budget. Use `--nocapture` to see the `eprintln!` summary
///   ("flood reached N/N after T").
/// - 162 MB `vmmap --summary` Physical footprint (peak == steady-state).
///   `ps RSS` reads ~167 MB at this scale; L20's vmmap/RSS divergence is a
///   memory-pressure phenomenon and does not trigger here.
/// - No swap pressure; L21's "EC2 c8g.4xlarge for 10k+ node sims" guidance
///   remains the right move for 10k, but 1k is comfortably local.
///
/// Run with:
///     `cargo test --release -p prudent-mesh --test revocation_propagation \
///      revocation_propagates_to_all_1000_nodes -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "1k-node ring; 30s budget + ~162MB. Run with --ignored."]
async fn revocation_propagates_to_all_1000_nodes() {
    run_ring_propagation(
        1000,
        0x3C,
        0x3C3C_3C3C,
        Duration::from_millis(200),
        Duration::from_millis(30_000),
    )
    .await;
}

/// 5k-node version — pushes the limits of local M1 hardware per L21
/// ("Local M1 swap-thrashes at >5k nodes for sylvan's working set").
/// The revocation-propagation working set is much smaller than sylvan's
/// full multi-tier state, so 5k fits comfortably on 16 GB Apple Silicon
/// for this specific test; do not generalise the result to other 5k
/// scenarios without re-measuring.
///
/// Ring diameter = 2500. Propagation budget = 150 s. Worker threads
/// bumped to 10 to keep scheduler overhead in check.
///
/// Run with:
///     `cargo test --release -p prudent-mesh --test revocation_propagation \
///      revocation_propagates_to_all_5000_nodes -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 10)]
#[ignore = "5k-node ring; 150s budget + ~840MB Physical footprint. Run with --ignored."]
async fn revocation_propagates_to_all_5000_nodes() {
    run_ring_propagation(
        5000,
        0x3D,
        0x3D3D_3D3D,
        Duration::from_millis(500),
        Duration::from_millis(150_000),
    )
    .await;
}

/// 10k-node version — explicitly past L21's local-M1 caution line
/// ("Local M1 swap-thrashes at >5k nodes for sylvan's working set").
/// Stays local because the per-node working set for revocation flood
/// is much smaller than sylvan's full multi-tier state; measure swap
/// pressure (`vmmap --summary` Physical footprint vs. ps RSS divergence
/// per L20) if you re-run this on different hardware.
///
/// Ring diameter = 5000. Propagation budget = 360 s. Worker threads = 12.
///
/// Run with:
///     `cargo test --release -p prudent-mesh --test revocation_propagation \
///      revocation_propagates_to_all_10000_nodes -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 12)]
#[ignore = "10k-node ring; 360s budget + ~1.7GB Physical footprint. Run with --ignored."]
async fn revocation_propagates_to_all_10000_nodes() {
    run_ring_propagation(
        10_000,
        0x3E,
        0x3E3E_3E3E,
        Duration::from_millis(1_000),
        Duration::from_millis(360_000),
    )
    .await;
}

/// A `RevocationMutation` is deduplicated correctly: the same mutation
/// injected twice at the same node is only processed once (the cache
/// prevents re-flooding on the second injection).
#[tokio::test]
async fn revocation_dedup_at_source() {
    let top_seed = [0x3B; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        0xDEAD_BEEF,
    )));

    let (aggregator_tx, _aggregator_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(16);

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
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        0xCAFE_F00D,
    )));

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
