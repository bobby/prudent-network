//! Demo 1b — revocation-propagation viz generator.
//!
//! Replays the 200-node ring revocation-propagation gate
//! (`revocation_propagation.rs`) with a `JsonlSink` tap in front of the
//! aggregator, emitting:
//!
//! - `tick_report` events for every per-actor TickReport (root election,
//!   peer table size, the initial `LinkAdded` events from wiring).
//! - `revocation_injected` (1 event) at the moment of injection at node 0.
//! - `revocation_reached` per node, stamped with the time it first
//!   observed the mutation (poll-detected).
//!
//! Output: `target/viz-output/revocation-200.jsonl`. The static viewer
//! at `viz/index.html` consumes this directly — no server.
//!
//! Gated `#[ignore]` because it writes a sizeable artifact to disk and
//! is intended as a demo regenerator, not a per-PR gate. The functional
//! correctness of the underlying flood is already guarded by the
//! non-`#[ignore]` `revocation_propagates_to_all_200_nodes` test in
//! `revocation_propagation.rs`.
//!
//! Regenerate:
//!
//!     cargo test --release -p prudent-mesh --test revocation_propagation_viz \
//!       -- --ignored --nocapture

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{
    AdapterConfig, RoutingFrame, RunnerConfig, RunnerSnapshot, TreeRunner,
};
use prudent_mesh::trust::revocation::{mutation_id_for, RevocationMutation};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::jsonl_sink::{tap_ticks, thumb_hex, DemoEvent, JsonlSink};
use prudent_sim::link::LinkKind;
use prudent_sim::peer::TransportEvent;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

const N: usize = 200;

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
    aggregator_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
) -> Node {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&top_seed);
    seed[0] ^= (idx & 0xFF) as u8;
    seed[1] ^= ((idx >> 8) & 0xFF) as u8;
    seed[2] = 0xD1; // distinguish from other revocation tests
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        // Long tick interval — same rationale as the canonical
        // `revocation_propagation` test: keep election traffic from
        // crowding the flood under measurement.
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

/// Generate `target/viz-output/revocation-200.jsonl`.
///
/// Asserts the same propagation invariant as the canonical 200-node
/// test (every node sees the revocation within the budget) so a
/// regression that broke the flood would also fail this regenerator,
/// not just produce an empty/misleading visualization.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "demo regenerator; writes target/viz-output/revocation-200.jsonl. Run with --ignored --nocapture."]
async fn revocation_propagation_viz_200_nodes() {
    let out_dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("CARGO_TARGET_TMPDIR has a parent")
        .join("viz-output");
    let out_path = out_dir.join("revocation-200.jsonl");
    let sink = JsonlSink::create(&out_path).expect("create JSONL sink");
    eprintln!(
        "[viz] writing revocation propagation timeline to {}",
        out_path.display()
    );

    let top_seed = [0xD1; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        0xD1D1_D1D1,
    )));

    // Tap layout: actors -> tap_ticks -> drain. The drain is required
    // because tap_ticks forwards each report to its downstream channel;
    // if we never read it, backpressure stalls the actors.
    let (agg_tx, agg_rx) = mpsc::channel::<TickReport<RunnerSnapshot>>(N * 8);
    let (drain_tx, mut drain_rx) = mpsc::channel::<TickReport<RunnerSnapshot>>(N * 8);
    let tap = tap_ticks(agg_rx, drain_tx, sink.clone());
    let drain = tokio::spawn(async move { while drain_rx.recv().await.is_some() {} });

    let nodes: Vec<Node> = (0..N as u32)
        .map(|i| spawn_node(i, top_seed, &clock, Arc::clone(&nonce_rng), agg_tx.clone()))
        .collect();

    wire_ring(&nodes).await;

    // Settle so the ring's LinkAdded events surface as TickReports
    // before the flood; the viewer needs the topology in the JSONL
    // before the first revocation_reached event.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Unified clock for the demo events we emit ourselves. TickReports
    // continue to carry per-actor wall_ms (millis since the actor spawn
    // anchor); the spread across actors is small because they all spawn
    // in the same tight loop. The viewer sorts by wall_ms across both
    // sources.
    let test_start = std::time::Instant::now();

    let body = b"prudent-demo-revocation-2026-05-26".to_vec();
    let mid = mutation_id_for(&body);
    let mid_hex = {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in &mid {
            write!(s, "{b:02x}").expect("write to String");
        }
        s
    };
    let mutation = RevocationMutation::new(body);
    let frame_bytes = Bytes::from(mutation.encode_dcbor());
    let fictional_origin = PubkeyThumbprint([0xFFu8; 32]);

    let injection_ms: u64 = test_start.elapsed().as_millis() as u64;
    sink.emit(&DemoEvent::RevocationInjected {
        wall_ms: injection_ms,
        at_node: thumb_hex(nodes[0].thumb),
        mutation_id: mid_hex.clone(),
    })
    .expect("emit injected");

    nodes[0]
        .actor
        .mailbox_tx()
        .send(TransportEvent::Frame {
            from: fictional_origin,
            frame: RoutingFrame::RevMut(frame_bytes),
        })
        .await
        .expect("node 0 mailbox must not be closed");

    // Poll for first-arrival per node; emit `revocation_reached` on the
    // transition. 2-second propagation budget mirrors the canonical
    // 200-node test (ring diameter 100 hops, one task-schedule per hop
    // ≈ sub-ms).
    let propagation_budget = Duration::from_millis(2_000);
    let deadline = std::time::Instant::now() + propagation_budget;
    let mut reached: HashSet<usize> = HashSet::with_capacity(N);
    while reached.len() < N {
        if std::time::Instant::now() >= deadline {
            break;
        }
        for (i, node) in nodes.iter().enumerate() {
            if reached.contains(&i) {
                continue;
            }
            if node.actor.runner().seen_revocation(mid).await {
                let when = test_start.elapsed().as_millis() as u64;
                sink.emit(&DemoEvent::RevocationReached {
                    wall_ms: when,
                    at_node: thumb_hex(node.thumb),
                    mutation_id: mid_hex.clone(),
                })
                .expect("emit reached");
                reached.insert(i);
            }
        }
        if reached.len() < N {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let final_count = reached.len();
    let elapsed_ms = test_start.elapsed().as_millis() as u64;
    eprintln!(
        "[viz] flood reached {final_count}/{N} nodes; elapsed {} ms; \
         wrote {} ({} bytes)",
        elapsed_ms,
        out_path.display(),
        std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0),
    );

    // Same invariant the canonical test asserts: every node must have
    // seen the mutation within the budget. A regression here means
    // either the flood is broken or the budget is too tight.
    assert_eq!(
        final_count, N,
        "expected all {N} nodes to see the mutation within {:?} (got {final_count})",
        propagation_budget,
    );

    // Tear down: drop senders so the tap + drain + actors exit cleanly,
    // then flush the sink so the JSONL file is fully on disk before the
    // test returns. Without the flush, the BufWriter may hold the last
    // few records when the process exits abnormally.
    drop(agg_tx);
    for node in nodes {
        node.actor.shutdown().await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), tap).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
    sink.flush().expect("flush sink");

    let bytes = std::fs::metadata(&out_path)
        .expect("artifact must exist after flush")
        .len();
    assert!(
        bytes > 1024,
        "expected JSONL artifact > 1KB (got {bytes}); something is wrong with the tap"
    );
}
