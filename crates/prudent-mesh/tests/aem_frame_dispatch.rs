//! AEM frame dispatch + outbound send (Phase 3F, ADR-0066 sub-batch 3F.2).
//!
//! Two-node loopback test asserting the production `TreeRunner`:
//!
//! 1. Feeds `PeerAdvertisementNewThumb` to the AEM engine when a new
//!    peer is observed via `PeerAdvertisement` (`Inserted` outcome
//!    on `peer_table.update_from_advert`).
//! 2. Calls `PinSketchReconciler::initiate` on the engine's
//!    `InitiateExpedited` output and sends the resulting bytes as a
//!    `RoutingFrame::AemPinSketch` via the registry.
//! 3. Receives the inbound `AemPinSketch` on the peer's mailbox,
//!    decodes through the engine + reconciler, and bumps the matching
//!    counters.
//!
//! **Scope of 3F.2 — frame plumbing only.** This test does NOT assert
//! membership convergence via PinSketch; the reconcilers'
//! `ReconcilerStep::Done` does not yet surface decoded diffs (see
//! ADR-0066 + the ROADMAP §4.3 "AEM reconciler diff extraction"
//! follow-up). The load-bearing assertions here are "frames flow" and
//! "the engine + reconciler plumbing is wired through to the wire."
//!
//! L18 (deterministic-lane parity): the test runs under both tokio
//! and madsim via `#[cfg_attr]`.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::metrics::FrameKind;
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, RunnerSnapshot, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use prudent_sim::peer::TransportEvent;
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
    clock: &FixedClock,
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    aggregator_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
) -> Node {
    let mut seed = [0u8; 32];
    seed[0] = (idx & 0xFF) as u8;
    seed[2] = 0x3F;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        // Short election tick → PeerAdvertisements flow quickly.
        tick_interval: Duration::from_millis(50),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(50),
        root_refresh_interval: Duration::from_millis(50),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: None,
        election_mode: Default::default(),
        initial_authorized_roots: Vec::new(),
        // Short AEM tick → baseline cycles fire inside the test window
        // even when expedited doesn't.
        aem_tick_interval: Duration::from_millis(50),
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 256;
    actor_cfg.report_interval = Duration::from_millis(100);
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);
    Node { actor, thumb }
}

async fn wire_bidirectional(a: &Node, b: &Node) {
    let params = LinkKind::Loopback.default_params();
    a.actor
        .transport()
        .wire_link(
            b.thumb,
            b.actor.mailbox_tx(),
            LinkKind::Loopback,
            params.clone(),
        )
        .await;
    b.actor
        .transport()
        .wire_link(a.thumb, a.actor.mailbox_tx(), LinkKind::Loopback, params)
        .await;
}

/// Two-node convergence-plumbing test. Asserts the AEM dispatch path
/// actually wires frames between two production `TreeRunner`s.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn two_node_aem_frames_flow() {
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3F_02)));
    let (agg_tx, mut agg_rx) = mpsc::channel(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node_a = spawn_node(1, &clock, Arc::clone(&nonce_rng), agg_tx.clone());
    let node_b = spawn_node(2, &clock, nonce_rng, agg_tx.clone());

    wire_bidirectional(&node_a, &node_b).await;

    // Inject PeerUp so each runner knows the other as a direct peer.
    // This is what `TransportRegistry::wire_link` would synthesise
    // in a fully-plumbed real transport; in the sim the tests inject
    // it manually.
    node_a
        .actor
        .mailbox_tx()
        .send(TransportEvent::PeerUp(node_b.thumb))
        .await
        .expect("a PeerUp send");
    node_b
        .actor
        .mailbox_tx()
        .send(TransportEvent::PeerUp(node_a.thumb))
        .await
        .expect("b PeerUp send");

    // Wait for:
    // (1) the election tick to emit a PeerAdvertisement (every 50ms);
    // (2) the receiver's event_task to accept it, insert into peer_table,
    //     and feed `PeerAdvertisementNewThumb` to AEM;
    // (3) the AEM dispatch to produce `InitiateExpedited` and send
    //     a `RoutingFrame::AemPinSketch` via the registry;
    // (4) the peer's event_task to receive and dispatch the AEM frame.
    //
    // Five tick intervals of generous wall-clock window — flake margin
    // for CI's scheduler jitter.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let a_metrics = node_a.actor.runner().metrics();
    let b_metrics = node_b.actor.runner().metrics();

    let a_sent = a_metrics.inter_peer_frame_sent_total(FrameKind::AemPinSketch);
    let b_sent = b_metrics.inter_peer_frame_sent_total(FrameKind::AemPinSketch);
    let a_recv = a_metrics.inter_peer_frame_received_total(FrameKind::AemPinSketch);
    let b_recv = b_metrics.inter_peer_frame_received_total(FrameKind::AemPinSketch);

    eprintln!(
        "[aem_frame_dispatch] a_sent={a_sent} b_sent={b_sent} a_recv={a_recv} b_recv={b_recv} \
         a_baseline={} b_baseline={} a_expedited={} b_expedited={}",
        a_metrics.aem_baseline_cycles_initiated_total(),
        b_metrics.aem_baseline_cycles_initiated_total(),
        a_metrics.aem_expedited_cycles_initiated_total(),
        b_metrics.aem_expedited_cycles_initiated_total(),
    );

    // Load-bearing positive assertions: at least one PinSketch frame
    // flowed in each direction. Both nodes act as AEM initiator for
    // the other (the engine's `PeerAdvertisementNewThumb` /
    // tick-driven `InitiateBaseline` both produce outbound sends).
    let a_initiated_total = a_metrics.aem_baseline_cycles_initiated_total()
        + a_metrics.aem_expedited_cycles_initiated_total();
    let b_initiated_total = b_metrics.aem_baseline_cycles_initiated_total()
        + b_metrics.aem_expedited_cycles_initiated_total();
    assert!(
        a_initiated_total >= 1,
        "node A should have initiated at least one AEM cycle (got {a_initiated_total})",
    );
    assert!(
        b_initiated_total >= 1,
        "node B should have initiated at least one AEM cycle (got {b_initiated_total})",
    );
    assert!(
        a_sent >= 1,
        "node A should have sent at least one PinSketch frame (got {a_sent})",
    );
    assert!(
        b_sent >= 1,
        "node B should have sent at least one PinSketch frame (got {b_sent})",
    );
    assert!(
        a_recv >= 1,
        "node A should have received at least one PinSketch frame (got {a_recv})",
    );
    assert!(
        b_recv >= 1,
        "node B should have received at least one PinSketch frame (got {b_recv})",
    );

    // L27 negative invariants: in a clean two-node setup with no
    // disconnect signals, demerit/disconnect counters MUST stay zero.
    // The AEM engine's DemeritPeer / DisconnectPeer paths aren't wired
    // to real action until 3F.3, but if any AemOutput::DemeritPeer
    // fires now that would mean the engine is signaling misbehaviour
    // when none has occurred — a regression worth catching here even
    // though 3F.2 doesn't act on it.
    //
    // No counter for "deferred warn" today; this assertion will tighten
    // in 3F.3 when `aem_peer_demerited_total` exists. For now we assert
    // the bookkeeping ones that ARE wired stay sane.
    assert_eq!(
        a_metrics.aem_pinsketch_decode_failed_total(),
        0,
        "no decode failures expected on the clean two-node path",
    );
    assert_eq!(
        b_metrics.aem_pinsketch_decode_failed_total(),
        0,
        "no decode failures expected on the clean two-node path",
    );
    // Outbound frame metric must be at least as large as the
    // baseline+expedited initiations (one send per initiation).
    assert!(
        a_sent >= a_initiated_total,
        "outbound sends ({a_sent}) should be >= initiations ({a_initiated_total})",
    );
    assert!(
        b_sent >= b_initiated_total,
        "outbound sends ({b_sent}) should be >= initiations ({b_initiated_total})",
    );

    node_a.actor.shutdown().await;
    node_b.actor.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// Exercise the real receive dispatch with one deliberately invalid fixture
/// on the simulated link. The receiver counts the local decode failure and
/// sends Negentropy on the same link. The unanswered attempt expires and
/// permits a new PinSketch attempt after backoff.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn unanswered_sketch_fallback_expires_and_retries() {
    use bytes::Bytes;
    use prudent_mesh::routing::runner::RoutingFrame;

    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3F_03)));
    let (agg_tx, mut agg_rx) = mpsc::channel(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });
    let receiver = spawn_node(1, &clock, Arc::clone(&nonce_rng), agg_tx.clone());
    let sender = spawn_node(2, &clock, nonce_rng, agg_tx.clone());

    let (fixture_tx, mut fixture_rx) = mpsc::channel(32);
    let target = receiver.actor.mailbox_tx();
    let forwarding_target = target.clone();
    let forward = tokio::spawn(async move {
        while let Some(event) = fixture_rx.recv().await {
            if matches!(
                event,
                TransportEvent::Frame {
                    frame: RoutingFrame::AemPinSketch(_),
                    ..
                }
            ) {
                continue;
            }
            if forwarding_target.send(event).await.is_err() {
                break;
            }
        }
    });

    let params = LinkKind::Loopback.default_params();
    receiver
        .actor
        .transport()
        .wire_link(
            sender.thumb,
            sender.actor.mailbox_tx(),
            LinkKind::Loopback,
            params.clone(),
        )
        .await;
    sender
        .actor
        .transport()
        .wire_link(receiver.thumb, fixture_tx, LinkKind::Loopback, params)
        .await;
    let metrics = receiver.actor.runner().metrics();
    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.inter_peer_frame_sent_total(FrameKind::AemPinSketch) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("receiver must have an in-flight sketch");
    target
        .send(TransportEvent::Frame {
            from: sender.thumb,
            // Two bytes cannot encode a supported sketch.
            frame: RoutingFrame::AemPinSketch(Bytes::from_static(&[0; 2])),
        })
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.inter_peer_frame_sent_total(FrameKind::AemNegentropy) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!(
        "AEM received pin={} failures={} fallbacks={} phase_rejections={} negentropy_sends_failed={}",
        metrics.inter_peer_frame_received_total(FrameKind::AemPinSketch),
        metrics.aem_pinsketch_decode_failed_total(),
        metrics.aem_negentropy_fallback_total(),
        metrics.aem_out_of_phase_inputs_rejected_total(),
        metrics.inter_peer_frame_send_failed_total(FrameKind::AemNegentropy),
    ));
    assert_eq!(metrics.aem_pinsketch_decode_failed_total(), 1);
    assert_eq!(metrics.aem_negentropy_fallback_total(), 1);

    let sketches = metrics.inter_peer_frame_sent_total(FrameKind::AemPinSketch);
    clock.advance(prudent_mesh::aem::RECONCILIATION_TIMEOUT_MS);
    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.aem_cycles_timed_out_total() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the production runner must retire the unanswered fallback");
    assert_eq!(metrics.aem_cycles_timed_out_total(), 1);
    assert_eq!(
        metrics.inter_peer_frame_sent_total(FrameKind::AemPinSketch),
        sketches
    );

    clock.advance(prudent_mesh::aem::BACKOFF_CASCADE_MS[0]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.inter_peer_frame_sent_total(FrameKind::AemPinSketch) == sketches {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the production runner must send a new sketch after backoff");
    assert_eq!(metrics.aem_cycles_timed_out_total(), 1);

    sender.actor.shutdown().await;
    forward.abort();
    let _ = forward.await;
    receiver.actor.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}
