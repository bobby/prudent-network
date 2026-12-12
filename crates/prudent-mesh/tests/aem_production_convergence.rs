//! 10-node production AEM scale test (Phase 3F, ADR-0066 sub-batch 3F.4).
//!
//! Spins up 10 production `TreeRunner` instances in a ring, lets the
//! AEM tick task fire, and asserts that the frame plumbing operates
//! deterministically at modest scale. The wider invariant — "AEM runs
//! deterministically across madsim seeds" — is checked by the CI
//! `test-madsim` lane (`MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1`
//! per `.github/workflows/rust.yml`); this file just needs to be
//! valid + deterministic under each individual seed for the lane to
//! replay it 10× successfully.
//!
//! **Scope** (3F.4 closeout, not "AEM convergence" in the
//! membership-merge sense). Production AEM does not yet converge
//! memberships through PinSketch / Negentropy — `ReconcilerStep::Done`
//! carries no diff per the v1 follow-up tracked in ROADMAP §4.3
//! "AEM reconciler diff extraction". The load-bearing assertions
//! here are:
//!
//! - Every node's AEM tick task fires (counter > 0).
//! - Frames flow ring-wide (each node both sends + receives ≥ 1
//!   PinSketch frame across the test window).
//! - No spurious demerit / disconnect signals on a clean ring
//!   (L27 negative — caught the regression class where AEM mis-flags
//!   a well-behaved peer).
//! - `aem_pinsketch_decode_failed_total == 0` on every node
//!   (L27 negative — wire format stable across peers).
//!
//! Under `--cfg madsim`, `tokio::time::sleep` is virtual; the test
//! completes in milliseconds of wall-clock time regardless of the
//! 30-second budget below.

#![cfg(madsim)]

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

const N: usize = 10;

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
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&top_seed);
    seed[0] ^= (idx & 0xFF) as u8;
    seed[2] = 0x3F; // Phase 3F discriminator
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        // Slow election tick so it doesn't crowd the AEM tick out of
        // the runtime scheduler in this small-scale test.
        tick_interval: Duration::from_millis(500),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(500),
        root_refresh_interval: Duration::from_millis(500),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: None,
        election_mode: Default::default(),
        initial_authorized_roots: Vec::new(),
        // 100ms cadence → ~10 ticks per node in a 1s virtual-time
        // window. PeerAd / AEM frame exchanges interleave each tick.
        aem_tick_interval: Duration::from_millis(100),
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 256;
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

#[cfg_attr(madsim, madsim::test)]
async fn ten_node_production_aem_frames_flow() {
    let top_seed = [0x3F; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3F_04)));
    let (agg_tx, mut agg_rx) = mpsc::channel::<TickReport<RunnerSnapshot>>(N * 4);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let nodes: Vec<Node> = (0..N as u32)
        .map(|i| spawn_node(i, top_seed, &clock, Arc::clone(&nonce_rng), agg_tx.clone()))
        .collect();

    wire_ring(&nodes).await;

    // Inject PeerUp at each node for its two ring neighbours so the
    // direct-peer set is populated. (Same pattern as the two-node
    // `aem_frame_dispatch` test, scaled to a ring.)
    for i in 0..N {
        let prev = (i + N - 1) % N;
        let next = (i + 1) % N;
        nodes[i]
            .actor
            .mailbox_tx()
            .send(TransportEvent::PeerUp(nodes[prev].thumb))
            .await
            .expect("PeerUp prev");
        nodes[i]
            .actor
            .mailbox_tx()
            .send(TransportEvent::PeerUp(nodes[next].thumb))
            .await
            .expect("PeerUp next");
    }

    // Virtual-time budget: 1 second under madsim → ~10 AEM ticks per
    // node, plenty of frame exchanges across the ring.
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Per-node assertions: every node's AEM tick fired AND each node
    // exchanged at least one PinSketch frame with at least one
    // neighbour. Ring topology means every node has exactly 2 direct
    // peers, so "frames flow ring-wide" reduces to "every node sent
    // ≥ 1 and received ≥ 1".
    let mut total_aem_ticks = 0u64;
    let mut total_sent = 0u64;
    let mut total_received = 0u64;
    for (i, node) in nodes.iter().enumerate() {
        let m = node.actor.runner().metrics();
        let ticks = m.aem_ticks_elapsed_total();
        let sent = m.inter_peer_frame_sent_total(FrameKind::AemPinSketch);
        let recv = m.inter_peer_frame_received_total(FrameKind::AemPinSketch);

        assert!(
            ticks > 0,
            "node {i}: AEM tick task should have fired at least once \
             in 1 s virtual time (got {ticks})",
        );
        assert!(
            sent >= 1,
            "node {i}: should have sent ≥ 1 PinSketch frame to a \
             ring neighbour (got {sent})",
        );
        assert!(
            recv >= 1,
            "node {i}: should have received ≥ 1 PinSketch frame from \
             a ring neighbour (got {recv})",
        );

        // L27 negative invariants: clean ring, no faults expected.
        assert_eq!(
            m.aem_pinsketch_decode_failed_total(),
            0,
            "node {i}: no PinSketch decode failures expected on a clean ring",
        );
        assert_eq!(
            m.aem_peer_demerited_total(),
            0,
            "node {i}: no demerits expected on a clean ring (peers behave correctly)",
        );
        assert_eq!(
            m.aem_peer_disconnected_total(),
            0,
            "node {i}: no disconnects expected on a clean ring",
        );

        total_aem_ticks += ticks;
        total_sent += sent;
        total_received += recv;
    }

    eprintln!(
        "[ten_node_production_aem] N={N} ticks={total_aem_ticks} \
         pinsketch_sent={total_sent} pinsketch_recv={total_received}",
    );

    // Cross-ring balance check: in a ring every send must be received
    // by exactly one neighbour (the registry mirrors loopback delivery),
    // so total_sent == total_received. Captures a regression class where
    // sends silently drop (e.g., a Bytes/Vec conversion bug).
    assert_eq!(
        total_sent, total_received,
        "ring balance: every PinSketch send must be received by exactly one \
         neighbour (sent={total_sent}, recv={total_received})",
    );

    for node in nodes {
        node.actor.shutdown().await;
    }
    drop(agg_tx);
    let _ = drain.await;
}
