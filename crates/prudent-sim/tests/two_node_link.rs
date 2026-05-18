//! Phase 0.B Step 4 — two-node link integration test (PORT_ADAPT from
//! sylvan).
//!
//! Wires two `VirtualTransport` instances together as if they were the
//! transports owned by two `NodeActor`s on opposite ends of a link.
//! Verifies:
//!   1. `wire_link` delivers synthetic `PeerUp` to the owning mailbox.
//!   2. `send` / `try_send` go through the `PeerTransport` trait and
//!      arrive as `TransportEvent::Frame { from: <peer>, .. }` on the
//!      receiver's mailbox.
//!   3. The MTU gate rejects a frame that exceeds the link's
//!      `wire_mtu` (visible error path — L11).
//!   4. A 100% drop rate silently swallows the frame (no panic, no
//!      delivery; the silent path — drop dice is operator-visible via
//!      drop-rate stats elsewhere).
//!
//! PORT_ADAPT differences from sylvan:
//! - Frame type is [`StubFrame`] (raw bytes), not the production
//!   `TreeFrame`. The MTU + delivery semantics are identical.
//! - `OversizeRecord` shape is `{ size, max }` per Phase 0.A's
//!   `transport.rs`, not sylvan's `{ encoded_len, cap }`.
//! - No `PeerHelloAdvert` / `ed25519_pubkey` plumbing — the
//!   `wire_link` surface in Prudent takes only `(peer, mailbox_tx,
//!   kind, params)`.
//!
//! Runs under both real-tokio (`cargo test`) and `--cfg madsim` modes
//! using the same source.

use std::sync::Arc;
use std::time::Duration;

use prudent_sim::link::{LatencyDist, LinkKind, LinkParams};
use prudent_sim::peer::{PeerTransport, TransportError, TransportEvent, TransportRegistry};
use prudent_sim::runner::StubFrame;
use prudent_sim::transport::VirtualTransport;
use prudent_sim::PubkeyThumbprint;
use tokio::sync::mpsc;
use tokio::time::timeout;

fn fixture_thumb(seed: u8) -> PubkeyThumbprint {
    PubkeyThumbprint([seed; 32])
}

/// Set up A and B with the given link kind wired bidirectionally.
/// Drains the `PeerUp` events each side gets after `wire_link` so the
/// test body sees a clean mailbox.
async fn setup_pair(
    link_kind: LinkKind,
    params: LinkParams,
) -> (
    Arc<VirtualTransport<StubFrame>>,
    Arc<VirtualTransport<StubFrame>>,
    mpsc::Receiver<TransportEvent<StubFrame>>,
    mpsc::Receiver<TransportEvent<StubFrame>>,
    PubkeyThumbprint,
    PubkeyThumbprint,
) {
    let id_a = fixture_thumb(0x11);
    let id_b = fixture_thumb(0x22);

    let (tx_a, mut rx_a) = mpsc::channel::<TransportEvent<StubFrame>>(64);
    let (tx_b, mut rx_b) = mpsc::channel::<TransportEvent<StubFrame>>(64);

    let reg_a = Arc::new(TransportRegistry::<StubFrame>::new());
    let reg_b = Arc::new(TransportRegistry::<StubFrame>::new());
    let a = Arc::new(VirtualTransport::<StubFrame>::new(
        id_a,
        tx_a.clone(),
        reg_a,
        [0xAA; 32],
    ));
    let b = Arc::new(VirtualTransport::<StubFrame>::new(
        id_b,
        tx_b.clone(),
        reg_b,
        [0xBB; 32],
    ));

    a.wire_link(id_b, tx_b, link_kind, params.clone()).await;
    b.wire_link(id_a, tx_a, link_kind, params).await;

    // Drain the synthetic PeerUp events delivered by wire_link.
    let up_a = rx_a.recv().await.expect("a should see PeerUp");
    assert!(matches!(up_a, TransportEvent::PeerUp(p) if p == id_b));
    let up_b = rx_b.recv().await.expect("b should see PeerUp");
    assert!(matches!(up_b, TransportEvent::PeerUp(p) if p == id_a));

    (a, b, rx_a, rx_b, id_a, id_b)
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn send_delivers_frame_via_peer_transport_trait() {
    let (a, _b, _rx_a, mut rx_b, id_a, id_b) =
        setup_pair(LinkKind::Loopback, LinkKind::Loopback.default_params()).await;

    let payload = StubFrame(b"hello-prudent".to_vec());
    // Call through the trait surface so we exercise the same code path
    // the runner does when broadcasting.
    let trait_obj: &dyn PeerTransport<StubFrame> = a.as_ref();
    trait_obj.send(id_b, &payload).await.expect("send ok");

    let received = timeout(Duration::from_secs(1), rx_b.recv())
        .await
        .expect("frame arrives within 1s")
        .expect("channel open");
    match received {
        TransportEvent::Frame { from, frame } => {
            assert_eq!(from, id_a, "frame attributed to sender's thumbprint");
            assert_eq!(frame.0, payload.0, "frame round-trips byte-for-byte");
        }
        other => panic!("expected Frame, got {other:?}"),
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn connected_peers_lists_wired_peers() {
    let (a, b, _rx_a, _rx_b, id_a, id_b) =
        setup_pair(LinkKind::Loopback, LinkKind::Loopback.default_params()).await;
    let trait_a: &dyn PeerTransport<StubFrame> = a.as_ref();
    let trait_b: &dyn PeerTransport<StubFrame> = b.as_ref();
    assert_eq!(trait_a.connected_peers(), vec![id_b]);
    assert_eq!(trait_b.connected_peers(), vec![id_a]);
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn mtu_gate_rejects_oversize_frame() {
    let params = LinkParams {
        latency: LatencyDist::Fixed(Duration::ZERO),
        drop_rate: 0.0,
        wire_mtu: Some(32), // tiny cap
        throughput_bps: None,
    };
    let (a, _b, _rx_a, mut rx_b, _id_a, id_b) = setup_pair(LinkKind::HaLow, params).await;
    let big = StubFrame(vec![0u8; 64]);
    let err = a
        .send(id_b, &big)
        .await
        .expect_err("oversize frame should reject");
    match err {
        TransportError::OversizeRecord { size, max } => {
            assert_eq!(max, 32);
            assert_eq!(size, 64);
        }
        other => panic!("expected OversizeRecord, got {other:?}"),
    }
    // Receiver mailbox should remain empty (no partial delivery).
    let timed = timeout(Duration::from_millis(50), rx_b.recv()).await;
    assert!(
        timed.is_err(),
        "no frame should be delivered after MTU reject"
    );
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn full_drop_rate_silently_swallows_frame() {
    let params = LinkParams {
        latency: LatencyDist::Fixed(Duration::ZERO),
        drop_rate: 1.0,
        wire_mtu: None,
        throughput_bps: None,
    };
    let (a, _b, _rx_a, mut rx_b, _id_a, id_b) = setup_pair(LinkKind::HaLow, params).await;
    let frame = StubFrame(vec![0xEEu8; 8]);
    // Drop is silent — send returns Ok despite the 100% loss.
    a.send(id_b, &frame)
        .await
        .expect("send-with-drop returns Ok");
    let timed = timeout(Duration::from_millis(50), rx_b.recv()).await;
    assert!(timed.is_err(), "100% drop must not deliver");
}
