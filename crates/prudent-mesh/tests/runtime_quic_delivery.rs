//! Integration test for 3-D.3a.1 — `daemon::runtime::QuicDelivery`
//! dispatches each `RoutingFrame` variant to the right
//! `PeerConnection::send_*` method.
//!
//! Two real `PeerEndpoint`s on `127.0.0.1` complete a full hybrid
//! TLS 1.3 handshake (same fixture shape as `quic_round_trip.rs`).
//!
//! # Wire-roundtrip scope
//!
//! This test covers the three opaque-Bytes variants — `RevMut`,
//! `AemPinSketch`, `AemNegentropy` — for fixture simplicity (no
//! `HybridEnvelope44` construction needed). All control frames now
//! ride reliable uni streams (ADR-0076), so the ~2.5 KB envelope size
//! that previously exceeded the loopback datagram MTU is no longer a
//! limitation; `RootAnn` / `PeerAd` dispatch over the same stream
//! carrier is exercised end-to-end by `quic_round_trip.rs`.
//!
//! `QuicPeerLinks::unregister` is covered by a second test that
//! drives the cleanup-on-close path.

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use prudent_core::address::NetworkGid;
use prudent_core::identity::{derive_keyset_from_seed, PubkeyThumbprint};
use prudent_mesh::daemon::runtime::{QuicDelivery, QuicPeerLinks};
use prudent_mesh::metrics::{FrameKind, MeshMetrics};
use prudent_mesh::quic::{accept, connect, PeerEndpoint};
use prudent_mesh::routing::runner::RoutingFrame;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};
use prudent_mesh::transport::PeerDelivery;

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

// Named long-term seeds for the fixtures so assertions that re-derive
// the L15 IPv6 from a seed share a single source of truth with the
// `build_endpoint(SEED, _)` call site.
const SERVER_SEED_DISPATCH: [u8; 32] = [0x42; 32];
const SERVER_TLS_SEED_DISPATCH: [u8; 32] = [0x33; 32];
const CLIENT_SEED_DISPATCH: [u8; 32] = [0x43; 32];
const CLIENT_TLS_SEED_DISPATCH: [u8; 32] = [0x34; 32];
const SERVER_SEED_UNREGISTER: [u8; 32] = [0x52; 32];
const SERVER_TLS_SEED_UNREGISTER: [u8; 32] = [0x53; 32];
const CLIENT_SEED_UNREGISTER: [u8; 32] = [0x54; 32];
const CLIENT_TLS_SEED_UNREGISTER: [u8; 32] = [0x55; 32];

struct EndpointFixture {
    endpoint: PeerEndpoint,
    metrics: Arc<MeshMetrics>,
    thumb: PubkeyThumbprint,
}

fn build_endpoint(long_term_seed: [u8; 32], tls_seed: [u8; 32]) -> EndpointFixture {
    let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
    let now: u64 = 1_900_000_000;
    let params = HybridCertParams {
        not_before_unix_secs: 1_600_000_000,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_mldsa_seed: tls_seed,
    };
    let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params).unwrap();
    let thumb = keyset.thumbprint();
    let metrics = MeshMetrics::arc();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let endpoint =
        PeerEndpoint::bind(bind, bundle, TEST_GID, TrustMode::TofuOpen, metrics.clone()).unwrap();
    EndpointFixture {
        endpoint,
        metrics,
        thumb,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_delivery_dispatches_bytes_variants_to_correct_send_method() {
    let server = build_endpoint(SERVER_SEED_DISPATCH, SERVER_TLS_SEED_DISPATCH);
    let client = build_endpoint(CLIENT_SEED_DISPATCH, CLIENT_TLS_SEED_DISPATCH);

    let server_addr = server.endpoint.local_addr().unwrap();

    // Server task: accept one connection, receive three frames
    // (RevMut + AemPinSketch + AemNegentropy), return them.
    let server_task = tokio::spawn(async move {
        let conn = accept(&server.endpoint)
            .await
            .expect("accept ok")
            .expect("incoming present");
        // Control frames (RevMut / AEM) ride uni streams (ADR-0076);
        // drain both carriers until all three arrive.
        let mut received = Vec::new();
        while received.len() < 3 {
            tokio::select! {
                datagram = conn.recv_frame() => {
                    if let Some(f) = datagram.unwrap() {
                        received.push(f);
                    }
                }
                accepted = conn.accept_control_stream() => {
                    if let Some(mut stream) = accepted.unwrap() {
                        received.push(conn.read_control_frame(&mut stream).await.unwrap());
                    }
                }
            }
        }
        (server.endpoint, server.metrics, conn, received)
    });

    // Client: connect, register the connection in QuicPeerLinks
    // under the server's thumbprint, and dispatch each variant
    // through QuicDelivery.
    let client_conn = connect(&client.endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .expect("hybrid handshake succeeds");

    let links = Arc::new(QuicPeerLinks::new(TEST_GID));
    // 3-D.3b.0: register against both indexes. The IPv6 is the L15
    // address for `server.thumb` — re-derive it from the server's
    // seed under TEST_GID so it matches what the cert would
    // produce in production.
    use prudent_core::address::derive_address_rfc4193;
    use prudent_core::identity::KeySetBytes;
    let (server_keyset_typed, _) = derive_keyset_from_seed(SERVER_SEED_DISPATCH);
    let server_ipv6 =
        derive_address_rfc4193(TEST_GID, &KeySetBytes::from(&server_keyset_typed)).unwrap();
    links.register(server.thumb, server_ipv6, client_conn);
    assert_eq!(links.len(), 1);

    let delivery = QuicDelivery::new(Arc::clone(&links), Arc::clone(&client.metrics));

    // RevMut — opaque body, distinguishable tag on the wire.
    delivery
        .send_frame(
            server.thumb,
            RoutingFrame::RevMut(Bytes::from_static(b"rev-mutation-body")),
        )
        .expect("RevMut dispatch");

    // AemPinSketch — opaque body.
    delivery
        .send_frame(
            server.thumb,
            RoutingFrame::AemPinSketch(Bytes::from_static(b"pinsketch-body")),
        )
        .expect("AemPinSketch dispatch");

    // AemNegentropy — opaque body.
    delivery
        .send_frame(
            server.thumb,
            RoutingFrame::AemNegentropy(Bytes::from_static(b"negentropy-body")),
        )
        .expect("AemNegentropy dispatch");

    // Drain server.
    let (_endpoint, server_metrics, _conn, frames) =
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server task didn't time out")
            .expect("server task didn't panic");

    assert_eq!(frames.len(), 3, "exactly three frames received");

    // Each variant arrived with the correct FrameKind tag — proves
    // dispatch reached the right `PeerConnection::send_*` method (a
    // wrong dispatch would have produced a different tag). Order is NOT
    // asserted: each control frame rides its own uni stream sent from
    // an independently-spawned task (ADR-0076), so arrival order is
    // nondeterministic — assert presence-by-kind instead.
    let count = |k: FrameKind| frames.iter().filter(|f| f.kind() == k).count();
    assert_eq!(count(FrameKind::RevocationMutation), 1);
    assert_eq!(count(FrameKind::AemPinSketch), 1);
    assert_eq!(count(FrameKind::AemNegentropy), 1);

    // Client-side sent counters (one per FrameKind). Control-frame
    // sends are spawned, so the counters bump asynchronously after the
    // uni-stream finishes — poll briefly rather than racing the spawn.
    let cm = &client.metrics;
    for _ in 0..200 {
        if cm.inter_peer_frame_sent_total(FrameKind::RevocationMutation) == 1
            && cm.inter_peer_frame_sent_total(FrameKind::AemPinSketch) == 1
            && cm.inter_peer_frame_sent_total(FrameKind::AemNegentropy) == 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        cm.inter_peer_frame_sent_total(FrameKind::RevocationMutation),
        1
    );
    assert_eq!(cm.inter_peer_frame_sent_total(FrameKind::AemPinSketch), 1);
    assert_eq!(cm.inter_peer_frame_sent_total(FrameKind::AemNegentropy), 1);

    // Server-side received counters mirror.
    assert_eq!(
        server_metrics.inter_peer_frame_received_total(FrameKind::RevocationMutation),
        1,
    );
    assert_eq!(
        server_metrics.inter_peer_frame_received_total(FrameKind::AemPinSketch),
        1,
    );
    assert_eq!(
        server_metrics.inter_peer_frame_received_total(FrameKind::AemNegentropy),
        1,
    );

    // No send-side failures, no decode failures, no unknown tags
    // (L27 — explicit negative invariants).
    assert_eq!(cm.quic_datagram_send_failed_total(), 0);
    assert_eq!(cm.quic_stream_send_failed_total(), 0);
    assert_eq!(server_metrics.inter_peer_frame_decode_failed_total(), 0);
    assert_eq!(server_metrics.inter_peer_frame_unknown_tag_total(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_delivery_unregister_removes_connection() {
    let server = build_endpoint(SERVER_SEED_UNREGISTER, SERVER_TLS_SEED_UNREGISTER);
    let client = build_endpoint(CLIENT_SEED_UNREGISTER, CLIENT_TLS_SEED_UNREGISTER);
    let server_addr = server.endpoint.local_addr().unwrap();

    // Spawn a brief accept on the server side so the client connect
    // succeeds. We don't actually exchange frames here.
    let server_accept = tokio::spawn(async move {
        let _conn = accept(&server.endpoint)
            .await
            .expect("accept ok")
            .expect("incoming present");
        // Keep the connection alive until the test finishes.
        tokio::time::sleep(Duration::from_secs(1)).await;
    });

    let client_conn = connect(&client.endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .expect("hybrid handshake succeeds");

    let links = Arc::new(QuicPeerLinks::new(TEST_GID));
    use prudent_core::address::derive_address_rfc4193;
    use prudent_core::identity::KeySetBytes;
    let (server_keyset_typed, _) = derive_keyset_from_seed(SERVER_SEED_UNREGISTER);
    let server_ipv6 =
        derive_address_rfc4193(TEST_GID, &KeySetBytes::from(&server_keyset_typed)).unwrap();
    links.register(server.thumb, server_ipv6, client_conn);
    assert_eq!(links.len(), 1);

    let removed = links.unregister(server.thumb);
    assert!(removed.is_some(), "unregister returns the removed entry");
    assert!(links.is_empty());

    // Subsequent send_frame is UnknownPeer.
    let delivery = QuicDelivery::new(Arc::clone(&links), Arc::clone(&client.metrics));
    let result = delivery.send_frame(
        server.thumb,
        RoutingFrame::AemPinSketch(Bytes::from_static(b"x")),
    );
    assert!(
        matches!(
            result,
            Err(prudent_mesh::transport::DeliveryError::UnknownPeer { .. })
        ),
        "got {result:?}"
    );

    // Tidy up.
    server_accept.abort();
}
