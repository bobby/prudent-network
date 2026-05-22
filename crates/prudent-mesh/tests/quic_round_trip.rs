//! End-to-end inter-peer QUIC round-trip (Phase 2C.4, ADR-0051).
//!
//! Two `PeerEndpoint`s on `127.0.0.1` ephemeral ports complete a real
//! hybrid TLS 1.3 handshake (X25519MLKEM768 KEX, hybrid Ed25519+
//! ML-DSA-44 self-signed cert with full L15 binding verify) and
//! exchange framed inter-peer datagrams over QUIC datagrams.
//!
//! Discipline:
//! - L4 — handshake fails when the client offers ONLY classical
//!   X25519, even with a valid hybrid cert (regression vector intact
//!   after the cert + verifier swap).
//! - L11 — handshake outcomes surface in `MeshMetrics`
//!   (`quic_handshakes_{succeeded,failed}_total`).
//! - L26 — tests gated `cfg(not(madsim))` because `aws_lc_rs`
//!   internally consults `getrandom`. The library code itself
//!   contains no internal non-determinism — all seeds + serial
//!   numbers + timestamps are caller-supplied via
//!   [`prudent_mesh::tls::HybridCertParams`].
//! - L27 — every positive test asserts an explicit negative
//!   invariant too (failure counter zero, decode_failed counter zero,
//!   unknown_tag counter zero).

#![cfg(not(madsim))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use prudent_core::address::NetworkGid;
use prudent_core::identity::derive_keyset_from_seed;
use prudent_mesh::metrics::{FrameKind, MeshMetrics};
use prudent_mesh::quic::{accept, connect, PeerEndpoint, ReceivedFrame};
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

fn build_endpoint(
    long_term_seed: [u8; 32],
    tls_seed: [u8; 32],
) -> (PeerEndpoint, Arc<MeshMetrics>, std::net::Ipv6Addr) {
    let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
    let now: u64 = 1_900_000_000;
    let params = HybridCertParams {
        not_before_unix_secs: now,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_ed25519_seed: tls_seed,
    };
    let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params).unwrap();
    let ipv6 = std::net::Ipv6Addr::from(bundle.ipv6_address.0);
    let metrics = MeshMetrics::arc();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let endpoint =
        PeerEndpoint::bind(bind, bundle, TEST_GID, TrustMode::TofuOpen, metrics.clone()).unwrap();
    (endpoint, metrics, ipv6)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_round_trip_with_hybrid_handshake() {
    let (server_endpoint, server_metrics, _server_ipv6) = build_endpoint([0x42; 32], [0x33; 32]);
    let (client_endpoint, client_metrics, _client_ipv6) = build_endpoint([0x43; 32], [0x34; 32]);

    let server_addr = server_endpoint.local_addr().unwrap();

    // Server accept-loop task.
    let server_task = tokio::spawn(async move {
        let conn = accept(&server_endpoint)
            .await
            .expect("accept ok")
            .expect("incoming present");
        // Receive 3 frames: one of each tag.
        let mut frames = Vec::new();
        for _ in 0..3 {
            let frame = conn.recv_frame().await.unwrap().expect("frame present");
            frames.push(frame);
        }
        (server_endpoint, conn, frames)
    });

    // Client connect + send three frames.
    let client_conn = connect(&client_endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .expect("hybrid handshake succeeds");

    // RootAnnouncement
    let root_envelope = vec![0xAAu8; 128];
    client_conn
        .send_root_announcement(&root_envelope)
        .expect("send root ann ok");
    // PeerAdvertisement
    let peer_envelope = vec![0xBBu8; 256];
    client_conn
        .send_peer_advertisement(&peer_envelope)
        .expect("send peer ad ok");
    // Data (40-byte IPv6 header floor)
    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 0x60; // IPv6 version nibble
    client_conn.send_data(&ipv6).expect("send data ok");

    let (_server_endpoint, _server_conn, frames) =
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server task didn't time out")
            .expect("server task didn't panic");

    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].kind(), FrameKind::RootAnnouncement);
    assert_eq!(frames[0].body(), &root_envelope[..]);
    assert_eq!(frames[1].kind(), FrameKind::PeerAdvertisement);
    assert_eq!(frames[1].body(), &peer_envelope[..]);
    assert_eq!(frames[2].kind(), FrameKind::Data);
    assert_eq!(frames[2].body(), &ipv6[..]);

    // Positive counters.
    assert_eq!(client_metrics.quic_handshakes_succeeded_total(), 1);
    assert_eq!(server_metrics.quic_handshakes_succeeded_total(), 1);
    assert_eq!(
        client_metrics.inter_peer_frame_sent_total(FrameKind::RootAnnouncement),
        1,
    );
    assert_eq!(
        client_metrics.inter_peer_frame_sent_total(FrameKind::PeerAdvertisement),
        1,
    );
    assert_eq!(
        client_metrics.inter_peer_frame_sent_total(FrameKind::Data),
        1,
    );
    assert_eq!(
        server_metrics.inter_peer_frame_received_total(FrameKind::RootAnnouncement),
        1,
    );
    assert_eq!(
        server_metrics.inter_peer_frame_received_total(FrameKind::PeerAdvertisement),
        1,
    );
    assert_eq!(
        server_metrics.inter_peer_frame_received_total(FrameKind::Data),
        1,
    );

    // L27 negative-invariant assertions — every "no problem" path
    // is also asserted zero.
    assert_eq!(client_metrics.quic_handshakes_failed_total(), 0);
    assert_eq!(server_metrics.quic_handshakes_failed_total(), 0);
    assert_eq!(client_metrics.inter_peer_frame_unknown_tag_total(), 0);
    assert_eq!(server_metrics.inter_peer_frame_unknown_tag_total(), 0);
    assert_eq!(client_metrics.inter_peer_frame_decode_failed_total(), 0);
    assert_eq!(server_metrics.inter_peer_frame_decode_failed_total(), 0);
    assert_eq!(client_metrics.quic_datagram_send_failed_total(), 0);
    assert_eq!(server_metrics.quic_datagram_send_failed_total(), 0);
}

/// Two peers built from the same `long_term_seed` would produce two
/// certs with the same SubjectCN. That edge case isn't a protocol
/// concern (each peer holds its own private keys), but exercising the
/// handshake with two DIFFERENT identities is the realistic case.
/// This test is the regression guard against an accidental "same
/// keyset on both sides because seed unchanged in the fixture" bug.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn distinct_seeds_produce_distinct_ipv6_addresses() {
    let (_, _, ipv6_a) = build_endpoint([0x42; 32], [0x33; 32]);
    let (_, _, ipv6_b) = build_endpoint([0x43; 32], [0x34; 32]);
    assert_ne!(ipv6_a, ipv6_b);
}

/// Send a frame that decodes correctly (Data) — confirm receiver
/// returns a non-empty body and the body matches.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_frame_round_trip_preserves_payload_bytes() {
    let (server_endpoint, _server_metrics, _) = build_endpoint([0x42; 32], [0x33; 32]);
    let (client_endpoint, _, _) = build_endpoint([0x43; 32], [0x34; 32]);
    let server_addr = server_endpoint.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let conn = accept(&server_endpoint).await.unwrap().unwrap();
        conn.recv_frame().await.unwrap().unwrap()
    });

    let client_conn = connect(&client_endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .unwrap();

    // Build a recognisable 256-byte payload starting with a valid
    // IPv6 header.
    let mut ipv6 = vec![0u8; 256];
    ipv6[0] = 0x60;
    for (i, b) in ipv6.iter_mut().enumerate().skip(40) {
        *b = (i & 0xFF) as u8;
    }
    client_conn.send_data(&ipv6).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap();
    match received {
        ReceivedFrame::Data(body) => assert_eq!(body.as_ref(), &ipv6[..]),
        other => panic!("expected Data, got {other:?}"),
    }
}
