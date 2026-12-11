//! End-to-end inter-peer QUIC round-trip (Phase 2C.4, ADR-0051).
//!
//! Two `PeerEndpoint`s on `127.0.0.1` ephemeral ports complete a real
//! hybrid TLS 1.3 handshake (X25519MLKEM768 KEX, hybrid Ed25519+
//! ML-DSA-44 self-signed cert with full L15 binding verify) and
//! exchange framed inter-peer frames: control frames (RootAnnouncement,
//! PeerAdvertisement) over QUIC uni streams and Data over a QUIC
//! datagram (ADR-0076 — control frames carry hybrid PQ signatures that
//! exceed the datagram MTU, so they ride reliable streams).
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
        not_before_unix_secs: 1_600_000_000,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_mldsa_seed: tls_seed,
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

    // Server accept-loop task. Control frames (RootAnnouncement,
    // PeerAdvertisement) arrive over uni streams and Data over a
    // datagram (ADR-0076), so drain BOTH carriers until all three are
    // in. Cross-carrier arrival order is nondeterministic.
    let server_task = tokio::spawn(async move {
        let conn = accept(&server_endpoint)
            .await
            .expect("accept ok")
            .expect("incoming present");
        let mut frames = Vec::new();
        while frames.len() < 3 {
            tokio::select! {
                datagram = conn.recv_frame() => {
                    if let Some(f) = datagram.unwrap() {
                        frames.push(f);
                    }
                }
                accepted = conn.accept_control_stream() => {
                    if let Some(mut stream) = accepted.unwrap() {
                        frames.push(conn.read_control_frame(&mut stream).await.unwrap());
                    }
                }
            }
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
    // Match by kind, not arrival index — the two carriers (stream +
    // datagram) deliver in nondeterministic relative order.
    let find = |k: FrameKind| {
        frames
            .iter()
            .find(|f| f.kind() == k)
            .unwrap_or_else(|| panic!("missing {k:?} frame"))
    };
    assert_eq!(find(FrameKind::RootAnnouncement).body(), &root_envelope[..]);
    assert_eq!(
        find(FrameKind::PeerAdvertisement).body(),
        &peer_envelope[..]
    );
    assert_eq!(find(FrameKind::Data).body(), &ipv6[..]);

    // Control-frame sends are spawned (ADR-0076), so their per-FrameKind
    // sent counters bump asynchronously after the uni-stream finishes.
    // Poll briefly rather than racing the spawn. Data is a synchronous
    // datagram send, so its counter is already set.
    for _ in 0..200 {
        if client_metrics.inter_peer_frame_sent_total(FrameKind::RootAnnouncement) == 1
            && client_metrics.inter_peer_frame_sent_total(FrameKind::PeerAdvertisement) == 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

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
    assert_eq!(client_metrics.quic_stream_send_failed_total(), 0);
    assert_eq!(server_metrics.quic_stream_send_failed_total(), 0);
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

/// ADR-0078 M3.3c — a `GroupFrame` rides the production framing → QUIC
/// uni-stream → receive path and decodes back to the same envelope.
///
/// The group channel carries MLS handshake/ciphertext that can exceed the
/// datagram MTU, so `send_group` uses a reliable uni stream (ADR-0076
/// control-class carrier). This exercises the wire plumbing end to end —
/// `GroupFrame::encode` → `encode_group_frame` (tag 0x07) → uni stream →
/// `decode_frame` → `ReceivedFrame::Group` → `GroupFrame::decode` — with no
/// MLS or `group` feature required (the wire layer is always-on).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_frame_round_trip_over_quic_uni_stream() {
    use prudent_core::identity::PubkeyThumbprint;
    use prudent_core::routing::group::GroupFrame;

    let (server_endpoint, server_metrics, _) = build_endpoint([0x42; 32], [0x33; 32]);
    let (client_endpoint, client_metrics, _) = build_endpoint([0x43; 32], [0x34; 32]);
    let server_addr = server_endpoint.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let conn = accept(&server_endpoint).await.unwrap().unwrap();
        // GroupFrame rides a uni stream (ADR-0076), not a datagram.
        let mut stream = conn
            .accept_control_stream()
            .await
            .unwrap()
            .expect("control stream present");
        conn.read_control_frame(&mut stream).await.unwrap()
    });

    let client_conn = connect(&client_endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .unwrap();

    // A representative envelope: 600-byte ciphertext (MLS-message-sized, well
    // over the datagram MTU), non-empty member_set_ref.
    let frame = GroupFrame {
        group_id: [0x6D; 32],
        epoch: 7,
        sender_thumbprint: PubkeyThumbprint([0xA1; 32]),
        member_set_ref: vec![0xC0, 0xFF, 0xEE],
        ciphertext: vec![0x99; 600],
    };
    let body = frame.encode();
    client_conn.send_group(&body).expect("send_group ok");

    let received = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task didn't time out")
        .expect("server task didn't panic");

    match received {
        ReceivedFrame::Group(bytes) => {
            assert_eq!(bytes.as_ref(), &body[..], "wire body preserved");
            let decoded = GroupFrame::decode(&bytes).expect("GroupFrame decodes off the wire");
            assert_eq!(decoded, frame, "envelope survives the full wire round-trip");
        }
        other => panic!("expected Group, got {other:?}"),
    }

    // Control-frame sends are spawned (ADR-0076); poll for the async counter.
    for _ in 0..200 {
        if client_metrics.inter_peer_frame_sent_total(FrameKind::Group) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        client_metrics.inter_peer_frame_sent_total(FrameKind::Group),
        1,
    );
    assert_eq!(
        server_metrics.inter_peer_frame_received_total(FrameKind::Group),
        1,
    );

    // Handshake completed exactly once, no failures — asserted on the path this
    // test exercises (its own carrier), not left to the sibling datagram test.
    assert_eq!(client_metrics.quic_handshakes_succeeded_total(), 1);
    assert_eq!(server_metrics.quic_handshakes_succeeded_total(), 1);

    // L27 negative invariants — every "no problem" path asserted zero, on BOTH
    // endpoints (a server-side stream-send failure on the group-frame carrier
    // must not hide behind a client-only check).
    assert_eq!(client_metrics.quic_handshakes_failed_total(), 0);
    assert_eq!(server_metrics.quic_handshakes_failed_total(), 0);
    assert_eq!(client_metrics.inter_peer_frame_unknown_tag_total(), 0);
    assert_eq!(server_metrics.inter_peer_frame_unknown_tag_total(), 0);
    assert_eq!(client_metrics.inter_peer_frame_decode_failed_total(), 0);
    assert_eq!(server_metrics.inter_peer_frame_decode_failed_total(), 0);
    assert_eq!(
        client_metrics.inter_peer_frame_send_failed_total(FrameKind::Group),
        0
    );
    assert_eq!(
        server_metrics.inter_peer_frame_send_failed_total(FrameKind::Group),
        0
    );
    assert_eq!(client_metrics.quic_stream_send_failed_total(), 0);
    assert_eq!(server_metrics.quic_stream_send_failed_total(), 0);
}
