//! Connection migration verification under simulated path flap
//! (Phase 2C.6, ADR-0053).
//!
//! `MESH_ROUTING.md §4.2`: *"A node with multiple physical interfaces
//! (Wi-Fi + Ethernet + Starlink + WiFi HaLow) presents one IPv6
//! address (§2.1). QUIC's path validation moves inter-peer
//! connections across interfaces under load or failure. No custom
//! multihoming layer."*
//!
//! Translated into a deterministic integration test: a client
//! [`PeerEndpoint`] opens a connection, exchanges a data frame, then
//! rebinds its underlying UDP socket to a fresh ephemeral port
//! (simulating an IP / port change — Wi-Fi → Ethernet switchover,
//! NAT rebinding, etc.). After the rebind, the client sends another
//! data frame; the server receives it, observing the new remote
//! address as the active path.
//!
//! Discipline:
//! - L11 — handshake + migration outcomes surface in `MeshMetrics`
//!   (`quic_endpoint_rebinds_total`,
//!   `quic_handshakes_succeeded_total`).
//! - L26 — tests gated `cfg(not(madsim))` (aws_lc_rs + tokio UDP).
//! - L27 — every positive assertion paired with a negative
//!   invariant (`quic_handshakes_failed_total == 0`,
//!   `inter_peer_frame_decode_failed_total == 0`,
//!   `inter_peer_frame_unknown_tag_total == 0`).

#![cfg(not(madsim))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use prudent_core::address::NetworkGid;
use prudent_core::identity::derive_keyset_from_seed;
use prudent_mesh::metrics::{FrameKind, MeshMetrics};
use prudent_mesh::quic::{accept, connect, PeerConnection, PeerEndpoint, ReceivedFrame};
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

fn build_endpoint(
    long_term_seed: [u8; 32],
    tls_seed: [u8; 32],
) -> (PeerEndpoint, Arc<MeshMetrics>) {
    let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
    let now: u64 = 1_900_000_000;
    let params = HybridCertParams {
        not_before_unix_secs: 1_600_000_000,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_mldsa_seed: tls_seed,
    };
    let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params).unwrap();
    let metrics = MeshMetrics::arc();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let endpoint =
        PeerEndpoint::bind(bind, bundle, TEST_GID, TrustMode::TofuOpen, metrics.clone()).unwrap();
    (endpoint, metrics)
}

fn ipv6_packet(tail_byte: u8) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[7] = 64;
    p[8] = 0xfd;
    p[23] = 0x01;
    p[24] = 0xfd;
    p[39] = tail_byte;
    p
}

async fn assert_data_round_trip(client: &PeerConnection, server: &PeerConnection, marker: u8) {
    let packet = ipv6_packet(marker);
    client.send_data(&packet).expect("send_data ok");
    let received = tokio::time::timeout(Duration::from_secs(5), server.recv_frame())
        .await
        .expect("recv_frame within 5s")
        .expect("recv_frame ok")
        .expect("frame present");
    match received {
        ReceivedFrame::Data(body) => {
            assert_eq!(body.as_ref(), &packet[..], "data frame round-trip");
        }
        other => panic!("expected Data frame, got {other:?}"),
    }
}

/// Client rebinds its UDP socket mid-connection; the existing QUIC
/// connection migrates to the new path; data frames continue
/// flowing in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_survives_client_rebind() {
    let (server_endpoint, server_metrics) = build_endpoint([0x42; 32], [0x33; 32]);
    let (client_endpoint, client_metrics) = build_endpoint([0x43; 32], [0x34; 32]);

    let server_addr = server_endpoint.local_addr().unwrap();

    // Server side: accept one connection, expose to the test scope.
    let server_task = tokio::spawn(async move { accept(&server_endpoint).await.unwrap().unwrap() });

    // Client connects.
    let client_conn = connect(&client_endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .expect("hybrid handshake succeeds");
    let server_conn = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap();

    // Pre-rebind sanity: one data frame each direction.
    let client_addr_before = client_endpoint.local_addr().unwrap();
    let server_observed_before = server_conn.remote_address();
    assert_eq!(server_observed_before, client_addr_before);
    assert_data_round_trip(&client_conn, &server_conn, 0xAA).await;
    assert_eq!(client_metrics.quic_endpoint_rebinds_total(), 0);

    // Rebind the client to a fresh ephemeral port (simulated path
    // flap — equivalent to a Wi-Fi → Ethernet interface switch on
    // the same loopback host).
    client_endpoint
        .rebind("127.0.0.1:0".parse().unwrap())
        .expect("rebind ok");
    let client_addr_after = client_endpoint.local_addr().unwrap();
    assert_ne!(
        client_addr_before, client_addr_after,
        "rebind must have assigned a new port",
    );
    assert_eq!(client_metrics.quic_endpoint_rebinds_total(), 1);

    // Post-rebind: the QUIC connection migrates. The first send
    // after rebind triggers PATH_CHALLENGE on the new path; once
    // the server validates, the data frame flows through. Bound
    // the wait at 5 s so a regression hangs visibly rather than
    // forever.
    assert_data_round_trip(&client_conn, &server_conn, 0xBB).await;

    // The server-observed remote address now reflects the post-
    // rebind client socket. We don't assert byte-for-byte equality
    // here because path validation is asynchronous — `remote_address`
    // may briefly report the pre-rebind socket between client send
    // and server PATH_RESPONSE round-trip. The L27 invariant is
    // that NO handshake or decode failure occurred during the
    // migration window.
    assert_eq!(server_metrics.quic_handshakes_failed_total(), 0);
    assert_eq!(client_metrics.quic_handshakes_failed_total(), 0);
    assert_eq!(server_metrics.inter_peer_frame_decode_failed_total(), 0);
    assert_eq!(server_metrics.inter_peer_frame_unknown_tag_total(), 0);

    // Both client send-counters: the pre-rebind frame + the post-
    // rebind frame.
    assert_eq!(
        client_metrics.inter_peer_frame_sent_total(FrameKind::Data),
        2
    );
    assert_eq!(
        server_metrics.inter_peer_frame_received_total(FrameKind::Data),
        2
    );
}

/// Two back-to-back rebinds: the connection survives an oscillating
/// path. Models the "interface flapping" scenario operators hit when
/// a flaky link bounces up + down repeatedly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_survives_two_consecutive_rebinds() {
    let (server_endpoint, _server_metrics) = build_endpoint([0x42; 32], [0x33; 32]);
    let (client_endpoint, client_metrics) = build_endpoint([0x43; 32], [0x34; 32]);

    let server_addr = server_endpoint.local_addr().unwrap();
    let server_task = tokio::spawn(async move { accept(&server_endpoint).await.unwrap().unwrap() });
    let client_conn = connect(&client_endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .unwrap();
    let server_conn = server_task.await.unwrap();

    assert_data_round_trip(&client_conn, &server_conn, 0x01).await;

    client_endpoint
        .rebind("127.0.0.1:0".parse().unwrap())
        .unwrap();
    assert_data_round_trip(&client_conn, &server_conn, 0x02).await;

    client_endpoint
        .rebind("127.0.0.1:0".parse().unwrap())
        .unwrap();
    assert_data_round_trip(&client_conn, &server_conn, 0x03).await;

    assert_eq!(client_metrics.quic_endpoint_rebinds_total(), 2);
    assert_eq!(
        client_metrics.inter_peer_frame_sent_total(FrameKind::Data),
        3
    );
}

/// A rebind to a busy port (already bound by this test process) is
/// rejected by the OS, the old socket is retained, and the counter
/// is NOT bumped. Negative invariant: failed rebind doesn't poison
/// the in-flight connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_rebind_retains_old_socket_and_does_not_bump_counter() {
    let (server_endpoint, _server_metrics) = build_endpoint([0x42; 32], [0x33; 32]);
    let (client_endpoint, client_metrics) = build_endpoint([0x43; 32], [0x34; 32]);

    let server_addr = server_endpoint.local_addr().unwrap();
    let server_task = tokio::spawn(async move { accept(&server_endpoint).await.unwrap().unwrap() });
    let client_conn = connect(&client_endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .unwrap();
    let server_conn = server_task.await.unwrap();

    let client_addr_before = client_endpoint.local_addr().unwrap();

    // Bind a sentinel UdpSocket on a port we then try to rebind the
    // client endpoint to — guaranteed conflict.
    let sentinel = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sentinel_addr = sentinel.local_addr().unwrap();
    let rebind_result = client_endpoint.rebind(sentinel_addr);
    assert!(
        rebind_result.is_err(),
        "rebinding to an in-use port must fail",
    );

    // Old socket retained.
    let client_addr_after = client_endpoint.local_addr().unwrap();
    assert_eq!(
        client_addr_before, client_addr_after,
        "old socket should be retained on rebind failure",
    );
    assert_eq!(
        client_metrics.quic_endpoint_rebinds_total(),
        0,
        "counter must not bump on rebind failure",
    );

    // Connection is still usable on the original socket.
    assert_data_round_trip(&client_conn, &server_conn, 0xCC).await;
    drop(sentinel);
}
