//! End-to-end IPv6 round-trip through a 3-node prudent-mesh
//! (Phase 2C.7, ADR-0054 close-out).
//!
//! `MESH_ROUTING.md §4.4` outbound + inbound flow exercised end-to-
//! end via:
//!
//! - [`MemoryTunDevice`] on each node (TUN device boundary —
//!   real-kernel `KernelTunDevice` is `#[ignore]`-gated per ADR-0052)
//! - [`prudent_mesh::quic::PeerEndpoint`] connecting peers over QUIC
//!   datagrams (ADR-0051) under the hybrid TLS configs (ADR-0049 /
//!   0050)
//! - [`StaticNextHopTable`] driving the data-plane forwarding
//!   decision (ADR-0054 — routing-protocol integration is post-2C)
//! - [`outbound_loop`] + [`inbound_loop_for_connection`] running as
//!   spawned tokio tasks per node
//!
//! Scenarios:
//!
//! 1. **2-node smoke** — direct A ↔ B exchange. Packet injected at
//!    A's TUN destined for B's IPv6 arrives at B's TUN with the
//!    same body. Counterpart from B → A also exercised.
//! 2. **3-node linear** — A ↔ B ↔ C with B as relay. Packet injected
//!    at A's TUN destined for C's IPv6 travels A → B → C and lands
//!    at C's TUN. The relay path is the spec's `MESH_ROUTING §4.4`
//!    "Forward" decision: B's inbound loop sees the Data frame,
//!    looks up the next hop, dispatches via `send_data` to its
//!    connection to C.
//!
//! L27 negative invariants: across all three nodes, the
//! `quic_handshakes_failed_total`, `inter_peer_frame_unknown_tag_total`,
//! `inter_peer_frame_decode_failed_total`, and `tun_invalid_packets_total`
//! counters must stay at zero throughout the test.

#![cfg(not(madsim))]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use std::sync::RwLock;

use prudent_core::address::{Ipv6Address, NetworkGid};
use prudent_core::identity::derive_keyset_from_seed;
use prudent_mesh::data_plane::{
    inbound_loop_for_connection, outbound_loop, NextHopTable, PeerConnections, StaticNextHopTable,
};
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::{accept, connect, PeerEndpoint};
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};
use prudent_mesh::tun::{MemoryTunControl, MemoryTunDevice};

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

struct Node {
    address: Ipv6Address,
    endpoint: PeerEndpoint,
    tun: Arc<MemoryTunDevice>,
    tun_control: MemoryTunControl,
    metrics: Arc<MeshMetrics>,
}

fn build_node(long_term_seed: [u8; 32], tls_seed: [u8; 32]) -> Node {
    let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
    let now: u64 = 1_900_000_000;
    let params = HybridCertParams {
        not_before_unix_secs: 1_600_000_000,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_mldsa_seed: tls_seed,
    };
    let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params).unwrap();
    let address = bundle.ipv6_address;
    let metrics = MeshMetrics::arc();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let endpoint =
        PeerEndpoint::bind(bind, bundle, TEST_GID, TrustMode::TofuOpen, metrics.clone()).unwrap();
    let (tun, tun_control) = MemoryTunDevice::new();
    Node {
        address,
        endpoint,
        tun,
        tun_control,
        metrics,
    }
}

fn ipv6_packet(src: Ipv6Address, dest: Ipv6Address, payload: &[u8]) -> Vec<u8> {
    let total_len = 40 + payload.len();
    let mut p = vec![0u8; total_len];
    p[0] = 0x60;
    // Payload Length (bytes 4..6, network byte order)
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = 59; // Next Header: no next
    p[7] = 64; // Hop Limit
    p[8..24].copy_from_slice(&src.0);
    p[24..40].copy_from_slice(&dest.0);
    p[40..].copy_from_slice(payload);
    p
}

/// Helper: wait for `expected` to appear on `control.recv_inbound()`
/// within `timeout`. Returns the received bytes if matched, panics
/// on timeout.
async fn expect_tun_inbound(
    control: &mut MemoryTunControl,
    expected: &[u8],
    timeout: Duration,
) -> Vec<u8> {
    let received = tokio::time::timeout(timeout, control.recv_inbound())
        .await
        .expect("inbound TUN didn't yield within timeout")
        .expect("inbound TUN channel closed unexpectedly");
    assert_eq!(received, expected, "TUN-delivered bytes diverged");
    received
}

/// Spawn the forwarder loops for one node, given its set of peer
/// connections (pre-established by the test driver).
fn spawn_forwarder<N>(
    tun: Arc<MemoryTunDevice>,
    next_hop: Arc<N>,
    peer_connections: PeerConnections,
    metrics: Arc<MeshMetrics>,
) where
    N: NextHopTable,
{
    let nh_out = Arc::clone(&next_hop);
    let conns_out = Arc::clone(&peer_connections);
    let metrics_out = Arc::clone(&metrics);
    tokio::spawn(async move {
        // Ignore the Result — when the test completes and the
        // node drops, the loop exits with TunError / QuicError.
        let _ = outbound_loop(tun, nh_out, conns_out, metrics_out).await;
    });
}

fn spawn_inbound(
    conn: prudent_mesh::quic::PeerConnection,
    tun: Arc<MemoryTunDevice>,
    next_hop: Arc<StaticNextHopTable>,
    peer_connections: PeerConnections,
    metrics: Arc<MeshMetrics>,
) {
    tokio::spawn(async move {
        let _ = inbound_loop_for_connection(
            conn,
            tun,
            next_hop,
            peer_connections,
            metrics,
            |_control_frame| {
                // 2C.7 does not consume control-plane frames; the
                // routing-protocol layer is not wired through the
                // data plane yet (post-2C).
            },
        )
        .await;
    });
}

/// 2-node smoke: A ↔ B direct exchange in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_node_direct_round_trip() {
    let mut node_a = build_node([0x11; 32], [0xAA; 32]);
    let mut node_b = build_node([0x22; 32], [0xBB; 32]);
    let addr_a = node_a.address;
    let addr_b = node_b.address;
    assert_ne!(addr_a, addr_b);

    // Route tables: each side knows about the other as a direct peer.
    let mut routes_a = HashMap::new();
    routes_a.insert(addr_b, addr_b);
    let table_a = Arc::new(StaticNextHopTable::new(addr_a, routes_a));

    let mut routes_b = HashMap::new();
    routes_b.insert(addr_a, addr_a);
    let table_b = Arc::new(StaticNextHopTable::new(addr_b, routes_b));

    let conns_a: PeerConnections = Arc::new(RwLock::new(HashMap::new()));
    let conns_b: PeerConnections = Arc::new(RwLock::new(HashMap::new()));

    // Establish QUIC: A connects to B.
    let server_addr = node_b.endpoint.local_addr().unwrap();
    let endpoint_b_for_accept = node_b.endpoint.clone();
    let accept_task =
        tokio::spawn(async move { accept(&endpoint_b_for_accept).await.unwrap().unwrap() });
    let a_to_b = connect(&node_a.endpoint, server_addr, "peer.b")
        .await
        .unwrap();
    let b_from_a = accept_task.await.unwrap();

    // Wire connections into the per-node maps.
    conns_a
        .write()
        .expect("conns poisoned")
        .insert(addr_b, a_to_b.clone());
    conns_b
        .write()
        .expect("conns poisoned")
        .insert(addr_a, b_from_a.clone());

    // Spawn forwarder loops.
    spawn_forwarder(
        Arc::clone(&node_a.tun),
        Arc::clone(&table_a),
        Arc::clone(&conns_a),
        Arc::clone(&node_a.metrics),
    );
    spawn_forwarder(
        Arc::clone(&node_b.tun),
        Arc::clone(&table_b),
        Arc::clone(&conns_b),
        Arc::clone(&node_b.metrics),
    );
    spawn_inbound(
        a_to_b,
        Arc::clone(&node_a.tun),
        Arc::clone(&table_a),
        Arc::clone(&conns_a),
        Arc::clone(&node_a.metrics),
    );
    spawn_inbound(
        b_from_a,
        Arc::clone(&node_b.tun),
        Arc::clone(&table_b),
        Arc::clone(&conns_b),
        Arc::clone(&node_b.metrics),
    );

    // A → B: inject a packet at A's TUN destined for B.
    let payload_ab = b"hello, B from A";
    let packet_ab = ipv6_packet(addr_a, addr_b, payload_ab);
    node_a
        .tun_control
        .inject_outbound(packet_ab.clone())
        .await
        .unwrap();
    expect_tun_inbound(&mut node_b.tun_control, &packet_ab, Duration::from_secs(5)).await;

    // B → A: inject a packet at B's TUN destined for A.
    let payload_ba = b"hello back, A from B";
    let packet_ba = ipv6_packet(addr_b, addr_a, payload_ba);
    node_b
        .tun_control
        .inject_outbound(packet_ba.clone())
        .await
        .unwrap();
    expect_tun_inbound(&mut node_a.tun_control, &packet_ba, Duration::from_secs(5)).await;

    // Positive forwarding counters: each node sent one packet (Forward)
    // and received one (Local). Metrics verify the loops completed
    // the full outbound → QUIC → inbound → TUN path in both directions.
    //
    // The inbound Local-path counters (`forwarding_local`,
    // `tun_packets_written`) are bumped by the forwarder task AFTER
    // `tun.write_packet().await` returns — the same write the
    // `expect_tun_inbound` calls above observed — so they can lag the
    // observed delivery by a scheduler tick. Poll until they settle
    // before the exact-count asserts, which otherwise race on a
    // contended CI runner.
    let counter_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < counter_deadline
        && !(node_a.metrics.forwarding_local_total() >= 1
            && node_a.metrics.tun_packets_written_total() >= 1
            && node_b.metrics.forwarding_local_total() >= 1
            && node_b.metrics.tun_packets_written_total() >= 1)
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node_a.metrics.forwarding_forward_total(), 1);
    assert_eq!(node_a.metrics.forwarding_local_total(), 1);
    assert_eq!(node_a.metrics.tun_packets_received_total(), 1);
    assert_eq!(node_a.metrics.tun_packets_written_total(), 1);
    assert_eq!(node_b.metrics.forwarding_forward_total(), 1);
    assert_eq!(node_b.metrics.forwarding_local_total(), 1);
    assert_eq!(node_b.metrics.tun_packets_received_total(), 1);
    assert_eq!(node_b.metrics.tun_packets_written_total(), 1);

    // L27 negatives.
    for m in [&node_a.metrics, &node_b.metrics] {
        assert_eq!(m.quic_handshakes_failed_total(), 0);
        assert_eq!(m.inter_peer_frame_unknown_tag_total(), 0);
        assert_eq!(m.inter_peer_frame_decode_failed_total(), 0);
        assert_eq!(m.tun_invalid_packets_total(), 0);
        assert_eq!(m.data_frames_malformed_total(), 0);
        assert_eq!(m.forwarding_drop_total(), 0);
    }
}

/// 3-node linear: A ↔ B ↔ C. A sends a packet to C; B relays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_node_linear_relay_to_c() {
    let mut node_a = build_node([0x11; 32], [0xAA; 32]);
    let node_b = build_node([0x22; 32], [0xBB; 32]);
    let mut node_c = build_node([0x33; 32], [0xCC; 32]);
    let addr_a = node_a.address;
    let addr_b = node_b.address;
    let addr_c = node_c.address;
    assert_ne!(addr_a, addr_b);
    assert_ne!(addr_b, addr_c);
    assert_ne!(addr_a, addr_c);

    // Routes:
    // A: {B → B (direct), C → B (via relay)}
    // B: {A → A (direct), C → C (direct)}
    // C: {A → B (via relay), B → B (direct)}
    let mut routes_a = HashMap::new();
    routes_a.insert(addr_b, addr_b);
    routes_a.insert(addr_c, addr_b); // relay through B
    let table_a = Arc::new(StaticNextHopTable::new(addr_a, routes_a));

    let mut routes_b = HashMap::new();
    routes_b.insert(addr_a, addr_a);
    routes_b.insert(addr_c, addr_c);
    let table_b = Arc::new(StaticNextHopTable::new(addr_b, routes_b));

    let mut routes_c = HashMap::new();
    routes_c.insert(addr_b, addr_b);
    routes_c.insert(addr_a, addr_b); // relay through B
    let table_c = Arc::new(StaticNextHopTable::new(addr_c, routes_c));

    let conns_a: PeerConnections = Arc::new(RwLock::new(HashMap::new()));
    let conns_b: PeerConnections = Arc::new(RwLock::new(HashMap::new()));
    let conns_c: PeerConnections = Arc::new(RwLock::new(HashMap::new()));

    // Establish two QUIC connections: A↔B and C↔B.
    let b_addr_sock = node_b.endpoint.local_addr().unwrap();
    let endpoint_b_for_a = node_b.endpoint.clone();
    let endpoint_b_for_c = node_b.endpoint.clone();
    // Accept twice on B (one for each incoming connection).
    let accept_b_from_a =
        tokio::spawn(async move { accept(&endpoint_b_for_a).await.unwrap().unwrap() });
    let a_to_b = connect(&node_a.endpoint, b_addr_sock, "peer.b")
        .await
        .unwrap();
    let b_from_a = accept_b_from_a.await.unwrap();

    let accept_b_from_c =
        tokio::spawn(async move { accept(&endpoint_b_for_c).await.unwrap().unwrap() });
    let c_to_b = connect(&node_c.endpoint, b_addr_sock, "peer.b")
        .await
        .unwrap();
    let b_from_c = accept_b_from_c.await.unwrap();

    // Wire connections.
    conns_a
        .write()
        .expect("conns poisoned")
        .insert(addr_b, a_to_b.clone());
    conns_b
        .write()
        .expect("conns poisoned")
        .insert(addr_a, b_from_a.clone());
    conns_b
        .write()
        .expect("conns poisoned")
        .insert(addr_c, b_from_c.clone());
    conns_c
        .write()
        .expect("conns poisoned")
        .insert(addr_b, c_to_b.clone());

    // Spawn forwarder loops on all three nodes.
    spawn_forwarder(
        Arc::clone(&node_a.tun),
        Arc::clone(&table_a),
        Arc::clone(&conns_a),
        Arc::clone(&node_a.metrics),
    );
    spawn_forwarder(
        Arc::clone(&node_b.tun),
        Arc::clone(&table_b),
        Arc::clone(&conns_b),
        Arc::clone(&node_b.metrics),
    );
    spawn_forwarder(
        Arc::clone(&node_c.tun),
        Arc::clone(&table_c),
        Arc::clone(&conns_c),
        Arc::clone(&node_c.metrics),
    );
    // Inbound loops on every connection-bearing side.
    spawn_inbound(
        a_to_b,
        Arc::clone(&node_a.tun),
        Arc::clone(&table_a),
        Arc::clone(&conns_a),
        Arc::clone(&node_a.metrics),
    );
    spawn_inbound(
        b_from_a,
        Arc::clone(&node_b.tun),
        Arc::clone(&table_b),
        Arc::clone(&conns_b),
        Arc::clone(&node_b.metrics),
    );
    spawn_inbound(
        b_from_c,
        Arc::clone(&node_b.tun),
        Arc::clone(&table_b),
        Arc::clone(&conns_b),
        Arc::clone(&node_b.metrics),
    );
    spawn_inbound(
        c_to_b,
        Arc::clone(&node_c.tun),
        Arc::clone(&table_c),
        Arc::clone(&conns_c),
        Arc::clone(&node_c.metrics),
    );

    // ADR-0077 loop guard 2: B is an intermediate router, so it
    // decrements the IPv6 hop limit by one when relaying. The packet
    // delivered at the far end therefore differs from the injected one
    // only in byte 7 (hop limit 64 → 63). A is the source host (no
    // decrement on origination) and C delivers locally (no decrement),
    // so exactly one decrement — B's relay — is observed.
    let decremented = |mut p: Vec<u8>| {
        p[7] -= 1;
        p
    };

    // A → C (relayed via B).
    let payload_ac = b"ping6 from A to C, relayed by B";
    let packet_ac = ipv6_packet(addr_a, addr_c, payload_ac);
    node_a
        .tun_control
        .inject_outbound(packet_ac.clone())
        .await
        .unwrap();
    expect_tun_inbound(
        &mut node_c.tun_control,
        &decremented(packet_ac.clone()),
        Duration::from_secs(5),
    )
    .await;

    // C → A (return path, also relayed via B).
    let payload_ca = b"pong6 reply from C, via B";
    let packet_ca = ipv6_packet(addr_c, addr_a, payload_ca);
    node_c
        .tun_control
        .inject_outbound(packet_ca.clone())
        .await
        .unwrap();
    expect_tun_inbound(
        &mut node_a.tun_control,
        &decremented(packet_ca.clone()),
        Duration::from_secs(5),
    )
    .await;

    // Sanity: B's forward counter saw both directions; A and C
    // mostly recorded Local + (one sent per direction). The Local-path
    // `tun_packets_written` counters lag the observed TUN delivery by a
    // scheduler tick (see the counter note in the round-trip test
    // above), so poll until they settle before asserting.
    let counter_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < counter_deadline
        && !(node_a.metrics.tun_packets_written_total() >= 1
            && node_c.metrics.tun_packets_written_total() >= 1)
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        node_b.metrics.forwarding_forward_total() >= 2,
        "B must have forwarded at least the A→C and C→A packets",
    );
    assert!(node_a.metrics.tun_packets_written_total() >= 1);
    assert!(node_c.metrics.tun_packets_written_total() >= 1);

    // L27 negatives across all 3 nodes.
    for m in [&node_a.metrics, &node_b.metrics, &node_c.metrics] {
        assert_eq!(m.quic_handshakes_failed_total(), 0);
        assert_eq!(m.inter_peer_frame_unknown_tag_total(), 0);
        assert_eq!(m.inter_peer_frame_decode_failed_total(), 0);
        assert_eq!(m.tun_invalid_packets_total(), 0);
        assert_eq!(m.data_frames_malformed_total(), 0);
        // A and C never originate a Forward (they're not relays);
        // B does. None of them ever Drop a packet in this test.
        assert_eq!(m.forwarding_drop_total(), 0);
    }
}
