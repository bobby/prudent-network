//! Integration test for 3-D.3b.2 — `run_runtime`'s outbound TUN
//! → QUIC data path.
//!
//! Spawns two `run_runtime` instances in-process against real
//! `PeerEndpoint`s + `MemoryTunDevice`s. daemon-B bootstrap-connects
//! to daemon-A, then a test-controlled IPv6 packet is injected at
//! daemon-B's TUN destined for daemon-A's L15 IPv6. Verifies that
//! daemon-B's data-plane outbound loop:
//!
//!   1. reads the packet from its TUN,
//!   2. consults `DirectPeersNextHopTable` (live-keyed from
//!      `QuicPeerLinks`) which routes daemon-A's IPv6 as
//!      `Forward(a_ipv6)`,
//!   3. dispatches the packet over the QUIC `PeerConnection` as a
//!      `Data` frame.
//!
//! Daemon-A's side: the `Data` frame arrives on the QUIC peer
//! receive path (visible via `inter_peer_frame_received_total(
//! FrameKind::Data)`), but 3-D.3b.2 has not yet integrated
//! `inbound_loop_for_connection` into the per-peer inbound task —
//! `translate_received_frame` still drops `Data`. The end-to-end
//! TUN-round-trip (and the ping6 assertion) lands in 3-D.3b.3 +
//! 3-D.3b.4.
//!
//! Negative invariants (L27): no encode-failures, no decode-failures,
//! no `tun_invalid_packets`, no `forwarding_drop` on daemon-B (the
//! packet should route as `Forward`, not `Drop`).

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use prudent_core::address::{derive_address_rfc4193, Ipv6Address, NetworkGid};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::bootstrap::BootstrapPeer;
use prudent_mesh::daemon::runtime::run_runtime;
use prudent_mesh::metrics::{FrameKind, MeshMetrics};
use prudent_mesh::quic::PeerEndpoint;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};
use prudent_mesh::tun::{MemoryTunDevice, NoOpTunDevice};
use tokio::sync::broadcast;
use tokio::time::timeout;

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

const DAEMON_A_SEED: [u8; 32] = [0xD1; 32];
const DAEMON_A_TLS_SEED: [u8; 32] = [0xD2; 32];
const DAEMON_B_SEED: [u8; 32] = [0xD3; 32];
const DAEMON_B_TLS_SEED: [u8; 32] = [0xD4; 32];

struct Daemon {
    endpoint: PeerEndpoint,
    metrics: Arc<MeshMetrics>,
    secrets: prudent_core::identity::SecretKeyBundle,
    self_keyset: KeySetBytes,
    thumb: PubkeyThumbprint,
    address: Ipv6Address,
}

fn build_daemon(long_term_seed: [u8; 32], tls_seed: [u8; 32]) -> Daemon {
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
    let self_keyset = KeySetBytes::from(&keyset);
    let address = derive_address_rfc4193(TEST_GID, &self_keyset).unwrap();
    let metrics = MeshMetrics::arc();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let endpoint =
        PeerEndpoint::bind(bind, bundle, TEST_GID, TrustMode::TofuOpen, metrics.clone()).unwrap();
    Daemon {
        endpoint,
        metrics,
        secrets,
        self_keyset,
        thumb,
        address,
    }
}

/// Build a minimal IPv6 packet with the given src/dest addresses.
/// 40-byte header + 1-byte marker payload.
fn ipv6_packet(src: Ipv6Address, dest: Ipv6Address, marker: u8) -> Vec<u8> {
    let mut p = vec![0u8; 41];
    p[0] = 0x60; // version nibble
    p[4] = 0; // payload length high byte
    p[5] = 1; // payload length low byte = 1
    p[6] = 59; // next header = no-next (just for shape)
    p[7] = 64; // hop limit
    p[8..24].copy_from_slice(&src.0);
    p[24..40].copy_from_slice(&dest.0);
    p[40] = marker;
    p
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_runtime_outbound_loop_forwards_tun_packets_over_quic() {
    let daemon_a = build_daemon(DAEMON_A_SEED, DAEMON_A_TLS_SEED);
    let daemon_b = build_daemon(DAEMON_B_SEED, DAEMON_B_TLS_SEED);
    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let a_ipv6 = daemon_a.address;
    let b_ipv6 = daemon_b.address;

    // daemon-A uses a NoOpTunDevice — its data-plane outbound loop
    // would block on read forever; we don't care because in this
    // test daemon-A is just the receive target. inbound `Data`
    // frames are visible via the per-FrameKind received counter.
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_a.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        a_shutdown_rx,
    ));

    // daemon-B has a MemoryTunDevice that we'll inject the test
    // packet into via the matching MemoryTunControl.
    let (b_tun, b_tun_control) = MemoryTunDevice::new();
    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("test daemon-A".into()),
    }];
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        Arc::clone(&b_tun),
        Arc::clone(&daemon_b.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // Wait for daemon-B to register daemon-A as a connected peer
    // (the bootstrap loop's handshake → handle_accepted_connection
    // path). production_peer_connected_total on daemon-B == 1 is
    // the canonical "peer registered" signal.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut b_saw_peer = false;
    while Instant::now() < deadline {
        if daemon_b.metrics.production_peer_connected_total() >= 1 {
            b_saw_peer = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        b_saw_peer,
        "daemon-B never registered daemon-A as a peer (bootstrap attempts={}, failures={})",
        daemon_b
            .metrics
            .production_bootstrap_connect_attempts_total(),
        daemon_b
            .metrics
            .production_bootstrap_connect_failures_total(),
    );

    // Inject an IPv6 packet at daemon-B's TUN destined for
    // daemon-A's L15 IPv6. The outbound loop should pick it up,
    // route it as Forward(a_ipv6), and dispatch a Data frame over
    // the QUIC connection.
    let packet = ipv6_packet(b_ipv6, a_ipv6, 0xAB);
    b_tun_control
        .inject_outbound(packet.clone())
        .await
        .expect("inject_outbound ok");

    // Poll daemon-A's metrics for the received Data frame.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut a_saw_data = false;
    while Instant::now() < deadline {
        if daemon_a
            .metrics
            .inter_peer_frame_received_total(FrameKind::Data)
            >= 1
        {
            a_saw_data = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        a_saw_data,
        "daemon-A never received a Data frame; daemon-B sent_total = {}",
        daemon_b
            .metrics
            .inter_peer_frame_sent_total(FrameKind::Data)
    );

    // Daemon-B sent exactly one Data frame.
    assert_eq!(
        daemon_b
            .metrics
            .inter_peer_frame_sent_total(FrameKind::Data),
        1
    );
    // tun_packets_received ticked at least once (the injected
    // packet was actually read by the outbound loop).
    assert!(
        daemon_b.metrics.tun_packets_received_total() >= 1,
        "outbound_loop didn't read from the TUN; tun_packets_received = {}",
        daemon_b.metrics.tun_packets_received_total()
    );
    // Forwarding counter: exactly one Forward, zero Drops on
    // daemon-B (the routing decision went the right way — if
    // DirectPeersNextHopTable had said Drop, this would be zero
    // Forwards and one Drop). L27 negative invariant for the
    // routing decision branch.
    assert_eq!(daemon_b.metrics.forwarding_forward_total(), 1);
    assert_eq!(daemon_b.metrics.forwarding_drop_total(), 0);
    assert_eq!(daemon_b.metrics.tun_invalid_packets_total(), 0);
    assert_eq!(
        daemon_b.metrics.production_envelope_encode_failed_total(),
        0
    );

    // 3-D.3b.3: daemon-A's peer_inbound_task now wraps
    // inbound_loop_for_connection — Data frames destined for
    // daemon-A's own L15 IPv6 (which this packet is, since
    // `dest = a_ipv6`) land in NextHopDecision::Local and get
    // written to daemon-A's TUN. With daemon-A's TUN being a
    // NoOpTunDevice, the write succeeds silently and the
    // `tun_packets_written_total` counter ticks. This is the
    // 3-D.3b.2 → 3-D.3b.3 flip: the negative invariant
    // (`tun_packets_written == 0`) is now a positive invariant
    // (`>= 1` within a polling deadline).
    // Poll both Local-path counters together: the forwarder bumps
    // `tun_packets_written` then `forwarding_local` after the TUN write
    // returns, so wait for both to settle rather than asserting
    // `forwarding_local` synchronously after the write-counter poll
    // (a small but real race on a contended CI runner).
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut a_wrote = false;
    while Instant::now() < deadline {
        if daemon_a.metrics.tun_packets_written_total() >= 1
            && daemon_a.metrics.forwarding_local_total() >= 1
        {
            a_wrote = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        a_wrote,
        "daemon-A's inbound loop should have routed Data → TUN write within 2s; got tun_packets_written = {}, forwarding_local = {}",
        daemon_a.metrics.tun_packets_written_total(),
        daemon_a.metrics.forwarding_local_total()
    );
    // forwarding_local_total on daemon-A: the Data frame's
    // destination matched daemon-A's self_address → NextHopDecision::Local.
    assert!(daemon_a.metrics.forwarding_local_total() >= 1);

    // Shutdown.
    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let join_deadline = Duration::from_secs(8);
    let _ = timeout(join_deadline, a_handle).await;
    let _ = timeout(join_deadline, b_handle).await;
}
