//! Integration test for 3-D.3b.4 — two-daemon **ping6 round trip**
//! over `run_runtime`'s data plane.
//!
//! Closes the 3-D.3b arc: end-to-end bidirectional IPv6 datagram
//! exchange between two in-process daemons. Combines every piece
//! landed across 3-D.3b.0 → 3-D.3b.3:
//!   - 3-D.3b.0 dual-indexed `QuicPeerLinks` (thumb + IPv6)
//!   - 3-D.3b.1 `DirectPeersNextHopTable` live-reading the registry
//!   - 3-D.3b.2 generic `run_runtime` taking `Arc<T: TunDevice>`
//!     and spawning `outbound_loop`
//!   - 3-D.3b.3 `peer_inbound_task` wrapping
//!     `inbound_loop_for_connection` so received Data frames write
//!     to the local TUN (Local) or relay over the next-hop peer
//!     (Forward)
//!
//! Topology: daemon-A and daemon-B, each running `run_runtime`
//! against a `MemoryTunDevice`. daemon-B bootstrap-connects to
//! daemon-A. Test injects an IPv6 packet at A's TUN destined for
//! B's L15 IPv6 → arrives at B's TUN. Then injects a packet at B's
//! TUN destined for A's L15 IPv6 → arrives at A's TUN. Both
//! directions verify the full TUN → outbound_loop → QUIC →
//! inbound_loop_for_connection → TUN path.
//!
//! Negative invariants (L27): no encode failures, no forwarding
//! drops, no malformed-data counts on either side.

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use prudent_core::address::{derive_address_rfc4193, Ipv6Address, NetworkGid};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::bootstrap::BootstrapPeer;
use prudent_mesh::daemon::runtime::run_runtime;
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::PeerEndpoint;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};
use prudent_mesh::tun::{MemoryTunControl, MemoryTunDevice};
use tokio::sync::broadcast;
use tokio::time::timeout;

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

const DAEMON_A_SEED: [u8; 32] = [0xE1; 32];
const DAEMON_A_TLS_SEED: [u8; 32] = [0xE2; 32];
const DAEMON_B_SEED: [u8; 32] = [0xE3; 32];
const DAEMON_B_TLS_SEED: [u8; 32] = [0xE4; 32];

struct Daemon {
    endpoint: PeerEndpoint,
    metrics: Arc<MeshMetrics>,
    secrets: prudent_core::identity::SecretKeyBundle,
    self_keyset: KeySetBytes,
    thumb: PubkeyThumbprint,
    address: Ipv6Address,
    tun: Arc<MemoryTunDevice>,
    tun_control: MemoryTunControl,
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
    let (tun, tun_control) = MemoryTunDevice::new();
    Daemon {
        endpoint,
        metrics,
        secrets,
        self_keyset,
        thumb,
        address,
        tun,
        tun_control,
    }
}

/// Build a minimal IPv6 packet with the given src/dest. 40-byte
/// header + a marker byte so the test can verify the right packet
/// arrived (not just any packet).
fn ipv6_packet(src: Ipv6Address, dest: Ipv6Address, marker: u8) -> Vec<u8> {
    let mut p = vec![0u8; 41];
    p[0] = 0x60; // version nibble
    p[4] = 0;
    p[5] = 1; // payload length = 1 byte
    p[6] = 59; // next header = no-next
    p[7] = 64; // hop limit
    p[8..24].copy_from_slice(&src.0);
    p[24..40].copy_from_slice(&dest.0);
    p[40] = marker;
    p
}

/// Wait for a packet at `tun_control` matching `expected_marker`
/// within `deadline`. Drains intervening packets quietly so the
/// test isn't sensitive to which iteration the target shows up on.
async fn await_marker(
    tun_control: &mut MemoryTunControl,
    expected_marker: u8,
    deadline: Duration,
) -> Vec<u8> {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        let remaining = end.saturating_duration_since(Instant::now());
        match timeout(remaining, tun_control.recv_inbound()).await {
            Ok(Some(pkt)) => {
                if pkt.last().copied() == Some(expected_marker) {
                    return pkt;
                }
                // Wrong packet — skip and keep waiting.
            }
            Ok(None) => panic!("MemoryTunDevice closed before packet arrived"),
            Err(_) => break,
        }
    }
    panic!(
        "timed out waiting for IPv6 packet with marker 0x{expected_marker:02X} within {deadline:?}"
    );
}

// The receiving task can observe the TUN send before the forwarding task
// records the successful write.
async fn await_egress_counter(counter: impl Fn() -> u64, name: &str) {
    timeout(Duration::from_secs(5), async {
        while counter() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{name} did not record the successful TUN write"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_daemons_round_trip_ipv6_packets_through_tun_quic_tun() {
    let daemon_a = build_daemon(DAEMON_A_SEED, DAEMON_A_TLS_SEED);
    let daemon_b = build_daemon(DAEMON_B_SEED, DAEMON_B_TLS_SEED);
    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let a_ipv6 = daemon_a.address;
    let b_ipv6 = daemon_b.address;

    // Extract the MemoryTunControl handles BEFORE the daemons are
    // spawned (the Daemon struct doesn't let us share the control
    // alongside the tun being moved into run_runtime).
    let mut a_tun_control = daemon_a.tun_control;
    let mut b_tun_control = daemon_b.tun_control;

    // daemon-A: no bootstrap entries (accept side).
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::clone(&daemon_a.tun),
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

    // daemon-B: bootstrap list contains daemon-A.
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
        Arc::clone(&daemon_b.tun),
        Arc::clone(&daemon_b.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // Wait for the bootstrap connect on B's side to register a
    // peer on A's side. The L15-keyed registry is the canonical
    // "ready" signal.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut both_connected = false;
    while Instant::now() < deadline {
        if daemon_a.metrics.production_peer_connected_total() >= 1
            && daemon_b.metrics.production_peer_connected_total() >= 1
        {
            both_connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        both_connected,
        "daemons never observed each other; A.peer_connected={}, B.peer_connected={}, B.bootstrap_attempts={}, B.bootstrap_failures={}",
        daemon_a.metrics.production_peer_connected_total(),
        daemon_b.metrics.production_peer_connected_total(),
        daemon_b.metrics.production_bootstrap_connect_attempts_total(),
        daemon_b.metrics.production_bootstrap_connect_failures_total(),
    );

    // === Direction 1: A → B ===
    // Inject a packet at A's TUN destined for B's IPv6. Expect it
    // to appear at B's TUN.
    let pkt_ab = ipv6_packet(a_ipv6, b_ipv6, 0xAB);
    a_tun_control
        .inject_outbound(pkt_ab.clone())
        .await
        .expect("inject A→B");
    let received_at_b = await_marker(&mut b_tun_control, 0xAB, Duration::from_secs(5)).await;
    assert_eq!(received_at_b, pkt_ab, "byte-identical packet at B's TUN");

    // === Direction 2: B → A ===
    let pkt_ba = ipv6_packet(b_ipv6, a_ipv6, 0xBA);
    b_tun_control
        .inject_outbound(pkt_ba.clone())
        .await
        .expect("inject B→A");
    let received_at_a = await_marker(&mut a_tun_control, 0xBA, Duration::from_secs(5)).await;
    assert_eq!(received_at_a, pkt_ba, "byte-identical packet at A's TUN");

    // === Counters ===
    // Both daemons sent at least one Data frame and received at least
    // one; the forwarder marked each as Forward (outbound) and Local
    // (inbound). The inbound Local-path counters (`forwarding_local`,
    // `tun_packets_written`) are bumped by the forwarder task AFTER
    // `tun.write_packet().await` returns (data_plane::forwarder) — and
    // that write is precisely the channel send `await_marker` observed
    // above. So these counters can lag the observed delivery by a
    // scheduler tick: poll with a deadline rather than asserting
    // synchronously, which races on a contended CI runner (the product
    // ordering is correct — counter-after-successful-write, since the
    // write-failure arm bumps `tun_packets_write_failed` instead).
    use prudent_mesh::metrics::FrameKind;
    let counter_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let settled = daemon_a
            .metrics
            .inter_peer_frame_sent_total(FrameKind::Data)
            >= 1
            && daemon_b
                .metrics
                .inter_peer_frame_sent_total(FrameKind::Data)
                >= 1
            && daemon_a.metrics.forwarding_forward_total() >= 1
            && daemon_b.metrics.forwarding_forward_total() >= 1
            && daemon_a.metrics.forwarding_local_total() >= 1
            && daemon_b.metrics.forwarding_local_total() >= 1
            && daemon_a.metrics.tun_packets_received_total() >= 1
            && daemon_a.metrics.tun_packets_written_total() >= 1
            && daemon_b.metrics.tun_packets_received_total() >= 1
            && daemon_b.metrics.tun_packets_written_total() >= 1;
        if settled {
            break;
        }
        assert!(
            Instant::now() < counter_deadline,
            "data-plane counters did not settle within 5s: \
             A[sent={} fwd={} local={} tun_rx={} tun_tx={}] \
             B[sent={} fwd={} local={} tun_rx={} tun_tx={}]",
            daemon_a
                .metrics
                .inter_peer_frame_sent_total(FrameKind::Data),
            daemon_a.metrics.forwarding_forward_total(),
            daemon_a.metrics.forwarding_local_total(),
            daemon_a.metrics.tun_packets_received_total(),
            daemon_a.metrics.tun_packets_written_total(),
            daemon_b
                .metrics
                .inter_peer_frame_sent_total(FrameKind::Data),
            daemon_b.metrics.forwarding_forward_total(),
            daemon_b.metrics.forwarding_local_total(),
            daemon_b.metrics.tun_packets_received_total(),
            daemon_b.metrics.tun_packets_written_total(),
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // L27 negative invariants on both sides.
    assert_eq!(daemon_a.metrics.forwarding_drop_total(), 0);
    assert_eq!(daemon_b.metrics.forwarding_drop_total(), 0);
    assert_eq!(daemon_a.metrics.tun_invalid_packets_total(), 0);
    assert_eq!(daemon_b.metrics.tun_invalid_packets_total(), 0);
    assert_eq!(daemon_a.metrics.data_frames_malformed_total(), 0);
    assert_eq!(daemon_b.metrics.data_frames_malformed_total(), 0);
    assert_eq!(
        daemon_a.metrics.production_envelope_encode_failed_total(),
        0
    );
    assert_eq!(
        daemon_b.metrics.production_envelope_encode_failed_total(),
        0
    );
    assert_eq!(daemon_a.metrics.production_runner_mailbox_full_total(), 0);
    assert_eq!(daemon_b.metrics.production_runner_mailbox_full_total(), 0);
    // F2 review followup: TUN write failures are a per-packet
    // dropped-and-counted outcome that should NOT fire on the happy
    // path (no kernel pressure, no namespace eviction during the
    // test). A non-zero value here would indicate the new error-
    // swallow path in `dispatch::Local` is mis-triggering.
    assert_eq!(daemon_a.metrics.tun_packets_write_failed_total(), 0);
    assert_eq!(daemon_b.metrics.tun_packets_write_failed_total(), 0);

    // Shutdown.
    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let join_deadline = Duration::from_secs(8);
    let _ = timeout(join_deadline, a_handle).await;
    let _ = timeout(join_deadline, b_handle).await;
}

/// Regression for the zero-GID advertised-address bug (ADR-0077): a non-gateway
/// node only resolves a gateway when the gateway's ADVERTISED `node_address`
/// matches its `peer_links` (cert-derived) address. `emit_peer_advertisement`
/// once derived the advertised address with a placeholder all-zero GID, so the
/// two never matched and `direct_gateway_ipv6` filtered every gateway out —
/// internet-bound traffic was silently dropped. Unit tests missed it because
/// they build peer tables with correct addresses; only the full
/// advert→peer_table→gateway-select→egress path (two real daemons) exercises it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_egresses_non_member_destination_across_two_daemons() {
    let daemon_a = build_daemon(DAEMON_A_SEED, DAEMON_A_TLS_SEED);
    let daemon_b = build_daemon(DAEMON_B_SEED, DAEMON_B_TLS_SEED);
    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let a_ipv6 = daemon_a.address;

    let a_tun_control = daemon_a.tun_control;
    let mut b_tun_control = daemon_b.tun_control;

    // daemon-A: a non-gateway client (accept side, no bootstrap).
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::clone(&daemon_a.tun),
        Arc::clone(&daemon_a.metrics),
        false,                                     // A is NOT a gateway
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        #[cfg(feature = "admission-trust")]
        None,
        a_shutdown_rx,
    ));

    // daemon-B: the GATEWAY, bootstraps to A.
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
        Arc::clone(&daemon_b.tun),
        Arc::clone(&daemon_b.metrics),
        true,                                      // B IS a gateway
        tokio::sync::watch::channel(true).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                          // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // Wait for the QUIC peering.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut connected = false;
    while Instant::now() < deadline {
        if daemon_a.metrics.production_peer_connected_total() >= 1
            && daemon_b.metrics.production_peer_connected_total() >= 1
        {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "daemons never peered");

    // A non-member, non-mesh-local destination — i.e. "the internet" (a global
    // 2606:: address, not inside the mesh fd<GID>::/48). A must forward this to
    // the gateway (B), which egresses it (writes it to its own TUN for the
    // kernel to route out an uplink). With the zero-GID bug A would Drop it.
    let internet = Ipv6Address([
        0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
    ]);
    let pkt = ipv6_packet(a_ipv6, internet, 0x6E);

    // Retry-inject: A can only resolve the gateway once it has received B's
    // gateway PeerAdvertisement (emitted on the ~200ms tick).
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut egressed = false;
    while Instant::now() < deadline {
        a_tun_control
            .inject_outbound(pkt.clone())
            .await
            .expect("inject internet-bound packet at A");
        if let Ok(Some(p)) = timeout(Duration::from_millis(400), b_tun_control.recv_inbound()).await
        {
            if p.last().copied() == Some(0x6E) {
                egressed = true;
                break;
            }
        }
    }

    assert!(
        egressed,
        "gateway never egressed the non-member packet — A failed to resolve B as a gateway \
         (advert/peer_links address mismatch?). A.forwarding_forward={}, A.forwarding_drop={}, \
         B.gateway_egress={}",
        daemon_a.metrics.forwarding_forward_total(),
        daemon_a.metrics.forwarding_drop_total(),
        daemon_b.metrics.gateway_egress_total(),
    );
    await_egress_counter(|| daemon_b.metrics.gateway_egress_total(), "gateway egress").await;

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let join_deadline = Duration::from_secs(8);
    let _ = timeout(join_deadline, a_handle).await;
    let _ = timeout(join_deadline, b_handle).await;
}

/// ADR-0077 hot-reload: a node promoted to gateway at runtime (the host
/// role-manager claimed an uplink → flipped `gateway` in the config →
/// SIGHUP) starts egressing for the mesh **without a daemon restart and
/// without tearing down its QUIC peerings**. In-process we drive the same
/// `watch` channel the SIGHUP handler feeds (`run_daemon` re-reads the
/// config and pushes the new flag), so this exercises the production
/// hot-reload select-loop in `run_runtime` end-to-end (L12).
///
/// Phases: (1) B is NOT a gateway — A's internet-bound packet has no
/// gateway to resolve, so nothing egresses at B. (2) flip B to gateway
/// over the channel; once `gateway_reload_applied_total` ticks, A resolves
/// B (B re-advertises `is_gateway` on its next tick) and B egresses — with
/// the A↔B QUIC connection count unchanged (no re-handshake).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_hot_reload_promotes_node_without_restart() {
    let daemon_a = build_daemon(DAEMON_A_SEED, DAEMON_A_TLS_SEED);
    let daemon_b = build_daemon(DAEMON_B_SEED, DAEMON_B_TLS_SEED);
    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let a_ipv6 = daemon_a.address;

    let a_tun_control = daemon_a.tun_control;
    let mut b_tun_control = daemon_b.tun_control;

    // daemon-A: a non-gateway client (accept side, no bootstrap).
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::clone(&daemon_a.tun),
        Arc::clone(&daemon_a.metrics),
        false,                                     // A is NOT a gateway
        tokio::sync::watch::channel(false).1,      // A never reloads
        Vec::new(),                                // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        #[cfg(feature = "admission-trust")]
        None,
        a_shutdown_rx,
    ));

    // daemon-B: starts NOT a gateway, but with a LIVE watch sender we keep
    // so we can hot-promote it mid-run (the SIGHUP-applied flag in prod).
    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("test daemon-A".into()),
    }];
    let (b_gw_tx, b_gw_rx) = tokio::sync::watch::channel(false);
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        Arc::clone(&daemon_b.tun),
        Arc::clone(&daemon_b.metrics),
        false, // B starts as a NON-gateway
        b_gw_rx,
        Vec::new(),                                // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // Wait for the QUIC peering.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut connected = false;
    while Instant::now() < deadline {
        if daemon_a.metrics.production_peer_connected_total() >= 1
            && daemon_b.metrics.production_peer_connected_total() >= 1
        {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "daemons never peered");
    // Snapshot the established-connection count: it must NOT change across
    // the hot-reload (proving no QUIC teardown / re-handshake).
    let a_conns_before = daemon_a.metrics.production_peer_connected_total();
    let b_conns_before = daemon_b.metrics.production_peer_connected_total();

    let internet = Ipv6Address([
        0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
    ]);
    let pkt = ipv6_packet(a_ipv6, internet, 0x6E);

    // Phase 1: B is not a gateway → A has no gateway to resolve → nothing
    // egresses at B. Inject a few times over a bounded window and assert B
    // never egresses.
    let phase1_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < phase1_deadline {
        a_tun_control
            .inject_outbound(pkt.clone())
            .await
            .expect("inject internet-bound packet at A (phase 1)");
        if let Ok(Some(p)) = timeout(Duration::from_millis(300), b_tun_control.recv_inbound()).await
        {
            if p.last().copied() == Some(0x6E) {
                panic!("B egressed while it was NOT a gateway — gateway gate is not honoured");
            }
        }
    }
    assert_eq!(
        daemon_b.metrics.gateway_egress_total(),
        0,
        "B must not egress before promotion"
    );
    assert_eq!(
        daemon_b.metrics.gateway_reload_applied_total(),
        0,
        "no reload applied yet"
    );

    // Phase 2: hot-promote B to gateway (the SIGHUP-applied flag in prod).
    b_gw_tx
        .send(true)
        .expect("push gateway=true to B's runtime");
    // Wait for the runtime to apply the reload (its select loop picks up the
    // watch change and bumps the dedicated counter).
    let reload_deadline = Instant::now() + Duration::from_secs(3);
    let mut reloaded = false;
    while Instant::now() < reload_deadline {
        if daemon_b.metrics.gateway_reload_applied_total() >= 1 {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(reloaded, "B never applied the gateway hot-reload");

    // Now A should resolve B as a gateway (B re-advertises is_gateway on its
    // next ~200ms tick) and B egresses the injected packet.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut egressed = false;
    while Instant::now() < deadline {
        a_tun_control
            .inject_outbound(pkt.clone())
            .await
            .expect("inject internet-bound packet at A (phase 2)");
        if let Ok(Some(p)) = timeout(Duration::from_millis(400), b_tun_control.recv_inbound()).await
        {
            if p.last().copied() == Some(0x6E) {
                egressed = true;
                break;
            }
        }
    }
    assert!(
        egressed,
        "B never egressed after hot-promotion — A.forwarding_drop={}, \
         B.gateway_egress={}, B.gateway_reload_applied={}",
        daemon_a.metrics.forwarding_drop_total(),
        daemon_b.metrics.gateway_egress_total(),
        daemon_b.metrics.gateway_reload_applied_total(),
    );
    assert_eq!(
        daemon_b.metrics.gateway_reload_applied_total(),
        1,
        "exactly one gateway hot-reload should have been applied",
    );
    // The headline invariant: no QUIC peering was torn down across the flip.
    assert_eq!(
        daemon_a.metrics.production_peer_connected_total(),
        a_conns_before,
        "A's connection count changed — the QUIC link was re-handshaked across the reload",
    );
    assert_eq!(
        daemon_b.metrics.production_peer_connected_total(),
        b_conns_before,
        "B's connection count changed — the QUIC link was re-handshaked across the reload",
    );

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let join_deadline = Duration::from_secs(8);
    let _ = timeout(join_deadline, a_handle).await;
    let _ = timeout(join_deadline, b_handle).await;
}

/// M5.1c federated-prefix hot-reload: a node whose host gains a federated
/// backhaul at runtime (config `federated_prefixes` edited → SIGHUP) starts
/// carrying federated traffic **without a daemon restart and without
/// tearing down its QUIC peerings** — the federation mirror of
/// `gateway_hot_reload_promotes_node_without_restart` above, driven over
/// the same watch channel the SIGHUP handler feeds (L12: the production
/// `run_runtime` select loop end-to-end).
///
/// Phases: (1) B advertises no federated reach — A's packet toward the
/// peer-network destination has no carrier and drops at A. (2) push the
/// prefix set to B; once `federation_reload_applied_total` ticks, B
/// re-advertises `federated_prefixes` on its next tick, A resolves B as
/// the carrier (`federation_selected`) and forwards; B's own-prefix match
/// terminates the mesh path (`federation_egress`) and the packet lands on
/// B's TUN — with the A↔B QUIC connection count unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn federated_prefix_hot_reload_carries_federated_dest_without_restart() {
    let daemon_a = build_daemon(DAEMON_A_SEED, DAEMON_A_TLS_SEED);
    let daemon_b = build_daemon(DAEMON_B_SEED, DAEMON_B_TLS_SEED);
    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let a_ipv6 = daemon_a.address;

    let a_tun_control = daemon_a.tun_control;
    let mut b_tun_control = daemon_b.tun_control;

    // The peer-network prefix B will carry, and a destination inside it.
    // fd99:aabb::/32 is outside this mesh's fd[AB:CD:EF:01:02]::/48 ULA,
    // so the destination is a genuine non-member.
    let fed_prefix = prudent_core::address::Ipv6Prefix::new(
        [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
    )
    .expect("canonical prefix");
    let fed_dest = Ipv6Address([
        0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22, 0x22,
    ]);

    // daemon-A: a plain client (accept side, no bootstrap, no roles).
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::clone(&daemon_a.tun),
        Arc::clone(&daemon_a.metrics),
        false,
        tokio::sync::watch::channel(false).1,
        Vec::new(),
        tokio::sync::watch::channel(Vec::new()).1,
        #[cfg(feature = "admission-trust")]
        None,
        a_shutdown_rx,
    ));

    // daemon-B: starts with NO federated reach, but with a LIVE watch
    // sender we keep so we can hot-load the prefix set mid-run (the
    // SIGHUP-applied config field in prod).
    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("test daemon-A".into()),
    }];
    let (b_fed_tx, b_fed_rx) = tokio::sync::watch::channel(Vec::new());
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        Arc::clone(&daemon_b.tun),
        Arc::clone(&daemon_b.metrics),
        false, // never an internet gateway — the federation-only shape
        tokio::sync::watch::channel(false).1,
        Vec::new(), // B starts with no federated reach
        b_fed_rx,
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // Wait for the QUIC peering.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut connected = false;
    while Instant::now() < deadline {
        if daemon_a.metrics.production_peer_connected_total() >= 1
            && daemon_b.metrics.production_peer_connected_total() >= 1
        {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "daemons never peered");
    let a_conns_before = daemon_a.metrics.production_peer_connected_total();
    let b_conns_before = daemon_b.metrics.production_peer_connected_total();

    let pkt = ipv6_packet(a_ipv6, fed_dest, 0x5F);

    // Phase 1: no carrier anywhere → A drops the federated-destined packet
    // (and B, not being an internet gateway either, could never egress it).
    let phase1_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < phase1_deadline {
        a_tun_control
            .inject_outbound(pkt.clone())
            .await
            .expect("inject federated-bound packet at A (phase 1)");
        if let Ok(Some(p)) = timeout(Duration::from_millis(300), b_tun_control.recv_inbound()).await
        {
            if p.last().copied() == Some(0x5F) {
                panic!("B carried federated traffic before advertising any federated reach");
            }
        }
    }
    assert_eq!(
        daemon_b.metrics.federation_egress_total(),
        0,
        "B must not federation-egress before the prefix set is loaded"
    );
    assert_eq!(
        daemon_b.metrics.federation_reload_applied_total(),
        0,
        "no reload applied yet"
    );

    // Phase 2: hot-load B's federated prefix set (the SIGHUP-applied
    // config field in prod).
    b_fed_tx
        .send(vec![fed_prefix])
        .expect("push federated prefixes to B's runtime");
    let reload_deadline = Instant::now() + Duration::from_secs(3);
    let mut reloaded = false;
    while Instant::now() < reload_deadline {
        if daemon_b.metrics.federation_reload_applied_total() >= 1 {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(reloaded, "B never applied the federated-prefix hot-reload");

    // Now A should resolve B as the carrier (B re-advertises
    // federated_prefixes on its next tick), forward, and B's own-prefix
    // match federation-egresses the packet onto B's TUN.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut carried = false;
    while Instant::now() < deadline {
        a_tun_control
            .inject_outbound(pkt.clone())
            .await
            .expect("inject federated-bound packet at A (phase 2)");
        if let Ok(Some(p)) = timeout(Duration::from_millis(400), b_tun_control.recv_inbound()).await
        {
            if p.last().copied() == Some(0x5F) {
                carried = true;
                break;
            }
        }
    }
    assert!(
        carried,
        "B never carried the federated packet after the hot-reload — \
         A.federation_selected={}, A.federation_no_carrier_drop={}, \
         B.federation_egress={}, B.federation_reload_applied={}, B.federation_advertised={}",
        daemon_a.metrics.federation_selected_total(),
        daemon_a.metrics.federation_no_carrier_drop_total(),
        daemon_b.metrics.federation_egress_total(),
        daemon_b.metrics.federation_reload_applied_total(),
        daemon_b.metrics.federation_advertised_total(),
    );
    // The dedicated counters moved on the right sides (L28).
    assert!(
        daemon_a.metrics.federation_selected_total() >= 1,
        "A should have counted at least one federation carrier selection"
    );
    await_egress_counter(
        || daemon_b.metrics.federation_egress_total(),
        "federation egress",
    )
    .await;
    assert_eq!(
        daemon_b.metrics.federation_reload_applied_total(),
        1,
        "exactly one federated-prefix hot-reload should have been applied",
    );
    // Internet-gateway counters must NOT have moved — federation and
    // internet egress are separate signals (L28).
    assert_eq!(daemon_b.metrics.gateway_egress_total(), 0);
    assert_eq!(daemon_a.metrics.gateway_selected_total(), 0);
    // The headline invariant: no QUIC peering was torn down across the swap.
    assert_eq!(
        daemon_a.metrics.production_peer_connected_total(),
        a_conns_before,
        "A's connection count changed — the QUIC link was re-handshaked across the reload",
    );
    assert_eq!(
        daemon_b.metrics.production_peer_connected_total(),
        b_conns_before,
        "B's connection count changed — the QUIC link was re-handshaked across the reload",
    );

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let join_deadline = Duration::from_secs(8);
    let _ = timeout(join_deadline, a_handle).await;
    let _ = timeout(join_deadline, b_handle).await;
}
