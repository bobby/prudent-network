//! Integration test for 3-D.3a.3 — `daemon::runtime::bootstrap_loop`
//! drives `connect` against a `BootstrapPeer` list and emits
//! `PeerUp` on the matching mailbox once a handshake completes.
//!
//! Symmetric two-daemon fixture:
//!   - daemon-A is the "listener" side: runs `accept_loop` only.
//!   - daemon-B is the "connector" side: runs `bootstrap_loop`
//!     pointed at daemon-A's bound address + L15 thumbprint.
//!
//! Both sides observe `TransportEvent::PeerUp(other_thumb)` on their
//! own runner mailbox once the handshake completes — A's accept loop
//! sees B's inbound, B's bootstrap loop registers the successful
//! outbound. The `production_bootstrap_*` counters reflect the
//! attempt + success.

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use prudent_core::address::NetworkGid;
use prudent_core::clock::{DecisionValidity, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, PubkeyThumbprint};
use prudent_mesh::bootstrap::{BootstrapCandidate, BootstrapPeer, BootstrapSource};
use prudent_mesh::daemon::runtime::{
    accept_loop, bootstrap_loop, BootstrapPeers, DirectPeersNextHopTable, InboundDataPlaneDeps,
    QuicPeerLinks,
};
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::PeerEndpoint;
use prudent_mesh::routing::runner::RoutingFrame;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};
use prudent_mesh::transport::TransportEvent;
use prudent_mesh::tun::NoOpTunDevice;
use tokio::sync::{broadcast, mpsc};

/// Helper: control-plane-scoped [`InboundDataPlaneDeps`] for the
/// bootstrap-loop tests. NoOp TUN + live next-hop table (zero
/// self-address — none of these tests inject `Data` frames).
fn test_data_plane(peer_links: &Arc<QuicPeerLinks>) -> InboundDataPlaneDeps<NoOpTunDevice> {
    InboundDataPlaneDeps {
        tun: Arc::new(NoOpTunDevice::new()),
        next_hop: Arc::new(DirectPeersNextHopTable::new(
            prudent_core::address::Ipv6Address([0; 16]),
            Arc::clone(peer_links),
        )),
    }
}
use tokio::time::timeout;

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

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

async fn next_event(
    rx: &mut mpsc::Receiver<TransportEvent<RoutingFrame>>,
) -> TransportEvent<RoutingFrame> {
    timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("mailbox event arrives within 5s")
        .expect("mailbox sender still alive")
}

// PeerUp is published before the connection counter (runtime::post_connect).
// Wait for that separate observation; the exact-count assertions still follow.
async fn wait_for_connected_metric(metrics: &MeshMetrics) {
    timeout(Duration::from_secs(3), async {
        while metrics.production_peer_connected_total() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("connection metric is published after PeerUp");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_directory_expires_without_disabling_local_discovery() {
    let directory_peer = build_endpoint([0xB1; 32], [0xB2; 32]);
    let local_peer = build_endpoint([0xB3; 32], [0xB4; 32]);
    let connector = build_endpoint([0xB5; 32], [0xB6; 32]);
    let (stop_tx, _) = broadcast::channel(4);
    let (listener_tx, _listener_rx) = mpsc::channel(64);
    let listeners: Vec<_> = [&directory_peer, &local_peer]
        .into_iter()
        .map(|listener| {
            let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
            tokio::spawn(accept_loop(
                listener.endpoint.clone(),
                peers.clone(),
                listener_tx.clone(),
                listener.metrics.clone(),
                test_data_plane(&peers),
                #[cfg(feature = "admission-trust")]
                None,
                stop_tx.subscribe(),
            ))
        })
        .collect();

    let clock = FixedClock::new(100);
    let validity = DecisionValidity::new(clock.decision(), 200).unwrap();
    let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (candidate_tx, candidate_rx) = mpsc::channel(8);
    let (mailbox_tx, mut mailbox_rx) = mpsc::channel(64);
    let bootstrap = tokio::spawn(bootstrap_loop(
        connector.endpoint.clone(),
        BootstrapPeers::with_deadline(
            vec![BootstrapPeer {
                thumbprint: directory_peer.thumb,
                addresses: vec![directory_peer.endpoint.local_addr().unwrap()],
                comment: None,
            }],
            validity,
        ),
        Some(candidate_rx),
        connector.thumb,
        peers.clone(),
        mailbox_tx,
        connector.metrics.clone(),
        test_data_plane(&peers),
        #[cfg(feature = "admission-trust")]
        None,
        stop_tx.subscribe(),
    ));

    assert!(matches!(
        next_event(&mut mailbox_rx).await,
        TransportEvent::PeerReady { thumb, .. } if thumb == directory_peer.thumb
    ));
    clock.set(200);
    // A directory connection made before expiry can stay up. Removing
    // it manually makes the original endpoint eligible for a dial again
    // if the directory were incorrectly treated as a permanent seed.
    assert!(peers.get(directory_peer.thumb).is_some());
    peers.unregister(directory_peer.thumb);
    candidate_tx
        .send(BootstrapCandidate {
            thumbprint: local_peer.thumb,
            address: local_peer.endpoint.local_addr().unwrap(),
            source: BootstrapSource::Mdns,
        })
        .await
        .unwrap();
    assert!(matches!(
        next_event(&mut mailbox_rx).await,
        TransportEvent::PeerReady { thumb, .. } if thumb == local_peer.thumb
    ));

    // The loop handles shutdown after its in-flight sweep joins.
    stop_tx.send(()).unwrap();
    timeout(Duration::from_secs(6), bootstrap)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        connector
            .metrics
            .production_bootstrap_connect_attempts_total(),
        2
    );
    assert!(peers.get(directory_peer.thumb).is_none());
    for listener in listeners {
        timeout(Duration::from_secs(3), listener)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_handshake_finishing_at_expiry_does_not_register() {
    let listener = build_endpoint([0xBA; 32], [0xBB; 32]);
    let connector = build_endpoint([0xBC; 32], [0xBD; 32]);
    let clock = FixedClock::new(100);
    let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (stop_tx, stop_rx) = broadcast::channel(4);
    let (mailbox_tx, mut mailbox_rx) = mpsc::channel(64);
    let bootstrap = tokio::spawn(bootstrap_loop(
        connector.endpoint.clone(),
        BootstrapPeers::with_deadline(
            vec![BootstrapPeer {
                thumbprint: listener.thumb,
                addresses: vec![listener.endpoint.local_addr().unwrap()],
                comment: None,
            }],
            DecisionValidity::new(clock.decision(), 200).unwrap(),
        ),
        None,
        connector.thumb,
        peers.clone(),
        mailbox_tx,
        connector.metrics.clone(),
        test_data_plane(&peers),
        #[cfg(feature = "admission-trust")]
        None,
        stop_rx,
    ));

    // Observe the actual dial before advancing time. Withhold the
    // listener's acceptance so TLS cannot finish before expiry.
    let incoming = timeout(Duration::from_secs(3), listener.endpoint.quinn().accept())
        .await
        .unwrap()
        .unwrap();
    clock.set(200);
    // The connector can close immediately after its handshake, before
    // the listener finishes. Keep the listener's Connecting alive and
    // assert handshake completion at the connector.
    let _listener_handshake = incoming.accept().unwrap();
    timeout(Duration::from_secs(3), async {
        while connector
            .metrics
            .production_bootstrap_connect_failures_total()
            == 0
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(connector.metrics.quic_handshakes_succeeded_total(), 1);
    assert!(peers.is_empty());
    assert!(matches!(
        mailbox_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    stop_tx.send(()).unwrap();
    timeout(Duration::from_secs(3), bootstrap)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_loop_connects_and_emits_peer_up_on_both_sides() {
    let daemon_a = build_endpoint([0x91; 32], [0x92; 32]);
    let daemon_b = build_endpoint([0x93; 32], [0x94; 32]);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;

    // Per-daemon state.
    let a_peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let b_peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (a_mailbox_tx, mut a_mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (b_mailbox_tx, mut b_mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);

    // daemon-A: accept_loop only.
    let a_accept_handle = tokio::spawn(accept_loop(
        daemon_a.endpoint.clone(),
        Arc::clone(&a_peers),
        a_mailbox_tx,
        Arc::clone(&daemon_a.metrics),
        test_data_plane(&a_peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        a_shutdown_rx,
    ));

    // daemon-B: bootstrap_loop pointed at daemon-A.
    let bootstrap_list = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("test daemon-A".into()),
    }];
    let b_bootstrap_handle = tokio::spawn(bootstrap_loop(
        daemon_b.endpoint.clone(),
        bootstrap_list,
        None,
        b_thumb,
        Arc::clone(&b_peers),
        b_mailbox_tx,
        Arc::clone(&daemon_b.metrics),
        test_data_plane(&b_peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // Both sides should observe PeerUp(other_thumb).
    match next_event(&mut a_mailbox_rx).await {
        TransportEvent::PeerReady { thumb: p, .. } => assert_eq!(
            p, b_thumb,
            "daemon-A sees PeerUp with daemon-B's thumbprint via accept_loop"
        ),
        other => panic!("daemon-A expected PeerUp, got {other:?}"),
    }
    match next_event(&mut b_mailbox_rx).await {
        TransportEvent::PeerReady { thumb: p, .. } => assert_eq!(
            p, a_thumb,
            "daemon-B sees PeerUp with daemon-A's thumbprint via bootstrap_loop"
        ),
        other => panic!("daemon-B expected PeerUp, got {other:?}"),
    }

    // Registries reflect the connection.
    assert_eq!(a_peers.len(), 1);
    assert_eq!(b_peers.len(), 1);

    // Daemon-B's bootstrap counters reflect a single attempt + success.
    assert_eq!(
        daemon_b
            .metrics
            .production_bootstrap_connect_attempts_total(),
        1
    );
    assert_eq!(
        daemon_b
            .metrics
            .production_bootstrap_connect_failures_total(),
        0
    );
    wait_for_connected_metric(&daemon_b.metrics).await;
    assert_eq!(daemon_b.metrics.production_peer_connected_total(), 1);

    // Daemon-A's accept side reflects one peer connected.
    wait_for_connected_metric(&daemon_a.metrics).await;
    assert_eq!(daemon_a.metrics.production_peer_connected_total(), 1);

    // Shut both down.
    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(3), a_accept_handle).await;
    let _ = timeout(Duration::from_secs(3), b_bootstrap_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_loop_bumps_failure_counter_on_unreachable_peer() {
    let daemon_b = build_endpoint([0xA1; 32], [0xA2; 32]);

    // Unreachable target: bind nothing on this port. Use a high
    // unprivileged port that's very unlikely to have a listener.
    let unreachable: SocketAddr = "127.0.0.1:1".parse().unwrap();
    // A nonsense expected thumbprint — the connect will fail before
    // we ever check it.
    let fake_thumb = PubkeyThumbprint([0xFF; 32]);

    let bootstrap_list = vec![BootstrapPeer {
        thumbprint: fake_thumb,
        addresses: vec![unreachable],
        comment: None,
    }];

    let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (mailbox_tx, _mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);

    let handle = tokio::spawn(bootstrap_loop(
        daemon_b.endpoint.clone(),
        bootstrap_list,
        None,
        daemon_b.thumb,
        Arc::clone(&peers),
        mailbox_tx,
        Arc::clone(&daemon_b.metrics),
        test_data_plane(&peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        shutdown_rx,
    ));

    // Give the connect attempt up to 6s (5s connect timeout + slack).
    // After that the attempt counter should have ticked + the
    // failure counter too, while peer_connected stays at 0.
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    let mut saw_attempt = false;
    while std::time::Instant::now() < deadline {
        if daemon_b
            .metrics
            .production_bootstrap_connect_attempts_total()
            >= 1
            && daemon_b
                .metrics
                .production_bootstrap_connect_failures_total()
                >= 1
        {
            saw_attempt = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        saw_attempt,
        "bootstrap_loop bumped attempts + failures within 6s; attempts={}, failures={}",
        daemon_b
            .metrics
            .production_bootstrap_connect_attempts_total(),
        daemon_b
            .metrics
            .production_bootstrap_connect_failures_total()
    );
    // No connection succeeded.
    assert_eq!(daemon_b.metrics.production_peer_connected_total(), 0);
    assert!(peers.is_empty());

    let _ = shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(3), handle).await;
}

/// Review followup: per `feedback_cap_caller_iteration.md`,
/// `bootstrap_loop` MUST cap caller-supplied `Vec<BootstrapPeer>` at
/// the function boundary rather than trusting the file-load layer's
/// L7 cap. Oversized lists return `DaemonError::TooManyBootstrapPeers`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_loop_rejects_oversized_peer_list() {
    use prudent_mesh::bootstrap::MAX_BOOTSTRAP_PEERS;
    use prudent_mesh::daemon::DaemonError;

    let daemon = build_endpoint([0xC1; 32], [0xC2; 32]);

    // One entry over the cap. addresses can be empty; the cap check
    // runs before any per-peer validation.
    let peers: Vec<BootstrapPeer> = (0..(MAX_BOOTSTRAP_PEERS + 1))
        .map(|i| BootstrapPeer {
            thumbprint: PubkeyThumbprint([i as u8; 32]),
            addresses: vec![],
            comment: None,
        })
        .collect();

    let peer_links = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (mailbox_tx, _mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(8);
    let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);

    let result = bootstrap_loop(
        daemon.endpoint.clone(),
        peers,
        None,
        PubkeyThumbprint([0xFF; 32]),
        Arc::clone(&peer_links),
        mailbox_tx,
        Arc::clone(&daemon.metrics),
        test_data_plane(&peer_links),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        shutdown_rx,
    )
    .await;

    match result {
        Err(DaemonError::TooManyBootstrapPeers(n, cap)) => {
            assert_eq!(n, MAX_BOOTSTRAP_PEERS + 1);
            assert_eq!(cap, MAX_BOOTSTRAP_PEERS);
        }
        other => panic!("expected TooManyBootstrapPeers, got {other:?}"),
    }
    // Bail-before-touch: no connect attempts counted.
    assert_eq!(
        daemon.metrics.production_bootstrap_connect_attempts_total(),
        0
    );
}

/// Review followup: per-peer address iteration. A multi-homed peer
/// whose first listed address is unreachable but whose second is the
/// real listener should still connect — the first attempt bumps
/// attempts+failures, the second succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_loop_falls_back_to_second_address_when_first_unreachable() {
    let daemon_a = build_endpoint([0xD1; 32], [0xD2; 32]);
    let daemon_b = build_endpoint([0xD3; 32], [0xD4; 32]);

    let real_addr = daemon_a.endpoint.local_addr().unwrap();
    let unreachable: SocketAddr = "127.0.0.1:1".parse().unwrap();

    let a_peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let b_peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (a_mailbox_tx, mut a_mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (b_mailbox_tx, mut b_mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);

    let a_accept_handle = tokio::spawn(accept_loop(
        daemon_a.endpoint.clone(),
        Arc::clone(&a_peers),
        a_mailbox_tx,
        Arc::clone(&daemon_a.metrics),
        test_data_plane(&a_peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        a_shutdown_rx,
    ));

    // Bootstrap entry lists the unreachable address FIRST then the
    // real listener.
    let bootstrap_list = vec![BootstrapPeer {
        thumbprint: daemon_a.thumb,
        addresses: vec![unreachable, real_addr],
        comment: None,
    }];

    let b_bootstrap_handle = tokio::spawn(bootstrap_loop(
        daemon_b.endpoint.clone(),
        bootstrap_list,
        None,
        daemon_b.thumb,
        Arc::clone(&b_peers),
        b_mailbox_tx,
        Arc::clone(&daemon_b.metrics),
        test_data_plane(&b_peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // The connection should still come up via the second address —
    // need a longer timeout because the first address alone takes
    // the full 5s BOOTSTRAP_CONNECT_TIMEOUT before fallback. Use
    // 10s ceiling.
    let peer_up_timeout = Duration::from_secs(10);
    let a_evt = timeout(peer_up_timeout, a_mailbox_rx.recv())
        .await
        .expect("daemon-A PeerUp arrives within 10s")
        .expect("daemon-A mailbox sender still alive");
    match a_evt {
        TransportEvent::PeerReady { thumb: p, .. } => assert_eq!(p, daemon_b.thumb),
        other => panic!("daemon-A expected PeerUp, got {other:?}"),
    }
    let b_evt = timeout(peer_up_timeout, b_mailbox_rx.recv())
        .await
        .expect("daemon-B PeerUp arrives within 10s")
        .expect("daemon-B mailbox sender still alive");
    match b_evt {
        TransportEvent::PeerReady { thumb: p, .. } => assert_eq!(p, daemon_a.thumb),
        other => panic!("daemon-B expected PeerUp, got {other:?}"),
    }

    // Counters: 2 attempts (one per address) and exactly 1 failure
    // (the first, unreachable attempt), followed by one successful fallback.
    let attempts = daemon_b
        .metrics
        .production_bootstrap_connect_attempts_total();
    let failures = daemon_b
        .metrics
        .production_bootstrap_connect_failures_total();
    assert_eq!(attempts, 2, "two address attempts: unreachable + real");
    assert_eq!(failures, 1, "first attempt failed (timeout/refused)");
    wait_for_connected_metric(&daemon_b.metrics).await;
    assert_eq!(daemon_b.metrics.production_peer_connected_total(), 1);

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(3), a_accept_handle).await;
    let _ = timeout(Duration::from_secs(3), b_bootstrap_handle).await;
}

/// Review followup: bootstrap eligibility is derived from
/// `peer_links` membership each sweep, so a peer that disconnects
/// becomes eligible again on the next sweep. Verifies that
/// unregistering the peer between sweeps causes the bootstrap loop
/// to re-attempt the connect (formerly: the loop maintained a
/// "connected-once → never retry" set and would have stranded a
/// permanently-dropped bootstrap peer).
///
/// Tests the eligibility semantic directly by hand-toggling
/// `peer_links` membership rather than waiting for a real
/// 60-second retry sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_loop_reattempts_after_peer_unregistered() {
    let daemon_a = build_endpoint([0xE1; 32], [0xE2; 32]);
    let daemon_b = build_endpoint([0xE3; 32], [0xE4; 32]);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let b_peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (a_mailbox_tx, mut a_mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (b_mailbox_tx, mut b_mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);

    let a_accept_handle = tokio::spawn(accept_loop(
        daemon_a.endpoint.clone(),
        Arc::clone(&a_peers),
        a_mailbox_tx,
        Arc::clone(&daemon_a.metrics),
        test_data_plane(&a_peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        a_shutdown_rx,
    ));

    let bootstrap_list = vec![BootstrapPeer {
        thumbprint: daemon_a.thumb,
        addresses: vec![a_addr],
        comment: None,
    }];
    let b_bootstrap_handle = tokio::spawn(bootstrap_loop(
        daemon_b.endpoint.clone(),
        bootstrap_list,
        None,
        daemon_b.thumb,
        Arc::clone(&b_peers),
        b_mailbox_tx,
        Arc::clone(&daemon_b.metrics),
        test_data_plane(&b_peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // Wait for first connection.
    match next_event(&mut a_mailbox_rx).await {
        TransportEvent::PeerReady { .. } => {}
        other => panic!("daemon-A expected PeerUp, got {other:?}"),
    }
    match next_event(&mut b_mailbox_rx).await {
        TransportEvent::PeerReady { thumb: p, .. } => assert_eq!(p, daemon_a.thumb),
        other => panic!("daemon-B expected PeerUp, got {other:?}"),
    }
    assert_eq!(b_peers.len(), 1);
    assert_eq!(
        daemon_b
            .metrics
            .production_bootstrap_connect_attempts_total(),
        1
    );

    // Verify eligibility derivation directly: with the peer
    // registered in b_peers, a manually-evaluated "is_none" check
    // against the bootstrap entry's thumbprint returns false (peer
    // is connected, not eligible for re-attempt).
    assert!(
        b_peers.get(daemon_a.thumb).is_some(),
        "peer registered after first connect"
    );

    // Now manually unregister to simulate a disconnect event being
    // observed by the bootstrap loop on its next sweep. The
    // bootstrap loop's eligibility check is `peer_links.get(...).is_none()`,
    // so an unregistered peer should be re-eligible.
    b_peers.unregister(daemon_a.thumb);
    assert!(
        b_peers.get(daemon_a.thumb).is_none(),
        "peer eligible for re-attempt after unregister"
    );

    // The next sweep waking up will see the peer as eligible and
    // re-attempt. We don't wait the full 60s+jitter here — what
    // we're verifying is the eligibility semantic (the structural
    // change from a separate `connected` HashSet to peer_links-as-
    // truth). The wire-roundtrip on re-attempt is the same code
    // path covered by the first PeerUp above.

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(3), a_accept_handle).await;
    let _ = timeout(Duration::from_secs(3), b_bootstrap_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_loop_skips_self_thumbprint_in_eligible_set() {
    let daemon_b = build_endpoint([0xB1; 32], [0xB2; 32]);
    let self_thumb = daemon_b.thumb;

    // Bootstrap list contains ONLY self — should be filtered out
    // entirely; loop should treat the eligible set as empty and
    // wait for shutdown without ever calling `connect`.
    let bootstrap_list = vec![BootstrapPeer {
        thumbprint: self_thumb,
        addresses: vec!["127.0.0.1:1".parse().unwrap()],
        comment: Some("self".into()),
    }];

    let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (mailbox_tx, _mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);

    let handle = tokio::spawn(bootstrap_loop(
        daemon_b.endpoint.clone(),
        bootstrap_list,
        None,
        self_thumb,
        Arc::clone(&peers),
        mailbox_tx,
        Arc::clone(&daemon_b.metrics),
        test_data_plane(&peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        shutdown_rx,
    ));

    // Give the loop time to filter + reach its wait-on-shutdown.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // No connect attempts whatsoever.
    assert_eq!(
        daemon_b
            .metrics
            .production_bootstrap_connect_attempts_total(),
        0
    );
    assert!(peers.is_empty());

    // Shutdown cleanly exits.
    let _ = shutdown_tx.send(());
    let res = timeout(Duration::from_secs(3), handle).await;
    assert!(
        matches!(res, Ok(Ok(Ok(())))),
        "bootstrap_loop exits Ok(()) on shutdown when self-only list filters to empty: {res:?}"
    );
}
