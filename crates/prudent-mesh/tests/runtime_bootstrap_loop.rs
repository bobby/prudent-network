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
use prudent_core::identity::{derive_keyset_from_seed, PubkeyThumbprint};
use prudent_mesh::bootstrap::BootstrapPeer;
use prudent_mesh::daemon::runtime::{accept_loop, bootstrap_loop, QuicPeerLinks};
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::PeerEndpoint;
use prudent_mesh::routing::runner::RoutingFrame;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};
use prudent_mesh::transport::TransportEvent;
use tokio::sync::{broadcast, mpsc};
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
        not_before_unix_secs: now,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_ed25519_seed: tls_seed,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_loop_connects_and_emits_peer_up_on_both_sides() {
    let daemon_a = build_endpoint([0x91; 32], [0x92; 32]);
    let daemon_b = build_endpoint([0x93; 32], [0x94; 32]);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;

    // Per-daemon state.
    let a_peers = Arc::new(QuicPeerLinks::new());
    let b_peers = Arc::new(QuicPeerLinks::new());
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
        b_thumb,
        Arc::clone(&b_peers),
        b_mailbox_tx,
        Arc::clone(&daemon_b.metrics),
        b_shutdown_rx,
    ));

    // Both sides should observe PeerUp(other_thumb).
    match next_event(&mut a_mailbox_rx).await {
        TransportEvent::PeerUp(p) => assert_eq!(
            p, b_thumb,
            "daemon-A sees PeerUp with daemon-B's thumbprint via accept_loop"
        ),
        other => panic!("daemon-A expected PeerUp, got {other:?}"),
    }
    match next_event(&mut b_mailbox_rx).await {
        TransportEvent::PeerUp(p) => assert_eq!(
            p, a_thumb,
            "daemon-B sees PeerUp with daemon-A's thumbprint via bootstrap_loop"
        ),
        other => panic!("daemon-B expected PeerUp, got {other:?}"),
    }

    // Registries reflect the connection.
    assert_eq!(a_peers.len(), 1);
    assert_eq!(b_peers.len(), 1);

    // Daemon-B's bootstrap counters reflect a single attempt + success.
    assert_eq!(daemon_b.metrics.production_bootstrap_connect_attempts_total(), 1);
    assert_eq!(
        daemon_b.metrics.production_bootstrap_connect_failures_total(),
        0
    );
    assert_eq!(daemon_b.metrics.production_peer_connected_total(), 1);

    // Daemon-A's accept side reflects one peer connected.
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

    let peers = Arc::new(QuicPeerLinks::new());
    let (mailbox_tx, _mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);

    let handle = tokio::spawn(bootstrap_loop(
        daemon_b.endpoint.clone(),
        bootstrap_list,
        daemon_b.thumb,
        Arc::clone(&peers),
        mailbox_tx,
        Arc::clone(&daemon_b.metrics),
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

    let peers = Arc::new(QuicPeerLinks::new());
    let (mailbox_tx, _mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);

    let handle = tokio::spawn(bootstrap_loop(
        daemon_b.endpoint.clone(),
        bootstrap_list,
        self_thumb,
        Arc::clone(&peers),
        mailbox_tx,
        Arc::clone(&daemon_b.metrics),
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
