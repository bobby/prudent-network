//! Integration test for 3-D.3a.2 — `daemon::runtime::accept_loop`
//! end-to-end against a real `PeerEndpoint` pair.
//!
//! Two real `PeerEndpoint`s on `127.0.0.1` complete a full hybrid
//! TLS 1.3 handshake. The server side runs `accept_loop`; the
//! client side runs a raw `connect()` then sends two opaque-Bytes
//! frames (`RevocationMutation` + `AemPinSketch`).
//!
//! Assertions cover the full PeerUp → Frame → PeerDown lifecycle:
//!   - `TransportEvent::PeerUp(peer_thumb)` arrives on the runner
//!     mailbox with the L15 thumbprint extracted from the peer's
//!     hybrid cert.
//!   - Two `TransportEvent::Frame { from, frame }` events arrive in
//!     order with the correct `RoutingFrame` variants.
//!   - `TransportEvent::PeerDown(peer_thumb)` arrives after the
//!     client closes its connection.
//!   - The accept-loop counters (`production_accept_loop_iterations_
//!     total`, `production_peer_connected_total`,
//!     `production_peer_disconnected_total`) reflect the lifecycle.
//!   - The `QuicPeerLinks` shared registry holds the peer during
//!     the connected window and empties out after disconnect.
//!
//! `RootAnn` / `PeerAd` are not exercised here for the wire reasons
//! documented in `runtime_quic_delivery.rs`; the dispatch correctness
//! for those variants is exercised by direct source review of
//! `translate_received_frame` (see runtime.rs unit tests).

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use prudent_core::address::NetworkGid;
use prudent_core::identity::{derive_keyset_from_seed, PubkeyThumbprint};
use prudent_mesh::daemon::runtime::{
    accept_loop, DirectPeersNextHopTable, InboundDataPlaneDeps, QuicPeerLinks,
};
use prudent_mesh::metrics::{FrameKind, MeshMetrics};
use prudent_mesh::quic::{connect, PeerEndpoint};
use prudent_mesh::routing::runner::RoutingFrame;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};
use prudent_mesh::transport::TransportEvent;
use prudent_mesh::tun::NoOpTunDevice;

/// Helper: build an [`InboundDataPlaneDeps`] suitable for control-
/// plane-scoped accept-loop tests. NoOp TUN (data-plane outbound
/// loop blocks forever, never matters for these tests) + a live
/// [`DirectPeersNextHopTable`] keyed off the supplied
/// `peer_links` so any control-frame dispatch path that happens
/// to fall through `inbound_loop_for_connection`'s on_control
/// route is exercised against a real next-hop table rather than a
/// stub. `self_address` is the all-zeros L15 IPv6 — none of the
/// in-bound frames in these tests are `Data` (which would be the
/// only path that consults `self_address`), so the literal value
/// is immaterial.
fn test_data_plane(peer_links: &Arc<QuicPeerLinks>) -> InboundDataPlaneDeps<NoOpTunDevice> {
    InboundDataPlaneDeps {
        tun: Arc::new(NoOpTunDevice::new()),
        next_hop: Arc::new(DirectPeersNextHopTable::new(
            prudent_core::address::Ipv6Address([0; 16]),
            Arc::clone(peer_links),
        )),
    }
}

use tokio::sync::{broadcast, mpsc};
use tokio::time::timeout;

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

// Named long-term seeds for the fixtures so assertions that re-derive
// the L15 IPv6 from a seed (`derive_keyset_from_seed(CLIENT_SEED_PEER_UP)`)
// share a single source of truth with `build_endpoint(CLIENT_SEED_PEER_UP, _)`.
// A mismatch between the build-call seed and the assertion-side seed would
// silently produce the wrong derived IPv6 and fail with an "IPv6 index not
// populated" assertion — diagnosable but indirect.
const SERVER_SEED_PEER_UP: [u8; 32] = [0x71; 32];
const SERVER_TLS_SEED_PEER_UP: [u8; 32] = [0x72; 32];
const CLIENT_SEED_PEER_UP: [u8; 32] = [0x73; 32];
const CLIENT_TLS_SEED_PEER_UP: [u8; 32] = [0x74; 32];
const SERVER_SEED_MAILBOX_CLOSED: [u8; 32] = [0x91; 32];
const SERVER_TLS_SEED_MAILBOX_CLOSED: [u8; 32] = [0x92; 32];
const CLIENT_SEED_MAILBOX_CLOSED: [u8; 32] = [0x93; 32];
const CLIENT_TLS_SEED_MAILBOX_CLOSED: [u8; 32] = [0x94; 32];
const SERVER_SEED_EARLY_SHUTDOWN: [u8; 32] = [0x81; 32];
const SERVER_TLS_SEED_EARLY_SHUTDOWN: [u8; 32] = [0x82; 32];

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

// Lifecycle events precede their separately published metrics. Observe the
// counter with a deadline before checking its exact value below.
async fn wait_for_metric(read: impl Fn() -> u64) {
    timeout(Duration::from_secs(3), async {
        while read() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("lifecycle metric is published after its event");
}

/// Wait for one mailbox event with a generous timeout. Panics on
/// timeout so the test failure mode is "specifically this event
/// didn't arrive" rather than "test silently hung."
async fn next_event(
    rx: &mut mpsc::Receiver<TransportEvent<RoutingFrame>>,
) -> TransportEvent<RoutingFrame> {
    timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("mailbox event arrives within 3s")
        .expect("mailbox sender still alive")
}

/// End-to-end PeerUp → Frame → PeerDown roundtrip on a real
/// loopback hybrid handshake. mTLS in place (3-D.3a.2.5): the
/// client presents its L15-bound cert and the server's
/// `ClientCertVerifier` (the same `HybridCertVerifier`) validates
/// it, so `quinn::Connection::peer_identity()` returns the
/// client's chain on the server side and
/// `PeerConnection::peer_thumbprint()` recovers the L15 thumbprint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_loop_drives_peer_up_frames_and_peer_down_through_mailbox() {
    let server = build_endpoint(SERVER_SEED_PEER_UP, SERVER_TLS_SEED_PEER_UP);
    let client = build_endpoint(CLIENT_SEED_PEER_UP, CLIENT_TLS_SEED_PEER_UP);
    let server_addr = server.endpoint.local_addr().unwrap();
    let client_thumb = client.thumb;

    // Server-side runtime state.
    let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (mailbox_tx, mut mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);

    // Spawn the accept loop.
    let accept_endpoint = server.endpoint.clone();
    let accept_peers = Arc::clone(&peers);
    let accept_metrics = Arc::clone(&server.metrics);
    let accept_data_plane = test_data_plane(&peers);
    let accept_handle = tokio::spawn(accept_loop(
        accept_endpoint,
        accept_peers,
        mailbox_tx,
        accept_metrics,
        accept_data_plane,
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        shutdown_rx,
    ));

    // Client connect.
    let client_conn = connect(&client.endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .expect("hybrid handshake succeeds");

    // 1. Expect PeerUp with the CLIENT's thumbprint (the server's
    //    accept loop sees the inbound peer = the client).
    let evt = next_event(&mut mailbox_rx).await;
    match evt {
        TransportEvent::PeerReady { thumb: p, .. } => assert_eq!(
            p, client_thumb,
            "PeerUp carries the client's L15 thumbprint"
        ),
        other => panic!("expected PeerUp, got {other:?}"),
    }

    // Peer is in both indexes of the dual-indexed registry
    // (3-D.3b.0): thumbprint lookup AND IPv6 lookup both find the
    // same connection. The client's L15 IPv6 is derived from its
    // keyset + TEST_GID and recovered from the cert at register
    // time inside `handle_accepted_connection`.
    use prudent_core::address::derive_address_rfc4193;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};
    let (client_keyset_typed, _) = derive_keyset_from_seed(CLIENT_SEED_PEER_UP);
    let client_keyset = KeySetBytes::from(&client_keyset_typed);
    let expected_client_ipv6 = derive_address_rfc4193(TEST_GID, &client_keyset).unwrap();

    assert_eq!(peers.len(), 1, "registry holds the connected peer");
    assert!(peers.get(client_thumb).is_some());
    assert!(
        peers.get_by_ipv6(expected_client_ipv6).is_some(),
        "data-plane IPv6 index also populated"
    );
    assert_eq!(peers.network_gid(), TEST_GID);

    // data_plane_view hands out a clone of the shared inner
    // Arc<RwLock<HashMap>> — the data-plane forwarder reads this
    // exact shape, live. Scoped in a block so the read guard is
    // provably released before the `.await`s below (clippy's
    // `await_holding_lock` ignores an explicit `drop`, so the block
    // is what makes the non-overlap unambiguous).
    let view = peers.data_plane_view();
    {
        let guard = view.read().expect("data_plane_view poisoned");
        assert_eq!(guard.len(), 1);
        assert!(guard.contains_key(&expected_client_ipv6));
    }

    // 3-D.3b.1: DirectPeersNextHopTable reads live from the same
    // QuicPeerLinks. Server's self_address derived from its own
    // seed; routes the connected client as Forward(client_ipv6);
    // routes an arbitrary other address as Drop; routes its own
    // self_address as Local.
    use prudent_mesh::daemon::runtime::DirectPeersNextHopTable;
    use prudent_mesh::data_plane::next_hop::{NextHopDecision, NextHopTable};
    let (server_keyset_typed, _) = derive_keyset_from_seed(SERVER_SEED_PEER_UP);
    let server_keyset = KeySetBytes::from(&server_keyset_typed);
    let server_ipv6 = derive_address_rfc4193(TEST_GID, &server_keyset).unwrap();
    let next_hop = DirectPeersNextHopTable::new(server_ipv6, Arc::clone(&peers));
    assert_eq!(next_hop.lookup(server_ipv6), NextHopDecision::Local);
    assert_eq!(
        next_hop.lookup(expected_client_ipv6),
        NextHopDecision::Forward(expected_client_ipv6),
        "registered peer routes as Forward(peer_ipv6)"
    );
    assert_eq!(
        next_hop.lookup(prudent_core::address::Ipv6Address([0xfd; 16])),
        NextHopDecision::Drop,
        "unknown destination drops"
    );

    // Production counters reflect the connection.
    wait_for_metric(|| server.metrics.production_peer_connected_total()).await;
    assert_eq!(server.metrics.production_peer_connected_total(), 1);
    assert_eq!(server.metrics.production_peer_disconnected_total(), 0);
    // accept_loop_iterations_total >= 1 (at least the iteration that
    // produced the successful accept).
    assert!(
        server.metrics.production_accept_loop_iterations_total() >= 1,
        "got {}",
        server.metrics.production_accept_loop_iterations_total()
    );

    // 2. Client sends a RevocationMutation + an AemPinSketch.
    client_conn
        .send_revocation_mutation(b"rev-body")
        .expect("send revmut ok");
    client_conn
        .send_aem_pinsketch(b"pinsketch-body")
        .expect("send pinsketch ok");

    // Expect the two Frame events. Control frames each ride their own
    // independently-spawned uni stream (ADR-0076), so arrival order is
    // nondeterministic — collect both and assert the set, not the order.
    let mut got_revmut = false;
    let mut got_pinsketch = false;
    for _ in 0..2 {
        match next_event(&mut mailbox_rx).await {
            TransportEvent::Frame { from, frame } => {
                assert_eq!(from, client_thumb);
                match frame {
                    RoutingFrame::RevMut(b) => {
                        assert_eq!(b.as_ref(), b"rev-body");
                        got_revmut = true;
                    }
                    RoutingFrame::AemPinSketch(b) => {
                        assert_eq!(b.as_ref(), b"pinsketch-body");
                        got_pinsketch = true;
                    }
                    other => panic!("expected RevMut or AemPinSketch, got {other:?}"),
                }
            }
            other => panic!("expected Frame, got {other:?}"),
        }
    }
    assert!(got_revmut, "received the RevMut frame");
    assert!(got_pinsketch, "received the AemPinSketch frame");

    // 3. Client closes its connection. The server's inbound task
    //    detects the close and emits PeerDown.
    client_conn.quinn().close(0u32.into(), b"test goodbye");
    // Drop our client-side handle so the connection actually closes.
    drop(client_conn);

    // Expect PeerDown.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut saw_peer_down = false;
    while std::time::Instant::now() < deadline {
        match timeout(Duration::from_millis(500), mailbox_rx.recv()).await {
            Ok(Some(TransportEvent::PeerDown(p))) => {
                assert_eq!(p, client_thumb);
                saw_peer_down = true;
                break;
            }
            Ok(Some(other)) => panic!("unexpected event before PeerDown: {other:?}"),
            Ok(None) => panic!("mailbox closed before PeerDown"),
            Err(_) => continue, // 500ms timeout; loop again
        }
    }
    assert!(saw_peer_down, "PeerDown arrived within 5s of client close");

    // Registry empty after disconnect — both indexes (3-D.3b.0).
    assert!(peers.is_empty(), "registry empties on PeerDown");
    assert!(
        peers.get_by_ipv6(expected_client_ipv6).is_none(),
        "IPv6 index also unregisters on PeerDown"
    );
    wait_for_metric(|| server.metrics.production_peer_disconnected_total()).await;
    assert_eq!(server.metrics.production_peer_disconnected_total(), 1);

    // 4. Shutdown.
    let _ = shutdown_tx.send(());
    let join = timeout(Duration::from_secs(3), accept_handle).await;
    assert!(
        matches!(join, Ok(Ok(Ok(())))),
        "accept_loop exits cleanly on shutdown signal: {join:?}"
    );

    // No decode failures, no unknown tags.
    assert_eq!(server.metrics.inter_peer_frame_decode_failed_total(), 0);
    assert_eq!(server.metrics.inter_peer_frame_unknown_tag_total(), 0);
    // L27 negative: client and server-side frame counts mirror.
    assert_eq!(
        server
            .metrics
            .inter_peer_frame_received_total(FrameKind::RevocationMutation),
        1
    );
    assert_eq!(
        server
            .metrics
            .inter_peer_frame_received_total(FrameKind::AemPinSketch),
        1
    );

    // Suppress unused warnings.
    let _ = Bytes::new();
}

/// Review followup: closed runner mailbox terminates `accept_loop`
/// with `Err(DaemonError::MailboxClosed)` instead of spinning warns
/// forever. If the runner exits unexpectedly without firing
/// shutdown, the accept loop must propagate the failure so the
/// supervisor tears the runtime down rather than absorb it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_loop_returns_mailbox_closed_when_runner_mailbox_dropped() {
    use prudent_mesh::daemon::DaemonError;

    let server = build_endpoint(SERVER_SEED_MAILBOX_CLOSED, SERVER_TLS_SEED_MAILBOX_CLOSED);
    let client = build_endpoint(CLIENT_SEED_MAILBOX_CLOSED, CLIENT_TLS_SEED_MAILBOX_CLOSED);
    let server_addr = server.endpoint.local_addr().unwrap();

    let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    // Tiny channel + immediate drop of the receiver: any send
    // attempt from handle_accepted_connection will Err.
    let (mailbox_tx, mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(1);
    drop(mailbox_rx);
    let (_shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);

    let handle = tokio::spawn(accept_loop(
        server.endpoint.clone(),
        Arc::clone(&peers),
        mailbox_tx,
        Arc::clone(&server.metrics),
        test_data_plane(&peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        shutdown_rx,
    ));

    // Drive a connect so accept() returns a handshaken connection;
    // PeerUp send into the dropped mailbox will trip the terminal
    // path.
    let _client_conn = connect(&client.endpoint, server_addr, "peer.prudent-mesh.local")
        .await
        .expect("hybrid handshake succeeds");

    let join = timeout(Duration::from_secs(5), handle).await;
    match join {
        Ok(Ok(Err(DaemonError::MailboxClosed(_)))) => {}
        other => panic!("expected accept_loop to return MailboxClosed, got {other:?}"),
    }
    // Registry stays empty — handle_accepted_connection unregistered
    // on the PeerUp send failure.
    assert!(peers.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_loop_exits_on_shutdown_signal_with_no_connected_peer() {
    let server = build_endpoint(SERVER_SEED_EARLY_SHUTDOWN, SERVER_TLS_SEED_EARLY_SHUTDOWN);

    let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (mailbox_tx, _mailbox_rx) = mpsc::channel::<TransportEvent<RoutingFrame>>(64);
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);

    let handle = tokio::spawn(accept_loop(
        server.endpoint.clone(),
        Arc::clone(&peers),
        mailbox_tx,
        Arc::clone(&server.metrics),
        test_data_plane(&peers),
        // 3-D.3c.3: TofuOpen test — no admission context.
        #[cfg(feature = "admission-trust")]
        None,
        shutdown_rx,
    ));

    // Fire shutdown immediately — accept_loop should observe it on
    // the next select arm and exit cleanly.
    let _ = shutdown_tx.send(());

    let join = timeout(Duration::from_secs(3), handle).await;
    assert!(
        matches!(join, Ok(Ok(Ok(())))),
        "accept_loop exits Ok(()) on early shutdown: {join:?}"
    );
    assert!(peers.is_empty());
    assert_eq!(server.metrics.production_peer_connected_total(), 0);
    assert_eq!(server.metrics.production_peer_disconnected_total(), 0);
}

/// Both duplicate outcomes preserve one current physical owner and its events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_survives_old_connection_cleanup() {
    use sha2::{Digest as _, Sha256};
    let selection = |connection: &prudent_mesh::quic::PeerConnection| -> [u8; 32] {
        let mut material = zeroize::Zeroizing::new([0u8; 32]);
        connection
            .quinn()
            .export_keying_material(
                &mut *material,
                b"EXPERIMENTAL-Prudent-Connection-Selection-v1",
                b"",
            )
            .unwrap();
        Sha256::digest(material.as_slice()).into()
    };
    let server = build_endpoint([0x51; 32], [0x52; 32]);
    let client = build_endpoint([0x53; 32], [0x54; 32]);
    let address = server.endpoint.local_addr().unwrap();
    let peers = Arc::new(QuicPeerLinks::new(TEST_GID));
    let (tx, mut rx) = mpsc::channel(64);
    let (shutdown, shutdown_rx) = broadcast::channel(4);
    let task = tokio::spawn(accept_loop(
        server.endpoint.clone(),
        peers.clone(),
        tx,
        server.metrics.clone(),
        test_data_plane(&peers),
        #[cfg(feature = "admission-trust")]
        None,
        shutdown_rx,
    ));
    let first = connect(&client.endpoint, address, "peer.prudent-mesh.local")
        .await
        .unwrap();
    assert!(
        matches!(next_event(&mut rx).await, TransportEvent::PeerReady { thumb, roles: None } if thumb == client.thumb)
    );
    let first_id = peers.get(client.thumb).unwrap().quinn().stable_id();
    let second = connect(&client.endpoint, address, "peer.prudent-mesh.local")
        .await
        .unwrap();
    wait_for_metric(|| {
        server.metrics.production_connection_replaced_total()
            + server
                .metrics
                .production_connection_duplicate_rejected_total()
    })
    .await;
    let second_wins = selection(&second) < selection(&first);
    let (winner, loser) = if second_wins {
        assert!(
            matches!(next_event(&mut rx).await, TransportEvent::PeerReady { thumb, roles: None } if thumb == client.thumb)
        );
        assert_ne!(
            peers.get(client.thumb).unwrap().quinn().stable_id(),
            first_id
        );
        assert_eq!(server.metrics.production_connection_replaced_total(), 1);
        (&second, &first)
    } else {
        assert_eq!(
            peers.get(client.thumb).unwrap().quinn().stable_id(),
            first_id
        );
        assert_eq!(
            server
                .metrics
                .production_connection_duplicate_rejected_total(),
            1
        );
        (&first, &second)
    };
    let winner_id = peers.get(client.thumb).unwrap().quinn().stable_id();
    loser.quinn().close(0u32.into(), b"retire old session");
    if second_wins {
        wait_for_metric(|| server.metrics.production_connection_stale_cleanup_total()).await;
        wait_for_metric(|| server.metrics.production_peer_disconnected_total()).await;
        assert_eq!(server.metrics.production_peer_disconnected_total(), 1);
    }
    assert_eq!(
        peers.get(client.thumb).map(|c| c.quinn().stable_id()),
        Some(winner_id)
    );
    winner.send_revocation_mutation(b"still-live").unwrap();
    match next_event(&mut rx).await {
        TransportEvent::Frame {
            from,
            frame: RoutingFrame::RevMut(bytes),
        } => {
            assert_eq!(from, client.thumb);
            assert_eq!(bytes.as_ref(), b"still-live");
        }
        other => panic!("stale cleanup emitted an unexpected event: {other:?}"),
    }
    winner.quinn().close(0u32.into(), b"winner done");
    assert!(
        matches!(next_event(&mut rx).await, TransportEvent::PeerDown(thumb) if thumb == client.thumb)
    );
    assert!(peers.is_empty());
    let _ = shutdown.send(());
    let _ = timeout(Duration::from_secs(3), task).await;
}
