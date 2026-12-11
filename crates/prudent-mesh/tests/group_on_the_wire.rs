//! Integration test for ADR-0078 M3.4c/d — a live MLS group **on the wire**.
//!
//! Two real `PeerEndpoint`s complete a full hybrid TLS 1.3 handshake, then two
//! real daemon group tasks ([`spawn_group_task`]) exchange `GroupFrame`s over
//! the production QUIC uni-stream carrier via [`QuicDelivery`]. This exercises
//! every production component on the group data path — framing → QUIC →
//! group-task → `route_inbound` → decrypt — with no mocks:
//!
//! 1. **create + add + join**: alice creates a group and Adds bob (bob's
//!    KeyPackage is fetched from bob's own task and handed to alice out-of-band,
//!    mirroring the deferred KeyPackage-distribution step); alice broadcasts the
//!    Commit + Welcome; bob's task joins over the wire (`group_joined_total`).
//! 2. **application payload**: alice sends a group payload; bob's task decrypts
//!    it and surfaces it on the consumer seam (the future cot-gateway IPC).
//! 3. **eviction (FS/PCS)**: alice Removes bob; bob applies the eviction Commit,
//!    which removes HIM, so his task reports eviction (`group_evicted_total`) and
//!    tears down the session; a subsequent payload is cryptographically out of
//!    bob's reach and resolves to a benign not-member drop
//!    (`group_inbound_not_member_total`, NOT `group_route_failed_total`), with
//!    nothing reaching the seam. This is the SA-group half of revocation
//!    (ADR-0078 §4 ↔ ADR-0075).
//!
//! The inbound pump here is a hand-rolled stand-in for the daemon's
//! `peer_inbound_task` interception: it reads `ReceivedFrame::Group` off the
//! connection and pushes it into the group handle's inbound sender — exactly
//! what the daemon hookpoint does.

#![cfg(all(unix, feature = "daemon", feature = "group", not(madsim)))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use prudent_core::address::{derive_address_rfc4193, NetworkGid};
use prudent_core::clock::SystemClock;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_core::routing::group::GROUP_ID_LEN;

use prudent_mesh::daemon::group::{spawn_group_task, GroupHandle, GroupInboundPayload};
use prudent_mesh::daemon::runtime::{QuicDelivery, QuicPeerLinks};
use prudent_mesh::group::membership::MembershipDelta;
use prudent_mesh::group::session::build_client;
use prudent_mesh::group::GroupSessions;
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::{accept, connect, PeerConnection, PeerEndpoint, ReceivedFrame};
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);
const GID: [u8; GROUP_ID_LEN] = [0xA7; GROUP_ID_LEN];

const ALICE_SEED: [u8; 32] = [0x42; 32];
const ALICE_TLS_SEED: [u8; 32] = [0x33; 32];
const BOB_SEED: [u8; 32] = [0x43; 32];
const BOB_TLS_SEED: [u8; 32] = [0x34; 32];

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

fn ipv6_of(seed: [u8; 32]) -> prudent_core::address::Ipv6Address {
    let (keyset_typed, _) = derive_keyset_from_seed(seed);
    derive_address_rfc4193(TEST_GID, &KeySetBytes::from(&keyset_typed)).unwrap()
}

/// A daemon-shaped node: a QUIC connection to its single peer, a group task, and
/// the consumer seam receiver. `metrics` is the group task's metrics handle.
struct Node {
    handle: GroupHandle,
    seam_rx: tokio::sync::mpsc::Receiver<GroupInboundPayload>,
    metrics: Arc<MeshMetrics>,
    _pump: tokio::task::JoinHandle<()>,
}

/// Wire a node: register `peer` in a fresh `QuicPeerLinks`, build the group task
/// over a `GroupSessions` seeded from `seed`, and spawn the inbound pump that
/// feeds received `GroupFrame`s to the task (the daemon-interception stand-in).
fn wire_node(
    self_thumb: PubkeyThumbprint,
    mls_seed: [u8; 32],
    peer_thumb: PubkeyThumbprint,
    peer_seed: [u8; 32],
    conn: PeerConnection,
    metrics: Arc<MeshMetrics>,
) -> Node {
    let links = Arc::new(QuicPeerLinks::new(TEST_GID));
    links.register(peer_thumb, ipv6_of(peer_seed), conn.clone());
    let delivery = Arc::new(QuicDelivery::new(Arc::clone(&links), Arc::clone(&metrics)));

    let sessions = GroupSessions::new(build_client(&self_thumb.0, mls_seed).unwrap(), self_thumb);
    let (seam_tx, seam_rx) = tokio::sync::mpsc::channel(64);
    let clock = Arc::new(SystemClock);
    let handle = spawn_group_task(sessions, delivery, clock, Arc::clone(&metrics), seam_tx);

    // Inbound pump: read Group frames off the connection (uni-stream carrier)
    // and hand them to the group task — exactly what the daemon's
    // `peer_inbound_task` interception does.
    let inbound = handle.inbound_sender();
    let pump = tokio::spawn(async move {
        loop {
            let received = tokio::select! {
                dg = conn.recv_frame() => match dg {
                    Ok(Some(f)) => f,
                    _ => break,
                },
                st = conn.accept_control_stream() => match st {
                    Ok(Some(mut stream)) => match conn.read_control_frame(&mut stream).await {
                        Ok(f) => f,
                        Err(_) => break,
                    },
                    _ => break,
                },
            };
            if let ReceivedFrame::Group(bytes) = received {
                if inbound.send((peer_thumb, bytes)).await.is_err() {
                    break;
                }
            }
        }
    });

    Node {
        handle,
        seam_rx,
        metrics,
        _pump: pump,
    }
}

/// Poll `f` until it returns true or the deadline elapses.
async fn wait_until(label: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for: {label}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn group_forms_delivers_and_evicts_over_quic() {
    let alice_ep = build_endpoint(ALICE_SEED, ALICE_TLS_SEED);
    let bob_ep = build_endpoint(BOB_SEED, BOB_TLS_SEED);
    let alice_thumb = alice_ep.thumb;
    let bob_thumb = bob_ep.thumb;
    let bob_addr = bob_ep.endpoint.local_addr().unwrap();

    // Bob accepts; alice connects. Both ends hold a bidirectional connection.
    let bob_accept = tokio::spawn(async move {
        let conn = accept(&bob_ep.endpoint)
            .await
            .expect("accept ok")
            .expect("incoming present");
        (bob_ep, conn)
    });
    let alice_conn = connect(&alice_ep.endpoint, bob_addr, "peer.prudent-mesh.local")
        .await
        .expect("hybrid handshake succeeds");
    let (bob_ep, bob_conn) = bob_accept.await.expect("bob accept task");

    // Wire both nodes (alice = client / committer, bob = server / joiner).
    let alice = wire_node(
        alice_thumb,
        [0x11; 32],
        bob_thumb,
        BOB_SEED,
        alice_conn,
        Arc::clone(&alice_ep.metrics),
    );
    let mut bob = wire_node(
        bob_thumb,
        [0x22; 32],
        alice_thumb,
        ALICE_SEED,
        bob_conn,
        Arc::clone(&bob_ep.metrics),
    );

    // --- 1. create + add + join over the wire ---
    alice.handle.create_group(GID).await.expect("create group");
    let bob_kp = bob.handle.key_package().await.expect("bob key package");
    let epoch = alice
        .handle
        .apply_membership(
            GID,
            MembershipDelta {
                to_add: std::collections::BTreeSet::from([bob_thumb]),
                to_remove: std::collections::BTreeSet::new(),
            },
            std::collections::BTreeMap::from([(bob_thumb, bob_kp)]),
        )
        .await
        .expect("apply add-membership");
    assert_eq!(epoch, 1, "the Add advances alice to epoch 1");

    // Bob joins via the broadcast Welcome (arrives on the wire, pumped into his
    // task). Poll his join counter before sending — the Welcome and a later
    // payload ride independent uni streams, so we sequence explicitly.
    let bob_metrics = Arc::clone(&bob.metrics);
    wait_until("bob joins the group", || {
        bob_metrics.group_joined_total() == 1
    })
    .await;

    // --- 2. application payload delivered + decrypted on the wire ---
    alice
        .handle
        .send_payload(GID, b"situational awareness".to_vec())
        .await
        .expect("send payload");

    let delivered = tokio::time::timeout(Duration::from_secs(5), bob.seam_rx.recv())
        .await
        .expect("payload arrives before timeout")
        .expect("seam open");
    assert_eq!(delivered.group_id, GID);
    assert_eq!(delivered.sender, alice_thumb, "L15 sender identity");
    assert_eq!(delivered.payload, b"situational awareness");
    // A successful try_send can wake this receiver before the group task
    // increments its outcome counter. Await that separate publication too.
    let bob_metrics = Arc::clone(&bob.metrics);
    wait_until("bob records the delivered payload", || {
        bob_metrics.group_payload_delivered_total() == 1
    })
    .await;
    assert_eq!(bob.metrics.group_payload_delivered_total(), 1);

    // --- 3. eviction: remove bob, prove FS/PCS on the wire ---
    let route_failed_before = bob.metrics.group_route_failed_total();
    let not_member_before = bob.metrics.group_inbound_not_member_total();
    let evict_epoch = alice
        .handle
        .apply_membership(
            GID,
            MembershipDelta {
                to_add: std::collections::BTreeSet::new(),
                to_remove: std::collections::BTreeSet::from([bob_thumb]),
            },
            std::collections::BTreeMap::new(),
        )
        .await
        .expect("apply remove-membership");
    assert_eq!(evict_epoch, 2, "the Remove advances alice to epoch 2");

    // Bob applies the eviction Commit off the wire: it removes HIM, so his task
    // reports Evicted and tears down the session (not a routine roster change).
    let bob_metrics = Arc::clone(&bob.metrics);
    wait_until("bob is evicted by the commit", || {
        bob_metrics.group_evicted_total() == 1
    })
    .await;

    // A post-eviction payload is out of bob's reach — and with the session torn
    // down it resolves to a benign not-member drop, NOT a route failure (which
    // would flood the adversarial-frame counter on every eviction). FS/PCS holds:
    // nothing reaches the seam.
    alice
        .handle
        .send_payload(GID, b"post-eviction secret".to_vec())
        .await
        .expect("send post-eviction payload");

    let bob_metrics = Arc::clone(&bob.metrics);
    wait_until("bob drops post-eviction traffic as not-a-member", || {
        bob_metrics.group_inbound_not_member_total() > not_member_before
    })
    .await;
    // The route-failure counter (attack/corruption signal) did NOT move on the
    // benign post-eviction traffic.
    assert_eq!(
        bob.metrics.group_route_failed_total(),
        route_failed_before,
        "benign post-eviction traffic must not count as a route failure"
    );
    // And the seam received nothing further (still exactly the one pre-eviction
    // payload).
    assert!(
        bob.seam_rx.try_recv().is_err(),
        "an evicted member must not receive post-eviction group traffic"
    );
    assert_eq!(
        bob.metrics.group_payload_delivered_total(),
        1,
        "still exactly the single pre-eviction delivery"
    );
}
