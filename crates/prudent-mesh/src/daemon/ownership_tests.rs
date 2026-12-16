//! Native production-boundary ownership regressions (ADR-0111).
use super::test_support::*;
use super::*;
use crate::{trust::TrustMode, tun::NoOpTunDevice};
use prudent_core::identity::derive_keyset_from_seed;
use tokio::time::timeout;
fn data_plane(peers: &Arc<QuicPeerLinks>) -> InboundDataPlaneDeps<NoOpTunDevice> {
    InboundDataPlaneDeps {
        tun: Arc::new(NoOpTunDevice::new()),
        next_hop: Arc::new(DirectPeersNextHopTable::new(
            prudent_core::address::Ipv6Address([0; 16]),
            peers.clone(),
        )),
    }
}
async fn publish(
    conn: PeerConnection,
    peers: Arc<QuicPeerLinks>,
    tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
) {
    handle_accepted_connection(
        conn,
        peers.clone(),
        tx,
        metrics,
        data_plane(&peers),
        #[cfg(feature = "admission-trust")]
        None,
        #[cfg(feature = "admission-trust")]
        false,
    )
    .await
    .unwrap();
}
async fn next(
    rx: &mut mpsc::Receiver<TransportEvent<RoutingFrame>>,
) -> TransportEvent<RoutingFrame> {
    timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap()
}
type ConnectionPair = (PeerConnection, PeerConnection);
fn sorted_pairs(first: ConnectionPair, second: ConnectionPair) -> (ConnectionPair, ConnectionPair) {
    assert_eq!(
        first.0.selection_id(),
        first.1.selection_id(),
        "same exporter at both endpoints"
    );
    assert_eq!(second.0.selection_id(), second.1.selection_id());
    assert_ne!(
        first.0.selection_id(),
        second.0.selection_id(),
        "independent complete handshakes"
    );
    if first.0.selection_id() > second.0.selection_id() {
        (first, second)
    } else {
        (second, first)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lower_selection_replaces_owner_and_stale_cleanup_cannot_publish_down() {
    let (server, client) = (endpoint(0x31), endpoint(0x41));
    let (high, low) = sorted_pairs(pair(&server, &client).await, pair(&server, &client).await);
    let thumb = low.1.peer_thumbprint().unwrap();
    let (_, address) = low.1.peer_thumbprint_and_address(GID).unwrap();
    let peers = Arc::new(QuicPeerLinks::new(GID));
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(8);
    publish(high.1.clone(), peers.clone(), tx.clone(), metrics.clone()).await;
    assert!(
        matches!(next(&mut rx).await,TransportEvent::PeerReady{thumb:p,roles:None} if p==thumb)
    );
    publish(low.1.clone(), peers.clone(), tx.clone(), metrics.clone()).await;
    assert!(
        matches!(next(&mut rx).await,TransportEvent::PeerReady{thumb:p,roles:None} if p==thumb)
    );
    wait(|| metrics.production_connection_stale_cleanup_total() == 1).await;
    assert!(high.1.is_retired());
    assert!(matches!(
        high.1.send_revocation_mutation(b"retired"),
        Err(crate::quic::QuicError::ConnectionRetired)
    ));
    assert_eq!(
        peers.get(thumb).unwrap().quinn().stable_id(),
        low.1.quinn().stable_id()
    );
    assert_eq!(
        peers.get_by_ipv6(address).unwrap().quinn().stable_id(),
        low.1.quinn().stable_id()
    );
    assert!(peers
        .remove_owner(thumb, &high.1, || panic!("stale publication"))
        .is_none());
    assert!(rx.try_recv().is_err());
    low.0.send_revocation_mutation(b"current").unwrap();
    assert!(
        matches!(next(&mut rx).await,TransportEvent::Frame{from,frame:RoutingFrame::RevMut(_)} if from==thumb)
    );
    low.0.quinn().close(0u32.into(), b"done");
    assert!(matches!(next(&mut rx).await,TransportEvent::PeerDown(p) if p==thumb));
    assert!(peers.is_empty());
    let (reconnected, incoming) = pair(&server, &client).await;
    publish(incoming, peers.clone(), tx, metrics).await;
    assert!(matches!(next(&mut rx).await, TransportEvent::PeerReady { thumb:p, .. } if p==thumb));
    reconnected
        .send_revocation_mutation(b"after reconnect")
        .unwrap();
    assert!(matches!(next(&mut rx).await, TransportEvent::Frame { from, .. } if from==thumb));
    reconnected.quinn().close(0u32.into(), b"done");
    assert!(matches!(next(&mut rx).await, TransportEvent::PeerDown(p) if p==thumb));
    assert!(peers.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn higher_selection_is_closed_without_any_replacement_event() {
    let (server, client) = (endpoint(0x51), endpoint(0x61));
    let (high, low) = sorted_pairs(pair(&server, &client).await, pair(&server, &client).await);
    let thumb = low.1.peer_thumbprint().unwrap();
    let peers = Arc::new(QuicPeerLinks::new(GID));
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(8);
    publish(low.1.clone(), peers.clone(), tx.clone(), metrics.clone()).await;
    let _ = next(&mut rx).await;
    publish(high.1.clone(), peers.clone(), tx, metrics.clone()).await;
    assert_eq!(metrics.production_connection_duplicate_rejected_total(), 1);
    assert_eq!(metrics.production_peer_connected_total(), 1);
    assert!(high.1.is_retired());
    assert!(rx.try_recv().is_err());
    assert_eq!(
        peers.get(thumb).unwrap().quinn().stable_id(),
        low.1.quinn().stable_id()
    );
    low.0.quinn().close(0u32.into(), b"done");
    let _ = next(&mut rx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_replacement_commits_before_stale_cleanup_after_mailbox_backpressure() {
    let (server, client) = (endpoint(0x71), endpoint(0x81));
    let (high, low) = sorted_pairs(pair(&server, &client).await, pair(&server, &client).await);
    let thumb = low.1.peer_thumbprint().unwrap();
    let peers = Arc::new(QuicPeerLinks::new(GID));
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(1);
    publish(high.1.clone(), peers.clone(), tx.clone(), metrics.clone()).await;
    let _ = next(&mut rx).await;
    tx.send(TransportEvent::PeerUp(PubkeyThumbprint([0; 32])))
        .await
        .unwrap();
    let mut replacement = Box::pin(publish(
        low.1.clone(),
        peers.clone(),
        tx.clone(),
        metrics.clone(),
    ));
    assert!(timeout(Duration::from_millis(10), replacement.as_mut())
        .await
        .is_err());
    high.0
        .quinn()
        .close(0u32.into(), b"old closed while publication waits");
    timeout(Duration::from_secs(3), high.1.quinn().closed())
        .await
        .unwrap();
    assert!(matches!(next(&mut rx).await, TransportEvent::PeerUp(_)));
    replacement.await;
    assert!(matches!(next(&mut rx).await,TransportEvent::PeerReady{thumb:p,..} if p==thumb));
    wait(|| metrics.production_connection_stale_cleanup_total() == 1).await;
    assert_eq!(
        peers.get(thumb).unwrap().quinn().stable_id(),
        low.1.quinn().stable_id()
    );
    assert!(rx.try_recv().is_err());
    low.0.quinn().close(0u32.into(), b"done");
    assert!(matches!(next(&mut rx).await,TransportEvent::PeerDown(p) if p==thumb));
}

#[cfg(feature = "admission-trust")]
fn gated_mode() -> TrustMode {
    use prudent_admission::{
        transparency::{LogId, MemorySTHCache},
        verifier::{InMemoryStatusProvider, Verifier},
    };
    TrustMode::AdmissionGated {
        verifier: Arc::new(Verifier::new(
            vec![prudent_admission::verifier::TrustedRoot {
                site: prudent_core::credentials::DidUri::new("did:web:ownership.example").unwrap(),
                root_pubkeys: prudent_core::identity::KeySetBytes::from(
                    &derive_keyset_from_seed([0xD1; 32]).0,
                ),
            }],
            Arc::new(InMemoryStatusProvider::new()),
            Arc::new(MemorySTHCache::new()),
            LogId::new([1; 32]),
        )),
        required_scope: prudent_core::capability::Scope::admission("mesh.peer").unwrap(),
    }
}

#[cfg(feature = "admission-trust")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_required_without_context_cannot_become_tofu_ready() {
    let (server, client) = (endpoint(0x91), endpoint(0xA1));
    let (_outgoing, incoming) = pair(&server, &client).await;
    server.set_trust_mode(gated_mode());
    let peers = Arc::new(QuicPeerLinks::new(GID));
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(1);
    publish(incoming.clone(), peers.clone(), tx, metrics.clone()).await;
    assert!(incoming.is_retired());
    assert!(peers.is_empty());
    assert!(rx.try_recv().is_err());
    assert_eq!(metrics.production_connection_missing_context_total(), 1);
}

#[cfg(feature = "admission-trust")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlisted_tls_peer_receives_no_presentation_bytes() {
    let (server, client) = (endpoint(0x91), endpoint(0xA1));
    let (outgoing, incoming) = pair(&server, &client).await;
    server.set_trust_mode(gated_mode());

    // The configured identity differs from the authenticated peer only
    // in the last byte. An address or truncated ID is insufficient.
    let mut configured = incoming.peer_thumbprint().unwrap();
    configured.0[31] ^= 1;
    let context = AdmissionContext {
        recipient_presentations: Arc::new(Default::default()),
        local_vc: Arc::new(crate::trust::VcPresentation {
            vc_cbor: vec![42],
            chain_cbor: vec![],
            federation_groups_cbor: vec![],
        }),
        credential_recipients: Arc::new(std::collections::HashSet::from([configured])),
        clock: prudent_core::clock::DecisionTimeSource::Point(Arc::new(
            prudent_core::clock::FixedClock::new(1_750_000_000_000),
        )),
        revocation_source: None,
        admitted_members: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    };
    let peers = Arc::new(QuicPeerLinks::new(GID));
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(1);

    // Opening and writing the initiator's stream makes it visible to
    // the acceptor. Without the recipient gate it can write a reply.
    let (mut send, mut recv) = outgoing.quinn().open_bi().await.unwrap();
    send.write_all(&[1, 0, 0, 0, 0]).await.unwrap();
    let gate = handle_accepted_connection(
        incoming.clone(),
        peers.clone(),
        tx,
        metrics.clone(),
        data_plane(&peers),
        Some(context),
        false,
    );
    let read = async {
        let mut byte = [0];
        let result = recv.read(&mut byte).await;
        assert!(
            !matches!(result, Ok(Some(_))),
            "peer received presentation bytes"
        );
    };
    let (result, ()) = timeout(Duration::from_secs(3), async { tokio::join!(gate, read) })
        .await
        .expect("unlisted device is disconnected before exchanging credentials");
    result.unwrap();
    assert!(incoming.is_retired());
    assert!(peers.is_empty() && rx.try_recv().is_err());
    assert_eq!(metrics.production_credential_recipient_denied_total(), 1);
}

#[cfg(feature = "admission-trust")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listed_tls_devices_receive_only_their_selected_presentation() {
    use crate::trust::VcPresentation;

    let (server, first, second) = (endpoint(0x91), endpoint(0xA1), endpoint(0xB1));
    let first_pair = pair(&server, &first).await;
    let second_pair = pair(&server, &second).await;
    server.set_trust_mode(gated_mode());

    let first_thumb = first_pair.1.peer_thumbprint().unwrap();
    let second_thumb = second_pair.1.peer_thumbprint().unwrap();
    let fixture = include_bytes!(
        "../../../../spec/vectors/admission-carriers/positive/vc-presentation-multihop.cbor"
    );
    let selected = VcPresentation::decode(fixture).unwrap();
    let default = VcPresentation {
        vc_cbor: selected.vc_cbor.clone(),
        chain_cbor: vec![],
        federation_groups_cbor: vec![],
    };
    let context = AdmissionContext {
        local_vc: Arc::new(default.clone()),
        credential_recipients: Arc::new(std::collections::HashSet::from([
            first_thumb,
            second_thumb,
        ])),
        recipient_presentations: Arc::new(HashMap::from([(first_thumb, selected)])),
        clock: prudent_core::clock::DecisionTimeSource::Point(Arc::new(
            prudent_core::clock::FixedClock::new(1_750_000_000_000),
        )),
        revocation_source: None,
        admitted_members: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let default_bytes = default.encode().unwrap();
    for ((outgoing, incoming), expected) in [
        (first_pair, fixture.as_slice()),
        (second_pair, default_bytes.as_slice()),
    ] {
        let peers = Arc::new(QuicPeerLinks::new(GID));
        let metrics = MeshMetrics::arc();
        let (tx, _rx) = mpsc::channel(1);
        let gate = handle_accepted_connection(
            incoming,
            peers.clone(),
            tx,
            metrics,
            data_plane(&peers),
            Some(context.clone()),
            false,
        );
        let read = async {
            let (mut send, mut recv) = outgoing.quinn().open_bi().await.unwrap();
            send.write_all(&[1, 0, 0, 0, 0]).await.unwrap();
            let mut length = [0; 4];
            recv.read_exact(&mut length).await.unwrap();
            assert_eq!(u32::from_le_bytes(length) as usize, expected.len());
            let mut received = vec![0; expected.len()];
            recv.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            outgoing.quinn().close(0u32.into(), b"fixture complete");
        };
        let (result, ()) = timeout(Duration::from_secs(3), async { tokio::join!(gate, read) })
            .await
            .expect("listed device receives its presentation");
        result.unwrap();
        assert!(peers.is_empty());
    }
}

#[cfg(feature = "admission-trust")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_change_during_publication_wait_rejects_prior_tofu_candidate() {
    let (server, client) = (endpoint(0xB1), endpoint(0xC1));
    let (_outgoing, incoming) = pair(&server, &client).await;
    let peers = Arc::new(QuicPeerLinks::new(GID));
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(1);
    tx.send(TransportEvent::PeerUp(PubkeyThumbprint([0; 32])))
        .await
        .unwrap();
    let mut candidate = Box::pin(publish(
        incoming.clone(),
        peers.clone(),
        tx,
        metrics.clone(),
    ));
    assert!(timeout(Duration::from_millis(10), candidate.as_mut())
        .await
        .is_err());
    server.set_trust_mode(gated_mode());
    let _ = next(&mut rx).await;
    candidate.await;
    assert!(incoming.is_retired());
    assert!(peers.is_empty());
    assert!(rx.try_recv().is_err());
    assert_eq!(metrics.production_connection_policy_changed_total(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_opposite_directions_keep_the_same_physical_link_at_both_ends() {
    let (a, b) = (endpoint(0xD1), endpoint(0xE1));
    let x = pair(&a, &b).await;
    let y = pair(&b, &a).await;
    // Orient each pair as (on A, on B), then use opposite local arrival orders.
    let (x, y) = ((x.1, x.0), y);
    let (high, low) = sorted_pairs(x, y);
    let a_peer = low.0.peer_thumbprint().unwrap();
    let b_peer = low.1.peer_thumbprint().unwrap();
    let a_links = Arc::new(QuicPeerLinks::new(GID));
    let b_links = Arc::new(QuicPeerLinks::new(GID));
    let (a_metrics, b_metrics) = (MeshMetrics::arc(), MeshMetrics::arc());
    let (atx, mut arx) = mpsc::channel(8);
    let (btx, mut brx) = mpsc::channel(8);
    publish(
        high.0.clone(),
        a_links.clone(),
        atx.clone(),
        a_metrics.clone(),
    )
    .await;
    let _ = next(&mut arx).await;
    publish(
        low.1.clone(),
        b_links.clone(),
        btx.clone(),
        b_metrics.clone(),
    )
    .await;
    let _ = next(&mut brx).await;
    tokio::join!(
        publish(low.0.clone(), a_links.clone(), atx, a_metrics.clone()),
        publish(high.1.clone(), b_links.clone(), btx, b_metrics.clone()),
    );
    assert!(
        matches!(next(&mut arx).await, TransportEvent::PeerReady { thumb, .. } if thumb == a_peer)
    );
    wait(|| a_metrics.production_connection_stale_cleanup_total() == 1).await;
    assert_eq!(
        a_links.get(a_peer).unwrap().quinn().stable_id(),
        low.0.quinn().stable_id()
    );
    assert_eq!(
        b_links.get(b_peer).unwrap().quinn().stable_id(),
        low.1.quinn().stable_id()
    );
    assert!(arx.try_recv().is_err());
    assert!(brx.try_recv().is_err());
    low.0.send_revocation_mutation(b"from A").unwrap();
    assert!(matches!(next(&mut brx).await, TransportEvent::Frame { from, .. } if from == b_peer));
    low.1.send_revocation_mutation(b"from B").unwrap();
    assert!(matches!(next(&mut arx).await, TransportEvent::Frame { from, .. } if from == a_peer));
    low.0.quinn().close(0u32.into(), b"done");
    assert!(matches!(next(&mut arx).await, TransportEvent::PeerDown(_)));
    assert!(matches!(next(&mut brx).await, TransportEvent::PeerDown(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_capacity_rejects_before_publication_or_existing_owner_mutation() {
    let (server, client, old_client) = (endpoint(0x22), endpoint(0x32), endpoint(0x33));
    let (_outgoing, incoming) = pair(&server, &client).await;
    let (_old_outgoing, existing) = pair(&server, &old_client).await;
    let peers = Arc::new(QuicPeerLinks::new(GID));
    // Unit precondition for the count bound: projection entries, not a claim
    // of authenticating 1024 remote identities. The candidate uses real TLS
    // and the production native registration/publication function.
    for index in 0..crate::routing::runner::MAX_DIRECT_PEERS {
        let mut thumb = [0xE2; 32];
        thumb[24..].copy_from_slice(&(index as u64).to_be_bytes());
        let mut ip = [0xFF; 16];
        ip[8..].copy_from_slice(&(index as u64).to_be_bytes());
        peers.register(
            PubkeyThumbprint(thumb),
            prudent_core::address::Ipv6Address(ip),
            existing.clone(),
        );
    }
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(1);
    publish(incoming.clone(), peers.clone(), tx, metrics.clone()).await;
    assert_eq!(metrics.production_connection_cap_rejected_total(), 1);
    assert_eq!(metrics.production_peer_connected_total(), 0);
    assert_eq!(peers.len(), crate::routing::runner::MAX_DIRECT_PEERS);
    assert!(incoming.is_retired());
    assert!(!existing.is_retired());
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_ipv6_collision_never_authorizes_on_the_truncated_address() {
    let (server, client, old_client) = (endpoint(0x42), endpoint(0x52), endpoint(0x53));
    let (_outgoing, incoming) = pair(&server, &client).await;
    let (_old_outgoing, existing) = pair(&server, &old_client).await;
    let (thumb, address) = incoming.peer_thumbprint_and_address(GID).unwrap();
    let peers = Arc::new(QuicPeerLinks::new(GID));
    // Force the collision precondition rather than claiming to find an L15
    // hash collision. The full identity, not IPv6 alone, must own the slot.
    let foreign = existing.peer_thumbprint().unwrap();
    assert_ne!(foreign, thumb);
    peers.register(foreign, address, existing.clone());
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(1);
    publish(incoming.clone(), peers.clone(), tx, metrics.clone()).await;
    assert_eq!(metrics.production_connection_conflict_rejected_total(), 1);
    assert!(!existing.is_retired());
    assert_eq!(
        peers.get_by_ipv6(address).unwrap().quinn().stable_id(),
        existing.quinn().stable_id()
    );
    assert!(peers.get(foreign).is_some());
    assert!(peers.get(thumb).is_none());
    assert!(rx.try_recv().is_err());
}

#[cfg(feature = "admission-trust")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_keeps_its_verified_roles_member_record_and_revocation_reference() {
    use crate::{transport::PeerRoles, trust::VcPresentation};
    use admission_fixtures::*;
    use prudent_admission::verifier::InMemoryStatusProvider;
    use prudent_core::{
        capability::{Scope, ScopeSet},
        clock::{DecisionTime, FixedClock},
    };
    let issuer = Party::from_seed(0x11, "ownership-issuer.example");
    let a = Party::from_seed(0x31, "ownership-a.example");
    let b = Party::from_seed(0x41, "ownership-b.example");
    let full = ScopeSet::from_strings(["mesh.peer", "mesh.gateway", "mesh.federation"]).unwrap();
    let restricted = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let mut avc = build_vc(&[1; 16], &a, &issuer, restricted.clone(), 1);
    let mut old = build_vc(&[2; 16], &b, &issuer, full.clone(), 2);
    let mut replacement = build_vc(&[3; 16], &b, &issuer, restricted.clone(), 3);
    let mut rejected = build_vc(&[4; 16], &b, &issuer, full.clone(), 4);
    let checkpoint =
        content_log::checkpoint(&mut [&mut avc, &mut old, &mut replacement, &mut rejected]);
    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    let (server, client) = (endpoint(0x31), endpoint(0x41));
    let mut pairs = vec![
        pair(&server, &client).await,
        pair(&server, &client).await,
        pair(&server, &client).await,
    ];
    pairs.sort_by_key(|p| p.1.selection_id());
    let [low, middle, high]: [ConnectionPair; 3] = pairs.try_into().unwrap();
    for endpoint in [&server, &client] {
        endpoint.set_trust_mode(TrustMode::AdmissionGated {
            verifier: verifier.clone(),
            required_scope: Scope::admission("mesh.peer").unwrap(),
        });
    }
    let presentation = |env: &prudent_core::transparency::LoggedEnvelope44| VcPresentation {
        vc_cbor: env.encode().unwrap(),
        chain_cbor: vec![],
        federation_groups_cbor: vec![],
    };
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let context = AdmissionContext {
        credential_recipients: Arc::new(std::collections::HashSet::from([b.typed.thumbprint()])),
        recipient_presentations: Arc::new(Default::default()),
        local_vc: Arc::new(presentation(&avc)),
        clock: prudent_core::clock::DecisionTimeSource::Point(clock.clone()),
        revocation_source: None,
        admitted_members: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    };
    let peers = Arc::new(QuicPeerLinks::new(GID));
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(8);
    let serve = |p: &ConnectionPair, env: &prudent_core::transparency::LoggedEnvelope44| {
        let client = p.0.clone();
        let server = p.1.clone();
        let offered = presentation(env);
        let context = context.clone();
        let peers = peers.clone();
        let tx = tx.clone();
        let metrics = metrics.clone();
        let clock = clock.clone();
        async move {
            let (local, remote) = timeout(Duration::from_secs(5), async {
                tokio::join!(
                    handle_accepted_connection(
                        server,
                        peers.clone(),
                        tx,
                        metrics,
                        data_plane(&peers),
                        Some(context),
                        false
                    ),
                    client.vc_negotiate(true, &offered, DecisionTime::new(clock)),
                )
            })
            .await
            .unwrap();
            local.unwrap();
            remote.expect("the credential exchange succeeds before duplicate arbitration");
        }
    };
    let thumb = b.typed.thumbprint();
    serve(&middle, &old).await;
    assert!(
        matches!(next(&mut rx).await, TransportEvent::PeerReady { thumb:p, roles:Some(PeerRoles{gateway:true,federation:true}) } if p==thumb)
    );
    assert_eq!(
        context.admitted_members.lock().unwrap()[&thumb].claim.vc_id,
        [2; 16]
    );

    // Pause the first production poll after it has read the old credential's
    // inactive status, then replace the connection before the decision returns.
    struct CountedStatus {
        inner: InMemoryStatusProvider,
        calls: std::sync::atomic::AtomicUsize,
        release_first: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl prudent_admission::verifier::StatusBucketProvider for CountedStatus {
        fn fetch(
            &self,
            issuer: &prudent_core::credentials::DidUri,
            reference: &prudent_core::credentials::StatusListRef,
            now_ms: u64,
        ) -> Result<
            prudent_core::status_list::StatusListBucket,
            prudent_admission::verifier::StatusError,
        > {
            let result = self.inner.fetch(issuer, reference, now_ms);
            if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                self.release_first
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
            result
        }
        fn check_known(
            &self,
            refs: &prudent_admission::verifier::KnownStatusReferences,
            now_ms: u64,
        ) -> Result<
            prudent_admission::verifier::KnownStatusCeiling,
            prudent_admission::verifier::StatusError,
        > {
            self.inner.check_known(refs, now_ms)
        }
    }
    let (release_first, wait_first) = std::sync::mpsc::channel();
    let status = Arc::new(CountedStatus {
        inner: InMemoryStatusProvider::new(),
        calls: std::sync::atomic::AtomicUsize::new(0),
        release_first: std::sync::Mutex::new(wait_first),
    });
    status.inner.insert(BUCKET_URL, make_bucket(&issuer, &[2]));
    let (shutdown, shutdown_rx) = broadcast::channel(1);
    let poller = tokio::spawn(revocation_poll_loop(
        context.admitted_members.clone(),
        peers.clone(),
        status.clone(),
        prudent_core::clock::DecisionTimeSource::Point(clock.clone()),
        Duration::from_millis(10),
        metrics.clone(),
        shutdown_rx,
    ));
    wait(|| status.calls.load(std::sync::atomic::Ordering::SeqCst) > 0).await;

    serve(&high, &rejected).await;
    assert_eq!(metrics.production_connection_duplicate_rejected_total(), 1);
    assert_eq!(
        context.admitted_members.lock().unwrap()[&thumb].claim.vc_id,
        [2; 16]
    );
    assert!(rx.try_recv().is_err());
    serve(&low, &replacement).await;
    assert!(
        matches!(next(&mut rx).await, TransportEvent::PeerReady { thumb:p, roles:Some(PeerRoles{gateway:false,federation:false}) } if p==thumb)
    );
    wait(|| metrics.production_connection_stale_cleanup_total() == 1).await;
    {
        let registry = context.admitted_members.lock().unwrap();
        assert_eq!(
            registry.get(&thumb).map(|verified| verified.claim.vc_id),
            Some([3; 16]),
            "stale cleanup must keep the current admission record"
        );
        let current = &registry[&thumb];
        assert_eq!(current.effective_capabilities, restricted);
        assert_eq!(current.claim.status_list_ref.bucket_index, 3);
    }
    assert_eq!(
        peers.get(thumb).unwrap().quinn().stable_id(),
        low.1.quinn().stable_id()
    );
    assert!(rx.try_recv().is_err());
    release_first.send(()).unwrap();
    tokio::select! {
        biased;
        close = low.0.quinn().closed() => {
            panic!("the previous connection's poll closed its replacement: {close}");
        }
        () = wait(|| status.calls.load(std::sync::atomic::Ordering::SeqCst) >= 2) => {}
    }
    assert_eq!(metrics.peer_revocation_evicted_total(), 0);
    low.0
        .send_revocation_mutation(b"current admitted connection")
        .unwrap();
    assert!(matches!(next(&mut rx).await, TransportEvent::Frame { from, .. } if from == thumb));

    // The next status change revokes the replacement's own credential.
    status
        .inner
        .insert(BUCKET_URL, make_bucket(&issuer, &[2, 3]));
    let closed = timeout(Duration::from_secs(3), low.0.quinn().closed())
        .await
        .unwrap();
    assert!(
        matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
        if close.reason.as_ref() == b"member inactive")
    );
    assert!(matches!(next(&mut rx).await, TransportEvent::PeerDown(p) if p==thumb));
    assert_eq!(metrics.peer_revocation_evicted_total(), 1);
    assert_eq!(metrics.revocation_poll_failed_total(), 0);
    assert!(peers.get(thumb).is_none());
    shutdown.send(()).unwrap();
    poller.await.unwrap();
    assert!(context.admitted_members.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_candidate_cannot_publish_or_install_an_owner() {
    let (server, client) = (endpoint(0x62), endpoint(0x72));
    let (outgoing, incoming) = pair(&server, &client).await;
    outgoing
        .quinn()
        .close(0u32.into(), b"closed before registration");
    timeout(Duration::from_secs(3), incoming.quinn().closed())
        .await
        .unwrap();
    let peers = Arc::new(QuicPeerLinks::new(GID));
    let metrics = MeshMetrics::arc();
    let (tx, mut rx) = mpsc::channel(1);
    publish(incoming.clone(), peers.clone(), tx, metrics.clone()).await;
    assert_eq!(metrics.production_connection_closed_rejected_total(), 1);
    assert_eq!(metrics.production_peer_connected_total(), 0);
    assert!(incoming.is_retired());
    assert!(peers.is_empty());
    assert!(rx.try_recv().is_err());
}

#[cfg(feature = "admission-trust")]
#[tokio::test]
async fn expired_authority_retires_idle_and_queued_control_connections() {
    use crate::metrics::FrameKind;
    use admission_fixtures::*;
    use prudent_admission::verifier::VerifierInput;
    use prudent_core::{
        capability::{Scope, ScopeSet},
        clock::FixedClock,
    };

    let (server, client) = (endpoint(0x63), endpoint(0x73));
    let (outgoing, incoming) = pair(&server, &client).await;
    let (idle_outgoing, idle_incoming) = pair(&server, &client).await;
    let issuer = Party::from_seed(0x82, "queued-issuer.example");
    let peer = Party::from_seed(0x63, "queued-peer.example");
    let mut vc = build_vc(
        &[1; 16],
        &peer,
        &issuer,
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        1,
    );
    let checkpoint = content_log::checkpoint(&mut [&mut vc]);
    let clock = FixedClock::new(NOW_MS);
    let claim = build_verifier(&issuer, &checkpoint, &[])
        .verify(VerifierInput::new(
            vc,
            Scope::admission("mesh.peer").unwrap(),
            clock.decision(),
        ))
        .unwrap();
    let deadline = claim.valid_until();
    let outgoing = outgoing.with_admission_validity(claim.validity().clone());
    let idle_outgoing = idle_outgoing.with_admission_validity(claim.validity().clone());
    let mut idle_monitor = Box::pin(idle_outgoing.wait_for_admission_end());
    assert!(timeout(Duration::from_millis(10), &mut idle_monitor)
        .await
        .is_err());
    let metrics = client.metrics();
    outgoing
        .send_revocation_mutation(b"queued before expiry")
        .unwrap();
    // No yield on this runtime until the queued worker observes the deadline.
    clock.set(deadline);

    let close = timeout(Duration::from_secs(3), incoming.quinn().closed())
        .await
        .expect("the queued control operation must retire its expired connection");
    assert!(
        matches!(close, quinn::ConnectionError::ApplicationClosed(close)
        if close.reason.as_ref() == b"member authority ended")
    );
    assert_eq!(
        metrics.inter_peer_frame_sent_total(FrameKind::RevocationMutation),
        0
    );
    let idle_error = timeout(Duration::from_secs(3), idle_monitor)
        .await
        .expect("the idle monitor must retire a connection after expiry");
    assert!(matches!(
        idle_error,
        crate::quic::QuicError::AdmissionAuthority(_)
    ));
    let close = timeout(Duration::from_secs(3), idle_incoming.quinn().closed())
        .await
        .expect("the idle peer must observe the retirement");
    assert!(
        matches!(close, quinn::ConnectionError::ApplicationClosed(close)
        if close.reason.as_ref() == b"member authority ended")
    );
    assert_eq!(metrics.production_connection_authority_ended_total(), 2);
}
