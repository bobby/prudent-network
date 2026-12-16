//! Native admission-to-forwarding role withdrawal regressions.
use super::test_support::{admission_fixtures::*, content_log, endpoint, pair, wait, GID};
use super::*;
use crate::{
    routing::{
        election::NonceMaterial,
        runner::{RunnerConfig, TreeRunner, TreeRunnerExtra},
    },
    trust::{TrustMode, VcPresentation},
    tun::{MemoryTunControl, MemoryTunDevice},
};
use prudent_core::{
    address::{derive_address_rfc4193, Ipv6Address, Ipv6Prefix},
    capability::{Scope, ScopeSet},
    clock::{DecisionTime, FixedClock},
    codec::cose::HybridEnvelope44,
    identity::derive_keyset_from_seed,
    routing::{PeerAdvertisement, RootAnnouncement, TreeCoordinate},
    transparency::LoggedEnvelope44,
};
use tokio::time::timeout;

struct Harness {
    runner: TreeRunner,
    peers: Arc<QuicPeerLinks>,
    tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    tun: Arc<MemoryTunDevice>,
    control: MemoryTunControl,
    context: AdmissionContext,
    clock: Arc<FixedClock>,
    shutdown: broadcast::Sender<()>,
}
fn presentation(vc: &LoggedEnvelope44) -> VcPresentation {
    VcPresentation {
        vc_cbor: vc.encode().unwrap(),
        chain_cbor: vec![],
        federation_groups_cbor: vec![],
    }
}
impl Harness {
    async fn new(a: &Party, b: &Party, vc: &LoggedEnvelope44) -> Self {
        let clock = Arc::new(FixedClock::new(NOW_MS));
        let context = AdmissionContext {
            credential_recipients: Arc::new(std::collections::HashSet::from([b
                .typed
                .thumbprint()])),
            recipient_presentations: Arc::new(Default::default()),
            local_vc: Arc::new(presentation(vc)),
            clock: prudent_core::clock::DecisionTimeSource::Point(clock.clone()),
            revocation_source: None,
            admitted_members: Arc::new(std::sync::Mutex::new(HashMap::new())),
        };
        let peers = Arc::new(QuicPeerLinks::new(GID));
        let metrics = MeshMetrics::arc();
        let delivery = Arc::new(QuicDelivery::new(peers.clone(), metrics.clone()));
        let (tx, rx) = mpsc::channel(64);
        let (shutdown, shutdown_rx) = broadcast::channel(8);
        let sequence = std::sync::atomic::AtomicU64::new(1);
        let config = RunnerConfig {
            network_gid: GID,
            tick_interval: Duration::from_secs(3600),
            advert_interval: Duration::from_secs(3600),
            root_refresh_interval: Duration::from_secs(3600),
            aem_tick_interval: Duration::from_secs(3600),
            clock: clock.clone(),
            mint_nonce: Arc::new(move |_| {
                let mut epoch_id = [0xA0; 16];
                epoch_id[8..]
                    .copy_from_slice(&sequence.fetch_add(1, Ordering::Relaxed).to_be_bytes());
                NonceMaterial {
                    epoch_id,
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                }
            }),
            policy: None,
            metrics: Some(metrics.clone()),
            election_mode: Default::default(),
            initial_authorized_roots: vec![],
        };
        let (typed, secret) = derive_keyset_from_seed([0x31; 32]);
        assert_eq!(typed.thumbprint(), a.typed.thumbprint());
        let runner = TreeRunner::spawn_with(
            a.typed.thumbprint(),
            TreeRunnerExtra {
                self_keyset: a.bytes.clone(),
                secrets: secret,
                config,
            },
            delivery,
            rx,
            shutdown_rx,
        );
        let (tun, control) = MemoryTunDevice::new();
        Self {
            runner,
            peers,
            tx,
            metrics,
            tun,
            control,
            context,
            clock,
            shutdown,
        }
    }
    fn next_hop(&self, a: &Party) -> Arc<DirectPeersNextHopTable> {
        Arc::new(DirectPeersNextHopTable::with_gateway(
            derive_address_rfc4193(GID, &a.bytes).unwrap(),
            self.peers.clone(),
            self.runner.peer_table(),
            false,
            self.metrics.clone(),
        ))
    }
    async fn admit(
        &self,
        connections: &(PeerConnection, PeerConnection),
        vc: &LoggedEnvelope44,
        a: &Party,
    ) {
        let deps = InboundDataPlaneDeps {
            tun: self.tun.clone(),
            next_hop: self.next_hop(a),
        };
        let offered = presentation(vc);
        let (local, remote) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                handle_accepted_connection(
                    connections.1.clone(),
                    self.peers.clone(),
                    self.tx.clone(),
                    self.metrics.clone(),
                    deps,
                    Some(self.context.clone()),
                    false
                ),
                connections
                    .0
                    .vc_negotiate(true, &offered, DecisionTime::new(self.clock.clone())),
            )
        })
        .await
        .unwrap();
        local.unwrap();
        remote.unwrap();
    }
    async fn actor_barrier(&self, connection: &PeerConnection, root: &Party, step: u8) {
        // A legitimate forwarded root refresh, queued after this connection's
        // PeerReady. Its actor-level accepted counter proves that earlier
        // mailbox events ran; transport receive counters alone would not.
        let before = self.metrics.root_announcements_accepted_total();
        let ann = RootAnnouncement {
            root_pubkey_thumbprint: root.typed.thumbprint().0,
            root_keyset: root.bytes.clone(),
            root_sequence: 1_000 * u64::from(step),
            announced_at: NOW_MS,
            epoch_id: [step; 16],
        };
        let envelope = HybridEnvelope44::sign(
            ann.encode_payload(),
            RootAnnouncement::signing_context(&GID),
            &root.secret.ed25519,
            &root.secret.mldsa,
        )
        .unwrap();
        connection
            .send_root_announcement(&envelope.encode().unwrap())
            .unwrap();
        wait(|| self.metrics.root_announcements_accepted_total() > before).await;
    }
    async fn packet(
        &self,
        client: &PeerConnection,
        src: Ipv6Address,
        dest: Ipv6Address,
        tag: u8,
        permitted: bool,
    ) {
        let mut packet = vec![0u8; 41];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&1u16.to_be_bytes());
        packet[6] = 59;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.0);
        packet[24..40].copy_from_slice(&dest.0);
        packet[40] = tag;
        let drops = self.metrics.forwarding_drop_total();
        self.control.inject_outbound(packet.clone()).await.unwrap();
        let received = timeout(
            Duration::from_millis(if permitted { 3000 } else { 200 }),
            client.recv_frame(),
        )
        .await;
        if permitted {
            match received.unwrap().unwrap().unwrap() {
                crate::quic::ReceivedFrame::Data(bytes) => {
                    assert_eq!(bytes.as_ref(), packet.as_slice())
                }
                other => panic!("expected forwarded IPv6, got {other:?}"),
            }
        } else {
            assert!(
                received.is_err(),
                "withdrawn role still delivered IPv6 tag {tag}: {received:?}"
            );
            wait(|| self.metrics.forwarding_drop_total() > drops).await;
        }
    }
}
fn advert(a: &Party, b: &Party, prefix: Ipv6Prefix, stage: u8) -> Vec<u8> {
    let adv = PeerAdvertisement {
        node_pubkey_thumbprint: b.typed.thumbprint().0,
        node_keyset: b.bytes.clone(),
        node_address: derive_address_rfc4193(GID, &b.bytes).unwrap(),
        tree_coord: TreeCoordinate {
            root_pubkey_thumbprint: a.typed.thumbprint().0,
            root_sequence: 1_000 * u64::from(stage),
            path: vec![1],
        },
        neighbor_count: 1,
        uptime_ms: u64::from(stage),
        advertised_at: NOW_MS,
        is_gateway: true,
        federated_prefixes: vec![prefix],
    };
    HybridEnvelope44::sign(
        adv.encode_payload(),
        PeerAdvertisement::signing_context(&GID),
        &b.secret.ed25519,
        &b.secret.mldsa,
    )
    .unwrap()
    .encode()
    .unwrap()
}

use crate::transport::PeerRoles;
const BOTH: PeerRoles = PeerRoles {
    gateway: true,
    federation: true,
};
const NEITHER: PeerRoles = PeerRoles {
    gateway: false,
    federation: false,
};

struct FlowFixture {
    a: Party,
    b: Party,
    harness: Harness,
    server: PeerEndpoint,
    client: PeerEndpoint,
    connections: [(PeerConnection, PeerConnection); 4],
    credentials: [LoggedEnvelope44; 3],
    capabilities: [ScopeSet; 3],
    prefix: Ipv6Prefix,
    src: Ipv6Address,
    member: Ipv6Address,
    internet: Ipv6Address,
    federation: Ipv6Address,
    forwarding: tokio::task::JoinHandle<Result<(), crate::data_plane::DataPlaneError>>,
}
impl FlowFixture {
    async fn new(reduced: ScopeSet) -> Self {
        let issuer = Party::from_seed(0x11, "role-issuer.example");
        let a = Party::from_seed(0x31, "role-a.example");
        let b = Party::from_seed(0x41, "role-b.example");
        let peer = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let full =
            ScopeSet::from_strings(["mesh.peer", "mesh.gateway", "mesh.federation"]).unwrap();
        let mut avc = build_vc(&[1; 16], &a, &issuer, peer, 1);
        let mut old = build_vc(&[2; 16], &b, &issuer, full.clone(), 2);
        let mut restricted = build_vc(&[3; 16], &b, &issuer, reduced.clone(), 3);
        let mut restored = build_vc(&[4; 16], &b, &issuer, full.clone(), 4);
        let checkpoint =
            content_log::checkpoint(&mut [&mut avc, &mut old, &mut restricted, &mut restored]);
        let verifier = build_verifier(&issuer, &checkpoint, &[]);
        let (server, client) = (endpoint(0x31), endpoint(0x41));
        let mut connections = Vec::new();
        for _ in 0..4 {
            connections.push(pair(&server, &client).await);
        }
        connections.sort_by_key(|pair| std::cmp::Reverse(pair.1.selection_id()));
        let connections: [(PeerConnection, PeerConnection); 4] = connections.try_into().unwrap();
        for endpoint in [&server, &client] {
            endpoint.set_trust_mode(TrustMode::AdmissionGated {
                verifier: verifier.clone(),
                required_scope: Scope::admission("mesh.peer").unwrap(),
            });
        }
        let harness = Harness::new(&a, &b, &avc).await;
        let forwarding = tokio::spawn(crate::data_plane::outbound_loop(
            harness.tun.clone(),
            harness.next_hop(&a),
            harness.peers.data_plane_view(),
            harness.metrics.clone(),
        ));
        let src = derive_address_rfc4193(GID, &a.bytes).unwrap();
        let member = derive_address_rfc4193(GID, &b.bytes).unwrap();
        let fixture = Self {
            a,
            b,
            harness,
            server,
            client,
            connections,
            credentials: [old, restricted, restored],
            capabilities: [full.clone(), reduced, full],
            prefix: Ipv6Prefix::new([0xfd, 0xEE, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 48)
                .unwrap(),
            src,
            member,
            internet: Ipv6Address(
                "2001:db8::cafe"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            ),
            federation: Ipv6Address([0xfd, 0xEE, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
            forwarding,
        };
        fixture.install(0).await;
        fixture.advertise(0).await;
        fixture.traffic(0, BOTH, 1).await;
        fixture.withdrawn_counts(0, 0);
        fixture
    }
    async fn install(&self, stage: usize) {
        self.harness
            .admit(&self.connections[stage], &self.credentials[stage], &self.a)
            .await;
        self.harness
            .actor_barrier(&self.connections[stage].0, &self.a, stage as u8 + 1)
            .await;
        assert_eq!(
            self.harness.context.admitted_members.lock().unwrap()[&self.b.typed.thumbprint()]
                .effective_capabilities,
            self.capabilities[stage],
        );
    }
    async fn advertise(&self, stage: usize) {
        let before = self.harness.metrics.peer_advertisements_accepted_total();
        self.connections[stage]
            .0
            .send_peer_advertisement(&advert(&self.a, &self.b, self.prefix, stage as u8 + 1))
            .unwrap();
        wait(|| self.harness.metrics.peer_advertisements_accepted_total() > before).await;
    }
    async fn traffic(&self, stage: usize, roles: PeerRoles, tag: u8) {
        let conn = &self.connections[stage].0;
        self.harness
            .packet(conn, self.src, self.member, tag, true)
            .await;
        self.harness
            .packet(conn, self.src, self.internet, tag + 1, roles.gateway)
            .await;
        self.harness
            .packet(conn, self.src, self.federation, tag + 2, roles.federation)
            .await;
    }
    fn withdrawn_counts(&self, gateway: u64, federation: u64) {
        assert_eq!(
            self.harness.metrics.gateway_cached_role_withdrawn_total(),
            gateway
        );
        assert_eq!(
            self.harness
                .metrics
                .federation_cached_role_withdrawn_total(),
            federation
        );
        let rendered = crate::metrics::format::render(&self.harness.metrics, "mesh");
        assert!(rendered
            .lines()
            .any(|line| line == format!("mesh_gateway_cached_role_withdrawn_total {gateway}")));
        assert!(rendered.lines().any(
            |line| line == format!("mesh_federation_cached_role_withdrawn_total {federation}")
        ));
    }
    fn quiet(&self) {
        let m = &self.harness.metrics;
        assert_eq!(m.production_vc_negotiation_peer_vc_invalid_total(), 0);
        assert_eq!(m.production_vc_negotiation_peer_rejected_total(), 0);
        assert_eq!(m.production_vc_negotiation_stream_failed_total(), 0);
        assert_eq!(m.production_vc_negotiation_codec_failed_total(), 0);
        assert_eq!(m.production_vc_negotiation_timeout_total(), 0);
        assert_eq!(m.production_vc_negotiation_connection_closed_total(), 0);
        assert_eq!(m.production_connection_duplicate_rejected_total(), 0);
        assert_eq!(
            m.root_announcements_rejected_total(
                crate::metrics::RootAnnouncementRejectionKind::StaleSequence
            ),
            0
        );

        assert_eq!(m.production_connection_cap_rejected_total(), 0);
        assert_eq!(m.production_connection_conflict_rejected_total(), 0);
    }
}
impl Drop for FlowFixture {
    fn drop(&mut self) {
        self.forwarding.abort();
        // Best-effort fixture cleanup, including assertion-unwind paths.
        let _ = self.harness.shutdown.send(());
    }
}
async fn reduction_case(capabilities: ScopeSet, roles: PeerRoles) {
    let fixture = FlowFixture::new(capabilities).await;
    let table = fixture.harness.runner.peer_table();
    let before = table.get(fixture.b.typed.thumbprint()).unwrap();
    fixture.install(1).await;
    // No new advert is sent: the new decision itself withdraws old cache state.
    fixture.traffic(1, roles, 10).await;
    let mut expected = before;
    if !roles.gateway {
        expected.is_gateway = false;
    }
    if !roles.federation {
        expected.federated_prefixes.clear();
    }
    assert_eq!(table.get(fixture.b.typed.thumbprint()), Some(expected));
    assert_eq!(
        table.find_by_address(fixture.member),
        Some(fixture.b.typed.thumbprint())
    );
    fixture.withdrawn_counts(u64::from(!roles.gateway), u64::from(!roles.federation));
    fixture.quiet();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reduced_credential_withdraws_cached_gateway_and_federation_traffic() {
    reduction_case(ScopeSet::from_strings(["mesh.peer"]).unwrap(), NEITHER).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_removal_preserves_current_federation_traffic() {
    reduction_case(
        ScopeSet::from_strings(["mesh.peer", "mesh.federation"]).unwrap(),
        PeerRoles {
            gateway: false,
            federation: true,
        },
    )
    .await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn federation_removal_preserves_current_gateway_traffic() {
    reduction_case(
        ScopeSet::from_strings(["mesh.peer", "mesh.gateway"]).unwrap(),
        PeerRoles {
            gateway: true,
            federation: false,
        },
    )
    .await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regrant_needs_a_received_valid_advert_to_restore_stripped_claims() {
    let fixture = FlowFixture::new(ScopeSet::from_strings(["mesh.peer"]).unwrap()).await;
    fixture.install(1).await;
    fixture.traffic(1, NEITHER, 10).await;
    fixture.withdrawn_counts(1, 1);
    fixture.install(2).await;
    fixture.traffic(2, NEITHER, 20).await;
    fixture.withdrawn_counts(1, 1);
    fixture.advertise(2).await;
    fixture.traffic(2, BOTH, 30).await;
    fixture.withdrawn_counts(1, 1);
    fixture.quiet();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_tofu_transition_does_not_restore_stripped_cached_claims() {
    let fixture = FlowFixture::new(ScopeSet::from_strings(["mesh.peer"]).unwrap()).await;
    fixture.install(1).await;
    fixture.traffic(1, NEITHER, 10).await;
    fixture.server.set_trust_mode(TrustMode::TofuOpen);
    fixture.client.set_trust_mode(TrustMode::TofuOpen);
    handle_accepted_connection(
        fixture.connections[3].1.clone(),
        fixture.harness.peers.clone(),
        fixture.harness.tx.clone(),
        fixture.harness.metrics.clone(),
        InboundDataPlaneDeps {
            tun: fixture.harness.tun.clone(),
            next_hop: fixture.harness.next_hop(&fixture.a),
        },
        Some(fixture.harness.context.clone()),
        false,
    )
    .await
    .unwrap();
    fixture
        .harness
        .actor_barrier(&fixture.connections[3].0, &fixture.a, 4)
        .await;
    assert!(fixture
        .harness
        .context
        .admitted_members
        .lock()
        .unwrap()
        .is_empty());
    fixture.traffic(3, NEITHER, 20).await;
    fixture.advertise(3).await;
    // Explicit open/TOFU policy trusts the next signed claim; it does not attest
    // community membership. No positive cache state was synthesized on transition.
    fixture.traffic(3, BOTH, 30).await;
    fixture.withdrawn_counts(1, 1);
    fixture.quiet();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricted_peer_cannot_restore_withdrawn_roles_with_a_new_advert() {
    let fixture = FlowFixture::new(ScopeSet::from_strings(["mesh.peer"]).unwrap()).await;
    fixture.install(1).await;
    fixture.traffic(1, NEITHER, 10).await;
    fixture.advertise(1).await;
    fixture.traffic(1, NEITHER, 20).await;
    fixture.withdrawn_counts(1, 1);
    assert_eq!(
        fixture.harness.metrics.gateway_claim_unauthorized_total(),
        1
    );
    assert_eq!(
        fixture
            .harness
            .metrics
            .federation_claim_unauthorized_total(),
        1
    );
    fixture.quiet();
}
