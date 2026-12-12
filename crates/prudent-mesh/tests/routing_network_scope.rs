//! The production routing actor verifies the configured network context.

use std::{sync::Arc, time::Duration};

use prudent_core::{
    address::{derive_address_rfc4193, NetworkGid},
    clock::FixedClock,
    codec::cose::HybridEnvelope44,
    identity::{derive_keyset_from_seed, KeySetBytes},
    routing::{PeerAdvertisement, RootAnnouncement, TreeCoordinate},
};
use prudent_mesh::{
    routing::{
        election::{ElectionMode, NonceMaterial},
        runner::{RoutingFrame, RunnerConfig, TreeRunner, TreeRunnerExtra},
    },
    transport::{RegistryDelivery, TransportEvent, TransportRegistry},
};
use tokio::{
    sync::{broadcast, mpsc},
    time::{sleep, timeout},
};

#[tokio::test]
async fn runner_accepts_routing_claims_only_for_its_configured_network() {
    let (own, own_secrets) = derive_keyset_from_seed([0x31; 32]);
    let (peer, signer) = derive_keyset_from_seed([0x32; 32]);
    let thumb = peer.thumbprint();
    let peer_keys = KeySetBytes::from(&peer);
    let local = NetworkGid::new([1, 2, 3, 4, 5]);
    let other = NetworkGid::new([1, 2, 3, 4, 6]);
    let now = 10_000;
    let (tx, rx) = mpsc::channel(32);
    let (stop, stop_rx) = broadcast::channel(4);
    let registry = Arc::new(TransportRegistry::new());
    let (remote_tx, mut remote) = mpsc::channel(32);
    registry.register(thumb, remote_tx);
    let drain = tokio::spawn(async move { while remote.recv().await.is_some() {} });
    let runner = TreeRunner::spawn_with(
        own.thumbprint(),
        TreeRunnerExtra {
            self_keyset: KeySetBytes::from(&own),
            secrets: own_secrets,
            config: RunnerConfig {
                network_gid: local,
                tick_interval: Duration::from_secs(60),
                clock: Arc::new(FixedClock::new(now)),
                mint_nonce: Arc::new(|_| NonceMaterial {
                    epoch_id: [3; 16],
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                }),
                policy: None,
                metrics: None,
                election_mode: ElectionMode::V2AdmissionAttested,
                initial_authorized_roots: vec![thumb],
                aem_tick_interval: Duration::from_secs(60),
                advert_interval: Duration::from_secs(60),
                root_refresh_interval: Duration::from_secs(60),
            },
        },
        Arc::new(RegistryDelivery::new(own.thumbprint(), registry)),
        rx,
        stop_rx,
    );

    let root = RootAnnouncement {
        root_pubkey_thumbprint: thumb.0,
        root_keyset: peer_keys.clone(),
        root_sequence: 1,
        announced_at: now,
        epoch_id: [4; 16],
    };
    let mut advert = PeerAdvertisement {
        node_pubkey_thumbprint: thumb.0,
        node_address: derive_address_rfc4193(local, &peer_keys).unwrap(),
        node_keyset: peer_keys,
        tree_coord: TreeCoordinate {
            root_pubkey_thumbprint: thumb.0,
            root_sequence: 1,
            path: Vec::new(),
        },
        neighbor_count: 1,
        uptime_ms: now,
        advertised_at: now,
        is_gateway: false,
        federated_prefixes: Vec::new(),
    };

    // Both contexts reuse the same signer. Use the local advert's
    // neighbor count as a FIFO barrier for the earlier frames.
    for (gid, neighbor_count) in [(&other, 1), (&local, 2)] {
        advert.neighbor_count = neighbor_count;
        let root = HybridEnvelope44::sign(
            root.encode_payload(),
            RootAnnouncement::signing_context(gid),
            &signer.ed25519,
            &signer.mldsa,
        )
        .unwrap();
        let advert = HybridEnvelope44::sign(
            advert.encode_payload(),
            PeerAdvertisement::signing_context(gid),
            &signer.ed25519,
            &signer.mldsa,
        )
        .unwrap();
        for frame in [RoutingFrame::RootAnn(root), RoutingFrame::PeerAd(advert)] {
            tx.send(TransportEvent::Frame { from: thumb, frame })
                .await
                .unwrap();
        }
    }
    let metrics = runner.metrics();
    timeout(Duration::from_secs(3), async {
        while !runner
            .peer_table()
            .get(thumb)
            .is_some_and(|entry| entry.neighbor_count == 2)
        {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("local advertisement reaches the peer table");
    assert_eq!(metrics.root_announcements_accepted_total(), 1);
    assert_eq!(metrics.peer_advertisements_accepted_total(), 1);
    assert_eq!(
        metrics.root_announcements_rejected_total(
            prudent_mesh::metrics::RootAnnouncementRejectionKind::StaleSequence
        ),
        0
    );
    stop.send(()).unwrap();
    drop(runner);
    drain.abort();
}
