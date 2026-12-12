//! Actor-boundary cache transitions under tokio and madsim. Admission decisions
//! are explicit trusted inputs here; native VC exchange and byte denial are
//! exercised separately by daemon::runtime::role_withdrawal_tests.
use super::*;
use crate::transport::{PeerRoles, RegistryDelivery, TransportRegistry};
use prudent_core::{
    address::{derive_address_rfc4193, Ipv6Address, Ipv6Prefix, NetworkGid},
    clock::FixedClock,
    identity::derive_keyset_from_seed,
};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::time::{sleep, timeout};
const GID: NetworkGid = NetworkGid([1, 2, 3, 4, 5]);
const NOW: u64 = 1_000_000;

async fn observed(check: impl Fn() -> bool) -> bool {
    let done = timeout(Duration::from_secs(3), async {
        while !check() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    done.is_ok()
}
async fn decision(
    tx: &mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: &crate::metrics::MeshMetrics,
    peer: PubkeyThumbprint,
    roles: Option<PeerRoles>,
    root: &KeySetBytes,
    secret: &SecretKeyBundle,
    step: u8,
) {
    let before = metrics.root_announcements_accepted_total();
    tx.send(TransportEvent::PeerReady { thumb: peer, roles })
        .await
        .unwrap();
    let ann = RootAnnouncement {
        root_pubkey_thumbprint: root.thumbprint().unwrap().0,
        root_keyset: root.clone(),
        // A late bootstrap may refresh this same root once between markers.
        // Leave sequence space for it instead of reusing its next value.
        root_sequence: 1_000 * u64::from(step),
        announced_at: NOW,
        epoch_id: [step; 16],
    };
    let env = HybridEnvelope44::sign(
        ann.encode_payload(),
        RootAnnouncement::signing_context(&GID),
        &secret.ed25519,
        &secret.mldsa,
    )
    .unwrap();
    tx.send(TransportEvent::Frame {
        from: peer,
        frame: RoutingFrame::RootAnn(env),
    })
    .await
    .unwrap();
    assert!(
        observed(|| metrics.root_announcements_accepted_total() > before).await,
        "root barrier step {step}: accepted={}, before={}, stale_sequence={}, epoch_replay={}",
        metrics.root_announcements_accepted_total(),
        before,
        metrics.root_announcements_rejected_total(
            crate::metrics::RootAnnouncementRejectionKind::StaleSequence
        ),
        metrics.root_announcements_rejected_total(
            crate::metrics::RootAnnouncementRejectionKind::EpochIdReplay
        ),
    );
}
async fn receive_advert(
    tx: &mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: &crate::metrics::MeshMetrics,
    peer: PubkeyThumbprint,
    envelope: &HybridEnvelope44,
) {
    let before = metrics.peer_advertisements_accepted_total();
    tx.send(TransportEvent::Frame {
        from: peer,
        frame: RoutingFrame::PeerAd(envelope.clone()),
    })
    .await
    .unwrap();
    assert!(
        observed(|| metrics.peer_advertisements_accepted_total() > before).await,
        "signed advert was not processed"
    );
}
#[tokio::test]
async fn role_decisions_remove_cached_claims_without_restoring_or_losing_identity() {
    // Existing RegressionVector bincode layout: seed32, one-element Vec
    // length(u64 LE), node32, Some tag1, root32. The sim crate also validates
    // this exact fixture through the canonical serde/bincode type.
    let vector = include_bytes!("../../../../spec/vectors/sim-regressions/SEED-1111111111111111111111111111111111111111111111111111111111111111.bincode");
    assert_eq!(vector.len(), 105);
    assert_eq!(&vector[32..40], &1u64.to_le_bytes());
    assert_eq!(vector[72], 1);
    let seed: [u8; 32] = vector[..32].try_into().unwrap();
    let (a, a_secret) = derive_keyset_from_seed(seed);
    let (_, runner_secret) = derive_keyset_from_seed(seed);
    let (b, b_secret) = derive_keyset_from_seed(seed.map(|byte| byte ^ 0x33));
    assert_eq!(a.thumbprint().0.as_slice(), &vector[40..72]);
    assert_eq!(a.thumbprint().0.as_slice(), &vector[73..105]);
    let a_bytes = KeySetBytes::from(&a);
    let b_bytes = KeySetBytes::from(&b);
    let b_address = derive_address_rfc4193(GID, &b_bytes).unwrap();
    let prefix = Ipv6Prefix::new([0xfd, 9, 8, 7, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 48).unwrap();
    let dest = Ipv6Address([0xfd, 9, 8, 7, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
    let registry = Arc::new(TransportRegistry::new());
    let (remote_tx, mut remote_rx) = mpsc::channel(64);
    registry.register(b.thumbprint(), remote_tx);
    let drain = tokio::spawn(async move { while remote_rx.recv().await.is_some() {} });
    let delivery = Arc::new(RegistryDelivery::new(a.thumbprint(), registry));
    let (tx, rx) = mpsc::channel(64);
    let (shutdown, stop) = broadcast::channel(4);
    let metrics = crate::metrics::MeshMetrics::arc();
    let sequence = AtomicU64::new(1);
    let hour = Duration::from_secs(3600);
    let runner = TreeRunner::spawn_with(
        a.thumbprint(),
        TreeRunnerExtra {
            self_keyset: a_bytes.clone(),
            secrets: runner_secret,
            config: RunnerConfig {
                network_gid: GID,
                tick_interval: hour,
                advert_interval: hour,
                root_refresh_interval: hour,
                aem_tick_interval: hour,
                clock: Arc::new(FixedClock::new(NOW)),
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
            },
        },
        delivery,
        rx,
        stop,
    );
    let table = runner.peer_table();
    let adv = PeerAdvertisement {
        node_pubkey_thumbprint: b.thumbprint().0,
        node_keyset: b_bytes,
        node_address: b_address,
        tree_coord: TreeCoordinate {
            root_pubkey_thumbprint: a.thumbprint().0,
            root_sequence: 1_000,
            path: vec![1],
        },
        neighbor_count: 1,
        uptime_ms: 1,
        advertised_at: NOW,
        is_gateway: true,
        federated_prefixes: vec![prefix],
    };
    let envelope = HybridEnvelope44::sign(
        adv.encode_payload(),
        PeerAdvertisement::signing_context(&GID),
        &b_secret.ed25519,
        &b_secret.mldsa,
    )
    .unwrap();
    let both = PeerRoles {
        gateway: true,
        federation: true,
    };
    decision(
        &tx,
        &metrics,
        b.thumbprint(),
        Some(both),
        &a_bytes,
        &a_secret,
        1,
    )
    .await;
    receive_advert(&tx, &metrics, b.thumbprint(), &envelope).await;
    let identity = table.get(b.thumbprint()).unwrap();
    assert_eq!(table.gateway_addresses(), vec![b_address]);
    assert_eq!(
        table.federation_carrier_addresses(dest),
        vec![(b_address, 48)]
    );
    decision(
        &tx,
        &metrics,
        b.thumbprint(),
        Some(PeerRoles {
            gateway: false,
            federation: true,
        }),
        &a_bytes,
        &a_secret,
        2,
    )
    .await;
    assert!(table.gateway_addresses().is_empty());
    assert_eq!(
        table.federation_carrier_addresses(dest),
        vec![(b_address, 48)]
    );
    decision(
        &tx,
        &metrics,
        b.thumbprint(),
        Some(both),
        &a_bytes,
        &a_secret,
        3,
    )
    .await;
    assert!(
        table.gateway_addresses().is_empty(),
        "a grant cannot synthesize a cached claim"
    );
    receive_advert(&tx, &metrics, b.thumbprint(), &envelope).await;
    assert_eq!(table.gateway_addresses(), vec![b_address]);
    decision(
        &tx,
        &metrics,
        b.thumbprint(),
        Some(PeerRoles {
            gateway: true,
            federation: false,
        }),
        &a_bytes,
        &a_secret,
        4,
    )
    .await;
    assert_eq!(table.gateway_addresses(), vec![b_address]);
    assert!(table.federation_carrier_addresses(dest).is_empty());
    decision(
        &tx,
        &metrics,
        b.thumbprint(),
        Some(PeerRoles {
            gateway: false,
            federation: false,
        }),
        &a_bytes,
        &a_secret,
        5,
    )
    .await;
    decision(&tx, &metrics, b.thumbprint(), None, &a_bytes, &a_secret, 6).await;
    assert!(table.gateway_addresses().is_empty());
    assert!(table.federation_carrier_addresses(dest).is_empty());
    let mut expected = identity;
    expected.is_gateway = false;
    expected.federated_prefixes.clear();
    assert_eq!(table.get(b.thumbprint()), Some(expected));
    assert_eq!(table.find_by_address(b_address), Some(b.thumbprint()));
    assert_eq!(metrics.gateway_cached_role_withdrawn_total(), 2);
    assert_eq!(metrics.federation_cached_role_withdrawn_total(), 1);
    assert_eq!(metrics.gateway_claim_unauthorized_total(), 0);
    assert_eq!(metrics.federation_claim_unauthorized_total(), 0);
    assert_eq!(
        metrics.root_announcements_rejected_total(
            crate::metrics::RootAnnouncementRejectionKind::StaleSequence
        ),
        0
    );
    shutdown.send(()).unwrap();
    drain.abort();
    drop(runner);
}
