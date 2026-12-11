//! Production carrier boundaries, not direct VerifierInput construction.
#![cfg(all(feature = "admission-bootstrap", feature = "admission-trust"))]
#[path = "support/federation_carriers.rs"]
mod fixture;
use fixture::{World, NOW};
use prudent_core::{address::NetworkGid, codec::CosePurpose, identity::PubkeyThumbprint};
use prudent_mesh::{
    bootstrap::{
        admission::verify_signed_bootstrap_list, sign::sign_bootstrap_list,
        types::SignedBootstrapList, BootstrapList, BootstrapPeer,
    },
    trust::VcPresentation,
};
const GID: NetworkGid = NetworkGid([0x97; 5]);
fn presentation(w: &World, remote: bool) -> VcPresentation {
    VcPresentation {
        vc_cbor: if remote { &w.member } else { &w.local_member }
            .encode()
            .unwrap(),
        chain_cbor: if remote {
            w.chain.iter().map(|e| e.encode().unwrap()).collect()
        } else {
            vec![]
        },
        federation_groups_cbor: if remote {
            w.groups.iter().map(|e| e.encode().unwrap()).collect()
        } else {
            vec![]
        },
    }
}
fn signed(w: &World) -> SignedBootstrapList {
    let list = BootstrapList {
        version: 1,
        network_gid: GID,
        valid_from: NOW - 1,
        valid_until: NOW + 1000,
        peers: vec![BootstrapPeer {
            thumbprint: PubkeyThumbprint([0x11; 32]),
            addresses: vec!["192.0.2.1:4242".parse().unwrap()],
            comment: None,
        }],
    };
    sign_bootstrap_list(
        &list,
        &w.remote.secrets,
        w.member.clone(),
        w.chain.clone(),
        w.groups.clone(),
    )
    .unwrap()
}
#[test]
fn signed_bootstrap_round_trip_accepts_valid_multi_hop_and_denies_bad_groups() {
    use prudent_admission::verifier::VerifierError;
    use prudent_mesh::bootstrap::admission::AdmissionBootstrapError;
    let w = World::new();
    let artifact = signed(&w);
    let encoded = artifact.encode().unwrap();
    let decoded = SignedBootstrapList::decode(&encoded).unwrap();
    assert_eq!(decoded.federation_groups, w.groups);
    assert_eq!(
        verify_signed_bootstrap_list(
            decoded,
            &w.verifier,
            GID,
            prudent_core::clock::FixedClock::new(NOW).decision()
        )
        .unwrap()
        .network_gid,
        GID
    );
    let mut missing = artifact.clone();
    missing.federation_groups.clear();
    assert!(matches!(
        verify_signed_bootstrap_list(
            missing,
            &w.verifier,
            GID,
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(AdmissionBootstrapError::SignerVerify(
            VerifierError::TransitivityNotAuthorized { .. }
        ))
    ));
    let mut invalid = artifact.clone();
    invalid.federation_groups[0].envelope.signature.ed25519[0] ^= 1;
    assert!(verify_signed_bootstrap_list(
        invalid,
        &w.verifier,
        GID,
        prudent_core::clock::FixedClock::new(NOW).decision()
    )
    .is_err());
    w.revoke_group();
    assert!(matches!(
        verify_signed_bootstrap_list(
            artifact,
            &w.verifier,
            GID,
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(AdmissionBootstrapError::SignerVerify(
            VerifierError::FederationGroupRevoked { .. }
        ))
    ));
}
#[test]
fn signed_bootstrap_rejects_unlogged_link_content_at_each_hop() {
    use prudent_core::credentials::XSiteTC;
    for hop in 0..3 {
        let w = World::new();
        let mut artifact = signed(&w);
        // The replacement is validly signed and authorized, but the old receipt
        // commits to different signed bytes. Never refresh that receipt.
        let mut tc = XSiteTC::decode_payload(&artifact.chain[hop].envelope.payload).unwrap();
        tc.tc_id[0] ^= 1;
        artifact.chain[hop].envelope = w.sites[hop]
            .logged(tc.encode_payload(), CosePurpose::XSiteTrust)
            .envelope;
        assert!(verify_signed_bootstrap_list(
            artifact,
            &w.verifier,
            GID,
            prudent_core::clock::FixedClock::new(NOW).decision()
        )
        .is_err());
    }
}
#[test]
fn decode_free_bootstrap_verification_cannot_skip_carrier_limits() {
    use prudent_mesh::bootstrap::admission::AdmissionBootstrapError;
    use prudent_mesh::bootstrap::BootstrapError;
    let w = World::new();
    let mut artifact = signed(&w);
    artifact.federation_groups = vec![w.groups[0].clone(); 33];
    assert!(matches!(
        verify_signed_bootstrap_list(
            artifact,
            &w.verifier,
            GID,
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(AdmissionBootstrapError::Decode(
            BootstrapError::GroupsTooLong(33)
        ))
    ));
}
#[cfg(not(madsim))]
async fn negotiate(case: &str) {
    use prudent_core::{capability::Scope, identity::derive_keyset_from_seed};
    use prudent_mesh::{
        metrics::MeshMetrics,
        quic::{accept, connect, PeerEndpoint},
        tls::{build_self_signed_hybrid_cert, HybridCertParams},
        trust::{TrustError, TrustMode},
    };
    use std::sync::Arc;
    let w = World::new();
    let endpoint = |seed: u8| {
        let (keys, secrets) = derive_keyset_from_seed([seed; 32]);
        let cert = build_self_signed_hybrid_cert(
            &keys,
            &secrets,
            GID,
            HybridCertParams {
                not_before_unix_secs: 1_900_000_000,
                not_after_unix_secs: 1_931_536_000,
                serial_number: [0x97; 20],
                tls_ed25519_seed: [seed + 1; 32],
            },
        )
        .unwrap();
        PeerEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            cert,
            GID,
            TrustMode::AdmissionGated {
                verifier: Arc::clone(&w.verifier),
                required_scope: Scope::admission("mesh.peer").unwrap(),
            },
            MeshMetrics::arc(),
        )
        .unwrap()
    };
    let remote = endpoint(0x94);
    let local = endpoint(0x95);
    let local_addr = local.local_addr().unwrap();
    let mut remote_vc = presentation(&w, true);
    let local_vc = presentation(&w, false);
    match case {
        "valid" => {}
        "missing" => remote_vc.federation_groups_cbor.clear(),
        "revoked" => w.revoke_group(),
        "invalid" => {
            let mut group = w.groups[0].clone();
            group.envelope.signature.ed25519[0] ^= 1;
            remote_vc.federation_groups_cbor[0] = group.encode().unwrap();
        }
        _ => unreachable!(),
    }
    let task = tokio::spawn(async move {
        let conn = accept(&local).await.unwrap().unwrap();
        conn.vc_negotiate(
            false,
            &local_vc,
            prudent_core::clock::FixedClock::new(NOW).decision(),
        )
        .await
    });
    let conn = connect(&remote, local_addr, "127.0.0.1").await.unwrap();
    let remote_result = conn
        .vc_negotiate(
            true,
            &remote_vc,
            prudent_core::clock::FixedClock::new(NOW).decision(),
        )
        .await;
    let local_result = task.await.unwrap();
    if case == "valid" {
        assert!(remote_result.is_ok(), "{remote_result:?}");
        assert!(local_result.is_ok(), "{local_result:?}");
    } else {
        assert!(
            matches!(remote_result, Err(TrustError::PeerRejected { .. })),
            "{case}: {remote_result:?}"
        );
        assert!(
            matches!(local_result, Err(TrustError::PeerVcInvalid)),
            "{case}: {local_result:?}"
        );
    }
}
#[cfg(not(madsim))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_admission_requires_valid_unrevoked_group_evidence() {
    for case in ["valid", "missing", "revoked", "invalid"] {
        negotiate(case).await;
    }
}

#[test]
fn signed_bootstrap_encoding_and_builder_enforce_typed_evidence_budgets() {
    use prudent_mesh::bootstrap::types::{BootstrapError, MAX_SIGNED_BOOTSTRAP_CHAIN_LEN};
    let w = World::new();
    let original = signed(&w);
    let mut artifact = original.clone();
    artifact.chain = vec![w.chain[0].clone(); MAX_SIGNED_BOOTSTRAP_CHAIN_LEN];
    artifact.federation_groups = vec![w.groups[0].clone(); 32];
    let bytes = artifact.encode().unwrap();
    assert_eq!(SignedBootstrapList::decode(&bytes).unwrap(), artifact);
    artifact.federation_groups.push(w.groups[0].clone());
    assert!(matches!(
        artifact.encode(),
        Err(BootstrapError::GroupsTooLong(33))
    ));
    artifact.federation_groups.clear();
    artifact.chain.push(w.chain[0].clone());
    assert!(matches!(
        artifact.encode(),
        Err(BootstrapError::ChainTooLong(9))
    ));
    artifact = original.clone();
    artifact.version = 2;
    assert!(artifact.encode().is_err());
    artifact = original.clone();
    artifact.signer_credential.envelope.payload = vec![0; 65537];
    assert!(matches!(
        artifact.encode(),
        Err(BootstrapError::EvidenceTooLarge { .. })
    ));
    artifact = original.clone();
    artifact.envelope.payload = vec![0; 65537];
    assert!(artifact.encode().is_err());
    artifact = original.clone();
    let mut large = w.groups[0].clone();
    large.envelope.payload = vec![0; 60 * 1024];
    artifact.federation_groups = vec![large; 9];
    assert!(matches!(
        artifact.encode(),
        Err(BootstrapError::SignedTooLarge(_))
    ));
    assert!(matches!(
        sign_bootstrap_list(
            &prudent_mesh::bootstrap::test_fixtures::fixture_inner_list(),
            &w.remote.secrets,
            w.member.clone(),
            vec![],
            vec![w.groups[0].clone(); 33]
        ),
        Err(BootstrapError::GroupsTooLong(33))
    ));
    let debug = format!("{original:?}");
    assert!(!debug.contains("opening"));
    assert!(!debug.contains("receipt"));
    assert!(!debug.contains("signature"));
    assert!(debug.contains("group_entries: 1"));
}
