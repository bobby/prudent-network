//! End-to-end coverage for the MeshCore PSK rotation agent
//! (Phase 1C.3 / ADR-0027). Includes the L25 cross-protocol-replay
//! regression test the security-review checklist item 4(c) names.

#![cfg(feature = "agent-meshcore")]

use std::sync::Arc;

use prudent_admission::agents::meshcore::{
    crypto::{kem_then_dem_encrypt, HKDF_INFO},
    MeshCoreAgent, MeshCoreAgentConfig, MeshCoreRecipientPolicy,
};
use prudent_admission::agents::{
    Agent, AgentState, FixedClock, MemberView, PollerConfig, RevocationPoller,
};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_core::capability::ScopeSet;
use prudent_core::codec::{cose_sign1::Ed25519Envelope, CosePurpose};
use prudent_core::credentials::{
    DidUri, MeshCorePskBinding, PskDistributionEnvelope, StatusListRef,
};
use prudent_core::crypto::primitives::mlkem768_decapsulate;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

mod common;

/// Return the recipient's view + their ML-KEM decapsulation key (cloned).
fn member_view_for_seed(
    seed: [u8; 32],
    thumbprint: u8,
) -> (
    MemberView,
    ed25519_dalek::SigningKey,
    ml_kem::DecapsulationKey768,
) {
    let (ks, sks) = derive_keyset_from_seed(seed);
    let ks_bytes: KeySetBytes = (&ks).into();
    let view = MemberView {
        vc_id: [thumbprint; 16],
        issuer: DidUri::new("did:web:site.example").unwrap(),
        subject_pubkey_thumbprint: PubkeyThumbprint([thumbprint; 32]),
        subject_keys: ks_bytes,
        capabilities: ScopeSet::from_strings(vec!["lora.member".to_string()]).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new(
            "https://site.example/status/0.cbor",
            0,
            u32::from(thumbprint),
        )
        .unwrap(),
    };
    (view, sks.ed25519.clone(), sks.mlkem.clone())
}

#[test]
fn recovers_only_the_provisioned_site_group_device_and_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let (site_keys, site_secret) = derive_keyset_from_seed([0x77; 32]);
    let site = DidUri::new("did:web:site.example").unwrap();
    let group_id = [0xAB; 16];
    let cfg = MeshCoreAgentConfig::new(dir.path(), group_id, site.clone());
    let agent = MeshCoreAgent::new(
        cfg,
        site_secret.ed25519.clone(),
        Box::new(ChaCha20Rng::from_seed([0xAA; 32])),
    );
    let (device_keys, device) = derive_keyset_from_seed([0x01; 32]);
    let (other_device_keys, other_device) = derive_keyset_from_seed([0x02; 32]);
    let (mut member, _, _) = member_view_for_seed([0x01; 32], 0xA1);
    member.subject_pubkey_thumbprint = device_keys.thumbprint();
    let (mut second_member, _, _) = member_view_for_seed([0x02; 32], 0xA2);
    second_member.subject_pubkey_thumbprint = other_device_keys.thumbprint();
    let now = 1_700_000_000_000;
    member.valid_until = now + 1000;
    let state = |members, generation| AgentState {
        members: Arc::new(members),
        now_ms: now,
        revoked_thumbprints: Arc::new(std::collections::HashSet::new()),
        generation,
    };
    let path = dir.path().join("psk").join(format!(
        "{}.envelope.cbor",
        prudent_admission::agents::common::hex_lower(device_keys.thumbprint().as_bytes())
    ));
    let rotation_id = agent
        .apply_state(&state(vec![member.clone()], 1))
        .unwrap()
        .rotation_id
        .unwrap();
    let original = std::fs::read(&path).unwrap();
    let policy = MeshCoreRecipientPolicy {
        site: &site,
        site_signing_key: &site_keys.ed25519,
        group_id,
        rotation_id,
    };
    let decision = || prudent_core::clock::FixedClock::new(now).decision();
    let first = policy.recover_psk(&original, &device, decision()).unwrap();
    assert!(policy
        .recover_psk(&original, &other_device, decision())
        .is_err());
    let other_site = DidUri::new("did:web:other.example").unwrap();
    assert!(MeshCoreRecipientPolicy {
        site: &other_site,
        ..policy
    }
    .recover_psk(&original, &device, decision())
    .is_err());
    assert!(MeshCoreRecipientPolicy {
        group_id: [0xCD; 16],
        ..policy
    }
    .recover_psk(&original, &device, decision())
    .is_err());
    assert!(policy
        .recover_psk(
            &original,
            &device,
            prudent_core::clock::FixedClock::new(member.valid_until).decision(),
        )
        .is_err());
    // Rotate membership without advancing the clock. Timestamps alone cannot
    // tell the receiver which envelope is current.
    let next = agent
        .apply_state(&state(vec![member, second_member], 2))
        .unwrap()
        .rotation_id
        .unwrap();
    assert_ne!(next, rotation_id);
    let latest = std::fs::read(&path).unwrap();
    assert!(policy.recover_psk(&latest, &device, decision()).is_err());
    let current = MeshCoreRecipientPolicy {
        rotation_id: next,
        ..policy
    };
    assert!(current.recover_psk(&original, &device, decision()).is_err());
    let second = current.recover_psk(&latest, &device, decision()).unwrap();
    assert_ne!(first.as_ref(), second.as_ref());
    let other_path = dir.path().join("psk").join(format!(
        "{}.envelope.cbor",
        prudent_admission::agents::common::hex_lower(other_device_keys.thumbprint().as_bytes())
    ));
    let other_wire = std::fs::read(other_path).unwrap();
    assert_eq!(
        current
            .recover_psk(&other_wire, &other_device, decision())
            .unwrap()
            .as_ref(),
        second.as_ref()
    );

    let binding =
        MeshCorePskBinding::new(&site, group_id, *device_keys.thumbprint().as_bytes(), next);
    let decoded = Ed25519Envelope::decode(&latest).unwrap();
    let purpose_replay = Ed25519Envelope::sign(
        decoded.payload.clone(),
        CosePurpose::OfflineOffer,
        &site_secret.ed25519,
    )
    .unwrap()
    .encode()
    .unwrap();
    let empty_binding = Ed25519Envelope::sign(
        decoded.payload.clone(),
        CosePurpose::MeshcorePsk,
        &site_secret.ed25519,
    )
    .unwrap()
    .encode()
    .unwrap();
    let mut wrong_claim = PskDistributionEnvelope::decode_payload(&decoded.payload).unwrap();
    wrong_claim.group_id = [0xCD; 16];
    let wrong_payload = Ed25519Envelope::sign(
        wrong_claim.encode_payload(),
        binding.context(),
        &site_secret.ed25519,
    )
    .unwrap()
    .encode()
    .unwrap();
    for wire in [purpose_replay, empty_binding, wrong_payload] {
        assert!(current.recover_psk(&wire, &device, decision()).is_err());
    }
}

#[test]
fn poller_membership_change_triggers_agent_rotation() {
    let provider = InMemoryStatusProvider::new();
    provider.insert(
        "https://site.example/status/0.cbor",
        common::bucket("https://site.example/status/0.cbor", &[]).1,
    );
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider.clone()),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_500_000)),
    );

    let (view_a, _, _) = member_view_for_seed([0x01; 32], 0xC1);
    let (view_b, _, _) = member_view_for_seed([0x02; 32], 0xC2);
    poller.register_member(view_a.clone()).unwrap();
    poller.register_member(view_b.clone()).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let (_, site_sks) = derive_keyset_from_seed([0x88; 32]);
    let cfg = MeshCoreAgentConfig::new(
        dir.path(),
        [0xCD; 16],
        DidUri::new("did:web:site.example").unwrap(),
    );
    let rng = Box::new(ChaCha20Rng::from_seed([0xBB; 32]));
    let agent = MeshCoreAgent::new(cfg, site_sks.ed25519.clone(), rng);

    // Tick 1: rotation (first tick).
    let s1 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    let out1 = agent.apply_state(&s1).unwrap();
    assert!(out1.did_rotate);
    assert_eq!(out1.emitted_recipients.len(), 2);

    // Tick 2: steady state, no rotation.
    let s2 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_600_000).decision())
        .unwrap();
    let out2 = agent.apply_state(&s2).unwrap();
    assert!(!out2.did_rotate);

    // Revoke a member; tick 3 should rotate again.
    provider.insert(
        "https://site.example/status/0.cbor",
        common::bucket("https://site.example/status/0.cbor", &[0xC1u32]).1,
    );
    let s3 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_700_000).decision())
        .unwrap();
    let out3 = agent.apply_state(&s3).unwrap();
    assert!(out3.did_rotate);
    assert_eq!(out3.emitted_recipients.len(), 1);
    assert_eq!(out3.removed_recipients.len(), 1);
}

#[test]
fn kem_then_dem_helper_directly_round_trips() {
    // Direct round-trip without the full agent harness.
    let (ks, sks) = derive_keyset_from_seed([0xEF; 32]);
    let ks_bytes: KeySetBytes = (&ks).into();
    let psk = [0x77u8; 32];
    let m = [0x11u8; 32];
    let nonce = [0x22u8; 12];

    let (kem_ct, aead_ct) =
        kem_then_dem_encrypt(&ks_bytes.mlkem, &m, &psk, &nonce, "test").unwrap();
    let shared = mlkem768_decapsulate(&sks.mlkem, kem_ct.as_slice()).unwrap();

    use chacha20poly1305::aead::generic_array::GenericArray;
    use chacha20poly1305::aead::Aead as _;
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::new(None, &shared);
    let mut aead_key = [0u8; 32];
    hk.expand(HKDF_INFO, &mut aead_key).unwrap();
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&aead_key));
    let recovered = cipher
        .decrypt(GenericArray::from_slice(&nonce), aead_ct.as_slice())
        .unwrap();
    assert_eq!(recovered.as_slice(), psk.as_slice());
}
