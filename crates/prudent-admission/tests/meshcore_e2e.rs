//! End-to-end coverage for the MeshCore PSK rotation agent
//! (Phase 1C.3 / ADR-0027). Includes the L25 cross-protocol-replay
//! regression test the security-review checklist item 4(c) names.

#![cfg(feature = "agent-meshcore")]

use std::sync::Arc;

use prudent_admission::agents::meshcore::{
    crypto::{kem_then_dem_encrypt, HKDF_INFO},
    MeshCoreAgent, MeshCoreAgentConfig,
};
use prudent_admission::agents::{
    Agent, AgentState, FixedClock, MemberView, PollerConfig, RevocationPoller,
};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, PskDistributionEnvelope, StatusListRef};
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
fn end_to_end_rotation_recipient_recovers_psk() {
    // Build an agent + a real recipient with known ML-KEM private key.
    let dir = tempfile::tempdir().unwrap();
    let (site_ks, site_sks) = derive_keyset_from_seed([0x77; 32]);
    let site_did = DidUri::new("did:web:site.example").unwrap();
    let cfg = MeshCoreAgentConfig::new(dir.path(), [0xAB; 16], site_did);
    let rng = Box::new(ChaCha20Rng::from_seed([0xAA; 32]));
    let agent = MeshCoreAgent::new(cfg, site_sks.ed25519.clone(), rng);

    let (member_view, _, recipient_mlkem_sk) = member_view_for_seed([0x01; 32], 0xA1);
    let state = AgentState {
        members: Arc::new(vec![member_view]),
        now_ms: 1_700_000_000_000,
        revoked_thumbprints: Arc::new(std::collections::HashSet::new()),
        generation: 1,
    };
    let out = agent.apply_state(&state).unwrap();
    assert!(out.did_rotate);
    assert_eq!(out.emitted_recipients.len(), 1);

    // Read the emitted envelope file from disk.
    let env_path = dir
        .path()
        .join("psk")
        .join(format!("{}.envelope.cbor", "a1".repeat(32)));
    let env_bytes = std::fs::read(&env_path).unwrap();
    let env = Ed25519Envelope::decode(&env_bytes).unwrap();

    // Verify the L25 signature.

    (env)
        .verify(
            prudent_core::codec::CosePurpose::MeshcorePsk,
            &site_ks.ed25519,
        )
        .expect("L25 sig verifies");

    // Decode the inner envelope, decapsulate, derive AEAD key, decrypt PSK.
    let typed = PskDistributionEnvelope::decode_from_envelope(&env).unwrap();
    let shared =
        mlkem768_decapsulate(&recipient_mlkem_sk, typed.kem_ciphertext.as_slice()).unwrap();

    use chacha20poly1305::aead::generic_array::GenericArray;
    use chacha20poly1305::aead::Aead as _;
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::new(None, &shared);
    let mut aead_key = [0u8; 32];
    hk.expand(HKDF_INFO, &mut aead_key).unwrap();
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&aead_key));
    let nonce_ga = GenericArray::from_slice(&typed.aead_nonce);
    let psk = cipher
        .decrypt(nonce_ga, typed.aead_ciphertext.as_slice())
        .expect("AEAD decrypt under recipient's private key recovers PSK");
    assert_eq!(psk.len(), 32);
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
fn validate_rejects_cross_protocol_signed_payload() {
    // L25 cross-protocol-replay regression test (security-review
    // checklist item 4(c)).
    //
    // Construct a payload signed under the OFFLINE_OFFER domain tag,
    // present it as a PSK distribution envelope. The verifier
    // recomputes the PSK domain tag's digest and verifies — MUST
    // fail because the same canonical bytes hashed under a different
    // tag produce a different digest.
    let (site_ks, site_sks) = derive_keyset_from_seed([0x99; 32]);
    let (member_view, _, _) = member_view_for_seed([0x01; 32], 0xD1);

    // Build a sample PSK envelope's canonical payload.
    let envelope = PskDistributionEnvelope {
        recipient_thumbprint: member_view.subject_pubkey_thumbprint.0,
        group_id: [0xAA; 16],
        kem_ciphertext: Box::new([0u8; 1088]),
        aead_ciphertext: [0u8; 48],
        aead_nonce: [0u8; 12],
        valid_from: 1_700_000_000_000,
        valid_until: 1_700_000_086_400_000,
        site_did: DidUri::new("did:web:site.example").unwrap(),
    };
    let payload = envelope.encode_payload();

    // Sign the payload under the WRONG domain tag (offline offer).

    let cross_protocol_sig = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::OfflineOffer,
        &site_sks.ed25519,
    )
    .expect("COSE payload must fit the profile")
    .signature;

    // The recipient computes the PSK domain tag's digest from the
    // same canonical payload — different digest, signature won't verify.

    let result = (prudent_core::codec::cose_sign1::Ed25519Envelope {
        payload: payload.to_vec(),
        signature: (cross_protocol_sig),
    })
    .verify(
        prudent_core::codec::CosePurpose::MeshcorePsk,
        &site_ks.ed25519,
    );
    assert!(
        result.is_err(),
        "cross-protocol signature MUST be rejected by the PSK domain-tagged verifier"
    );
}

#[test]
fn psk_signature_rejects_offline_offer_purpose() {
    // Sibling regression: even on byte-identical canonical-payload
    // bytes, the two domain tags MUST produce distinct digests.
    let envelope = PskDistributionEnvelope {
        recipient_thumbprint: [0xBB; 32],
        group_id: [0xCC; 16],
        kem_ciphertext: Box::new([0u8; 1088]),
        aead_ciphertext: [0u8; 48],
        aead_nonce: [0u8; 12],
        valid_from: 1_700_000_000_000,
        valid_until: 1_700_000_086_400_000,
        site_did: DidUri::new("did:web:site.example").unwrap(),
    };
    let payload = envelope.encode_payload();
    let (pk, sk) = derive_keyset_from_seed([0x53; 32]);
    let env = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
        payload,
        prudent_core::codec::CosePurpose::MeshcorePsk,
        &sk.ed25519,
    )
    .expect("sign PSK envelope");
    env.verify(prudent_core::codec::CosePurpose::MeshcorePsk, &pk.ed25519)
        .expect("correct purpose");
    assert!(env
        .verify(prudent_core::codec::CosePurpose::OfflineOffer, &pk.ed25519)
        .is_err());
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
