//! End-to-end coverage for the prudent-l2 shim control-plane agent
//! (ADR-0084, `agent-l2-shim`). Drives the agent through the public
//! `Agent` surface and round-trips its emitted control frames back
//! through the production wire types + KEM-then-DEM open path (L12: no
//! hand-built intermediate state — the test exercises the surface it
//! claims to).

#![cfg(feature = "agent-l2-shim")]

use std::collections::HashSet;
use std::sync::Arc;

use prudent_admission::agents::l2_shim::{
    crypto::open_epoch_dek, pairwise::StaticKemSecret, L2ShimAgent, L2ShimAgentConfig,
    PairwiseSaManager,
};
use prudent_admission::agents::{Agent, AgentState, MemberView};
use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::crypto::hybrid::verify_hybrid_44;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, KeySetTyped, SecretKeyBundle};
use prudent_core::l2::{
    boot_nonce_signing_input, group_epoch_signing_input, BootNonceAnnouncement, GroupEpochEnvelope,
    MacAddr, PairwiseInit,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn keys(seed: [u8; 32]) -> (KeySetTyped, SecretKeyBundle, KeySetBytes) {
    let (ks, sks) = derive_keyset_from_seed(seed);
    let kb: KeySetBytes = (&ks).into();
    (ks, sks, kb)
}

fn member(seed: [u8; 32], thumb: u8) -> MemberView {
    let (ks, _, kb) = keys(seed);
    MemberView {
        vc_id: [thumb; 16],
        issuer: DidUri::new("did:web:site.example").unwrap(),
        subject_pubkey_thumbprint: ks.thumbprint(),
        subject_keys: kb,
        capabilities: ScopeSet::from_strings(vec!["mesh.l2e2e".to_string()]).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new("https://s.example/0.cbor", u32::from(thumb)).unwrap(),
    }
}

fn state(members: Vec<MemberView>, now_ms: u64, gen: u64) -> AgentState {
    AgentState {
        members: Arc::new(members),
        now_ms,
        revoked_thumbprints: Arc::new(HashSet::new()),
        generation: gen,
    }
}

/// The distributor's emitted epoch envelope decodes, verifies under its
/// hybrid identity (L25 digest), and the recipient recovers the DEK
/// through the KEM-then-DEM open path.
#[test]
fn distributor_envelope_verifies_and_recipient_opens_dek() {
    let (dist_ks, dist_sks, dist_kb) = keys([0x77; 32]);
    let cfg = L2ShimAgentConfig::new([0xBB; 16], MacAddr([2, 0, 0, 0, 0, 1]), true);
    let rng = Box::new(ChaCha20Rng::from_seed([0xAA; 32]));
    let agent = L2ShimAgent::new(cfg, &dist_kb, dist_sks, rng).expect("agent");

    // One member (the recipient), plus their secrets for the open path.
    let (recip_ks, recip_sks, _) = keys([0x01; 32]);
    let m = member([0x01; 32], 0xA1);

    let out = agent
        .apply_state(&state(vec![m.clone()], 1_000, 1))
        .expect("apply");
    assert_eq!(out.envelopes.len(), 1);
    let (recipient, bytes) = &out.envelopes[0];
    assert_eq!(*recipient, recip_ks.thumbprint());

    // Decode envelope, verify hybrid signature over the L25 digest
    // against the DISTRIBUTOR's identity.
    let env = HybridEnvelope44::decode(bytes).expect("decode env");
    let digest = group_epoch_signing_input(&env.payload);
    verify_hybrid_44(&dist_ks.ed25519, &dist_ks.mldsa, &digest, &env.signature)
        .expect("distributor signature verifies");

    let msg = GroupEpochEnvelope::decode_from_envelope(&env).expect("decode payload");
    assert_eq!(msg.distributor_thumbprint, dist_ks.thumbprint().0);
    assert_eq!(msg.recipient_thumbprint, recip_ks.thumbprint().0);

    // Recipient opens the DEK with their static KEM secret.
    let x = recip_sks.x25519.to_bytes();
    let dek = open_epoch_dek(
        msg.kem_ciphertext.as_slice(),
        &msg.aead_ciphertext,
        &msg.aead_nonce,
        &x,
        &recip_sks.mlkem,
    )
    .expect("recipient opens dek");
    assert_eq!(dek.len(), 32);
}

/// The first-tick boot-nonce announcement verifies under the
/// distributor's identity.
#[test]
fn boot_nonce_announcement_verifies() {
    let (dist_ks, dist_sks, dist_kb) = keys([0x88; 32]);
    let cfg = L2ShimAgentConfig::new([0xCC; 16], MacAddr([2, 0, 0, 0, 0, 2]), true);
    let rng = Box::new(ChaCha20Rng::from_seed([0xBB; 32]));
    let agent = L2ShimAgent::new(cfg, &dist_kb, dist_sks, rng).expect("agent");

    let out = agent
        .apply_state(&state(vec![member([0x01; 32], 0xA1)], 1_000, 1))
        .expect("apply");
    let bytes = out
        .boot_nonce_announcement
        .expect("boot nonce on first tick");
    let env = HybridEnvelope44::decode(&bytes).expect("decode");
    let digest = boot_nonce_signing_input(&env.payload);
    verify_hybrid_44(&dist_ks.ed25519, &dist_ks.mldsa, &digest, &env.signature)
        .expect("boot-nonce signature verifies");
    let msg = BootNonceAnnouncement::decode_from_envelope(&env).expect("payload");
    assert_eq!(msg.sender_thumbprint, dist_ks.thumbprint().0);
}

/// Two nodes complete a pairwise handshake through the wire types and
/// agree on session keys — the unicast E2E path (frame-driven; the
/// agent's tick handles teardown, the daemon drives establishment).
#[test]
fn two_node_pairwise_handshake_agrees() {
    let (a_ks, a_sks, a_kb) = keys([0x0A; 32]);
    let (b_ks, b_sks, b_kb) = keys([0x0B; 32]);

    let mut a = PairwiseSaManager::new(); // initiator
    let mut b = PairwiseSaManager::new(); // responder

    let init: PairwiseInit = a.initiate(
        a_ks.thumbprint(),
        MacAddr([1; 6]),
        b_ks.thumbprint(),
        1_000,
        1,
        [0x11; 96],
        [0x1D; 16],
    );

    // Responder needs the initiator's static hybrid pub.
    let mut a_static_pub = Vec::new();
    a_static_pub.extend_from_slice(&a_kb.x25519);
    a_static_pub.extend_from_slice(&a_kb.mlkem);
    let resp = b
        .handle_init(
            b_ks.thumbprint(),
            MacAddr([2; 6]),
            &init,
            &a_static_pub,
            1_100,
            1,
            (&[0x20; 32], &[0x21; 32]),
            (&[0x22; 32], &[0x23; 32]),
        )
        .expect("responder");

    let a_x = a_sks.x25519.to_bytes();
    a.handle_resp(
        b_ks.thumbprint(),
        &resp,
        &StaticKemSecret {
            x25519_scalar: &a_x,
            mlkem_dk: &a_sks.mlkem,
        },
        1_200,
    )
    .expect("initiator completes");

    let a_keys = a.session_keys(&b_ks.thumbprint()).expect("a established");
    let b_keys = b.session_keys(&a_ks.thumbprint()).expect("b established");
    assert!(a_keys.tx.ct_eq(&b_keys.rx));
    assert!(a_keys.rx.ct_eq(&b_keys.tx));

    let _ = (b_kb, b_sks);
}
