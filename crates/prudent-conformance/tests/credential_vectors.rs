//! Phase 1D.0 credential conformance vectors (per ADR-0030).
//!
//! Six wire types covered: `MemberVC`, `XSiteTC`, `FederationGroup`,
//! `CapabilityDelta`, `Rac`, `OfflineCredentialOffer`. Each positive
//! vector goes through:
//!
//! 1. Load bytes via [`prudent_conformance::load_vector`].
//! 2. Decode through the production envelope (`HybridEnvelope44` for
//!    the four hybrid-signed credentials, `Ed25519Envelope` for the
//!    two short-validity flows).
//! 3. Re-encode the envelope byte-identically (**L5**).
//! 4. Decode the typed credential from the envelope's payload.
//! 5. Re-encode the typed credential's payload and assert byte-equality
//!    against the envelope's payload (**L1 + L2** canonical-encoding
//!    discipline at the typed layer).
//! 6. dCBOR canonicality oracle on the envelope bytes (**L2**).
//! 7. Hybrid / Ed25519 signature verification against the issuer's
//!    seed-derived pubkey (closes the full encode → decode → verify
//!    loop). Issuer DIDs map back to one of three pinned seeds via
//!    [`issuer_pubkeys_for`].
//!
//! Structural negatives check the decoder's rejection. Authenticated expiry
//! and chain-scope rejections also run in the Admission verifier suite.

use std::{collections::BTreeSet, path::PathBuf};

use prudent_conformance::{
    harness::assert_bytes_eq,
    load_vector, vector_root,
    vectors::{
        CRED_NEGATIVE_CHAIN_BREAK_XSITE_001, CRED_NEGATIVE_EXPIRED_TEMPORAL_FG_001,
        CRED_NEGATIVE_EXPIRED_TEMPORAL_MEMBER_001, CRED_NEGATIVE_MISSING_STATUS_REF_FG_001,
        CRED_NEGATIVE_STRIPPING_MEMBER_001, CRED_NEGATIVE_STRIPPING_XSITE_001,
        CRED_NEGATIVE_THUMBPRINT_MISMATCH_MEMBER_001, CRED_POSITIVE_CAPABILITY_DELTA_ALL,
        CRED_POSITIVE_FEDERATION_GROUP_ALL, CRED_POSITIVE_MEMBER_VC_ALL,
        CRED_POSITIVE_OFFLINE_OFFER_ALL, CRED_POSITIVE_RAC_ALL, CRED_POSITIVE_XSITE_TC_ALL,
    },
};
use prudent_core::codec::cbor::roundtrip_check;
use prudent_core::codec::cose::{EnvelopeError, HybridEnvelope44};
use prudent_core::codec::{cose_sign1::Ed25519Envelope, CosePurpose};

use prudent_core::credentials::{
    CapabilityDelta, CredentialError, DidUri, FederationGroup, MemberVC, OfflineCredentialOffer,
    Rac, XSiteTC,
};
use prudent_core::identity::derive_keyset_from_seed;

const MISSING_DELTA_REFERENCE: &str = "credentials/negative/missing-status-ref-delta-001.cbor";
const LEGACY_BUCKET_NEGATIVES: [(&str, CosePurpose); 4] = [
    (
        "credentials/negative/missing-bucket-member-001.cbor",
        CosePurpose::MemberVc,
    ),
    (
        "credentials/negative/missing-bucket-xsite-001.cbor",
        CosePurpose::XSiteTrust,
    ),
    (
        "credentials/negative/missing-bucket-fg-001.cbor",
        CosePurpose::FederationGroup,
    ),
    (
        "credentials/negative/missing-bucket-delta-001.cbor",
        CosePurpose::CapabilityDelta,
    ),
];

#[test]
fn every_primary_credential_fixture_is_registered() {
    let registered: BTreeSet<_> = [
        CRED_POSITIVE_MEMBER_VC_ALL,
        CRED_POSITIVE_XSITE_TC_ALL,
        CRED_POSITIVE_FEDERATION_GROUP_ALL,
        CRED_POSITIVE_CAPABILITY_DELTA_ALL,
        CRED_POSITIVE_RAC_ALL,
        CRED_POSITIVE_OFFLINE_OFFER_ALL,
    ]
    .into_iter()
    .flat_map(|cohort| cohort.iter().copied())
    .chain([
        CRED_NEGATIVE_CHAIN_BREAK_XSITE_001,
        CRED_NEGATIVE_EXPIRED_TEMPORAL_FG_001,
        CRED_NEGATIVE_EXPIRED_TEMPORAL_MEMBER_001,
        CRED_NEGATIVE_MISSING_STATUS_REF_FG_001,
        CRED_NEGATIVE_STRIPPING_MEMBER_001,
        CRED_NEGATIVE_STRIPPING_XSITE_001,
        CRED_NEGATIVE_THUMBPRINT_MISMATCH_MEMBER_001,
        MISSING_DELTA_REFERENCE,
    ])
    .chain(LEGACY_BUCKET_NEGATIVES.map(|(path, _)| path))
    .map(PathBuf::from)
    .collect();
    let root = vector_root();
    let mut on_disk = BTreeSet::new();
    for cohort in ["credentials/positive", "credentials/negative"] {
        for entry in std::fs::read_dir(root.join(cohort)).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            assert!(
                !entry.file_type().unwrap().is_dir(),
                "unexpected fixture directory: {}",
                path.display()
            );
            if path
                .extension()
                .is_some_and(|extension| extension == "cbor")
            {
                on_disk.insert(path.strip_prefix(&root).unwrap().to_path_buf());
            }
        }
    }
    assert_eq!(registered, on_disk);
}

// --- Issuer seed table (must match
//     `crates/prudent-core/examples/gen-credential-vectors.rs`) ----------

const SEED_ISSUER_A: [u8; 32] = [0x50; 32];
const SEED_ISSUER_B: [u8; 32] = [0x51; 32];
const SEED_ISSUER_C: [u8; 32] = [0x52; 32];

/// Look up the issuing Site's verifying keys by the DID embedded in
/// the credential. Returns (Ed25519 verifying key, ML-DSA-44 verifying
/// key encoded bytes).
fn issuer_pubkeys_for(issuer: &DidUri) -> (ed25519_dalek::VerifyingKey, Vec<u8>) {
    let seed = match issuer.as_str() {
        "did:web:site-a.example" => SEED_ISSUER_A,
        "did:web:site-b.example" => SEED_ISSUER_B,
        "did:web:site-c.example" => SEED_ISSUER_C,
        "did:web:admin-a.example" => SEED_ISSUER_A,
        other => panic!("unknown issuer DID in fixture: {other}"),
    };
    let (ks, _) = derive_keyset_from_seed(seed);
    use ml_dsa::EncodedVerifyingKey;
    let ml_pk_enc: EncodedVerifyingKey<ml_dsa::MlDsa44> = ks.mldsa.encode();
    (ks.ed25519, ml_pk_enc.as_slice().to_vec())
}

// --- helpers --------------------------------------------------------------

/// Decode-then-re-encode byte-identity through the production
/// `HybridEnvelope44` API + dCBOR canonicality oracle. Shared by every
/// hybrid-signed credential category.
fn assert_envelope_roundtrip_hybrid44(vector: &str) -> HybridEnvelope44 {
    let bytes = load_vector(vector).expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("decode envelope");
    let re_encoded = env.encode().expect("re-encode envelope");
    assert_bytes_eq(&re_encoded, &bytes, vector);
    roundtrip_check(&bytes).unwrap_or_else(|e| panic!("dCBOR canonicality failed [{vector}]: {e}"));
    env
}

fn assert_envelope_roundtrip_ed25519(vector: &str) -> Ed25519Envelope {
    let bytes = load_vector(vector).expect("vector load");
    let env = Ed25519Envelope::decode(&bytes).expect("decode envelope");
    let re_encoded = env.encode().expect("re-encode envelope");
    assert_bytes_eq(&re_encoded, &bytes, vector);
    roundtrip_check(&bytes).unwrap_or_else(|e| panic!("dCBOR canonicality failed [{vector}]: {e}"));
    env
}

// --- positive member-vc ---------------------------------------------------

#[test]
fn positive_member_vc_round_trips_and_verifies() {
    for vector in CRED_POSITIVE_MEMBER_VC_ALL {
        let env = assert_envelope_roundtrip_hybrid44(vector);
        let vc = MemberVC::decode_from_envelope(&env).expect("decode MemberVC");
        // Re-encode payload byte-identically to the envelope's payload
        // (L1 / L2 typed-layer round-trip).
        let re_payload = vc.encode_payload();
        assert_bytes_eq(&re_payload, &env.payload, vector);
        // Issuer-side hybrid signature verifies over the L25
        // domain-separated signing input (ADR-0033).
        let (ed_pk, mldsa_pk_bytes) = issuer_pubkeys_for(&vc.issuer);
        let mldsa_pk = ml_dsa_pk_from_bytes(&mldsa_pk_bytes);

        (env)
            .verify(
                prudent_core::codec::CosePurpose::MemberVc,
                &ed_pk,
                &mldsa_pk,
            )
            .unwrap_or_else(|e| panic!("hybrid-44 sig verify failed [{vector}]: {e:?}"));
    }
}

// --- positive x-site-tc ---------------------------------------------------

#[test]
fn positive_x_site_tc_round_trips_and_verifies() {
    for vector in CRED_POSITIVE_XSITE_TC_ALL {
        let env = assert_envelope_roundtrip_hybrid44(vector);
        let tc = XSiteTC::decode_from_envelope(&env).expect("decode XSiteTC");
        let re_payload = tc.encode_payload();
        assert_bytes_eq(&re_payload, &env.payload, vector);
        let (ed_pk, mldsa_pk_bytes) = issuer_pubkeys_for(&tc.issuer);
        let mldsa_pk = ml_dsa_pk_from_bytes(&mldsa_pk_bytes);

        (env)
            .verify(
                prudent_core::codec::CosePurpose::XSiteTrust,
                &ed_pk,
                &mldsa_pk,
            )
            .unwrap_or_else(|e| panic!("hybrid-44 sig verify failed [{vector}]: {e:?}"));
    }
}

// --- positive federation-group --------------------------------------------

#[test]
fn positive_federation_group_round_trips_and_verifies() {
    for vector in CRED_POSITIVE_FEDERATION_GROUP_ALL {
        let env = assert_envelope_roundtrip_hybrid44(vector);
        let group = FederationGroup::decode_from_envelope(&env).expect("decode FederationGroup");
        let re_payload = group.encode_payload();
        assert_bytes_eq(&re_payload, &env.payload, vector);
        let (ed_pk, mldsa_pk_bytes) = issuer_pubkeys_for(&group.issuer);
        let mldsa_pk = ml_dsa_pk_from_bytes(&mldsa_pk_bytes);

        (env)
            .verify(
                prudent_core::codec::CosePurpose::FederationGroup,
                &ed_pk,
                &mldsa_pk,
            )
            .unwrap_or_else(|e| panic!("hybrid-44 sig verify failed [{vector}]: {e:?}"));
    }
}

// --- positive capability-delta --------------------------------------------

#[test]
fn positive_capability_delta_round_trips_and_verifies() {
    for vector in CRED_POSITIVE_CAPABILITY_DELTA_ALL {
        let env = assert_envelope_roundtrip_hybrid44(vector);
        let delta = CapabilityDelta::decode_from_envelope(&env).expect("decode CapabilityDelta");
        let re_payload = delta.encode_payload();
        assert_bytes_eq(&re_payload, &env.payload, vector);
        let (ed_pk, mldsa_pk_bytes) = issuer_pubkeys_for(&delta.issuer);
        let mldsa_pk = ml_dsa_pk_from_bytes(&mldsa_pk_bytes);

        (env)
            .verify(
                prudent_core::codec::CosePurpose::CapabilityDelta,
                &ed_pk,
                &mldsa_pk,
            )
            .unwrap_or_else(|e| panic!("hybrid-44 sig verify failed [{vector}]: {e:?}"));
    }
}

// --- positive rac ---------------------------------------------------------

#[test]
fn positive_rac_round_trips_and_verifies() {
    for vector in CRED_POSITIVE_RAC_ALL {
        let env = assert_envelope_roundtrip_ed25519(vector);
        let rac = Rac::decode_from_envelope(&env).expect("decode RAC");
        let re_payload = rac.encode_payload();
        assert_bytes_eq(&re_payload, &env.payload, vector);
        // Use the strict RFC COSE signing/verification API with the operation-selected
        // expected purpose/context (PROTOCOLS §3.1 / ADR-0090).
        let (ed_pk, _) = issuer_pubkeys_for(&rac.issuer_did);

        (env)
            .verify(prudent_core::codec::CosePurpose::Reaffirmation, &ed_pk)
            .unwrap_or_else(|e| panic!("RAC Ed25519 verify failed [{vector}]: {e:?}"));
    }
}

// --- positive offline-offer ----------------------------------------------

#[test]
fn positive_offline_offer_round_trips_and_verifies() {
    for vector in CRED_POSITIVE_OFFLINE_OFFER_ALL {
        let env = assert_envelope_roundtrip_ed25519(vector);
        let offer = OfflineCredentialOffer::decode_from_envelope(&env)
            .expect("decode OfflineCredentialOffer");
        let re_payload = offer.encode_payload();
        assert_bytes_eq(&re_payload, &env.payload, vector);
        // Use the strict RFC COSE signing/verification API with the operation-selected
        // expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

        let (ed_pk, _) = issuer_pubkeys_for(&offer.issuer_did);
        (env)
            .verify(prudent_core::codec::CosePurpose::OfflineOffer, &ed_pk)
            .unwrap_or_else(|e| panic!("offline-offer Ed25519 verify failed [{vector}]: {e:?}"));
    }
}

// --- negative member-vc ---------------------------------------------------

#[test]
fn negative_stripping_member_001_rejects_with_wrong_signature_count() {
    let bytes = load_vector(CRED_NEGATIVE_STRIPPING_MEMBER_001).expect("vector load");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::WrongSignatureCount(1)),
        "L4: COSE_Sign1-shaped envelope (stripping) must reject as \
         WrongSignatureCount(1); got {err:?}"
    );
}

#[test]
fn negative_expired_temporal_member_001_decodes_well_formed() {
    // The envelope decodes cleanly; the verifier rejects it later on
    // temporal grounds. This vector locks in that the wire-format
    // path is permissive of past timestamps (verifier-side gate, not
    // a decode-time gate).
    let bytes = load_vector(CRED_NEGATIVE_EXPIRED_TEMPORAL_MEMBER_001).expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("envelope decode");
    let vc = MemberVC::decode_from_envelope(&env).expect("MemberVC decode");
    assert!(
        vc.valid_until < 1_700_000_000_000,
        "expired-temporal fixture must carry valid_until BEFORE T0; got {}",
        vc.valid_until,
    );
}

#[test]
fn negative_thumbprint_mismatch_member_001_rejects_at_decode() {
    let bytes = load_vector(CRED_NEGATIVE_THUMBPRINT_MISMATCH_MEMBER_001).expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("envelope decode");
    let err = MemberVC::decode_from_envelope(&env).expect_err("must reject thumbprint mismatch");
    assert!(
        matches!(err, CredentialError::L15ThumbprintMismatch),
        "L15: subject_pubkey_thumbprint != SHA-256(subject_keys) must reject as \
         L15ThumbprintMismatch; got {err:?}"
    );
}

// --- negative x-site-tc ---------------------------------------------------

#[test]
fn negative_stripping_xsite_001_rejects_with_wrong_signature_count() {
    let bytes = load_vector(CRED_NEGATIVE_STRIPPING_XSITE_001).expect("vector load");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::WrongSignatureCount(1)),
        "L4: stripping XSiteTC must reject as WrongSignatureCount(1); got {err:?}"
    );
}

#[test]
fn negative_chain_break_xsite_001_decodes_well_formed() {
    // Chain-break is a verifier-level rejection (L8): the fixture
    // claims a recognised_capability scope (`admission.officer`) that
    // the issuer's parent scope wouldn't carry. The decode path is
    // permissive; the verifier's chain walker rejects on a subset
    // check. This vector locks in the encoding so the
    // `verifier::chain` test corpus can consume it directly.
    let bytes = load_vector(CRED_NEGATIVE_CHAIN_BREAK_XSITE_001).expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("envelope decode");
    let tc = XSiteTC::decode_from_envelope(&env).expect("XSiteTC decode");
    assert!(
        tc.recognised_capabilities
            .as_slice()
            .iter()
            .any(|s| s.as_string() == "admission.officer"),
        "chain-break fixture must include the overreach scope `admission.officer`"
    );
}

// --- negative federation-group --------------------------------------------

#[test]
fn negative_expired_temporal_fg_001_decodes_well_formed() {
    let bytes = load_vector(CRED_NEGATIVE_EXPIRED_TEMPORAL_FG_001).expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("envelope decode");
    let group = FederationGroup::decode_from_envelope(&env).expect("FederationGroup decode");
    assert!(
        group.valid_until < 1_700_000_000_000,
        "expired federation-group must carry valid_until BEFORE T0; got {}",
        group.valid_until,
    );
}

#[test]
fn negative_legacy_group_cannot_omit_its_revocation_reference() {
    let bytes = load_vector(CRED_NEGATIVE_MISSING_STATUS_REF_FG_001).expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("valid hybrid envelope");
    let (ed, ml) = issuer_pubkeys_for(&DidUri::new("did:web:admin-a.example").unwrap());
    env.verify(
        prudent_core::codec::CosePurpose::FederationGroup,
        &ed,
        &ml_dsa_pk_from_bytes(&ml),
    )
    .expect("legacy fixture has a valid hybrid signature under the pinned issuer");
    assert!(matches!(
        FederationGroup::decode_from_envelope(&env),
        Err(CredentialError::MissingField("status_list_ref"))
    ));
}

// --- shared ML-DSA pubkey decoder ----------------------------------------

fn ml_dsa_pk_from_bytes(bytes: &[u8]) -> ml_dsa::VerifyingKey<ml_dsa::MlDsa44> {
    use ml_dsa::EncodedVerifyingKey;
    let encoded: &EncodedVerifyingKey<ml_dsa::MlDsa44> =
        bytes.try_into().expect("ML-DSA-44 verifying-key length");
    ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(encoded)
}

#[test]
fn signed_legacy_status_references_without_a_bucket_number_are_rejected() {
    let (issuer, _) = derive_keyset_from_seed(SEED_ISSUER_A);
    for (path, purpose) in LEGACY_BUCKET_NEGATIVES {
        let env = assert_envelope_roundtrip_hybrid44(path);
        let keys: prudent_core::identity::KeySetBytes = (&issuer).into();
        env.verify_bytes(purpose, &keys.ed25519, &keys.mldsa)
            .expect("legacy fixture signature remains valid");
        let rejected = match purpose {
            CosePurpose::MemberVc => MemberVC::decode_payload(&env.payload).is_err(),
            CosePurpose::XSiteTrust => XSiteTC::decode_payload(&env.payload).is_err(),
            CosePurpose::FederationGroup => FederationGroup::decode_payload(&env.payload).is_err(),
            CosePurpose::CapabilityDelta => CapabilityDelta::decode_payload(&env.payload).is_err(),
            _ => unreachable!(),
        };
        assert!(rejected, "legacy reference accepted: {path}");
    }
}

#[test]
fn signed_legacy_delta_cannot_omit_its_revocation_reference() {
    let env = assert_envelope_roundtrip_hybrid44(MISSING_DELTA_REFERENCE);
    let (issuer, _) = derive_keyset_from_seed(SEED_ISSUER_A);
    let keys: prudent_core::identity::KeySetBytes = (&issuer).into();
    env.verify_bytes(CosePurpose::CapabilityDelta, &keys.ed25519, &keys.mldsa)
        .expect("legacy fixture has a valid issuer hybrid signature");
    assert!(matches!(
        CapabilityDelta::decode_from_envelope(&env),
        Err(CredentialError::MissingField("status_list_ref"))
    ));
}
