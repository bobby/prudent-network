//! Phase 0.G consolidated codec vector gate.
//!
//! Single integration suite covering every locked COSE_Sign hybrid
//! envelope vector under `spec/vectors/cose/`. Consolidates what were
//! previously two files (`prudent-core/tests/codec_cose.rs` and
//! `prudent-conformance/tests/codec_roundtrip.rs`) so each vector is
//! exercised through one place using the [`prudent_conformance::vectors`]
//! named constants. The duplication was flagged in the Phase-0.I review
//! and consolidated here.
//!
//! Each positive vector goes through:
//!
//! 1. Load bytes via [`prudent_conformance::load_vector`].
//! 2. Decode → re-encode byte-identity through the production
//!    `prudent_core::codec::cose` API (L5 lock-in; L12 round-trip
//!    through the production surface).
//! 3. dCBOR canonicality oracle ([`prudent_core::codec::cbor::roundtrip_check`])
//!    — confirms the coset-emitted bytes survive a dcbor decode →
//!    re-encode without divergence. Closes ADR-0005 §"Negative
//!    consequences" Phase-0.G gate.
//! 4. Hybrid signature verifies against the public keys derived from
//!    the pinned generator seed (closes the full encode → decode →
//!    verify loop).
//!
//! Each negative vector asserts the named [`EnvelopeError`] variant
//! fires before any cryptographic verification runs. The six covered
//! cases pair 1-to-1 with the
//! [`prudent_conformance::vectors::COSE_NEGATIVE_*`] constants.

use prudent_conformance::{
    harness::assert_bytes_eq,
    load_vector,
    vectors::{
        COSE_NEGATIVE_DETACHED_PAYLOAD, COSE_NEGATIVE_INNER_ALG_MISMATCH,
        COSE_NEGATIVE_STRIPPING_ED25519, COSE_NEGATIVE_STRIPPING_MLDSA,
        COSE_NEGATIVE_WRONG_INNER_SIG_LEN, COSE_NEGATIVE_WRONG_OUTER_ALG,
        COSE_POSITIVE_HYBRID44_1KB, COSE_POSITIVE_HYBRID44_32, COSE_POSITIVE_HYBRID44_EMPTY,
        COSE_POSITIVE_HYBRID65_32, COSE_POSITIVE_HYBRID65_EMPTY,
    },
};
use prudent_core::codec::cbor::roundtrip_check;
use prudent_core::codec::cose::{
    EnvelopeError, HybridEnvelope44, HybridEnvelope65, COSE_ALG_HYBRID_ED25519_MLDSA65,
    COSE_ALG_MLDSA44,
};
use prudent_core::crypto::hybrid::{verify_hybrid_44, verify_hybrid_65};
use prudent_core::crypto::primitives::MLDSA44_SIG_LEN;
use prudent_core::identity::derive_keyset_from_seed;

// --- Pinned seeds (must match `crates/prudent-core/examples/gen-cose-vectors.rs`) ---
const SEED_HYBRID44_EMPTY: [u8; 32] = [0x10; 32];
const SEED_HYBRID44_32: [u8; 32] = [0x11; 32];
const SEED_HYBRID44_1K: [u8; 32] = [0x12; 32];
const SEED_HYBRID65_EMPTY: [u8; 32] = [0x20; 32];
const SEED_HYBRID65_32: [u8; 32] = [0x21; 32];

// --- positive vectors ----------------------------------------------------

fn assert_positive_hybrid44(vector: &str, seed: [u8; 32], expected_payload: &[u8]) {
    let bytes = load_vector(vector).expect("vector load");

    // (1) decode through the production codec.
    let env = HybridEnvelope44::decode(&bytes).expect("decodes");
    assert_eq!(env.payload, expected_payload, "payload mismatch [{vector}]");
    assert_eq!(env.signature.mldsa.len(), MLDSA44_SIG_LEN);

    // (2) re-encode byte-identically.
    let re_encoded = env.encode().expect("re-encode");
    assert_bytes_eq(&re_encoded, &bytes, vector);

    // (3) dCBOR canonicality oracle on the locked bytes.
    roundtrip_check(&bytes)
        .unwrap_or_else(|e| panic!("dCBOR canonicality check failed for {vector}: {e}"));

    // (4) hybrid signature verifies against the seed-derived pubkeys.
    let (ks, _sks) = derive_keyset_from_seed(seed);
    verify_hybrid_44(&ks.ed25519, &ks.mldsa, &env.payload, &env.signature)
        .unwrap_or_else(|e| panic!("hybrid-44 sig verify failed for {vector}: {e:?}"));
}

fn assert_positive_hybrid65(vector: &str, seed: [u8; 32], expected_payload: &[u8]) {
    use ml_dsa::Keypair as _;

    let bytes = load_vector(vector).expect("vector load");

    let env = HybridEnvelope65::decode(&bytes).expect("decodes");
    assert_eq!(env.payload, expected_payload, "payload mismatch [{vector}]");

    let re_encoded = env.encode().expect("re-encode");
    assert_bytes_eq(&re_encoded, &bytes, vector);

    roundtrip_check(&bytes)
        .unwrap_or_else(|e| panic!("dCBOR canonicality check failed for {vector}: {e}"));

    // ML-DSA-65 derivation inline (until KeySetTyped65 lands; see
    // ADR-0004 §"Future ML-DSA-65 keygen path").
    let (ks, _sks) = derive_keyset_from_seed(seed);
    let ml_seed: ml_dsa::B32 = seed.into();
    let ml_pk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_seed).verifying_key();
    verify_hybrid_65(&ks.ed25519, &ml_pk, &env.payload, &env.signature)
        .unwrap_or_else(|e| panic!("hybrid-65 sig verify failed for {vector}: {e:?}"));
}

#[test]
fn positive_hybrid44_empty_payload() {
    assert_positive_hybrid44(COSE_POSITIVE_HYBRID44_EMPTY, SEED_HYBRID44_EMPTY, &[]);
}

#[test]
fn positive_hybrid44_32byte_payload() {
    assert_positive_hybrid44(COSE_POSITIVE_HYBRID44_32, SEED_HYBRID44_32, &[0xAAu8; 32]);
}

#[test]
fn positive_hybrid44_1kb_payload() {
    assert_positive_hybrid44(
        COSE_POSITIVE_HYBRID44_1KB,
        SEED_HYBRID44_1K,
        &[0x5Au8; 1024],
    );
}

#[test]
fn positive_hybrid65_empty_payload() {
    assert_positive_hybrid65(COSE_POSITIVE_HYBRID65_EMPTY, SEED_HYBRID65_EMPTY, &[]);
}

#[test]
fn positive_hybrid65_32byte_payload() {
    assert_positive_hybrid65(COSE_POSITIVE_HYBRID65_32, SEED_HYBRID65_32, &[0xBBu8; 32]);
}

// --- negative vectors ----------------------------------------------------

#[test]
fn negative_stripping_mldsa_removed_rejects_with_wrong_signature_count() {
    let bytes = load_vector(COSE_NEGATIVE_STRIPPING_MLDSA).expect("vector load");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::WrongSignatureCount(1)),
        "L4/L6 case 6: single-entry stripping (ML-DSA removed) must reject as WrongSignatureCount(1); got {err:?}"
    );
}

#[test]
fn negative_stripping_ed25519_removed_rejects_with_wrong_signature_count() {
    let bytes = load_vector(COSE_NEGATIVE_STRIPPING_ED25519).expect("vector load");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::WrongSignatureCount(1)),
        "single-entry stripping (Ed25519 removed) must reject; got {err:?}"
    );
}

#[test]
fn negative_wrong_outer_alg_rejects() {
    let bytes = load_vector(COSE_NEGATIVE_WRONG_OUTER_ALG).expect("vector load");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::UnknownHybridAlg(a) if a == COSE_ALG_HYBRID_ED25519_MLDSA65),
        "wrong outer alg must reject; got {err:?}"
    );
}

#[test]
fn negative_inner_alg_mismatch_rejects() {
    let bytes = load_vector(COSE_NEGATIVE_INNER_ALG_MISMATCH).expect("vector load");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(
            err,
            EnvelopeError::WrongInnerAlg {
                index: 1,
                expected: COSE_ALG_MLDSA44,
                actual: Some(actual_alg),
            } if actual_alg == -49
        ),
        "inner alg mismatch must reject; got {err:?}"
    );
}

#[test]
fn negative_wrong_inner_sig_length_rejects() {
    let bytes = load_vector(COSE_NEGATIVE_WRONG_INNER_SIG_LEN).expect("vector load");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(
            err,
            EnvelopeError::WrongSigLength {
                index: 1,
                expected: MLDSA44_SIG_LEN,
                actual: 2419,
            }
        ),
        "wrong inner sig length must reject; got {err:?}"
    );
}

#[test]
fn negative_detached_payload_rejects() {
    let bytes = load_vector(COSE_NEGATIVE_DETACHED_PAYLOAD).expect("vector load");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::DetachedPayloadRejected),
        "detached-payload envelope must reject as DetachedPayloadRejected; got {err:?}"
    );
}
