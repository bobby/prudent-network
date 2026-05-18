//! Phase 0.F integration tests for `prudent_core::codec::cose`.
//!
//! Loads the locked vectors from `spec/vectors/cose/` and asserts:
//!
//! - **Positive vectors** decode, re-encode byte-identically, and the
//!   inner hybrid signature verifies cryptographically against the
//!   public keys derived from the pinned seed. This closes the full
//!   encode → decode → verify loop (L5, L12 — through the production
//!   API).
//! - **Negative vectors** are rejected by the decoder with the
//!   structural-error variant named in `spec/vectors/cose/README.md`,
//!   before any cryptographic verification runs. Closes the L6 case 6
//!   (envelope-level single-entry stripping) that was deferred from
//!   the crypto-layer 5-case test.
//!
//! The vectors are produced by `crates/prudent-core/examples/gen-cose-vectors.rs`
//! and checked into git. If a porter changes the encoder, the vectors
//! must be regenerated and re-pinned (and the diff reviewed); the
//! conformance harness in Phase 0.G is what enforces cross-language
//! byte-equality once a Go reference implementation lands.

#![cfg(feature = "crypto")]

use std::fs;
use std::path::PathBuf;

use prudent_core::codec::cose::{
    EnvelopeError, HybridEnvelope44, HybridEnvelope65, COSE_ALG_HYBRID_ED25519_MLDSA65,
    COSE_ALG_MLDSA44,
};
use prudent_core::crypto::hybrid::{verify_hybrid_44, verify_hybrid_65};
use prudent_core::crypto::primitives::MLDSA44_SIG_LEN;
use prudent_core::identity::derive_keyset_from_seed;

// --- Pinned seeds (must match `examples/gen-cose-vectors.rs`) ----------
const SEED_HYBRID44_EMPTY: [u8; 32] = [0x10; 32];
const SEED_HYBRID44_32: [u8; 32] = [0x11; 32];
const SEED_HYBRID44_1K: [u8; 32] = [0x12; 32];
const SEED_HYBRID65_EMPTY: [u8; 32] = [0x20; 32];
const SEED_HYBRID65_32: [u8; 32] = [0x21; 32];

fn vector_dir() -> PathBuf {
    // CARGO_MANIFEST_DIR points to crates/prudent-core/; vectors live
    // at <workspace>/spec/vectors/cose/.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("spec/vectors/cose")
}

fn load(category: &str, name: &str) -> Vec<u8> {
    let path = vector_dir().join(category).join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

// --- positive vectors ----------------------------------------------------

#[test]
fn positive_hybrid44_empty_payload() {
    let bytes = load("positive", "hybrid44-empty-payload.cbor");
    let env = HybridEnvelope44::decode(&bytes).expect("decodes");
    assert!(env.payload.is_empty());
    assert_eq!(env.signature.mldsa.len(), MLDSA44_SIG_LEN);

    // Re-encode byte-identically.
    assert_eq!(env.encode().expect("re-encode"), bytes);

    // Verify the inner hybrid signature against the derived pubkeys.
    let (ks, _sks) = derive_keyset_from_seed(SEED_HYBRID44_EMPTY);
    verify_hybrid_44(&ks.ed25519, &ks.mldsa, &env.payload, &env.signature)
        .expect("hybrid sig verifies");
}

#[test]
fn positive_hybrid44_32byte_payload() {
    let bytes = load("positive", "hybrid44-32byte-payload.cbor");
    let env = HybridEnvelope44::decode(&bytes).expect("decodes");
    assert_eq!(env.payload, vec![0xAAu8; 32]);
    assert_eq!(env.encode().expect("re-encode"), bytes);
    let (ks, _sks) = derive_keyset_from_seed(SEED_HYBRID44_32);
    verify_hybrid_44(&ks.ed25519, &ks.mldsa, &env.payload, &env.signature)
        .expect("hybrid sig verifies");
}

#[test]
fn positive_hybrid44_1kb_payload() {
    let bytes = load("positive", "hybrid44-1kb-payload.cbor");
    let env = HybridEnvelope44::decode(&bytes).expect("decodes");
    assert_eq!(env.payload, vec![0x5Au8; 1024]);
    assert_eq!(env.encode().expect("re-encode"), bytes);
    let (ks, _sks) = derive_keyset_from_seed(SEED_HYBRID44_1K);
    verify_hybrid_44(&ks.ed25519, &ks.mldsa, &env.payload, &env.signature)
        .expect("hybrid sig verifies");
}

#[test]
fn positive_hybrid65_empty_payload() {
    let bytes = load("positive", "hybrid65-empty-payload.cbor");
    let env = HybridEnvelope65::decode(&bytes).expect("decodes");
    assert!(env.payload.is_empty());
    assert_eq!(env.encode().expect("re-encode"), bytes);

    // ML-DSA-65 derivation inline (until KeySetTyped65 lands; see
    // ADR-0004 §"Future ML-DSA-65 keygen path").
    use ml_dsa::Keypair as _;
    let (ks, _sks) = derive_keyset_from_seed(SEED_HYBRID65_EMPTY);
    let ml_seed: ml_dsa::B32 = SEED_HYBRID65_EMPTY.into();
    let ml_pk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_seed).verifying_key();
    verify_hybrid_65(&ks.ed25519, &ml_pk, &env.payload, &env.signature)
        .expect("hybrid sig verifies");
}

#[test]
fn positive_hybrid65_32byte_payload() {
    let bytes = load("positive", "hybrid65-32byte-payload.cbor");
    let env = HybridEnvelope65::decode(&bytes).expect("decodes");
    assert_eq!(env.payload, vec![0xBBu8; 32]);
    assert_eq!(env.encode().expect("re-encode"), bytes);

    use ml_dsa::Keypair as _;
    let (ks, _sks) = derive_keyset_from_seed(SEED_HYBRID65_32);
    let ml_seed: ml_dsa::B32 = SEED_HYBRID65_32.into();
    let ml_pk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_seed).verifying_key();
    verify_hybrid_65(&ks.ed25519, &ml_pk, &env.payload, &env.signature)
        .expect("hybrid sig verifies");
}

// --- negative vectors ----------------------------------------------------

#[test]
fn negative_stripping_mldsa_removed_rejects_with_wrong_signature_count() {
    let bytes = load("negative", "stripping-mldsa-removed.cbor");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::WrongSignatureCount(1)),
        "L4/L6 case 6: single-entry stripping must reject as WrongSignatureCount(1); got {err:?}"
    );
}

#[test]
fn negative_stripping_ed25519_removed_rejects_with_wrong_signature_count() {
    let bytes = load("negative", "stripping-ed25519-removed.cbor");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::WrongSignatureCount(1)),
        "single-entry stripping (Ed25519 removed) must reject; got {err:?}"
    );
}

#[test]
fn negative_wrong_outer_alg_rejects() {
    let bytes = load("negative", "wrong-outer-alg.cbor");
    let err = HybridEnvelope44::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(err, EnvelopeError::UnknownHybridAlg(a) if a == COSE_ALG_HYBRID_ED25519_MLDSA65),
        "wrong outer alg must reject; got {err:?}"
    );
}

#[test]
fn negative_inner_alg_mismatch_rejects() {
    let bytes = load("negative", "inner-alg-mismatch.cbor");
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
    let bytes = load("negative", "wrong-inner-sig-length.cbor");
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
