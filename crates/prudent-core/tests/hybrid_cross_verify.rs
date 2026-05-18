//! L6 - Enumerated 5-case hybrid cross-verify test set for
//! `Ed25519 + ML-DSA-44` per `PROTOCOLS §3.1`.
//!
//! Lesson **L6 - "Enumerated test cases mean *all* of them"** requires
//! every test case the spec enumerates to be covered. PROTOCOLS §3.1
//! enumerates four explicit verifier rejection rules (outer-alg
//! mismatch, missing inner sig, inner verify failure, inner-alg
//! mismatch). At the **crypto layer** (this test) we cover the
//! cryptographic-failure rules and the cross-message swap. The
//! envelope-level rules (outer-alg mismatch, single-entry COSE_Sign,
//! inner-alg mismatch) belong to the `codec::cose` envelope layer and
//! land in a Phase-0.F test against the same hybrid types - those
//! complete the L6 coverage at the COSE level.
//!
//! # The five cases
//!
//! | # | Ed25519 result | ML-DSA-44 result | Expected outcome |
//! |---|----------------|------------------|-------------------|
//! | 1 | valid          | valid            | **Ok(())**        |
//! | 2 | valid          | invalid          | `Err(MlDsaFailed)` |
//! | 3 | invalid        | valid            | `Err(Ed25519Failed)` |
//! | 4 | invalid        | invalid          | `Err(BothFailed)` |
//! | 5 | valid for msg A | valid for msg B | `Err(BothFailed)` (cross-message swap - the verifier binds both inner sigs to one msg) |
//!
//! Case 5 is the most subtle: the attacker has two **individually
//! valid** signatures - but they don't agree on what message was
//! signed. Under the production envelope (`codec::cose`), the
//! `payload` field is part of the message that both inner signatures
//! must authenticate; here at the crypto layer we exercise the same
//! property by passing different messages to `sign_hybrid_44` for
//! each inner sig and then verifying both against the same target
//! message.

#![cfg(feature = "crypto")]

use prudent_core::crypto::hybrid::{
    sign_hybrid_44, verify_hybrid_44, HybridSignature44, HybridVerifyError,
};
use prudent_core::crypto::primitives::{sign_ed25519, sign_mldsa44};
use prudent_core::identity::derive_keyset_from_seed;

/// Case 1 - both inner signatures valid. The only accept case.
#[test]
fn case1_both_valid_accepts() {
    let (ks, sks) = derive_keyset_from_seed([101u8; 32]);
    let msg = b"L6 case 1 - both valid";
    let sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, msg);
    verify_hybrid_44(&ks.ed25519, &ks.mldsa, msg, &sig)
        .expect("case 1: both inner sigs valid → must accept");
}

/// Case 2 - Ed25519 valid, ML-DSA invalid. The verifier must surface
/// `MlDsaFailed` so the future `codec::cose` envelope error path can
/// distinguish "implementation drift on the PQ side" from a wholly
/// bogus signature.
#[test]
fn case2_only_ed25519_valid_rejects_with_mldsa_failed() {
    let (ks, sks) = derive_keyset_from_seed([102u8; 32]);
    let msg = b"L6 case 2 - only ed25519 valid";
    // Build a hybrid by signing Ed25519 with the right key and ML-DSA
    // with a DIFFERENT key - the ML-DSA half won't authenticate.
    let (_other_ks, other_sks) = derive_keyset_from_seed([202u8; 32]);
    let ed_sig = sign_ed25519(&sks.ed25519, msg);
    let ml_sig = sign_mldsa44(&other_sks.mldsa, msg);
    let sig = HybridSignature44::new(ed_sig, ml_sig).expect("canonical lengths");
    let err = verify_hybrid_44(&ks.ed25519, &ks.mldsa, msg, &sig)
        .expect_err("case 2: ML-DSA invalid → must reject");
    assert!(
        matches!(err, HybridVerifyError::MlDsaFailed),
        "case 2: expected MlDsaFailed, got {err:?}"
    );
}

/// Case 3 - Ed25519 invalid, ML-DSA valid. Symmetric to case 2.
#[test]
fn case3_only_mldsa_valid_rejects_with_ed25519_failed() {
    let (ks, sks) = derive_keyset_from_seed([103u8; 32]);
    let msg = b"L6 case 3 - only ml-dsa valid";
    let (_other_ks, other_sks) = derive_keyset_from_seed([203u8; 32]);
    let ed_sig = sign_ed25519(&other_sks.ed25519, msg);
    let ml_sig = sign_mldsa44(&sks.mldsa, msg);
    let sig = HybridSignature44::new(ed_sig, ml_sig).expect("canonical lengths");
    let err = verify_hybrid_44(&ks.ed25519, &ks.mldsa, msg, &sig)
        .expect_err("case 3: Ed25519 invalid → must reject");
    assert!(
        matches!(err, HybridVerifyError::Ed25519Failed),
        "case 3: expected Ed25519Failed, got {err:?}"
    );
}

/// Case 4 - both inner sigs invalid (wholly wrong-key hybrid).
#[test]
fn case4_both_invalid_rejects_with_both_failed() {
    let (ks, _sks) = derive_keyset_from_seed([104u8; 32]);
    let (_other_ks, other_sks) = derive_keyset_from_seed([204u8; 32]);
    let msg = b"L6 case 4 - both invalid";
    // Sign with one entirely different keypair, verify against another.
    let sig = sign_hybrid_44(&other_sks.ed25519, &other_sks.mldsa, msg);
    let err = verify_hybrid_44(&ks.ed25519, &ks.mldsa, msg, &sig)
        .expect_err("case 4: both inner sigs invalid → must reject");
    assert!(
        matches!(err, HybridVerifyError::BothFailed),
        "case 4: expected BothFailed, got {err:?}"
    );
}

/// Case 5 - cross-message swap. Both inner signatures are individually
/// valid, but they don't authenticate the same message. The verifier
/// binds both to a single target message; mismatched-msg sigs must
/// fail. Detected as `BothFailed` because both inner sigs fail against
/// the target message under their own keys.
#[test]
fn case5_cross_message_swap_rejects() {
    let (ks, sks) = derive_keyset_from_seed([105u8; 32]);
    let msg_a = b"L6 case 5 - message A";
    let msg_b = b"L6 case 5 - message B";
    // Sign Ed25519 over msg_a and ML-DSA-44 over msg_b. Each inner sig
    // is valid against its own message under the correct key.
    let ed_sig = sign_ed25519(&sks.ed25519, msg_a);
    let ml_sig = sign_mldsa44(&sks.mldsa, msg_b);
    let mismatched = HybridSignature44::new(ed_sig, ml_sig).expect("canonical lengths");
    // Verify against msg_a: ed25519 passes, ml-dsa fails → MlDsaFailed.
    let err_a = verify_hybrid_44(&ks.ed25519, &ks.mldsa, msg_a, &mismatched)
        .expect_err("case 5 (target=A): ml-dsa half doesn't match → must reject");
    assert!(
        matches!(err_a, HybridVerifyError::MlDsaFailed),
        "case 5 (target=A): expected MlDsaFailed, got {err_a:?}"
    );
    // Verify against msg_b: ed25519 fails, ml-dsa passes → Ed25519Failed.
    let err_b = verify_hybrid_44(&ks.ed25519, &ks.mldsa, msg_b, &mismatched)
        .expect_err("case 5 (target=B): ed25519 half doesn't match → must reject");
    assert!(
        matches!(err_b, HybridVerifyError::Ed25519Failed),
        "case 5 (target=B): expected Ed25519Failed, got {err_b:?}"
    );
    // Verify against an unrelated msg_c: both fail → BothFailed.
    let err_c = verify_hybrid_44(&ks.ed25519, &ks.mldsa, b"unrelated", &mismatched)
        .expect_err("case 5 (target=C): neither inner sig matches → must reject");
    assert!(
        matches!(err_c, HybridVerifyError::BothFailed),
        "case 5 (target=C): expected BothFailed, got {err_c:?}"
    );
}
