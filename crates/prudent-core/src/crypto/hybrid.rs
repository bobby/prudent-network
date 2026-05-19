//! Hybrid signature composition (Ed25519 + ML-DSA) per `PROTOCOLS §3.1`.
//!
//! The production envelope is `COSE_Sign` (not `COSE_Sign1`) with
//! exactly two `COSE_Signature` entries — single-signature acceptance
//! is a stripping attack and is lesson **L4**. This module enforces
//! the discipline at **the type level**: a [`HybridSignature44`] /
//! [`HybridSignature65`] is a struct with two non-optional fields,
//! so single-entry construction is a compile error rather than a
//! runtime check. The `codec::cose` envelope (Phase 0.F) inherits the
//! discipline by wrapping these types — it cannot accidentally accept
//! a single inner sig because the input type forbids it.
//!
//! # Verification rules (PROTOCOLS §3.1)
//!
//! [`verify_hybrid_44`] and [`verify_hybrid_65`] enforce:
//!
//! 1. Both inner signatures MUST verify against `msg` under the
//!    corresponding public key.
//! 2. Single-signature acceptance is rejected at this layer (the
//!    [`HybridSignature44`] / [`HybridSignature65`] types cannot be
//!    constructed with one missing).
//! 3. The outer-`alg`-mismatch and inner-`alg`-mismatch rules from
//!    PROTOCOLS §3.1 verification rules 1, 2, 4 live in the future
//!    `codec::cose` envelope wrapping — those rules are about the COSE
//!    structure, not about the cryptographic signatures themselves.
//!
//! # Diagnostic discrimination (L11)
//!
//! [`HybridVerifyError`] discriminates which inner signature failed.
//! Silent "one of them failed" returns would violate L11 ("make silent
//! failures visible") — the future `codec::cose` envelope error path
//! maps each variant to a precise COSE-level diagnostic.

use alloc::vec::Vec;

use thiserror::Error;

use super::primitives::{
    sign_ed25519, sign_mldsa44, sign_mldsa65, verify_ed25519, verify_mldsa44, verify_mldsa65,
    ED25519_SIG_LEN, MLDSA44_SIG_LEN, MLDSA65_SIG_LEN,
};

/// Errors returned when constructing a [`HybridSignature44`] /
/// [`HybridSignature65`] from raw bytes.
#[derive(Debug, Error)]
pub enum HybridSigError {
    /// The ML-DSA signature buffer had the wrong length (decode-time
    /// rejection per L7).
    #[error("ML-DSA signature length wrong: expected {expected} bytes, got {actual}")]
    WrongMlDsaLength { expected: usize, actual: usize },
}

/// Errors returned by the byte-buffer convenience verifier
/// [`verify_hybrid_44_bytes`].
///
/// Distinct from [`HybridVerifyError`] so the caller can tell apart
/// "verification math rejected the sig" (its variants) from
/// "pubkey buffer decode failed before math could run" (these). The
/// ML-DSA-65 counterpart will land alongside `verify_hybrid_65_bytes`
/// when an admission-layer caller first needs to consume a Level-3
/// (Site-root) signature from byte buffers — today only the
/// member-VC + X-Site-TC paths consume from byte buffers, and both
/// are Level-1 (ML-DSA-44).
#[derive(Debug, Error)]
pub enum HybridVerifyBytesError {
    /// The Ed25519 pubkey buffer was not 32 bytes / not a valid point.
    #[error("Ed25519 pubkey buffer rejected by ed25519_dalek decoder")]
    Ed25519PubkeyDecode,
    /// The ML-DSA pubkey buffer was the wrong length to be decoded
    /// into an [`ml_dsa::VerifyingKey`] of the parameter set.
    #[error("ML-DSA pubkey buffer wrong length: expected {expected}, got {actual}")]
    MlDsaPubkeyDecode { expected: usize, actual: usize },
    /// The cryptographic verification itself failed.
    #[error(transparent)]
    Verify(#[from] HybridVerifyError),
}

/// Errors returned by [`verify_hybrid_44`] / [`verify_hybrid_65`].
///
/// Variants discriminate **which** inner signature failed so the
/// future `codec::cose` envelope error path can produce a precise
/// diagnostic (L11). A `BothFailed` variant signals an entirely-bogus
/// hybrid sig — useful for distinguishing "implementation drift"
/// (one alg works, the other doesn't) from "wrong key / wrong message"
/// (both fail).
#[derive(Debug, Error)]
pub enum HybridVerifyError {
    /// Only the Ed25519 inner signature failed.
    #[error("hybrid signature: Ed25519 inner signature failed (ML-DSA verified)")]
    Ed25519Failed,
    /// Only the ML-DSA inner signature failed.
    #[error("hybrid signature: ML-DSA inner signature failed (Ed25519 verified)")]
    MlDsaFailed,
    /// Both inner signatures failed (wrong key, wrong message, or
    /// hybrid material from a different signer entirely).
    #[error("hybrid signature: both Ed25519 and ML-DSA inner signatures failed")]
    BothFailed,
}

// --- Ed25519 + ML-DSA-44 ------------------------------------------------

/// Hybrid signature pairing one Ed25519 sig (`-8`) with one ML-DSA-44
/// sig (`-48`). Outer COSE `alg` is `-65537` per `PROTOCOLS §3.1`
/// but that codepoint is assigned by the `codec::cose` envelope
/// wrapper — this type carries only the cryptographic material.
///
/// **L4 enforcement.** Both fields are non-optional; there is no
/// constructor that builds a `HybridSignature44` with one inner
/// signature missing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridSignature44 {
    /// 64-byte Ed25519 signature.
    pub ed25519: [u8; ED25519_SIG_LEN],
    /// 2420-byte ML-DSA-44 signature. Length is validated at
    /// construction in [`HybridSignature44::new`].
    pub mldsa: Vec<u8>,
}

impl HybridSignature44 {
    /// Construct from raw byte buffers. Rejects on wrong ML-DSA length
    /// (Ed25519 is type-enforced to 64 bytes via the array argument).
    pub fn new(ed25519: [u8; ED25519_SIG_LEN], mldsa: Vec<u8>) -> Result<Self, HybridSigError> {
        if mldsa.len() != MLDSA44_SIG_LEN {
            return Err(HybridSigError::WrongMlDsaLength {
                expected: MLDSA44_SIG_LEN,
                actual: mldsa.len(),
            });
        }
        Ok(Self { ed25519, mldsa })
    }
}

/// Hybrid-sign `msg` with the Ed25519 + ML-DSA-44 pair from a
/// [`crate::identity::SecretKeyBundle`]. Both inner signatures are
/// produced deterministically (see `crypto::primitives` module docs).
pub fn sign_hybrid_44(
    ed_sk: &ed25519_dalek::SigningKey,
    ml_sk: &ml_dsa::SigningKey<ml_dsa::MlDsa44>,
    msg: &[u8],
) -> HybridSignature44 {
    let ed_sig = sign_ed25519(ed_sk, msg);
    let ml_sig = sign_mldsa44(ml_sk, msg);
    // INVARIANT: sign_mldsa44 always returns MLDSA44_SIG_LEN bytes; the
    // `new` constructor cannot fail here. Asserting via expect() keeps
    // the contract visible.
    HybridSignature44::new(ed_sig, ml_sig)
        .expect("sign_mldsa44 returns MLDSA44_SIG_LEN bytes by construction")
}

/// Byte-buffer convenience wrapper around [`verify_hybrid_44`].
///
/// Decodes `ed25519_pk_bytes` (32 bytes) and `mldsa_pk_bytes` (1312
/// bytes) into their typed forms and forwards to the math verifier.
/// Returns [`HybridVerifyBytesError::Ed25519PubkeyDecode`] /
/// [`HybridVerifyBytesError::MlDsaPubkeyDecode`] when the buffers
/// don't decode; otherwise the math error is wrapped in
/// [`HybridVerifyBytesError::Verify`]. Discriminating these keeps
/// L11 visibility into the failure cause across the crate boundary
/// (`prudent-admission::verifier` consumes the byte-buffer surface).
pub fn verify_hybrid_44_bytes(
    ed25519_pk_bytes: &[u8; 32],
    mldsa_pk_bytes: &[u8],
    msg: &[u8],
    sig: &HybridSignature44,
) -> Result<(), HybridVerifyBytesError> {
    let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(ed25519_pk_bytes)
        .map_err(|_| HybridVerifyBytesError::Ed25519PubkeyDecode)?;
    let expected = crate::identity::thumbprint::MLDSA44_PUBKEY_LEN;
    if mldsa_pk_bytes.len() != expected {
        return Err(HybridVerifyBytesError::MlDsaPubkeyDecode {
            expected,
            actual: mldsa_pk_bytes.len(),
        });
    }
    let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa44>::try_from(mldsa_pk_bytes)
        .map_err(|_| HybridVerifyBytesError::MlDsaPubkeyDecode {
            expected,
            actual: mldsa_pk_bytes.len(),
        })?;
    let ml_pk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(&encoded);
    verify_hybrid_44(&ed_pk, &ml_pk, msg, sig).map_err(HybridVerifyBytesError::Verify)
}

/// Verify a [`HybridSignature44`]. **Both** inner signatures MUST
/// verify against `msg` under the corresponding public key (L4).
/// Single-signature acceptance is rejected at the type level — see
/// the module docs.
pub fn verify_hybrid_44(
    ed_pk: &ed25519_dalek::VerifyingKey,
    ml_pk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa44>,
    msg: &[u8],
    sig: &HybridSignature44,
) -> Result<(), HybridVerifyError> {
    let ed_ok = verify_ed25519(ed_pk, msg, &sig.ed25519).is_ok();
    let ml_ok = verify_mldsa44(ml_pk, msg, &sig.mldsa).is_ok();
    match (ed_ok, ml_ok) {
        (true, true) => Ok(()),
        (false, true) => Err(HybridVerifyError::Ed25519Failed),
        (true, false) => Err(HybridVerifyError::MlDsaFailed),
        (false, false) => Err(HybridVerifyError::BothFailed),
    }
}

// --- Ed25519 + ML-DSA-65 ------------------------------------------------

/// Hybrid signature pairing one Ed25519 sig (`-8`) with one ML-DSA-65
/// sig (`-49`). Outer COSE `alg` is `-65538` per `PROTOCOLS §3.1`.
/// Used for Site root signatures per `ADMISSION §5.1` (Level 3
/// long-validity credentials).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridSignature65 {
    /// 64-byte Ed25519 signature.
    pub ed25519: [u8; ED25519_SIG_LEN],
    /// 3309-byte ML-DSA-65 signature. Length is validated at
    /// construction in [`HybridSignature65::new`].
    pub mldsa: Vec<u8>,
}

impl HybridSignature65 {
    /// Construct from raw byte buffers. Rejects on wrong ML-DSA length.
    pub fn new(ed25519: [u8; ED25519_SIG_LEN], mldsa: Vec<u8>) -> Result<Self, HybridSigError> {
        if mldsa.len() != MLDSA65_SIG_LEN {
            return Err(HybridSigError::WrongMlDsaLength {
                expected: MLDSA65_SIG_LEN,
                actual: mldsa.len(),
            });
        }
        Ok(Self { ed25519, mldsa })
    }
}

/// Hybrid-sign `msg` with an Ed25519 + ML-DSA-65 pair.
pub fn sign_hybrid_65(
    ed_sk: &ed25519_dalek::SigningKey,
    ml_sk: &ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    msg: &[u8],
) -> HybridSignature65 {
    let ed_sig = sign_ed25519(ed_sk, msg);
    let ml_sig = sign_mldsa65(ml_sk, msg);
    HybridSignature65::new(ed_sig, ml_sig)
        .expect("sign_mldsa65 returns MLDSA65_SIG_LEN bytes by construction")
}

/// Verify a [`HybridSignature65`]. Both inner signatures MUST verify.
pub fn verify_hybrid_65(
    ed_pk: &ed25519_dalek::VerifyingKey,
    ml_pk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
    msg: &[u8],
    sig: &HybridSignature65,
) -> Result<(), HybridVerifyError> {
    let ed_ok = verify_ed25519(ed_pk, msg, &sig.ed25519).is_ok();
    let ml_ok = verify_mldsa65(ml_pk, msg, &sig.mldsa).is_ok();
    match (ed_ok, ml_ok) {
        (true, true) => Ok(()),
        (false, true) => Err(HybridVerifyError::Ed25519Failed),
        (true, false) => Err(HybridVerifyError::MlDsaFailed),
        (false, false) => Err(HybridVerifyError::BothFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    #[test]
    fn hybrid44_sign_verify_round_trip() {
        let (ks, sks) = derive_keyset_from_seed([51u8; 32]);
        let msg = b"prudent-core hybrid-44 round-trip";
        let sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, msg);
        assert_eq!(sig.ed25519.len(), ED25519_SIG_LEN);
        assert_eq!(sig.mldsa.len(), MLDSA44_SIG_LEN);
        verify_hybrid_44(&ks.ed25519, &ks.mldsa, msg, &sig).expect("verifies");
    }

    #[test]
    fn hybrid44_new_rejects_wrong_mldsa_length() {
        let err = HybridSignature44::new([0u8; ED25519_SIG_LEN], vec![0u8; MLDSA44_SIG_LEN + 1])
            .unwrap_err();
        assert!(matches!(
            err,
            HybridSigError::WrongMlDsaLength {
                expected: MLDSA44_SIG_LEN,
                actual: _,
            }
        ));
    }

    #[test]
    fn hybrid65_sign_verify_round_trip() {
        use ml_dsa::Keypair as _;
        let seed: ml_dsa::B32 = [61u8; 32].into();
        let ml_sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
        let ml_pk = ml_sk.verifying_key();
        let (_ks, sks) = derive_keyset_from_seed([61u8; 32]);
        let msg = b"prudent-core hybrid-65 round-trip";
        let sig = sign_hybrid_65(&sks.ed25519, &ml_sk, msg);
        assert_eq!(sig.mldsa.len(), MLDSA65_SIG_LEN);
        verify_hybrid_65(&sks.ed25519.verifying_key(), &ml_pk, msg, &sig).expect("verifies");
    }
}
