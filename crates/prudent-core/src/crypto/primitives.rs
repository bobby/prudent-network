//! Per-algorithm sign / verify / encapsulate / decapsulate wrappers.
//!
//! Thin layer over `ed25519-dalek`, `ml-dsa`, `ml-kem`. The wrappers
//! exist so the rest of the workspace consumes a uniform API surface
//! (single error enum, byte-slice in/out) and so the deterministic-
//! signing choice for ML-DSA is pinned in one place — see the module
//! root for the rationale.
//!
//! # Lengths
//!
//! - [`ED25519_SIG_LEN`] = 64 (RFC 8032)
//! - [`MLDSA44_SIG_LEN`] = 2420 (FIPS 204, §4 Table 1)
//! - [`MLDSA65_SIG_LEN`] = 3309 (FIPS 204, §4 Table 1 — confirmed
//!   against `ml-dsa 0.1.0` `SignatureSize::<MlDsa65>::USIZE`)
//! - [`MLKEM768_CT_LEN`] = 1088 (FIPS 203, §4 Table 2)
//! - [`MLKEM768_SHARED_LEN`] = 32 (FIPS 203, all parameter sets)
//!
//! # Determinism (FIPS 204 §3.7)
//!
//! ML-DSA signing uses the `signature::Signer` trait impl on
//! `SigningKey`. Per `ml-dsa 0.1.0` `signing.rs` line 181: "The
//! `Signer` implementation for `SigningKey` uses the optional
//! deterministic variant of ML-DSA, and only supports signing with an
//! empty context string." That is exactly what we want — the trait
//! impl already sets `rnd = B32::default()` and `ctx = b""`, which
//! matches the independent libcrux oracle and the draft-ietf-cose-dilithium
//! default. Same `(SK, M)` → same signature bytes across runs and
//! across implementations.
//!
//! # Why no X25519 wrapper here?
//!
//! The X25519 shared-secret derivation only appears in two places:
//! the QUIC handshake (delegated to `quinn`/`rustls` per
//! `MESH_ROUTING §4.1`) and the hybrid KEM composition with ML-KEM-768
//! that ADR-0004 leaves to follow-up. Adding the wrapper now without
//! a call site would be premature. The crate still re-exports
//! `x25519_dalek` types via [`crate::identity::SecretKeyBundle`] for
//! direct use.

use alloc::vec::Vec;

use thiserror::Error;

/// Length in bytes of an Ed25519 signature (RFC 8032).
pub const ED25519_SIG_LEN: usize = 64;
/// Length in bytes of an ML-DSA-44 signature (FIPS 204 §4).
pub const MLDSA44_SIG_LEN: usize = 2420;
/// Length in bytes of an ML-DSA-65 signature (FIPS 204 §4).
pub const MLDSA65_SIG_LEN: usize = 3309;
/// Length in bytes of an ML-KEM-768 ciphertext (FIPS 203 §4).
pub const MLKEM768_CT_LEN: usize = 1088;
/// Length in bytes of an ML-KEM-* shared secret (FIPS 203, every set).
pub const MLKEM768_SHARED_LEN: usize = 32;

/// Errors returned by signature-verification helpers.
///
/// Each variant names the algorithm that failed; consumers wanting a
/// boolean accept/reject decision can use `is_ok()` but production
/// verifiers should match on the variant to honour L11 ("make silent
/// failures visible").
#[derive(Debug, Error)]
pub enum VerifyError {
    /// Ed25519 verification failed (signature did not authenticate).
    #[error("Ed25519 signature verification failed")]
    Ed25519,
    /// ML-DSA-44 verification failed.
    #[error("ML-DSA-44 signature verification failed")]
    MlDsa44,
    /// ML-DSA-65 verification failed.
    #[error("ML-DSA-65 signature verification failed")]
    MlDsa65,
    /// Signature buffer had the wrong length for the algorithm (decode-
    /// time rejection per L7).
    #[error(
        "signature length wrong: expected {expected} bytes, got {actual} (algorithm: {algorithm})"
    )]
    WrongLength {
        algorithm: &'static str,
        expected: usize,
        actual: usize,
    },
    /// Signature buffer was the correct length but failed structural
    /// decoding (e.g. an ML-DSA hint coefficient out of range). Kept
    /// distinct from the algorithm-named verify-failure variants so
    /// downstream diagnostics can tell parse-failure apart from
    /// cryptographic-failure per L11. Ed25519 has no separate parse
    /// step — every 64-byte buffer is a structurally valid signature —
    /// so this variant currently fires only from the ML-DSA verifiers.
    #[error("signature has correct length but malformed structure (algorithm: {algorithm})")]
    MalformedSignature { algorithm: &'static str },
}

/// Errors returned by ML-KEM-768 decapsulation.
#[derive(Debug, Error)]
pub enum KemError {
    /// Ciphertext buffer had the wrong length (decode-time rejection per L7).
    #[error(
        "ML-KEM-768 ciphertext length wrong: expected {} bytes, got {actual}",
        MLKEM768_CT_LEN
    )]
    WrongCiphertextLength { actual: usize },
}

// --- Ed25519 ------------------------------------------------------------

/// Sign `msg` with `sk`. RFC 8032 Ed25519 signing is deterministic by
/// construction — same `(sk, msg)` always produces the same 64-byte
/// signature.
pub fn sign_ed25519(sk: &ed25519_dalek::SigningKey, msg: &[u8]) -> [u8; ED25519_SIG_LEN] {
    use ed25519_dalek::Signer as _;
    let sig: ed25519_dalek::Signature = sk.sign(msg);
    sig.to_bytes()
}

/// Verify an Ed25519 signature. Rejects on wrong signature length (L7)
/// and on cryptographic failure.
pub fn verify_ed25519(
    pk: &ed25519_dalek::VerifyingKey,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), VerifyError> {
    if sig.len() != ED25519_SIG_LEN {
        return Err(VerifyError::WrongLength {
            algorithm: "Ed25519",
            expected: ED25519_SIG_LEN,
            actual: sig.len(),
        });
    }
    let sig_arr: &[u8; ED25519_SIG_LEN] = sig
        .try_into()
        .expect("length check above guarantees the slice is 64 bytes");
    let sig = ed25519_dalek::Signature::from_bytes(sig_arr);
    pk.verify_strict(msg, &sig)
        .map_err(|_| VerifyError::Ed25519)
}

// --- ML-DSA-44 ----------------------------------------------------------

/// Sign `msg` with an ML-DSA-44 signing key. Uses the deterministic
/// `signature::Signer` impl — see module-level docs for why.
///
/// Returns `MLDSA44_SIG_LEN` (2420) bytes.
pub fn sign_mldsa44(sk: &ml_dsa::SigningKey<ml_dsa::MlDsa44>, msg: &[u8]) -> Vec<u8> {
    use ml_dsa::{SignatureEncoding as _, Signer as _};
    let sig: ml_dsa::Signature<ml_dsa::MlDsa44> = sk.sign(msg);
    sig.to_bytes().to_vec()
}

/// Verify an ML-DSA-44 signature.
pub fn verify_mldsa44(
    pk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa44>,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), VerifyError> {
    use ml_dsa::Verifier as _;
    if sig.len() != MLDSA44_SIG_LEN {
        return Err(VerifyError::WrongLength {
            algorithm: "ML-DSA-44",
            expected: MLDSA44_SIG_LEN,
            actual: sig.len(),
        });
    }
    let parsed = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(sig).map_err(|_| {
        VerifyError::MalformedSignature {
            algorithm: "ML-DSA-44",
        }
    })?;
    pk.verify(msg, &parsed).map_err(|_| VerifyError::MlDsa44)
}

// --- ML-DSA-65 ----------------------------------------------------------

/// Sign `msg` with an ML-DSA-65 signing key. Deterministic; see
/// [`sign_mldsa44`].
pub fn sign_mldsa65(sk: &ml_dsa::SigningKey<ml_dsa::MlDsa65>, msg: &[u8]) -> Vec<u8> {
    use ml_dsa::{SignatureEncoding as _, Signer as _};
    let sig: ml_dsa::Signature<ml_dsa::MlDsa65> = sk.sign(msg);
    sig.to_bytes().to_vec()
}

/// Verify an ML-DSA-65 signature.
pub fn verify_mldsa65(
    pk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), VerifyError> {
    use ml_dsa::Verifier as _;
    if sig.len() != MLDSA65_SIG_LEN {
        return Err(VerifyError::WrongLength {
            algorithm: "ML-DSA-65",
            expected: MLDSA65_SIG_LEN,
            actual: sig.len(),
        });
    }
    let parsed = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig).map_err(|_| {
        VerifyError::MalformedSignature {
            algorithm: "ML-DSA-65",
        }
    })?;
    pk.verify(msg, &parsed).map_err(|_| VerifyError::MlDsa65)
}

// --- ML-KEM-768 ---------------------------------------------------------

/// Encapsulate a shared secret to `pk` using `m` as the FIPS 203 input
/// random `m` (32 bytes). Deterministic given fixed `m` — used by the
/// KAT conformance test.
///
/// Returns `(ciphertext_bytes, shared_secret_bytes)`.
pub fn mlkem768_encapsulate_deterministic(
    pk: &ml_kem::EncapsulationKey768,
    m: &[u8; 32],
) -> (Vec<u8>, [u8; MLKEM768_SHARED_LEN]) {
    let m_arr: ml_kem::B32 = (*m).into();
    let (ct, shared) = pk.encapsulate_deterministic(&m_arr);
    let mut shared_arr = [0u8; MLKEM768_SHARED_LEN];
    shared_arr.copy_from_slice(shared.as_slice());
    (ct.as_slice().to_vec(), shared_arr)
}

/// Decapsulate `ct` with `sk` to recover the 32-byte shared secret.
/// Rejects on wrong ciphertext length (L7). FIPS 203 implicit-rejection
/// behaviour on a tampered ciphertext returns a pseudorandom but
/// well-formed shared secret — that's a property of ML-KEM, not a
/// `Err` path; matching against the encapsulating side's shared secret
/// is how callers detect tampering.
pub fn mlkem768_decapsulate(
    sk: &ml_kem::DecapsulationKey768,
    ct: &[u8],
) -> Result<[u8; MLKEM768_SHARED_LEN], KemError> {
    use ml_kem::Decapsulate as _;
    if ct.len() != MLKEM768_CT_LEN {
        return Err(KemError::WrongCiphertextLength { actual: ct.len() });
    }
    let ct_arr: ml_kem::Ciphertext<ml_kem::MlKem768> =
        ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(ct)
            .expect("length check above guarantees the slice is 1088 bytes");
    // ml-kem 0.3.2 `Decapsulate` impl is infallible — returns
    // `SharedKey` directly, not `Result`. FIPS 203 implicit-rejection
    // surfaces as a pseudorandom shared secret, not an error.
    let shared = sk.decapsulate(&ct_arr);
    let mut out = [0u8; MLKEM768_SHARED_LEN];
    out.copy_from_slice(shared.as_slice());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;
    use ml_dsa::Keypair as _;

    #[test]
    fn ed25519_sign_verify_round_trip() {
        let (_ks, sks) = derive_keyset_from_seed([11u8; 32]);
        let msg = b"prudent-core ed25519 round-trip";
        let sig = sign_ed25519(&sks.ed25519, msg);
        verify_ed25519(&sks.ed25519.verifying_key(), msg, &sig).expect("verifies");
    }

    #[test]
    fn ed25519_sign_is_deterministic() {
        let (_ks, sks) = derive_keyset_from_seed([12u8; 32]);
        let msg = b"prudent-core ed25519 determinism";
        assert_eq!(
            sign_ed25519(&sks.ed25519, msg),
            sign_ed25519(&sks.ed25519, msg)
        );
    }

    #[test]
    fn ed25519_verify_rejects_wrong_length() {
        let (ks, _sks) = derive_keyset_from_seed([13u8; 32]);
        let err = verify_ed25519(&ks.ed25519, b"msg", &[0u8; 32]).unwrap_err();
        assert!(matches!(
            err,
            VerifyError::WrongLength {
                algorithm: "Ed25519",
                expected: 64,
                actual: 32
            }
        ));
    }

    #[test]
    fn ed25519_verify_rejects_tampered_msg() {
        let (_ks, sks) = derive_keyset_from_seed([14u8; 32]);
        let sig = sign_ed25519(&sks.ed25519, b"original");
        let err = verify_ed25519(&sks.ed25519.verifying_key(), b"tampered", &sig).unwrap_err();
        assert!(matches!(err, VerifyError::Ed25519));
    }

    #[test]
    fn mldsa44_sign_verify_round_trip() {
        let (_ks, sks) = derive_keyset_from_seed([21u8; 32]);
        let msg = b"prudent-core ml-dsa-44 round-trip";
        let sig = sign_mldsa44(&sks.mldsa, msg);
        assert_eq!(sig.len(), MLDSA44_SIG_LEN);
        verify_mldsa44(&sks.mldsa.verifying_key(), msg, &sig).expect("verifies");
    }

    #[test]
    fn mldsa44_sign_is_deterministic() {
        let (_ks, sks) = derive_keyset_from_seed([22u8; 32]);
        let msg = b"prudent-core ml-dsa-44 determinism";
        assert_eq!(sign_mldsa44(&sks.mldsa, msg), sign_mldsa44(&sks.mldsa, msg));
    }

    #[test]
    fn mldsa44_verify_rejects_wrong_length() {
        let (ks, _sks) = derive_keyset_from_seed([23u8; 32]);
        let err = verify_mldsa44(&ks.mldsa, b"msg", &[0u8; 32]).unwrap_err();
        assert!(matches!(
            err,
            VerifyError::WrongLength {
                algorithm: "ML-DSA-44",
                ..
            }
        ));
    }

    #[test]
    fn mldsa44_verify_rejects_malformed_structure() {
        // A buffer of correct length (2420) but structurally invalid:
        // all-0xFF fails ml-dsa's parse step (out-of-range hint
        // encoding). Distinct from the cryptographic-failure variant.
        let (ks, _sks) = derive_keyset_from_seed([25u8; 32]);
        let err = verify_mldsa44(&ks.mldsa, b"msg", &[0xFFu8; MLDSA44_SIG_LEN]).unwrap_err();
        assert!(matches!(
            err,
            VerifyError::MalformedSignature {
                algorithm: "ML-DSA-44"
            }
        ));
    }

    #[test]
    fn mldsa65_verify_rejects_malformed_structure() {
        // Same probe at the ML-DSA-65 size (3309 bytes).
        let sk = mldsa65_keypair_from_seed([35u8; 32]);
        let pk = sk.verifying_key();
        let err = verify_mldsa65(&pk, b"msg", &[0xFFu8; MLDSA65_SIG_LEN]).unwrap_err();
        assert!(matches!(
            err,
            VerifyError::MalformedSignature {
                algorithm: "ML-DSA-65"
            }
        ));
    }

    #[test]
    fn mldsa44_verify_rejects_tampered_sig() {
        let (_ks, sks) = derive_keyset_from_seed([24u8; 32]);
        let mut sig = sign_mldsa44(&sks.mldsa, b"original");
        sig[0] ^= 0x01; // flip a bit in the signature
        let err = verify_mldsa44(&sks.mldsa.verifying_key(), b"original", &sig).unwrap_err();
        assert!(matches!(err, VerifyError::MlDsa44));
    }

    /// ML-DSA-65 keypair (used by Site root signatures per ADMISSION §5.1)
    /// is derived inline because the four-keygen pipeline produces
    /// ML-DSA-44 only — Site roots will plug their own ML-DSA-65 keygen
    /// when ADR-0004's follow-up KeySetTyped-65 variant lands.
    fn mldsa65_keypair_from_seed(seed: [u8; 32]) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
        let seed_arr: ml_dsa::B32 = seed.into();
        ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed_arr)
    }

    #[test]
    fn mldsa65_sign_verify_round_trip() {
        use ml_dsa::Keypair as _;
        let sk = mldsa65_keypair_from_seed([31u8; 32]);
        let pk = sk.verifying_key();
        let msg = b"prudent-core ml-dsa-65 round-trip";
        let sig = sign_mldsa65(&sk, msg);
        assert_eq!(sig.len(), MLDSA65_SIG_LEN);
        verify_mldsa65(&pk, msg, &sig).expect("verifies");
    }

    #[test]
    fn mlkem768_encap_decap_round_trip() {
        let (_ks, sks) = derive_keyset_from_seed([41u8; 32]);
        let ek = sks.mlkem.encapsulation_key().clone();
        let m = [0xA5u8; 32]; // deterministic randomness
        let (ct, shared_send) = mlkem768_encapsulate_deterministic(&ek, &m);
        assert_eq!(ct.len(), MLKEM768_CT_LEN);
        let shared_recv = mlkem768_decapsulate(&sks.mlkem, &ct).expect("decapsulates");
        assert_eq!(shared_send, shared_recv);
    }

    #[test]
    fn mlkem768_decap_rejects_wrong_ct_length() {
        let (_ks, sks) = derive_keyset_from_seed([42u8; 32]);
        let err = mlkem768_decapsulate(&sks.mlkem, &[0u8; 100]).unwrap_err();
        assert!(matches!(
            err,
            KemError::WrongCiphertextLength { actual: 100 }
        ));
    }
}
