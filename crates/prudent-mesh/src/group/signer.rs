//! Hybrid Ed25519 + ML-DSA-44 signature scheme for the group
//! `CipherSuiteProvider` (ADR-0078, M3.2b).
//!
//! `mls-rs-core` has **no signature trait** — `sign` / `verify` /
//! `signature_key_generate` / `signature_key_derive_public` are methods on
//! [`CipherSuiteProvider`](mls_rs_core::crypto::CipherSuiteProvider) directly.
//! This module supplies them for Prudent's hybrid signing pair, reusing
//! `prudent_core::crypto::hybrid` (the same Ed25519 + ML-DSA-44 construction —
//! and L4 dual-signature discipline — as every other Prudent signed artifact;
//! L15 identity binding).
//!
//! These are **free functions** so the provider remains the single RNG funnel
//! (L18/L26): `generate` takes a caller-supplied 64-byte seed rather than
//! reading any RNG internally. The provider draws the seed from its injected
//! RNG and calls in.
//!
//! # Byte layout (opaque to `mls-rs`, which treats the keys/sig as `Vec<u8>`)
//!
//! All three are fixed-length concatenations prefixed with a 1-byte format
//! version, so parsing is by offset (unambiguous — every field is fixed):
//!
//! ```text
//! SignatureSecretKey = 0x01 ‖ ed25519_seed(32) ‖ mldsa_seed(32)        (65 B)
//! SignaturePublicKey = 0x01 ‖ ed25519_pk(32)   ‖ mldsa_pk(1312)        (1345 B)
//! signature          = 0x01 ‖ ed25519_sig(64)  ‖ mldsa_sig(2420)       (2485 B)
//! ```
//!
//! The secret key stores **seeds**, not expanded keys: Ed25519 via
//! `SigningKey::from_bytes` and ML-DSA-44 via `SigningKey::from_seed`
//! (FIPS 204 seed-based keygen) — identical to
//! `prudent_core::identity::derive_keyset_from_seed`. This is least-privilege
//! (the MLS signing identity carries only the two signing seeds, never the KEM
//! secrets) and keeps the secret key 65 B instead of multi-KB expanded form.

use ml_dsa::{Keypair, MlDsa44, SigningKey, B32};
use mls_rs_core::crypto::{SignaturePublicKey, SignatureSecretKey};
use prudent_core::crypto::hybrid::{sign_hybrid_44, verify_hybrid_44_bytes, HybridSignature44};
use prudent_core::crypto::{ED25519_SIG_LEN, MLDSA44_SIG_LEN};
use prudent_core::identity::{ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN};
use thiserror::Error;
use zeroize::Zeroizing;

/// Format-version byte prefixing every serialized key / signature. Bumping it
/// is the migration lever if the layout ever changes (no silent reinterpret).
const FORMAT_V1: u8 = 0x01;

/// 32-byte seed for each signing leg (Ed25519 + ML-DSA-44 both seed-derived).
const SEED_LEN: usize = 32;

/// `0x01 ‖ ed25519_seed(32) ‖ mldsa_seed(32)`.
pub const SECRET_KEY_LEN: usize = 1 + SEED_LEN + SEED_LEN;
/// `0x01 ‖ ed25519_pk(32) ‖ mldsa_pk(1312)`.
pub const PUBLIC_KEY_LEN: usize = 1 + ED25519_PUBKEY_LEN + MLDSA44_PUBKEY_LEN;
/// `0x01 ‖ ed25519_sig(64) ‖ mldsa_sig(2420)`.
pub const SIGNATURE_LEN: usize = 1 + ED25519_SIG_LEN + MLDSA44_SIG_LEN;

/// Seed material for [`generate`] — Ed25519 seed ‖ ML-DSA-44 seed.
pub const GENERATE_SEED_LEN: usize = SEED_LEN + SEED_LEN;

/// Errors from the hybrid signer surface (L11 discriminated).
#[derive(Debug, Error)]
pub enum HybridSignerError {
    /// A serialized key / signature had the wrong total length or an
    /// unrecognized format-version byte.
    #[error(
        "hybrid signer: malformed {what}: expected {expected} bytes (v{FORMAT_V1}), got {actual}"
    )]
    Malformed {
        what: &'static str,
        expected: usize,
        actual: usize,
    },
    /// The seed handed to [`generate`] was not [`GENERATE_SEED_LEN`] bytes.
    #[error("hybrid signer: generate seed must be {GENERATE_SEED_LEN} bytes, got {actual}")]
    SeedLen { actual: usize },
    /// Both inner signatures did not verify against `data` (L4 — single-leg
    /// acceptance is never returned as success).
    #[error("hybrid signer: signature verification failed: {0}")]
    Verify(&'static str),
}

/// Derive a hybrid keypair from a caller-supplied 64-byte seed (Ed25519 seed ‖
/// ML-DSA-44 seed). Deterministic in the seed — the provider supplies it from
/// its injected RNG (L18/L26).
pub fn generate(
    seed: &[u8],
) -> Result<(SignatureSecretKey, SignaturePublicKey), HybridSignerError> {
    if seed.len() != GENERATE_SEED_LEN {
        return Err(HybridSignerError::SeedLen { actual: seed.len() });
    }
    let mut sk_bytes = Zeroizing::new(Vec::with_capacity(SECRET_KEY_LEN));
    sk_bytes.push(FORMAT_V1);
    sk_bytes.extend_from_slice(seed);
    let sk = SignatureSecretKey::new(sk_bytes.to_vec());
    let pk = derive_public(&sk)?;
    Ok((sk, pk))
}

/// Re-derive the public key from a serialized secret key.
pub fn derive_public(
    secret_key: &SignatureSecretKey,
) -> Result<SignaturePublicKey, HybridSignerError> {
    let (ed_sk, ml_sk) = parse_secret_key(secret_key)?;

    let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
    out.push(FORMAT_V1);
    out.extend_from_slice(ed_sk.verifying_key().as_bytes());
    out.extend_from_slice(ml_sk.verifying_key().encode().as_slice());
    debug_assert_eq!(out.len(), PUBLIC_KEY_LEN);
    Ok(SignaturePublicKey::new(out))
}

/// Hybrid-sign `data`. The output is `0x01 ‖ ed25519_sig ‖ mldsa_sig`.
pub fn sign(secret_key: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, HybridSignerError> {
    let (ed_sk, ml_sk) = parse_secret_key(secret_key)?;
    let sig: HybridSignature44 = sign_hybrid_44(&ed_sk, &ml_sk, data);

    let mut out = Vec::with_capacity(SIGNATURE_LEN);
    out.push(FORMAT_V1);
    out.extend_from_slice(&sig.ed25519);
    out.extend_from_slice(&sig.mldsa);
    debug_assert_eq!(out.len(), SIGNATURE_LEN);
    Ok(out)
}

/// Verify a hybrid signature. **Both** legs must verify (L4) — returns `Ok`
/// only when the Ed25519 *and* ML-DSA-44 signatures match `data`.
pub fn verify(
    public_key: &SignaturePublicKey,
    signature: &[u8],
    data: &[u8],
) -> Result<(), HybridSignerError> {
    // Parse the public key into the two raw pubkey byte slices.
    let pk = public_key.as_bytes();
    if pk.len() != PUBLIC_KEY_LEN || pk[0] != FORMAT_V1 {
        return Err(HybridSignerError::Malformed {
            what: "public key",
            expected: PUBLIC_KEY_LEN,
            actual: pk.len(),
        });
    }
    let ed_pk: &[u8; ED25519_PUBKEY_LEN] = pk[1..1 + ED25519_PUBKEY_LEN]
        .try_into()
        .expect("slice length checked above");
    let ml_pk = &pk[1 + ED25519_PUBKEY_LEN..];

    // Parse the signature into the two raw signature byte slices.
    if signature.len() != SIGNATURE_LEN || signature[0] != FORMAT_V1 {
        return Err(HybridSignerError::Malformed {
            what: "signature",
            expected: SIGNATURE_LEN,
            actual: signature.len(),
        });
    }
    let ed_sig: [u8; ED25519_SIG_LEN] = signature[1..1 + ED25519_SIG_LEN]
        .try_into()
        .expect("slice length checked above");
    let ml_sig = signature[1 + ED25519_SIG_LEN..].to_vec();

    let hybrid = HybridSignature44::new(ed_sig, ml_sig)
        .map_err(|_| HybridSignerError::Verify("ml-dsa signature length"))?;
    verify_hybrid_44_bytes(ed_pk, ml_pk, data, &hybrid)
        .map_err(|_| HybridSignerError::Verify("ed25519 and/or ml-dsa leg"))
}

/// Parse a serialized secret key into the typed signing keys.
fn parse_secret_key(
    secret_key: &SignatureSecretKey,
) -> Result<(ed25519_dalek::SigningKey, SigningKey<MlDsa44>), HybridSignerError> {
    let sk = secret_key.as_bytes();
    if sk.len() != SECRET_KEY_LEN || sk[0] != FORMAT_V1 {
        return Err(HybridSignerError::Malformed {
            what: "secret key",
            expected: SECRET_KEY_LEN,
            actual: sk.len(),
        });
    }
    let ed_seed: [u8; SEED_LEN] = sk[1..1 + SEED_LEN]
        .try_into()
        .expect("slice length checked above");
    let ml_seed: [u8; SEED_LEN] = sk[1 + SEED_LEN..]
        .try_into()
        .expect("slice length checked above");

    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let ml_seed_arr: B32 = ml_seed.into();
    let ml_sk = SigningKey::<MlDsa44>::from_seed(&ml_seed_arr);
    Ok((ed_sk, ml_sk))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_seed() -> [u8; GENERATE_SEED_LEN] {
        let mut s = [0u8; GENERATE_SEED_LEN];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        s
    }

    #[test]
    fn generate_round_trips_and_signs() {
        let (sk, pk) = generate(&fixed_seed()).expect("generate");
        assert_eq!(sk.as_bytes().len(), SECRET_KEY_LEN);
        assert_eq!(pk.as_bytes().len(), PUBLIC_KEY_LEN);

        let data = b"prudent group channel application message";
        let sig = sign(&sk, data).expect("sign");
        assert_eq!(sig.len(), SIGNATURE_LEN);
        verify(&pk, &sig, data).expect("valid signature must verify");
    }

    #[test]
    fn generate_is_deterministic_in_the_seed() {
        let (sk1, pk1) = generate(&fixed_seed()).unwrap();
        let (sk2, pk2) = generate(&fixed_seed()).unwrap();
        assert_eq!(sk1.as_bytes(), sk2.as_bytes());
        assert_eq!(pk1.as_bytes(), pk2.as_bytes());
    }

    #[test]
    fn derive_public_matches_generate() {
        let (sk, pk) = generate(&fixed_seed()).unwrap();
        let pk2 = derive_public(&sk).unwrap();
        assert_eq!(pk.as_bytes(), pk2.as_bytes());
    }

    #[test]
    fn tampered_message_fails_verification() {
        let (sk, pk) = generate(&fixed_seed()).unwrap();
        let sig = sign(&sk, b"original").unwrap();
        let err = verify(&pk, &sig, b"tampered").unwrap_err();
        assert!(matches!(err, HybridSignerError::Verify(_)));
    }

    #[test]
    fn tampered_ed25519_leg_fails_l4() {
        // Flip a byte in the Ed25519 signature leg: L4 requires BOTH legs to
        // verify, so a single-leg break must be rejected.
        let (sk, pk) = generate(&fixed_seed()).unwrap();
        let data = b"msg";
        let mut sig = sign(&sk, data).unwrap();
        sig[1] ^= 0xFF; // first byte of the ed25519 sig (after the version byte)
        assert!(verify(&pk, &sig, data).is_err());
    }

    #[test]
    fn tampered_mldsa_leg_fails_l4() {
        let (sk, pk) = generate(&fixed_seed()).unwrap();
        let data = b"msg";
        let mut sig = sign(&sk, data).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0xFF; // last byte of the ml-dsa sig
        assert!(verify(&pk, &sig, data).is_err());
    }

    #[test]
    fn rejects_wrong_seed_length() {
        assert!(matches!(
            generate(&[0u8; 16]),
            Err(HybridSignerError::SeedLen { actual: 16 })
        ));
    }

    #[test]
    fn rejects_malformed_secret_key() {
        let bad = SignatureSecretKey::new(vec![0u8; 10]);
        assert!(matches!(
            derive_public(&bad),
            Err(HybridSignerError::Malformed {
                what: "secret key",
                ..
            })
        ));
    }

    #[test]
    fn rejects_malformed_public_key_and_signature() {
        let (sk, pk) = generate(&fixed_seed()).unwrap();
        let sig = sign(&sk, b"x").unwrap();
        // wrong-length public key
        let bad_pk = SignaturePublicKey::new(vec![FORMAT_V1; 10]);
        assert!(matches!(
            verify(&bad_pk, &sig, b"x"),
            Err(HybridSignerError::Malformed {
                what: "public key",
                ..
            })
        ));
        // wrong-length signature
        assert!(matches!(
            verify(&pk, &[FORMAT_V1; 10], b"x"),
            Err(HybridSignerError::Malformed {
                what: "signature",
                ..
            })
        ));
    }
}
