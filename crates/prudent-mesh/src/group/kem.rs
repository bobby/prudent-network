//! Hybrid X25519 + ML-KEM-768 KEM for the group `CipherSuiteProvider`
//! (ADR-0078, M3.2b).
//!
//! Implements [`mls_rs_crypto_traits::KemType`] as a **single** combined KEM
//! rather than wiring `mls-rs-crypto-hpke`'s generic `CombinedKem` — because
//! that combiner needs a `FixedLengthKemType` for *each* leg and its stock
//! X25519 leg (`mls-rs-crypto-rustcrypto`'s `Ecdh`) draws from `OsRng`
//! internally, which would break the madsim determinism lane. Hand-rolling the
//! single KEM keeps **all** randomness on the injected [`GroupRng`] (L18/L26).
//!
//! The combiner math itself lives in
//! [`prudent_core::crypto::hybrid_kem`] (promoted there for ADR-0084 so
//! the prudent-l2 pairwise exchange and epoch envelope reuse the same
//! construction); this module is the thin `KemType` adapter that owns
//! the RNG draws. The construction, wire layout, and derive-info are
//! documented on the core module; `tests/hybrid_kem_pin.rs` pins the
//! adapter's outputs byte-identical to the pre-promotion implementation
//! under fixed seeds.

use mls_rs_core::crypto::{HpkePublicKey, HpkeSecretKey};
use mls_rs_core::error::IntoAnyError;
use mls_rs_crypto_traits::{KemResult, KemType};
use prudent_core::crypto::hybrid_kem::{
    self, HybridKemError as CoreHybridKemError, HYBRID_KEM_ID, KEY_MATERIAL_LEN, SECRET_KEY_LEN,
    X25519_SCALAR_LEN,
};
use thiserror::Error;
use zeroize::Zeroizing;

use super::rng::GroupRng;

/// Errors from the hybrid KEM adapter (L11 discriminated). Wire-shape
/// failures are produced by the core combiner and forwarded.
#[derive(Debug, Error)]
pub enum HybridKemError {
    /// Forwarded from the core combiner (wrong lengths, invalid ML-KEM
    /// key, decapsulation failure).
    #[error(transparent)]
    Core(#[from] CoreHybridKemError),
}

// `IntoAnyError::into_dyn_error` is gated behind mls-rs-core's `std` feature,
// which we disable (default-features = false) for determinism — so the trait is
// empty here and the blanket default applies.
impl IntoAnyError for HybridKemError {}

/// Hybrid X25519 + ML-KEM-768 KEM. Holds the injected RNG (shared with the
/// provider) so `generate` / `encap` are deterministic under a fixed seed.
#[derive(Clone)]
pub struct HybridKem {
    rng: GroupRng,
}

impl HybridKem {
    pub fn new(rng: GroupRng) -> Self {
        Self { rng }
    }
}

#[allow(clippy::missing_errors_doc)]
impl KemType for HybridKem {
    type Error = HybridKemError;

    fn kem_id(&self) -> u16 {
        HYBRID_KEM_ID
    }

    fn seed_length_for_derive(&self) -> usize {
        KEY_MATERIAL_LEN
    }

    fn generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        let mut material = Zeroizing::new([0u8; KEY_MATERIAL_LEN]);
        self.rng.fill(material.as_mut_slice());
        let kp = hybrid_kem::keypair_from_material(&material);
        Ok((kp.secret.to_vec().into(), kp.public.to_vec().into()))
    }

    fn generate_deterministic(
        &self,
        seed: &[u8],
    ) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        let kp = hybrid_kem::derive_keypair(seed)?;
        Ok((kp.secret.to_vec().into(), kp.public.to_vec().into()))
    }

    fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        hybrid_kem::validate_public_key(key)?;
        Ok(())
    }

    fn encap(&self, remote_key: &HpkePublicKey) -> Result<KemResult, Self::Error> {
        // Draw order is load-bearing for seed-reproducibility: the
        // X25519 ephemeral scalar first, then the ML-KEM `m` — the same
        // order as the pre-promotion implementation (pinned in
        // `tests/hybrid_kem_pin.rs`).
        let mut eph_scalar = Zeroizing::new([0u8; X25519_SCALAR_LEN]);
        self.rng.fill(eph_scalar.as_mut_slice());
        let mut m = Zeroizing::new([0u8; 32]);
        self.rng.fill(m.as_mut_slice());

        let (ss, enc) = hybrid_kem::encapsulate(remote_key, &eph_scalar, &m)?;
        Ok(KemResult::new(ss.to_vec(), enc.to_vec()))
    }

    fn decap(
        &self,
        enc: &[u8],
        secret_key: &HpkeSecretKey,
        local_public: &HpkePublicKey,
    ) -> Result<Vec<u8>, Self::Error> {
        // Validate the caller's public key length up front (preserves
        // the pre-promotion error surface); the combiner itself
        // recomputes the public halves from the secret material, which
        // guarantees the combiner transcript matches the encapsulator's
        // even if the caller-supplied copy drifted.
        hybrid_kem::validate_public_key(local_public)?;
        let secret: &[u8; SECRET_KEY_LEN] =
            secret_key
                .as_ref()
                .try_into()
                .map_err(|_| CoreHybridKemError::Malformed {
                    what: "secret key",
                    expected: SECRET_KEY_LEN,
                    actual: secret_key.len(),
                })?;
        let ss = hybrid_kem::decapsulate(enc, secret)?;
        Ok(ss.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kem() -> HybridKem {
        HybridKem::new(GroupRng::from_seed([0x5A; 32]))
    }

    #[test]
    fn encap_decap_round_trip() {
        let k = kem();
        let (sk, pk) = k.generate().expect("generate");
        assert_eq!(sk.len(), hybrid_kem::SECRET_KEY_LEN);
        assert_eq!(pk.len(), hybrid_kem::PUBLIC_KEY_LEN);

        let res = k.encap(&pk).expect("encap");
        assert_eq!(res.enc().len(), hybrid_kem::CIPHERTEXT_LEN);
        // Combined shared secret is SHA-256 over the combiner transcript = 32 B.
        assert_eq!(res.shared_secret().len(), 32);

        let ss2 = k.decap(res.enc(), &sk, &pk).expect("decap");
        assert_eq!(
            res.shared_secret(),
            &ss2[..],
            "encap/decap shared secrets must match"
        );
    }

    #[test]
    fn generate_deterministic_is_reproducible() {
        let k = kem();
        let (sk1, pk1) = k.generate_deterministic(b"seed-ikm-abc").unwrap();
        let (sk2, pk2) = k.generate_deterministic(b"seed-ikm-abc").unwrap();
        assert_eq!(sk1.as_ref(), sk2.as_ref());
        assert_eq!(pk1.as_ref(), pk2.as_ref());
        // A derived keypair must itself encap/decap correctly.
        let res = k.encap(&pk1).unwrap();
        let ss = k.decap(res.enc(), &sk1, &pk1).unwrap();
        assert_eq!(res.shared_secret(), &ss[..]);
    }

    #[test]
    fn wrong_secret_decap_yields_different_secret() {
        // FIPS 203 implicit rejection + the X25519 mismatch → the combined
        // secret differs (not an error path, but must not match).
        let k = kem();
        let (sk_a, pk_a) = k.generate().unwrap();
        let (sk_b, _pk_b) = k.generate().unwrap();
        let res = k.encap(&pk_a).unwrap();
        let ss_right = k.decap(res.enc(), &sk_a, &pk_a).unwrap();
        let ss_wrong = k.decap(res.enc(), &sk_b, &pk_a).unwrap();
        assert_eq!(res.shared_secret(), &ss_right[..]);
        assert_ne!(res.shared_secret(), &ss_wrong[..]);
    }

    #[test]
    fn public_key_validate_accepts_generated_rejects_wrong_length() {
        let k = kem();
        let (_sk, pk) = k.generate().unwrap();
        k.public_key_validate(&pk)
            .expect("generated pk must validate");

        // ML-KEM `new_from_slice` only checks length + structural decode (an
        // all-zero ek of the right length is a valid FIPS 203 encoding), so
        // validation guards length: a wrong-length key is rejected.
        let wrong_len = HpkePublicKey::from(vec![0u8; hybrid_kem::PUBLIC_KEY_LEN - 1]);
        assert!(matches!(
            k.public_key_validate(&wrong_len),
            Err(HybridKemError::Core(CoreHybridKemError::Malformed {
                what: "public key",
                ..
            }))
        ));
    }

    #[test]
    fn rejects_malformed_lengths() {
        let k = kem();
        let (sk, pk) = k.generate().unwrap();
        let res = k.encap(&pk).unwrap();
        assert!(matches!(
            k.encap(&HpkePublicKey::from(vec![0u8; 10])),
            Err(HybridKemError::Core(CoreHybridKemError::Malformed {
                what: "public key",
                ..
            }))
        ));
        assert!(matches!(
            k.decap(&[0u8; 10], &sk, &pk),
            Err(HybridKemError::Core(CoreHybridKemError::Malformed {
                what: "enc",
                ..
            }))
        ));
        assert!(matches!(
            k.decap(res.enc(), &HpkeSecretKey::from(vec![0u8; 10]), &pk),
            Err(HybridKemError::Core(CoreHybridKemError::Malformed {
                what: "secret key",
                ..
            }))
        ));
    }
}
