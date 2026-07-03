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
//! # Construction — the generic KEM combiner (NOT invented)
//!
//! The shared secret is derived **byte-identically** to `mls-rs-crypto-hpke`'s
//! `kem_combiner::xwing::DefaultSharedSecretHashInput` (documented there as
//! "secure for any combiner KEMs"):
//!
//! ```text
//! ss = SHA-256( enc_x25519 ‖ ss_x25519 ‖ pk_x25519
//!             ‖ enc_mlkem  ‖ ss_mlkem  ‖ pk_mlkem )
//! enc = enc_x25519 ‖ enc_mlkem
//! ```
//!
//! i.e. an ephemeral-static X25519 DH plus an ML-KEM-768 encapsulation, with
//! both transcripts + shared secrets fed through SHA-256. This is the standard
//! concatenation KEM combiner (the same shape as draft-ietf-tls-hybrid-design
//! and X-Wing's base construction); the ML-KEM and X25519 primitives are
//! `prudent_core`'s + `x25519-dalek`'s, composed — no new crypto.
//!
//! # Wire layout (opaque to `mls-rs`, which holds these as `Vec<u8>`)
//!
//! ```text
//! HpkeSecretKey = x25519_scalar(32) ‖ mlkem_seed(64)                 (96 B)
//! HpkePublicKey = x25519_pk(32)     ‖ mlkem_ek(1184)                 (1216 B)
//! enc           = x25519_eph_pk(32) ‖ mlkem_ct(1088)                 (1120 B)
//! ```
//!
//! The secret stores the ML-KEM **seed** (FIPS 203 `from_seed`), not the
//! expanded decapsulation key — least-privilege + compact, reconstructed on
//! `decap` (same pattern as the signer + `derive_keyset_from_seed`).

use ml_kem::{DecapsulationKey768, EncapsulationKey768, KeyExport, TryKeyInit};
use mls_rs_core::crypto::{HpkePublicKey, HpkeSecretKey};
use mls_rs_core::error::IntoAnyError;
use mls_rs_crypto_traits::{KemResult, KemType};
use prudent_core::crypto::primitives::{mlkem768_decapsulate, mlkem768_encapsulate_deterministic};
use prudent_core::crypto::MLKEM768_CT_LEN;
use prudent_core::identity::{MLKEM768_PUBKEY_LEN, X25519_PUBKEY_LEN};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};
use zeroize::{Zeroize, Zeroizing};

use super::rng::GroupRng;

/// HPKE KEM identifier for the suite. Not an RFC 9180 allocation (PQ-hybrid
/// KEM ids are still in draft); a private value, used only for the internal
/// HPKE `suite_id` labeling and identical on both sides of a session.
const HYBRID_KEM_ID: u16 = 0x0F44;

const X25519_SCALAR_LEN: usize = 32;
const MLKEM_SEED_LEN: usize = 64;
const MLKEM_EK_LEN: usize = MLKEM768_PUBKEY_LEN; // 1184

/// `x25519_scalar(32) ‖ mlkem_seed(64)`.
const SECRET_KEY_LEN: usize = X25519_SCALAR_LEN + MLKEM_SEED_LEN; // 96
/// `x25519_pk(32) ‖ mlkem_ek(1184)`.
const PUBLIC_KEY_LEN: usize = X25519_PUBKEY_LEN + MLKEM_EK_LEN; // 1216
/// `x25519_eph_pk(32) ‖ mlkem_ct(1088)`.
const ENC_LEN: usize = X25519_PUBKEY_LEN + MLKEM768_CT_LEN; // 1120
/// Bytes drawn from the RNG / derived from ikm to make one keypair.
const KEY_MATERIAL_LEN: usize = X25519_SCALAR_LEN + MLKEM_SEED_LEN; // 96

/// Errors from the hybrid KEM (L11 discriminated).
#[derive(Debug, Error)]
pub enum HybridKemError {
    /// A serialized key / enc / ikm had the wrong length.
    #[error("hybrid kem: malformed {what}: expected {expected} bytes, got {actual}")]
    Malformed {
        what: &'static str,
        expected: usize,
        actual: usize,
    },
    /// The peer's ML-KEM encapsulation key did not decode.
    #[error("hybrid kem: invalid ml-kem encapsulation key")]
    InvalidMlKemPubKey,
    /// ML-KEM decapsulation rejected the ciphertext length.
    #[error("hybrid kem: ml-kem decapsulate failed")]
    MlKemDecap,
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

    /// Build (secret, public) byte vectors from 96 bytes of key material
    /// (`x25519_scalar(32) ‖ mlkem_seed(64)`).
    fn keypair_from_material(material: &[u8; KEY_MATERIAL_LEN]) -> (Vec<u8>, Vec<u8>) {
        let x_scalar: [u8; X25519_SCALAR_LEN] = material[..X25519_SCALAR_LEN]
            .try_into()
            .expect("slice len is X25519_SCALAR_LEN");
        let mlkem_seed: [u8; MLKEM_SEED_LEN] = material[X25519_SCALAR_LEN..]
            .try_into()
            .expect("slice len is MLKEM_SEED_LEN");

        let x_sk = XStaticSecret::from(x_scalar);
        let x_pk = XPublicKey::from(&x_sk);

        let dk = DecapsulationKey768::from_seed(mlkem_seed.into());
        let ek_bytes = dk.encapsulation_key().to_bytes();

        // Secret = the raw 96 material bytes (x25519 scalar ‖ mlkem seed).
        let sk_bytes = material.to_vec();
        let mut pk_bytes = Vec::with_capacity(PUBLIC_KEY_LEN);
        pk_bytes.extend_from_slice(x_pk.as_bytes());
        pk_bytes.extend_from_slice(ek_bytes.as_slice());
        debug_assert_eq!(pk_bytes.len(), PUBLIC_KEY_LEN);
        (sk_bytes, pk_bytes)
    }

    /// Final shared-secret derivation — the generic concatenation combiner.
    fn combine(
        enc_x: &[u8],
        ss_x: &[u8],
        pk_x: &[u8],
        enc_m: &[u8],
        ss_m: &[u8],
        pk_m: &[u8],
    ) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(enc_x);
        h.update(ss_x);
        h.update(pk_x);
        h.update(enc_m);
        h.update(ss_m);
        h.update(pk_m);
        h.finalize().to_vec()
    }

    fn split_public<'a>(
        &self,
        pk: &'a HpkePublicKey,
    ) -> Result<(&'a [u8], &'a [u8]), HybridKemError> {
        if pk.len() != PUBLIC_KEY_LEN {
            return Err(HybridKemError::Malformed {
                what: "public key",
                expected: PUBLIC_KEY_LEN,
                actual: pk.len(),
            });
        }
        Ok(pk.split_at(X25519_PUBKEY_LEN))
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
        let (sk, pk) = Self::keypair_from_material(&material);
        Ok((sk.into(), pk.into()))
    }

    fn generate_deterministic(
        &self,
        seed: &[u8],
    ) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        // Expand arbitrary-length ikm to the 96-byte key material via
        // HKDF-SHA256 (RFC 5869) — deterministic, standard.
        let mut material = Zeroizing::new([0u8; KEY_MATERIAL_LEN]);
        let hk = hkdf::Hkdf::<Sha256>::new(None, seed);
        hk.expand(b"prudent-hybrid-kem-derive-v1", material.as_mut_slice())
            .map_err(|_| HybridKemError::Malformed {
                what: "derive ikm",
                expected: KEY_MATERIAL_LEN,
                actual: seed.len(),
            })?;
        let (sk, pk) = Self::keypair_from_material(&material);
        Ok((sk.into(), pk.into()))
    }

    fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        let (_x, ek) = self.split_public(key)?;
        EncapsulationKey768::new_from_slice(ek).map_err(|_| HybridKemError::InvalidMlKemPubKey)?;
        Ok(())
    }

    fn encap(&self, remote_key: &HpkePublicKey) -> Result<KemResult, Self::Error> {
        let (pk_x, ek_bytes) = self.split_public(remote_key)?;
        let recipient_x = {
            let arr: [u8; X25519_PUBKEY_LEN] =
                pk_x.try_into().expect("split_at gives X25519_PUBKEY_LEN");
            XPublicKey::from(arr)
        };
        let ek = EncapsulationKey768::new_from_slice(ek_bytes)
            .map_err(|_| HybridKemError::InvalidMlKemPubKey)?;

        // X25519 ephemeral-static DH (ephemeral from the injected RNG).
        let mut eph_scalar = Zeroizing::new([0u8; X25519_SCALAR_LEN]);
        self.rng.fill(eph_scalar.as_mut_slice());
        let eph_sk = XStaticSecret::from(*eph_scalar);
        let enc_x = XPublicKey::from(&eph_sk);
        let mut ss_x = Zeroizing::new(eph_sk.diffie_hellman(&recipient_x).to_bytes());

        // ML-KEM-768 encapsulation (input randomness from the injected RNG).
        let mut m = Zeroizing::new([0u8; 32]);
        self.rng.fill(m.as_mut_slice());
        let (enc_m, mut ss_m) = mlkem768_encapsulate_deterministic(&ek, &m);
        debug_assert_eq!(enc_m.len(), MLKEM768_CT_LEN);

        let shared_secret = Self::combine(enc_x.as_bytes(), &*ss_x, pk_x, &enc_m, &ss_m, ek_bytes);
        ss_x.zeroize();
        ss_m.zeroize();

        let mut enc = Vec::with_capacity(ENC_LEN);
        enc.extend_from_slice(enc_x.as_bytes());
        enc.extend_from_slice(&enc_m);
        Ok(KemResult::new(shared_secret, enc))
    }

    fn decap(
        &self,
        enc: &[u8],
        secret_key: &HpkeSecretKey,
        local_public: &HpkePublicKey,
    ) -> Result<Vec<u8>, Self::Error> {
        if enc.len() != ENC_LEN {
            return Err(HybridKemError::Malformed {
                what: "enc",
                expected: ENC_LEN,
                actual: enc.len(),
            });
        }
        if secret_key.len() != SECRET_KEY_LEN {
            return Err(HybridKemError::Malformed {
                what: "secret key",
                expected: SECRET_KEY_LEN,
                actual: secret_key.len(),
            });
        }
        let (pk_x, ek_bytes) = self.split_public(local_public)?;
        let (enc_x, enc_m) = enc.split_at(X25519_PUBKEY_LEN);

        // X25519 static-ephemeral DH from the stored scalar.
        let x_scalar: [u8; X25519_SCALAR_LEN] = secret_key[..X25519_SCALAR_LEN]
            .try_into()
            .expect("secret key length checked above");
        let x_sk = XStaticSecret::from(x_scalar);
        let eph_pub = {
            let arr: [u8; X25519_PUBKEY_LEN] =
                enc_x.try_into().expect("split_at gives X25519_PUBKEY_LEN");
            XPublicKey::from(arr)
        };
        let mut ss_x = Zeroizing::new(x_sk.diffie_hellman(&eph_pub).to_bytes());

        // ML-KEM-768 decapsulation from the stored 64-byte seed.
        let mlkem_seed: [u8; MLKEM_SEED_LEN] = secret_key[X25519_SCALAR_LEN..]
            .try_into()
            .expect("secret key length checked above");
        let dk = DecapsulationKey768::from_seed(mlkem_seed.into());
        let mut ss_m = Zeroizing::new(
            mlkem768_decapsulate(&dk, enc_m).map_err(|_| HybridKemError::MlKemDecap)?,
        );

        let shared_secret = Self::combine(enc_x, &*ss_x, pk_x, enc_m, &*ss_m, ek_bytes);
        ss_x.zeroize();
        ss_m.zeroize();
        Ok(shared_secret)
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
        assert_eq!(sk.len(), SECRET_KEY_LEN);
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);

        let res = k.encap(&pk).expect("encap");
        assert_eq!(res.enc().len(), ENC_LEN);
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
        let wrong_len = HpkePublicKey::from(vec![0u8; PUBLIC_KEY_LEN - 1]);
        assert!(matches!(
            k.public_key_validate(&wrong_len),
            Err(HybridKemError::Malformed {
                what: "public key",
                ..
            })
        ));
    }

    #[test]
    fn rejects_malformed_lengths() {
        let k = kem();
        let (sk, pk) = k.generate().unwrap();
        let res = k.encap(&pk).unwrap();
        assert!(matches!(
            k.encap(&HpkePublicKey::from(vec![0u8; 10])),
            Err(HybridKemError::Malformed {
                what: "public key",
                ..
            })
        ));
        assert!(matches!(
            k.decap(&[0u8; 10], &sk, &pk),
            Err(HybridKemError::Malformed { what: "enc", .. })
        ));
        assert!(matches!(
            k.decap(res.enc(), &HpkeSecretKey::from(vec![0u8; 10]), &pk),
            Err(HybridKemError::Malformed {
                what: "secret key",
                ..
            })
        ));
    }
}
