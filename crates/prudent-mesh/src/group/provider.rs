//! The hybrid-PQ [`CipherSuiteProvider`] + [`CryptoProvider`] for the group
//! channel (ADR-0078, M3.2b).
//!
//! Assembled, not hand-rolled (ADR-0078 *Alternatives*): the symmetric
//! primitives (SHA-256/HMAC, HKDF-SHA256, ChaCha20-Poly1305) are **reused**
//! from `mls-rs-crypto-rustcrypto` — they are RNG-free, so constructing them
//! from the standard `CURVE25519_CHACHA` suite borrows only the algorithm
//! choices, never its `OsRng` keygen. The KEM is our [`HybridKem`]
//! (X25519+ML-KEM-768) and the signature scheme is our [`signer`] (Ed25519+
//! ML-DSA-44); both draw any randomness from the injected [`GroupRng`].
//! [`cipher_suite`](CipherSuiteProvider::cipher_suite) reports the private-use
//! codepoint [`PRUDENT_HYBRID_MLS_CIPHERSUITE`](super::PRUDENT_HYBRID_MLS_CIPHERSUITE).
//!
//! The methods are sync: `mls-rs` is built without `--cfg mls_build_async`, so
//! `maybe_async` erases the trait's `async fn` to `fn` and the delegated
//! primitive calls are likewise sync.

use mls_rs_core::crypto::{
    CipherSuite, CipherSuiteProvider, CryptoProvider, HpkeCiphertext, HpkePsk, HpkePublicKey,
    HpkeSecretKey, SignaturePublicKey, SignatureSecretKey,
};
use mls_rs_core::error::{AnyError, IntoAnyError};
use mls_rs_crypto_hpke::context::{ContextR, ContextS};
use mls_rs_crypto_hpke::hpke::{Hpke, HpkeError};
use mls_rs_crypto_rustcrypto::aead::Aead;
use mls_rs_crypto_rustcrypto::kdf::Kdf;
use mls_rs_crypto_rustcrypto::mac::{Hash, HashError};
use mls_rs_crypto_traits::{AeadType, KdfType};
use thiserror::Error;
use zeroize::Zeroizing;

use super::kem::{HybridKem, HybridKemError};
use super::rng::GroupRng;
use super::signer::{self, HybridSignerError};
use super::PRUDENT_HYBRID_MLS_CIPHERSUITE;

/// The standard MLS suite whose *symmetric* algorithm choices (SHA-256,
/// HKDF-SHA256, ChaCha20-Poly1305) we borrow to construct the reused
/// `mls-rs-crypto-rustcrypto` primitives. We never expose this codepoint — the
/// provider reports the hybrid [`PRUDENT_HYBRID_MLS_CIPHERSUITE`] instead.
const SYMMETRIC_BASE_SUITE: CipherSuite = CipherSuite::CURVE25519_CHACHA;

/// Errors from the group `CipherSuiteProvider` (L11 discriminated).
#[derive(Debug, Error)]
pub enum GroupCryptoError {
    #[error("group crypto: aead error: {0:?}")]
    Aead(AnyError),
    #[error("group crypto: kdf error: {0:?}")]
    Kdf(AnyError),
    #[error("group crypto: hash/mac error")]
    Hash(HashError),
    #[error("group crypto: hpke error")]
    Hpke(HpkeError),
    #[error(transparent)]
    Kem(HybridKemError),
    #[error(transparent)]
    Signer(HybridSignerError),
}

// `into_dyn_error` is gated behind mls-rs-core's `std` feature (disabled for
// determinism), so the trait is empty and the blanket default applies.
impl IntoAnyError for GroupCryptoError {}

impl From<HpkeError> for GroupCryptoError {
    fn from(e: HpkeError) -> Self {
        GroupCryptoError::Hpke(e)
    }
}

impl From<HashError> for GroupCryptoError {
    fn from(e: HashError) -> Self {
        GroupCryptoError::Hash(e)
    }
}

/// Prudent's hybrid-PQ MLS cipher-suite provider.
#[derive(Clone)]
pub struct PrudentGroupCipherSuite {
    aead: Aead,
    kdf: Kdf,
    hash: Hash,
    hpke: Hpke<HybridKem, Kdf, Aead>,
    rng: GroupRng,
}

impl PrudentGroupCipherSuite {
    /// Construct a provider whose randomness is drawn from a stream seeded by
    /// `rng_seed` (L18/L26 — deterministic under a fixed seed). Returns `None`
    /// only if the reused primitive constructors reject the base suite (they
    /// won't for `CURVE25519_CHACHA`).
    pub fn new(rng_seed: [u8; 32]) -> Option<Self> {
        let aead = Aead::new(SYMMETRIC_BASE_SUITE)?;
        let kdf = Kdf::new(SYMMETRIC_BASE_SUITE)?;
        let hash = Hash::new(SYMMETRIC_BASE_SUITE).ok()?;
        let rng = GroupRng::from_seed(rng_seed);
        let kem = HybridKem::new(rng.clone());
        // `Kdf` and `Aead` are `Copy`, so this borrows the algorithm choices
        // into the HPKE engine while the originals stay in the struct.
        let hpke = Hpke::new(kem, kdf, Some(aead));
        Some(Self {
            aead,
            kdf,
            hash,
            hpke,
            rng,
        })
    }
}

impl CipherSuiteProvider for PrudentGroupCipherSuite {
    type Error = GroupCryptoError;
    type HpkeContextR = ContextR<Kdf, Aead>;
    type HpkeContextS = ContextS<Kdf, Aead>;

    fn cipher_suite(&self) -> CipherSuite {
        CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE)
    }

    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(self.hash.hash(data))
    }

    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(self.hash.mac(key, data)?)
    }

    fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        self.aead
            .seal(key, data, aad, nonce)
            .map_err(|e| GroupCryptoError::Aead(e.into_any_error()))
    }

    fn aead_open(
        &self,
        key: &[u8],
        cipher_text: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        self.aead
            .open(key, cipher_text, aad, nonce)
            .map_err(|e| GroupCryptoError::Aead(e.into_any_error()))
            .map(Zeroizing::new)
    }

    fn aead_key_size(&self) -> usize {
        self.aead.key_size()
    }

    fn aead_nonce_size(&self) -> usize {
        self.aead.nonce_size()
    }

    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        self.kdf
            .extract(salt, ikm)
            .map_err(|e| GroupCryptoError::Kdf(e.into_any_error()))
            .map(Zeroizing::new)
    }

    fn kdf_expand(
        &self,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        self.kdf
            .expand(prk, info, len)
            .map_err(|e| GroupCryptoError::Kdf(e.into_any_error()))
            .map(Zeroizing::new)
    }

    fn kdf_extract_size(&self) -> usize {
        self.kdf.extract_size()
    }

    fn hpke_seal(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
    ) -> Result<HpkeCiphertext, Self::Error> {
        Ok(self.hpke.seal(remote_key, info, None, aad, pt)?)
    }

    fn hpke_seal_psk(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
        psk: HpkePsk<'_>,
    ) -> Result<HpkeCiphertext, Self::Error> {
        Ok(self.hpke.seal(remote_key, info, Some(psk), aad, pt)?)
    }

    fn hpke_open(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Ok(self
            .hpke
            .open(ciphertext, local_secret, local_public, info, None, aad)?)
    }

    fn hpke_open_psk(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        psk: HpkePsk<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Ok(self
            .hpke
            .open(ciphertext, local_secret, local_public, info, Some(psk), aad)?)
    }

    fn hpke_setup_s(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
    ) -> Result<(Vec<u8>, Self::HpkeContextS), Self::Error> {
        Ok(self.hpke.setup_sender(remote_key, info, None)?)
    }

    fn hpke_setup_r(
        &self,
        enc: &[u8],
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
    ) -> Result<Self::HpkeContextR, Self::Error> {
        Ok(self
            .hpke
            .setup_receiver(enc, local_secret, local_public, info, None)?)
    }

    fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        Ok(self.hpke.derive(ikm)?)
    }

    fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        Ok(self.hpke.generate()?)
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        Ok(self.hpke.public_key_validate(key)?)
    }

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), Self::Error> {
        self.rng.fill(out);
        Ok(())
    }

    fn signature_key_generate(
        &self,
    ) -> Result<(SignatureSecretKey, SignaturePublicKey), Self::Error> {
        let mut seed = Zeroizing::new([0u8; signer::GENERATE_SEED_LEN]);
        self.rng.fill(seed.as_mut_slice());
        signer::generate(seed.as_slice()).map_err(GroupCryptoError::Signer)
    }

    fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, Self::Error> {
        signer::derive_public(secret_key).map_err(GroupCryptoError::Signer)
    }

    fn sign(&self, secret_key: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        signer::sign(secret_key, data).map_err(GroupCryptoError::Signer)
    }

    fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), Self::Error> {
        signer::verify(public_key, signature, data).map_err(GroupCryptoError::Signer)
    }
}

/// The [`CryptoProvider`] that hands out a [`PrudentGroupCipherSuite`] for the
/// hybrid codepoint. Holds the RNG seed so each `cipher_suite_provider` call
/// builds a provider over the same deterministic stream (a fresh stream per
/// call would diverge under madsim — callers that need one shared stream across
/// providers should clone a single `PrudentGroupCipherSuite` instead).
#[derive(Clone)]
pub struct PrudentGroupCryptoProvider {
    rng_seed: [u8; 32],
}

impl PrudentGroupCryptoProvider {
    pub fn new(rng_seed: [u8; 32]) -> Self {
        Self { rng_seed }
    }
}

impl CryptoProvider for PrudentGroupCryptoProvider {
    type CipherSuiteProvider = PrudentGroupCipherSuite;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        vec![CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE)]
    }

    fn cipher_suite_provider(
        &self,
        cipher_suite: CipherSuite,
    ) -> Option<Self::CipherSuiteProvider> {
        if cipher_suite != CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE) {
            return None;
        }
        PrudentGroupCipherSuite::new(self.rng_seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cs() -> PrudentGroupCipherSuite {
        PrudentGroupCipherSuite::new([0x42; 32]).expect("provider construct")
    }

    #[test]
    fn reports_hybrid_cipher_suite() {
        assert_eq!(
            u16::from(cs().cipher_suite()),
            PRUDENT_HYBRID_MLS_CIPHERSUITE
        );
    }

    #[test]
    fn aead_round_trips() {
        let p = cs();
        let key = vec![0x11u8; p.aead_key_size()];
        let nonce = vec![0x22u8; p.aead_nonce_size()];
        let ct = p.aead_seal(&key, b"hello group", Some(b"aad"), &nonce).unwrap();
        let pt = p.aead_open(&key, &ct, Some(b"aad"), &nonce).unwrap();
        assert_eq!(&pt[..], b"hello group");
        // Wrong AAD must fail.
        assert!(p.aead_open(&key, &ct, Some(b"bad"), &nonce).is_err());
    }

    #[test]
    fn hpke_seal_open_round_trips_through_hybrid_kem() {
        let p = cs();
        let (sk, pk) = p.kem_generate().unwrap();
        let ct = p.hpke_seal(&pk, b"info", Some(b"aad"), b"secret payload").unwrap();
        let pt = p.hpke_open(&ct, &sk, &pk, b"info", Some(b"aad")).unwrap();
        assert_eq!(&pt[..], b"secret payload");
    }

    #[test]
    fn signature_round_trips_through_hybrid_signer() {
        let p = cs();
        let (sk, pk) = p.signature_key_generate().unwrap();
        let pk2 = p.signature_key_derive_public(&sk).unwrap();
        assert_eq!(pk.as_bytes(), pk2.as_bytes());
        let sig = p.sign(&sk, b"transcript").unwrap();
        p.verify(&pk, &sig, b"transcript").expect("valid signature verifies");
        assert!(p.verify(&pk, &sig, b"different").is_err());
    }

    #[test]
    fn hash_mac_kdf_are_wired() {
        let p = cs();
        assert_eq!(p.hash(b"abc").unwrap().len(), 32);
        assert_eq!(p.kdf_extract_size(), 32);
        let prk = p.kdf_extract(b"salt", b"ikm").unwrap();
        let okm = p.kdf_expand(&prk, b"info", 48).unwrap();
        assert_eq!(okm.len(), 48);
        let tag = p.mac(&prk, b"data").unwrap();
        assert_eq!(tag.len(), 32);
    }

    #[test]
    fn crypto_provider_only_serves_the_hybrid_suite() {
        let cp = PrudentGroupCryptoProvider::new([0x7u8; 32]);
        assert!(cp
            .cipher_suite_provider(CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE))
            .is_some());
        assert!(cp.cipher_suite_provider(CipherSuite::CURVE25519_CHACHA).is_none());
    }
}
