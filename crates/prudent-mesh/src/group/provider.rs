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
//! codepoint [`PRUDENT_HYBRID_MLS_CIPHERSUITE`].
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
    ///
    /// This seeds a **fresh** stream at position 0. To share one advancing
    /// stream across the many per-operation providers `mls-rs` hands out, use
    /// [`from_rng`](Self::from_rng) with a cloned [`GroupRng`] handle instead —
    /// which is exactly what [`PrudentGroupCryptoProvider`] does.
    pub fn new(rng_seed: [u8; 32]) -> Option<Self> {
        Self::from_rng(GroupRng::from_seed(rng_seed))
    }

    /// Construct a provider over an existing [`GroupRng`]. Cloning the handle
    /// shares the *same* advancing stream (the `Arc<Mutex<…>>` inside), so the
    /// provider's `random_bytes`/signature draws and its hybrid KEM keygen all
    /// consume one keystream — never restarting at offset 0. Returns `None` only
    /// if the reused primitive constructors reject the base suite (they won't
    /// for `CURVE25519_CHACHA`).
    pub fn from_rng(rng: GroupRng) -> Option<Self> {
        let aead = Aead::new(SYMMETRIC_BASE_SUITE)?;
        let kdf = Kdf::new(SYMMETRIC_BASE_SUITE)?;
        let hash = Hash::new(SYMMETRIC_BASE_SUITE).ok()?;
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
/// hybrid codepoint.
///
/// `mls-rs` calls [`cipher_suite_provider`](CryptoProvider::cipher_suite_provider)
/// independently for every operation (signature keygen, leaf-HPKE keygen, key
/// package generation, join). This provider holds **one live [`GroupRng`]** and
/// clones the handle into each per-operation provider — cloning shares the same
/// `Arc<Mutex<…>>` stream, so every key draw advances one keystream and no two
/// operations re-draw the same bytes. (Holding the raw seed and re-seeding per
/// call instead would restart every operation at keystream offset 0, producing
/// byte-identical HPKE leaf/init keypairs across key packages and groups and
/// correlating the signature seed with the leaf-KEM material — an MLS forward
/// secrecy / PCS break.) Determinism is preserved: a fixed seed plus the
/// deterministic `mls-rs` operation order yields one reproducible draw sequence.
#[derive(Clone)]
pub struct PrudentGroupCryptoProvider {
    rng: GroupRng,
}

impl PrudentGroupCryptoProvider {
    /// Seed the single shared stream the handed-out providers all advance.
    /// Deterministic in `rng_seed` (L18/L26).
    pub fn new(rng_seed: [u8; 32]) -> Self {
        Self {
            rng: GroupRng::from_seed(rng_seed),
        }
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
        // Clone the handle, not the seed: every per-operation provider advances
        // the one shared stream (no keystream reset → no key reuse).
        PrudentGroupCipherSuite::from_rng(self.rng.clone())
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
        let ct = p
            .aead_seal(&key, b"hello group", Some(b"aad"), &nonce)
            .unwrap();
        let pt = p.aead_open(&key, &ct, Some(b"aad"), &nonce).unwrap();
        assert_eq!(&pt[..], b"hello group");
        // Wrong AAD must fail.
        assert!(p.aead_open(&key, &ct, Some(b"bad"), &nonce).is_err());
    }

    #[test]
    fn hpke_seal_open_round_trips_through_hybrid_kem() {
        let p = cs();
        let (sk, pk) = p.kem_generate().unwrap();
        let ct = p
            .hpke_seal(&pk, b"info", Some(b"aad"), b"secret payload")
            .unwrap();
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
        p.verify(&pk, &sig, b"transcript")
            .expect("valid signature verifies");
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

    /// Published vectors check the provider API across dependency upgrades,
    /// rather than comparing the upgraded provider only with itself (L5/L12).
    #[test]
    fn symmetric_provider_matches_rfc_vectors() {
        let p = cs();
        let bytes = |s: &str| hex::decode(s).unwrap();
        // RFC 4231 §4.2, HMAC-SHA256.
        assert_eq!(
            p.mac(&[0x0b; 20], b"Hi There").unwrap(),
            bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        // RFC 5869 appendix A.1, HKDF-SHA256.
        let prk = p
            .kdf_extract(&(0u8..=12).collect::<Vec<_>>(), &[0x0b; 22])
            .unwrap();
        assert_eq!(
            prk.as_slice(),
            bytes("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let okm = p
            .kdf_expand(&prk, &(0xf0u8..=0xf9).collect::<Vec<_>>(), 42)
            .unwrap();
        assert_eq!(
            okm.as_slice(),
            bytes(concat!(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            ))
        );
        // RFC 8439 §2.8.2, AEAD_CHACHA20_POLY1305 (ciphertext || tag).
        let key = (0x80u8..=0x9f).collect::<Vec<_>>();
        let nonce = bytes("070000004041424344454647");
        let aad = bytes("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = bytes(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3",
            "ff4def08e4b7a9de576d26586cec64b6116",
            "1ae10b594f09e26a7e902ecbd0600691"
        ));
        assert_eq!(
            p.aead_seal(&key, plaintext, Some(&aad), &nonce).unwrap(),
            expected
        );
        assert_eq!(
            p.aead_open(&key, &expected, Some(&aad), &nonce)
                .unwrap()
                .as_slice(),
            plaintext
        );
        let mut changed = expected;
        *changed.last_mut().unwrap() ^= 1;
        assert!(p.aead_open(&key, &changed, Some(&aad), &nonce).is_err());
    }

    #[test]
    fn crypto_provider_only_serves_the_hybrid_suite() {
        let cp = PrudentGroupCryptoProvider::new([0x7u8; 32]);
        assert!(cp
            .cipher_suite_provider(CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE))
            .is_some());
        assert!(cp
            .cipher_suite_provider(CipherSuite::CURVE25519_CHACHA)
            .is_none());
    }

    /// Regression: `mls-rs` calls `cipher_suite_provider` once per operation,
    /// so the providers it hands out MUST share one advancing keystream — a
    /// per-call reseed would restart every provider at offset 0 and re-draw the
    /// identical bytes (byte-identical HPKE leaf/init keys across key packages
    /// and groups; signature seed correlated with leaf-KEM material — an MLS
    /// forward-secrecy / PCS break).
    #[test]
    fn handed_out_providers_share_one_advancing_stream() {
        let cp = PrudentGroupCryptoProvider::new([0x33u8; 32]);
        let suite = CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE);

        // Two providers drawn for two distinct operations.
        let p1 = cp.cipher_suite_provider(suite).unwrap();
        let p2 = cp.cipher_suite_provider(suite).unwrap();

        // `random_bytes` off each must NOT collide (the stream advances).
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        p1.random_bytes(&mut a).unwrap();
        p2.random_bytes(&mut b).unwrap();
        assert_ne!(a, b, "second provider must not restart the keystream");

        // Distinct HPKE keypairs across the two providers (the leaf/init keys
        // MLS requires to be independent).
        let p3 = cp.cipher_suite_provider(suite).unwrap();
        let p4 = cp.cipher_suite_provider(suite).unwrap();
        let (sk3, pk3) = p3.kem_generate().unwrap();
        let (sk4, pk4) = p4.kem_generate().unwrap();
        assert_ne!(pk3.as_ref(), pk4.as_ref(), "HPKE public keys must differ");
        assert_ne!(sk3.as_ref(), sk4.as_ref(), "HPKE secret keys must differ");

        // Distinct signature keypairs too.
        let p5 = cp.cipher_suite_provider(suite).unwrap();
        let p6 = cp.cipher_suite_provider(suite).unwrap();
        let (_ssk5, spk5) = p5.signature_key_generate().unwrap();
        let (_ssk6, spk6) = p6.signature_key_generate().unwrap();
        assert_ne!(
            spk5.as_bytes(),
            spk6.as_bytes(),
            "signature public keys must differ"
        );
    }

    /// The shared stream is still fully deterministic in the seed: two crypto
    /// providers seeded identically yield the same draw sequence (the property
    /// the madsim determinism lane relies on).
    #[test]
    fn shared_stream_is_deterministic_in_seed() {
        fn first_kem_pk() -> Vec<u8> {
            let cp = PrudentGroupCryptoProvider::new([0xA5u8; 32]);
            let suite = CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE);
            let p = cp.cipher_suite_provider(suite).unwrap();
            let (_sk, pk) = p.kem_generate().unwrap();
            pk.as_ref().to_vec()
        }
        assert_eq!(first_kem_pk(), first_kem_pk());
    }
}
