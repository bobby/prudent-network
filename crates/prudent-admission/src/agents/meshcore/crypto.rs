//! KEM-then-DEM construction for the MeshCore PSK distribution
//! envelope (Phase 1C.3 / ADR-0027).
//!
//! For each recipient on a rotation event the agent:
//!
//! 1. Calls ML-KEM-768 deterministic-encapsulate against the
//!    recipient's `subject_keys.mlkem` with a fresh 32-byte `m_i`.
//!    Produces `(kem_ciphertext_i: 1088 B, shared_secret_i: 32 B)`.
//! 2. Derives a 32-byte ChaCha20-Poly1305 key from `shared_secret_i`
//!    via HKDF-SHA256 with a fixed `info` string (`HKDF_INFO`).
//! 3. AEAD-encrypts the 32-byte group PSK under the derived key with
//!    a caller-supplied 12-byte nonce. Output is 32 B ciphertext + 16
//!    B Poly1305 tag = 48 B.
//!
//! The KEM ciphertext, AEAD ciphertext (with tag), and nonce all flow
//! into the [`prudent_core::credentials::PskDistributionEnvelope`] for
//! that recipient.
//!
//! # Why KEM-then-DEM, not "use the KEM shared secret as the PSK"
//!
//! ML-KEM-768 encap produces a per-recipient shared secret, not a
//! global secret. If we used `shared_secret_i` AS each recipient's
//! group key, the recipients would have N different keys — defeating
//! the "group PSK" purpose. KEM-then-DEM lets one PSK reach N
//! recipients each with their own KEM ciphertext + AEAD-wrapped PSK
//! copy.
//!
//! # No internal randomness (L26)
//!
//! All randomness is caller-supplied:
//!
//! - `m_i` (32 bytes per recipient) — caller fills from their RNG.
//! - `aead_nonce_i` (12 bytes per recipient) — caller fills from
//!   their RNG.
//!
//! The agent holds an `Arc<Mutex<R: RngCore>>` at construction
//! (production: `OsRng`; tests: seeded `ChaCha20Rng`) and reads from
//! it at the call site. The crypto primitives here take RAW BYTES so
//! they're trivially deterministic given fixed inputs.

use ::hkdf::Hkdf;
use chacha20poly1305::aead::generic_array::GenericArray;
use chacha20poly1305::aead::Aead as _;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
use prudent_core::credentials::{
    PskDistributionEnvelope, MAX_AEAD_CIPHERTEXT_BYTES, MAX_KEM_CIPHERTEXT_BYTES,
};
use prudent_core::identity::MLKEM768_PUBKEY_LEN;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::error::MeshCoreError;

/// HKDF info string for deriving the AEAD key from the ML-KEM shared
/// secret. Stable per protocol version.
pub const HKDF_INFO: &[u8] = b"prudent-meshcore-psk-dem-v1";

/// AEAD key length (ChaCha20-Poly1305: 32 bytes).
pub const AEAD_KEY_LEN: usize = 32;

/// Encrypt `psk` under the per-recipient ML-KEM-768 shared secret
/// derived from `m_i` against `recipient_mlkem_pk_bytes`.
///
/// Returns `(kem_ciphertext: [u8; 1088], aead_ciphertext: [u8; 48])`.
/// Type-level lengths remove a class of post-construction mutation
/// bugs and match the typed
/// [`prudent_core::credentials::PskDistributionEnvelope`] fields.
///
/// The caller supplies `m_i` and `aead_nonce` — both 32 / 12 raw
/// bytes per the L26 caller-supplied-randomness discipline.
///
/// # L10 zeroization
///
/// The derived AEAD key and the raw ML-KEM shared secret are both
/// zeroed before return. `chacha20poly1305` 0.10.1 doesn't expose a
/// `zeroize` feature so we do the scrub explicitly here.
pub fn kem_then_dem_encrypt(
    recipient_mlkem_pk_bytes: &[u8],
    m_i: &[u8; 32],
    psk: &[u8; 32],
    aead_nonce: &[u8; 12],
    recipient_thumbprint_hex_for_error: &str,
) -> Result<
    (
        Box<[u8; MAX_KEM_CIPHERTEXT_BYTES]>,
        [u8; MAX_AEAD_CIPHERTEXT_BYTES],
    ),
    MeshCoreError,
> {
    // Bytes → typed encapsulation key.
    let pk = decode_encapsulation_key(recipient_mlkem_pk_bytes).map_err(|_| {
        MeshCoreError::MalformedRecipientPubkey {
            thumbprint_hex: recipient_thumbprint_hex_for_error.to_string(),
        }
    })?;

    // ML-KEM-768 deterministic encap → (ciphertext, shared_secret).
    let (kem_ct_vec, shared_secret) =
        prudent_core::crypto::primitives::mlkem768_encapsulate_deterministic(&pk, m_i);
    let aead_key = derive_aead_key(Zeroizing::new(shared_secret))?;
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(aead_key.as_ref()));
    let aead_ct_vec = cipher
        .encrypt(GenericArray::from_slice(aead_nonce), psk.as_slice())
        .map_err(|error| MeshCoreError::AeadEncryptFailed(error.to_string()))?;

    // Type-tighten Vec<u8> → fixed-size arrays. Both lengths are
    // guaranteed by the primitive contracts (FIPS 203 / RFC 8439 +
    // 32-byte PSK plaintext).
    debug_assert_eq!(kem_ct_vec.len(), MAX_KEM_CIPHERTEXT_BYTES);
    debug_assert_eq!(aead_ct_vec.len(), MAX_AEAD_CIPHERTEXT_BYTES);
    let mut kem_ct = Box::new([0u8; MAX_KEM_CIPHERTEXT_BYTES]);
    kem_ct.copy_from_slice(&kem_ct_vec);
    let mut aead_ct = [0u8; MAX_AEAD_CIPHERTEXT_BYTES];
    aead_ct.copy_from_slice(&aead_ct_vec);

    Ok((kem_ct, aead_ct))
}

fn derive_aead_key(shared: Zeroizing<[u8; 32]>) -> Result<Zeroizing<[u8; 32]>, MeshCoreError> {
    let hkdf = Hkdf::<Sha256>::new(None, shared.as_ref());
    let mut key = Zeroizing::new([0; AEAD_KEY_LEN]);
    hkdf.expand(HKDF_INFO, key.as_mut())
        .map_err(|error| MeshCoreError::HkdfFailed(error.to_string()))?;
    Ok(key)
}

/// Recover a PSK only after the caller has authenticated the complete claim.
pub(super) fn recover_psk(
    claim: &PskDistributionEnvelope,
    recipient_key: &ml_kem::DecapsulationKey768,
) -> Result<Zeroizing<[u8; 32]>, MeshCoreError> {
    let shared = prudent_core::crypto::primitives::mlkem768_decapsulate(
        recipient_key,
        claim.kem_ciphertext.as_slice(),
    )
    .map_err(|_| MeshCoreError::Recovery)?;
    let aead_key = derive_aead_key(Zeroizing::new(shared))?;
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(aead_key.as_ref()));
    let plaintext = cipher
        .decrypt(
            GenericArray::from_slice(&claim.aead_nonce),
            claim.aead_ciphertext.as_slice(),
        )
        .map(Zeroizing::new)
        .map_err(|_| MeshCoreError::Recovery)?;
    let mut psk = Zeroizing::new([0; 32]);
    psk.copy_from_slice(&plaintext);
    Ok(psk)
}

/// Bytes → typed [`ml_kem::EncapsulationKey768`]. Pulled out so the
/// per-recipient call site stays readable.
fn decode_encapsulation_key(b: &[u8]) -> Result<ml_kem::EncapsulationKey768, ()> {
    use ml_kem::TryKeyInit as _;
    if b.len() != MLKEM768_PUBKEY_LEN {
        return Err(());
    }
    ml_kem::EncapsulationKey768::new_from_slice(b).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::generic_array::GenericArray;
    use prudent_core::identity::derive_keyset_from_seed;

    #[test]
    fn kem_then_dem_round_trip() {
        // Generate a recipient keyset.
        let (ks, sks) = derive_keyset_from_seed([0x42; 32]);
        let ks_bytes: prudent_core::identity::KeySetBytes = (&ks).into();

        // Caller-supplied randomness.
        let psk = [0x77u8; 32];
        let m = [0x11u8; 32];
        let nonce = [0x22u8; 12];

        let (kem_ct, aead_ct) =
            kem_then_dem_encrypt(&ks_bytes.mlkem, &m, &psk, &nonce, "test").unwrap();
        // Lengths are type-enforced; runtime asserts catch regressions
        // in the underlying primitives.
        assert_eq!(kem_ct.len(), 1088);
        assert_eq!(aead_ct.len(), 32 + 16);

        // Recipient side: decapsulate, derive same key, decrypt.
        let shared =
            prudent_core::crypto::primitives::mlkem768_decapsulate(&sks.mlkem, kem_ct.as_slice())
                .unwrap();
        let hk = Hkdf::<Sha256>::new(None, &shared);
        let mut aead_key = [0u8; AEAD_KEY_LEN];
        hk.expand(HKDF_INFO, &mut aead_key).unwrap();
        let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&aead_key));
        let nonce_ga = GenericArray::from_slice(&nonce);
        let recovered = cipher.decrypt(nonce_ga, aead_ct.as_slice()).unwrap();
        assert_eq!(recovered.as_slice(), psk.as_slice());
    }

    #[test]
    fn kem_then_dem_tamper_detect_via_aead_tag() {
        let (ks, sks) = derive_keyset_from_seed([0x43; 32]);
        let ks_bytes: prudent_core::identity::KeySetBytes = (&ks).into();
        let psk = [0x99u8; 32];
        let m = [0x33u8; 32];
        let nonce = [0x44u8; 12];

        let (kem_ct, mut aead_ct) =
            kem_then_dem_encrypt(&ks_bytes.mlkem, &m, &psk, &nonce, "test").unwrap();
        aead_ct[0] ^= 0x01; // flip a byte of ciphertext

        // Recipient decryption MUST fail the tag check.
        let shared =
            prudent_core::crypto::primitives::mlkem768_decapsulate(&sks.mlkem, kem_ct.as_slice())
                .unwrap();
        let hk = Hkdf::<Sha256>::new(None, &shared);
        let mut aead_key = [0u8; AEAD_KEY_LEN];
        hk.expand(HKDF_INFO, &mut aead_key).unwrap();
        let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&aead_key));
        let err = cipher
            .decrypt(GenericArray::from_slice(&nonce), aead_ct.as_slice())
            .unwrap_err();
        let _ = err; // err type is opaque; we only care that it failed
    }

    #[test]
    fn kem_then_dem_rejects_malformed_recipient_pubkey() {
        let psk = [0u8; 32];
        let m = [0u8; 32];
        let nonce = [0u8; 12];
        // Wrong-length recipient pubkey.
        let err = kem_then_dem_encrypt(&[0u8; 100], &m, &psk, &nonce, "abc").unwrap_err();
        assert!(matches!(
            err,
            MeshCoreError::MalformedRecipientPubkey { ref thumbprint_hex } if thumbprint_hex == "abc"
        ));
    }

    #[test]
    fn distinct_m_values_produce_distinct_kem_ciphertexts() {
        let (ks, _sks) = derive_keyset_from_seed([0x55; 32]);
        let ks_bytes: prudent_core::identity::KeySetBytes = (&ks).into();
        let psk = [0u8; 32];
        let nonce = [0u8; 12];
        let m_a = [0x10; 32];
        let m_b = [0x11; 32]; // differs in one bit

        let (ct_a, _) = kem_then_dem_encrypt(&ks_bytes.mlkem, &m_a, &psk, &nonce, "a").unwrap();
        let (ct_b, _) = kem_then_dem_encrypt(&ks_bytes.mlkem, &m_b, &psk, &nonce, "b").unwrap();
        assert_ne!(ct_a, ct_b);
    }
}
