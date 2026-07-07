//! KEM-then-DEM wrap of the group DEK for the epoch envelope
//! (ADR-0084 §3, `PROTOCOLS.md §9.3/§9.7`).
//!
//! The distributor encapsulates to a recipient's static hybrid-KEM key
//! (`x25519_pk ‖ mlkem_ek`), derives a ChaCha20-Poly1305 key from the
//! shared secret via HKDF-SHA256 (info `prudent-l2-epoch-envelope-v1`),
//! and wraps the 32-byte DEK. Same construction as the MeshCore agent
//! but with the hybrid KEM (§9.3) instead of ML-KEM-only.
//!
//! All randomness is caller-supplied (L26): the X25519 ephemeral
//! scalar + ML-KEM `m` for the KEM, and the 12-byte AEAD nonce. The
//! shared secret and derived key are zeroized on every path (L10;
//! `chacha20poly1305` 0.10.1 has no `zeroize` feature).

use chacha20poly1305::aead::generic_array::GenericArray;
use chacha20poly1305::aead::Aead as _;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize as _;

use super::error::L2ShimError;
use prudent_core::crypto::hybrid_kem::{self, CIPHERTEXT_LEN};

/// HKDF info for the epoch-envelope DEK-wrap key (`PROTOCOLS.md §9.7`).
pub const EPOCH_ENVELOPE_INFO: &[u8] = b"prudent-l2-epoch-envelope-v1";

const AEAD_KEY_LEN: usize = 32;

/// Encapsulate to `recipient_static_pub` and wrap `dek` (32 B) →
/// `(kem_ciphertext: 1120 B, aead_ciphertext: 48 B)`.
///
/// `eph_scalar` / `mlkem_m` (32 B each) and `aead_nonce` (12 B) are
/// caller-supplied entropy (L26).
pub fn seal_epoch_dek(
    recipient_static_pub: &[u8],
    dek: &[u8; 32],
    eph_scalar: &[u8; 32],
    mlkem_m: &[u8; 32],
    aead_nonce: &[u8; 12],
) -> Result<(Box<[u8; CIPHERTEXT_LEN]>, [u8; 48]), L2ShimError> {
    let (shared, kem_ct) = hybrid_kem::encapsulate(recipient_static_pub, eph_scalar, mlkem_m)?;

    let hk = Hkdf::<Sha256>::new(None, shared.as_slice());
    let mut aead_key = [0u8; AEAD_KEY_LEN];
    let expanded = hk.expand(EPOCH_ENVELOPE_INFO, &mut aead_key);
    // `shared` is Zeroizing → scrubbed on drop.
    expanded.map_err(|_| L2ShimError::Hkdf {
        context: "epoch envelope",
    })?;

    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&aead_key));
    let ct_vec = cipher
        .encrypt(GenericArray::from_slice(aead_nonce), dek.as_slice())
        .map_err(|_| {
            aead_key.zeroize();
            L2ShimError::Hkdf {
                context: "epoch envelope aead",
            }
        })?;
    aead_key.zeroize();

    debug_assert_eq!(ct_vec.len(), 48);
    let mut aead_ct = [0u8; 48];
    aead_ct.copy_from_slice(&ct_vec);
    Ok((kem_ct, aead_ct))
}

/// Recipient side: decapsulate `kem_ct` with the recipient's static
/// KEM secret and unwrap the DEK. Returns the 32-byte DEK.
pub fn open_epoch_dek(
    kem_ct: &[u8],
    aead_ct: &[u8; 48],
    aead_nonce: &[u8; 12],
    x25519_scalar: &[u8; 32],
    mlkem_dk: &ml_kem::DecapsulationKey768,
) -> Result<zeroize::Zeroizing<[u8; 32]>, L2ShimError> {
    let shared = hybrid_kem::decapsulate_with_keys(kem_ct, x25519_scalar, mlkem_dk)?;

    let hk = Hkdf::<Sha256>::new(None, shared.as_slice());
    let mut aead_key = [0u8; AEAD_KEY_LEN];
    hk.expand(EPOCH_ENVELOPE_INFO, &mut aead_key)
        .map_err(|_| L2ShimError::Hkdf {
            context: "epoch envelope",
        })?;

    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&aead_key));
    let pt = cipher
        .decrypt(GenericArray::from_slice(aead_nonce), aead_ct.as_slice())
        .map_err(|_| {
            aead_key.zeroize();
            L2ShimError::Hkdf {
                context: "epoch envelope open",
            }
        })?;
    aead_key.zeroize();

    if pt.len() != 32 {
        return Err(L2ShimError::Hkdf {
            context: "epoch envelope dek length",
        });
    }
    let mut dek = zeroize::Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&pt);
    Ok(dek)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

    #[test]
    fn seal_open_round_trips() {
        let (ks, sks) = derive_keyset_from_seed([0x33; 32]);
        let kb: KeySetBytes = (&ks).into();
        let mut pub_bytes = Vec::new();
        pub_bytes.extend_from_slice(&kb.x25519);
        pub_bytes.extend_from_slice(&kb.mlkem);

        let dek = [0x9A; 32];
        let (kem_ct, aead_ct) =
            seal_epoch_dek(&pub_bytes, &dek, &[0x11; 32], &[0x22; 32], &[0x33; 12]).unwrap();

        let x = sks.x25519.to_bytes();
        let out = open_epoch_dek(kem_ct.as_slice(), &aead_ct, &[0x33; 12], &x, &sks.mlkem).unwrap();
        assert_eq!(*out, dek);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let (ks, sks) = derive_keyset_from_seed([0x34; 32]);
        let kb: KeySetBytes = (&ks).into();
        let mut pub_bytes = Vec::new();
        pub_bytes.extend_from_slice(&kb.x25519);
        pub_bytes.extend_from_slice(&kb.mlkem);
        let (kem_ct, mut aead_ct) = seal_epoch_dek(
            &pub_bytes,
            &[0x9A; 32],
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 12],
        )
        .unwrap();
        aead_ct[0] ^= 0x01;
        let x = sks.x25519.to_bytes();
        assert!(open_epoch_dek(kem_ct.as_slice(), &aead_ct, &[0x33; 12], &x, &sks.mlkem).is_err());
    }
}
