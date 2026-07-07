//! Hybrid X25519 + ML-KEM-768 KEM — the pure combiner math, promoted
//! from `prudent-mesh::group::kem` (ADR-0078 / M3.2b) so the prudent-l2
//! pairwise exchange and group-DEK epoch envelope (ADR-0084) can reuse
//! it without depending on the mesh runtime or mls-rs types. The mesh
//! `KemType` adapter now delegates here; a byte-identity cross-check in
//! `prudent-mesh` pins the extraction against the pre-promotion output.
//!
//! # Construction — the generic KEM combiner (NOT invented)
//!
//! The shared secret is derived **byte-identically** to
//! `mls-rs-crypto-hpke`'s `kem_combiner::xwing::DefaultSharedSecretHashInput`
//! (documented there as "secure for any combiner KEMs"):
//!
//! ```text
//! ss  = SHA-256( enc_x25519 ‖ ss_x25519 ‖ pk_x25519
//!              ‖ enc_mlkem  ‖ ss_mlkem  ‖ pk_mlkem )
//! enc = enc_x25519 ‖ enc_mlkem
//! ```
//!
//! i.e. an ephemeral-static X25519 DH plus an ML-KEM-768 encapsulation,
//! with both transcripts + shared secrets fed through SHA-256 — the
//! standard concatenation KEM combiner (same shape as
//! draft-ietf-tls-hybrid-design and X-Wing's base construction). The
//! ML-KEM and X25519 primitives are this crate's + `x25519-dalek`'s,
//! composed — no new crypto.
//!
//! # Wire layout
//!
//! ```text
//! secret  = x25519_scalar(32) ‖ mlkem_seed(64)          (96 B)
//! public  = x25519_pk(32)     ‖ mlkem_ek(1184)          (1216 B)
//! enc     = x25519_eph_pk(32) ‖ mlkem_ct(1088)          (1120 B)
//! ```
//!
//! The secret stores the ML-KEM **seed** (FIPS 203 `from_seed`), not the
//! expanded decapsulation key — least-privilege + compact, reconstructed
//! on `decapsulate` (same pattern as the signer + `derive_keyset_from_seed`).
//!
//! # L26 — caller-supplied randomness
//!
//! Nothing here draws randomness internally. [`encapsulate`] takes the
//! X25519 ephemeral scalar and the ML-KEM encapsulation randomness `m`
//! as explicit parameters; [`derive_keypair`] is a deterministic
//! HKDF-SHA256 expansion of caller-supplied ikm. Callers own the RNG
//! (the mesh adapter's `GroupRng`, the l2-shim agent's injected
//! `rand_core` RNG), which keeps the madsim determinism lane (L18)
//! clean by construction.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ml_kem::{DecapsulationKey768, EncapsulationKey768, KeyExport, TryKeyInit};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};
use zeroize::{Zeroize, Zeroizing};

use super::primitives::{mlkem768_decapsulate, mlkem768_encapsulate_deterministic};
use super::MLKEM768_CT_LEN;
use crate::identity::{MLKEM768_PUBKEY_LEN, X25519_PUBKEY_LEN};

/// HPKE KEM identifier for the hybrid suite. Not an RFC 9180 allocation
/// (PQ-hybrid KEM ids are still in draft); a private value, identical on
/// both sides of a session. Registered in `PROTOCOLS.md §9.3` for the
/// prudent-l2 profile alongside its original ADR-0078 use.
pub const HYBRID_KEM_ID: u16 = 0x0F44;

/// X25519 scalar length.
pub const X25519_SCALAR_LEN: usize = 32;
/// FIPS 203 `d ‖ z` seed length for ML-KEM-768.
pub const MLKEM_SEED_LEN: usize = 64;

/// Bytes of key material that make one keypair:
/// `x25519_scalar(32) ‖ mlkem_seed(64)`.
pub const KEY_MATERIAL_LEN: usize = X25519_SCALAR_LEN + MLKEM_SEED_LEN; // 96
/// Serialized secret key: the raw 96 material bytes.
pub const SECRET_KEY_LEN: usize = KEY_MATERIAL_LEN; // 96
/// Serialized public key: `x25519_pk(32) ‖ mlkem_ek(1184)`.
pub const PUBLIC_KEY_LEN: usize = X25519_PUBKEY_LEN + MLKEM768_PUBKEY_LEN; // 1216
/// Serialized encapsulation: `x25519_eph_pk(32) ‖ mlkem_ct(1088)`.
pub const CIPHERTEXT_LEN: usize = X25519_PUBKEY_LEN + MLKEM768_CT_LEN; // 1120
/// Combined shared secret: one SHA-256 output.
pub const SHARED_SECRET_LEN: usize = 32;

/// HKDF-SHA256 info string for [`derive_keypair`]. Versioned; matches
/// the pre-promotion mesh adapter byte-for-byte (the mesh cross-check
/// test pins this).
pub const HYBRID_KEM_DERIVE_INFO: &[u8] = b"prudent-hybrid-kem-derive-v1";

/// Errors from the hybrid KEM (L11 discriminated).
#[derive(Debug, thiserror::Error)]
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

/// A hybrid keypair: 96-byte secret material + 1216-byte public key.
/// The secret zeroizes on drop (L10).
pub struct HybridKemKeypair {
    /// `x25519_scalar(32) ‖ mlkem_seed(64)` — the raw key material IS
    /// the serialized secret key.
    pub secret: Zeroizing<[u8; SECRET_KEY_LEN]>,
    /// `x25519_pk(32) ‖ mlkem_ek(1184)`.
    pub public: Box<[u8; PUBLIC_KEY_LEN]>,
}

/// Build a keypair from 96 bytes of key material
/// (`x25519_scalar(32) ‖ mlkem_seed(64)`).
pub fn keypair_from_material(material: &[u8; KEY_MATERIAL_LEN]) -> HybridKemKeypair {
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

    let mut public = Box::new([0u8; PUBLIC_KEY_LEN]);
    public[..X25519_PUBKEY_LEN].copy_from_slice(x_pk.as_bytes());
    public[X25519_PUBKEY_LEN..].copy_from_slice(ek_bytes.as_slice());

    HybridKemKeypair {
        secret: Zeroizing::new(*material),
        public,
    }
}

/// Deterministically derive a keypair from arbitrary-length ikm via
/// HKDF-SHA256 (RFC 5869), info = [`HYBRID_KEM_DERIVE_INFO`].
pub fn derive_keypair(ikm: &[u8]) -> Result<HybridKemKeypair, HybridKemError> {
    let mut material = Zeroizing::new([0u8; KEY_MATERIAL_LEN]);
    let hk = hkdf::Hkdf::<Sha256>::new(None, ikm);
    hk.expand(HYBRID_KEM_DERIVE_INFO, material.as_mut_slice())
        .map_err(|_| HybridKemError::Malformed {
            what: "derive ikm",
            expected: KEY_MATERIAL_LEN,
            actual: ikm.len(),
        })?;
    Ok(keypair_from_material(&material))
}

/// Structural validation of a serialized public key: exact length +
/// ML-KEM encapsulation-key decode. (An all-zero ek of the right
/// length is a valid FIPS 203 encoding, so this guards length +
/// structure, not key quality.)
pub fn validate_public_key(pk: &[u8]) -> Result<(), HybridKemError> {
    let (_x, ek) = split_public(pk)?;
    EncapsulationKey768::new_from_slice(ek).map_err(|_| HybridKemError::InvalidMlKemPubKey)?;
    Ok(())
}

/// Assemble a serialized hybrid-KEM public key from its two halves in
/// the canonical order `x25519_pk ‖ mlkem_ek` — the exact inverse of
/// the internal `split_public`, and the layout
/// [`encapsulate`]/[`decapsulate`] expect. The concatenation order is L15-load-bearing; keeping it in
/// one helper means a future reorder cannot silently produce a key that
/// no longer decapsulates in one of the several call sites that build
/// it. The result is [`PUBLIC_KEY_LEN`] bytes when both halves are the
/// right length; callers that require that invariant should check
/// [`validate_public_key`] on the result.
pub fn hybrid_public_key(x25519_pk: &[u8], mlkem_ek: &[u8]) -> Vec<u8> {
    let mut pk = Vec::with_capacity(x25519_pk.len() + mlkem_ek.len());
    pk.extend_from_slice(x25519_pk);
    pk.extend_from_slice(mlkem_ek);
    pk
}

/// [`encapsulate`] output: the 32-byte combined shared secret (zeroized
/// on drop, L10) and the 1120-byte serialized encapsulation.
pub type EncapOutput = (
    Zeroizing<[u8; SHARED_SECRET_LEN]>,
    Box<[u8; CIPHERTEXT_LEN]>,
);

/// Encapsulate to `remote_pk`, producing the 32-byte combined shared
/// secret and the 1120-byte `enc`.
///
/// L26: `eph_scalar` (the X25519 ephemeral) and `mlkem_m` (the FIPS 203
/// encapsulation randomness) are caller-supplied — draw them from your
/// injected RNG in the same order the mesh adapter does (ephemeral
/// scalar first, then `m`) if byte-compatibility with a shared RNG
/// stream matters.
pub fn encapsulate(
    remote_pk: &[u8],
    eph_scalar: &[u8; X25519_SCALAR_LEN],
    mlkem_m: &[u8; 32],
) -> Result<EncapOutput, HybridKemError> {
    let (pk_x, ek_bytes) = split_public(remote_pk)?;
    let recipient_x = {
        let arr: [u8; X25519_PUBKEY_LEN] =
            pk_x.try_into().expect("split_at gives X25519_PUBKEY_LEN");
        XPublicKey::from(arr)
    };
    let ek = EncapsulationKey768::new_from_slice(ek_bytes)
        .map_err(|_| HybridKemError::InvalidMlKemPubKey)?;

    // X25519 ephemeral-static DH.
    let eph_sk = XStaticSecret::from(*eph_scalar);
    let enc_x = XPublicKey::from(&eph_sk);
    let mut ss_x = Zeroizing::new(eph_sk.diffie_hellman(&recipient_x).to_bytes());

    // ML-KEM-768 encapsulation.
    let (enc_m, mut ss_m) = mlkem768_encapsulate_deterministic(&ek, mlkem_m);
    debug_assert_eq!(enc_m.len(), MLKEM768_CT_LEN);

    let shared_secret = combine(enc_x.as_bytes(), &*ss_x, pk_x, &enc_m, &ss_m, ek_bytes);
    ss_x.zeroize();
    ss_m.zeroize();

    let mut enc = Box::new([0u8; CIPHERTEXT_LEN]);
    enc[..X25519_PUBKEY_LEN].copy_from_slice(enc_x.as_bytes());
    enc[X25519_PUBKEY_LEN..].copy_from_slice(&enc_m);
    Ok((shared_secret, enc))
}

/// Decapsulate `enc` with the 96-byte secret material, recomputing the
/// public halves from the material (the combiner transcript includes
/// the recipient public key; deriving it from the secret guarantees the
/// same bytes the encapsulator used).
pub fn decapsulate(
    enc: &[u8],
    secret: &[u8; SECRET_KEY_LEN],
) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, HybridKemError> {
    if enc.len() != CIPHERTEXT_LEN {
        return Err(HybridKemError::Malformed {
            what: "enc",
            expected: CIPHERTEXT_LEN,
            actual: enc.len(),
        });
    }
    let (enc_x, enc_m) = enc.split_at(X25519_PUBKEY_LEN);

    // X25519 static-ephemeral DH from the stored scalar.
    let x_scalar: [u8; X25519_SCALAR_LEN] = secret[..X25519_SCALAR_LEN]
        .try_into()
        .expect("secret is SECRET_KEY_LEN");
    let x_sk = XStaticSecret::from(x_scalar);
    let pk_x = XPublicKey::from(&x_sk);
    let eph_pub = {
        let arr: [u8; X25519_PUBKEY_LEN] =
            enc_x.try_into().expect("split_at gives X25519_PUBKEY_LEN");
        XPublicKey::from(arr)
    };
    let mut ss_x = Zeroizing::new(x_sk.diffie_hellman(&eph_pub).to_bytes());

    // ML-KEM-768 decapsulation from the stored 64-byte seed; the ek
    // bytes are recomputed for the combiner transcript.
    let mlkem_seed: [u8; MLKEM_SEED_LEN] = secret[X25519_SCALAR_LEN..]
        .try_into()
        .expect("secret is SECRET_KEY_LEN");
    let dk = DecapsulationKey768::from_seed(mlkem_seed.into());
    let ek_bytes = dk.encapsulation_key().to_bytes();
    let mut ss_m =
        Zeroizing::new(mlkem768_decapsulate(&dk, enc_m).map_err(|_| HybridKemError::MlKemDecap)?);

    let shared_secret = combine(
        enc_x,
        &*ss_x,
        pk_x.as_bytes(),
        enc_m,
        &*ss_m,
        ek_bytes.as_slice(),
    );
    ss_x.zeroize();
    ss_m.zeroize();
    Ok(shared_secret)
}

/// Decapsulate `enc` against a member's **existing** component secrets
/// — the X25519 static scalar and an already-constructed ML-KEM
/// [`DecapsulationKey768`] — rather than the 96-byte seed material.
///
/// This is the path the prudent-l2 pairwise static leg uses: a
/// member's L15 identity carries an `x25519_dalek::StaticSecret` and an
/// `ml_kem::DecapsulationKey768`, not the raw seed. The combined shared
/// secret is byte-identical to [`decapsulate`] for the same underlying
/// key (both recompute the public halves for the combiner transcript
/// from the secrets in hand), so an [`encapsulate`] to the member's
/// `x25519_pk ‖ mlkem_ek` decapsulates here.
pub fn decapsulate_with_keys(
    enc: &[u8],
    x25519_scalar: &[u8; X25519_SCALAR_LEN],
    mlkem_dk: &DecapsulationKey768,
) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, HybridKemError> {
    if enc.len() != CIPHERTEXT_LEN {
        return Err(HybridKemError::Malformed {
            what: "enc",
            expected: CIPHERTEXT_LEN,
            actual: enc.len(),
        });
    }
    let (enc_x, enc_m) = enc.split_at(X25519_PUBKEY_LEN);

    let x_sk = XStaticSecret::from(*x25519_scalar);
    let pk_x = XPublicKey::from(&x_sk);
    let eph_pub = {
        let arr: [u8; X25519_PUBKEY_LEN] =
            enc_x.try_into().expect("split_at gives X25519_PUBKEY_LEN");
        XPublicKey::from(arr)
    };
    let mut ss_x = Zeroizing::new(x_sk.diffie_hellman(&eph_pub).to_bytes());

    let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();
    let mut ss_m = Zeroizing::new(
        mlkem768_decapsulate(mlkem_dk, enc_m).map_err(|_| HybridKemError::MlKemDecap)?,
    );

    let shared_secret = combine(
        enc_x,
        &*ss_x,
        pk_x.as_bytes(),
        enc_m,
        &*ss_m,
        ek_bytes.as_slice(),
    );
    ss_x.zeroize();
    ss_m.zeroize();
    Ok(shared_secret)
}

/// Final shared-secret derivation — the generic concatenation combiner.
fn combine(
    enc_x: &[u8],
    ss_x: &[u8],
    pk_x: &[u8],
    enc_m: &[u8],
    ss_m: &[u8],
    pk_m: &[u8],
) -> Zeroizing<[u8; SHARED_SECRET_LEN]> {
    let mut h = Sha256::new();
    h.update(enc_x);
    h.update(ss_x);
    h.update(pk_x);
    h.update(enc_m);
    h.update(ss_m);
    h.update(pk_m);
    let out = h.finalize();
    let mut ss = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    ss.copy_from_slice(&out);
    ss
}

fn split_public(pk: &[u8]) -> Result<(&[u8], &[u8]), HybridKemError> {
    if pk.len() != PUBLIC_KEY_LEN {
        return Err(HybridKemError::Malformed {
            what: "public key",
            expected: PUBLIC_KEY_LEN,
            actual: pk.len(),
        });
    }
    Ok(pk.split_at(X25519_PUBKEY_LEN))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(fill: u8) -> HybridKemKeypair {
        keypair_from_material(&[fill; KEY_MATERIAL_LEN])
    }

    #[test]
    fn encap_decap_round_trip() {
        let kp = keypair(0x5A);
        let (ss, enc) = encapsulate(kp.public.as_slice(), &[0x11; 32], &[0x22; 32]).expect("encap");
        assert_eq!(enc.len(), CIPHERTEXT_LEN);
        let ss2 = decapsulate(enc.as_slice(), &kp.secret).expect("decap");
        assert_eq!(*ss, *ss2, "encap/decap shared secrets must match");
    }

    #[test]
    fn derive_keypair_is_reproducible() {
        let a = derive_keypair(b"seed-ikm-abc").unwrap();
        let b = derive_keypair(b"seed-ikm-abc").unwrap();
        assert_eq!(*a.secret, *b.secret);
        assert_eq!(a.public, b.public);
        // A derived keypair must itself encap/decap correctly.
        let (ss, enc) = encapsulate(a.public.as_slice(), &[0x33; 32], &[0x44; 32]).unwrap();
        let ss2 = decapsulate(enc.as_slice(), &a.secret).unwrap();
        assert_eq!(*ss, *ss2);
    }

    #[test]
    fn distinct_encap_randomness_yields_distinct_secret_and_enc() {
        let kp = keypair(0x5A);
        let (ss_a, enc_a) = encapsulate(kp.public.as_slice(), &[0x01; 32], &[0x02; 32]).unwrap();
        let (ss_b, enc_b) = encapsulate(kp.public.as_slice(), &[0x03; 32], &[0x04; 32]).unwrap();
        assert_ne!(*ss_a, *ss_b);
        assert_ne!(enc_a, enc_b);
    }

    #[test]
    fn decapsulate_with_keys_matches_seed_path() {
        // A member's component secrets (x25519 scalar + ML-KEM dk) must
        // decapsulate an encapsulation to `x25519_pk ‖ mlkem_ek`
        // byte-identically to the 96-byte-seed path — this is the
        // prudent-l2 static-leg contract.
        let material = [0x5A; KEY_MATERIAL_LEN];
        let kp = keypair_from_material(&material);
        let (ss, enc) = encapsulate(kp.public.as_slice(), &[0x11; 32], &[0x22; 32]).unwrap();

        let x_scalar: [u8; X25519_SCALAR_LEN] = material[..X25519_SCALAR_LEN].try_into().unwrap();
        let mlkem_seed: [u8; MLKEM_SEED_LEN] = material[X25519_SCALAR_LEN..].try_into().unwrap();
        let dk = DecapsulationKey768::from_seed(mlkem_seed.into());
        let ss_parts = decapsulate_with_keys(enc.as_slice(), &x_scalar, &dk).unwrap();
        assert_eq!(*ss, *ss_parts);
    }

    #[test]
    fn wrong_secret_decap_yields_different_secret() {
        // FIPS 203 implicit rejection + the X25519 mismatch → the
        // combined secret differs (not an error path, but must not match).
        let kp_a = keypair(0x5A);
        let kp_b = keypair(0x5B);
        let (ss, enc) = encapsulate(kp_a.public.as_slice(), &[0x11; 32], &[0x22; 32]).unwrap();
        let ss_right = decapsulate(enc.as_slice(), &kp_a.secret).unwrap();
        let ss_wrong = decapsulate(enc.as_slice(), &kp_b.secret).unwrap();
        assert_eq!(*ss, *ss_right);
        assert_ne!(*ss, *ss_wrong);
    }

    #[test]
    fn rejects_malformed_lengths() {
        let kp = keypair(0x5A);
        assert!(matches!(
            encapsulate(&[0u8; 10], &[0; 32], &[0; 32]),
            Err(HybridKemError::Malformed {
                what: "public key",
                ..
            })
        ));
        assert!(matches!(
            decapsulate(&[0u8; 10], &kp.secret),
            Err(HybridKemError::Malformed { what: "enc", .. })
        ));
        assert!(matches!(
            validate_public_key(&[0u8; PUBLIC_KEY_LEN - 1]),
            Err(HybridKemError::Malformed {
                what: "public key",
                ..
            })
        ));
        validate_public_key(kp.public.as_slice()).expect("generated pk must validate");
    }
}
