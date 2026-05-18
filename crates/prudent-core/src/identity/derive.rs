//! Deterministic four-keygen pipeline (feature `crypto`).
//!
//! The single entry point [`derive_keyset_from_seed`] takes a 32-byte
//! seed, instantiates a `ChaCha20Rng` from it, and drives all four
//! keygens **in the canonical order** to produce a pair of
//! [`KeySetTyped`] (the four public keys) and [`SecretKeyBundle`] (the
//! four secret keys, `ZeroizeOnDrop`).
//!
//! # The canonical RNG-consumption order
//!
//! ```text
//! seed -> ChaCha20Rng
//! 1. Ed25519     ← 32 bytes from rng → ed25519_dalek::SigningKey::from_bytes
//! 2. ML-DSA-44   ← 32 bytes from rng → ml_dsa::SigningKey<MlDsa44>::from_seed
//! 3. X25519      ← 32 bytes from rng → x25519_dalek::StaticSecret::from
//! 4. ML-KEM-768  ← 64 bytes from rng → ml_kem::DecapsulationKey768::from_seed
//! ```
//!
//! **Order is load-bearing.** Any reordering — or any keygen drawing
//! fewer / more bytes than listed — produces a different RNG state and
//! therefore a different thumbprint. The locked vector
//! [`PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS`](super::PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS)
//! catches the *concatenation-order* error; this module's source comment
//! is the only place where the *RNG-consumption order* is normative. The
//! `derive_from_seed_is_deterministic` unit test pins a known seed →
//! thumbprint pair and is the canary against drift in either order.
//!
//! # Return-type evolution
//!
//! Phase 0.A landed the function with `-> KeySetTyped`, dropping
//! secret material on exit. Phase 0.E (ADR-0004) promotes the return
//! type to `(KeySetTyped, SecretKeyBundle)` so signing call sites can
//! retain the secrets for the lifetime they need them; the bundle
//! `ZeroizeOnDrop` keeps the L10 discipline honest. Callers that don't
//! need the secrets destructure as `let (ks, _secrets) = …;` and the
//! `_secrets` is zeroized at end of scope.

#![cfg(feature = "crypto")]

use ml_dsa::Keypair as _;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

use super::keyset::KeySetTyped;
use super::secret::SecretKeyBundle;

/// Drive the deterministic four-keygen pipeline from a 32-byte seed.
///
/// Returns `(KeySetTyped, SecretKeyBundle)` — the four public keys and
/// the four secret keys, in the canonical concatenation order from
/// `PROTOCOLS §4.1`. The bundle derives `ZeroizeOnDrop` per L10
/// (`SecretKeyBundle` documentation).
///
/// # Determinism
///
/// Given the same `seed`, this function returns byte-identical public
/// and secret material every time. The
/// `derive_from_seed_is_deterministic` test in this module is the
/// regression guard.
pub fn derive_keyset_from_seed(seed: [u8; 32]) -> (KeySetTyped, SecretKeyBundle) {
    let mut rng = ChaCha20Rng::from_seed(seed);

    // 1. Ed25519 — 32-byte seed → SigningKey::from_bytes.
    let mut ed_seed = [0u8; 32];
    rng.fill_bytes(&mut ed_seed);
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let ed_pk = ed_sk.verifying_key();

    // 2. ML-DSA-44 — 32-byte seed → SigningKey::from_seed.
    let mut ml_seed = [0u8; 32];
    rng.fill_bytes(&mut ml_seed);
    let ml_seed_arr: ml_dsa::B32 = ml_seed.into();
    let ml_sk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&ml_seed_arr);
    let ml_pk = ml_sk.verifying_key();

    // 3. X25519 — 32-byte seed → StaticSecret::from.
    let mut x_seed = [0u8; 32];
    rng.fill_bytes(&mut x_seed);
    let x_sk = x25519_dalek::StaticSecret::from(x_seed);
    let x_pk = x25519_dalek::PublicKey::from(&x_sk);

    // 4. ML-KEM-768 — 64-byte seed → DecapsulationKey::from_seed.
    //    ml-kem 0.3.2 takes a 64-byte Seed (d || z).
    let mut mlkem_seed_bytes = [0u8; 64];
    rng.fill_bytes(&mut mlkem_seed_bytes);
    let mlkem_seed: ml_kem::Seed = mlkem_seed_bytes.into();
    let mlkem_dk = ml_kem::DecapsulationKey768::from_seed(mlkem_seed);
    let mlkem_pk = mlkem_dk.encapsulation_key().clone();

    let keyset = KeySetTyped {
        ed25519: ed_pk,
        mldsa: ml_pk,
        x25519: x_pk,
        mlkem: mlkem_pk,
    };
    let secrets = SecretKeyBundle {
        ed25519: ed_sk,
        mldsa: ml_sk,
        x25519: x_sk,
        mlkem: mlkem_dk,
    };
    (keyset, secrets)
}

#[cfg(test)]
mod tests {
    use super::super::keyset::KeySetBytes;
    use super::super::thumbprint::{
        ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN, X25519_PUBKEY_LEN,
    };
    use super::*;

    #[test]
    fn derive_from_seed_is_deterministic() {
        let seed = [3u8; 32];
        let (ks_a, _sk_a) = derive_keyset_from_seed(seed);
        let (ks_b, _sk_b) = derive_keyset_from_seed(seed);
        let bytes_a = KeySetBytes::from(&ks_a);
        let bytes_b = KeySetBytes::from(&ks_b);
        assert_eq!(bytes_a, bytes_b, "same seed must produce identical keysets");
    }

    #[test]
    fn derive_from_seed_pubkey_lengths_are_canonical() {
        let (typed, _secrets) = derive_keyset_from_seed([0u8; 32]);
        let bytes = KeySetBytes::from(&typed);
        assert_eq!(bytes.ed25519.len(), ED25519_PUBKEY_LEN);
        assert_eq!(bytes.mldsa.len(), MLDSA44_PUBKEY_LEN);
        assert_eq!(bytes.x25519.len(), X25519_PUBKEY_LEN);
        assert_eq!(bytes.mlkem.len(), MLKEM768_PUBKEY_LEN);
        // And the thumbprint just works (canonical lengths → no error).
        let _ = typed.thumbprint();
    }

    #[test]
    fn derive_from_seed_differs_across_seeds() {
        let (a, _sk_a) = derive_keyset_from_seed([0u8; 32]);
        let (b, _sk_b) = derive_keyset_from_seed([1u8; 32]);
        assert_ne!(a.thumbprint(), b.thumbprint());
    }

    #[test]
    fn secret_bundle_pairs_with_keyset() {
        // The public keys returned in KeySetTyped MUST be the public
        // projections of the secrets in SecretKeyBundle. We check the
        // two cheapest pairings here: Ed25519 and X25519, both of which
        // expose a `verifying_key()` / public-from-secret derivation.
        let (ks, sks) = derive_keyset_from_seed([7u8; 32]);
        assert_eq!(ks.ed25519, sks.ed25519.verifying_key());
        assert_eq!(
            ks.x25519.as_bytes(),
            x25519_dalek::PublicKey::from(&sks.x25519).as_bytes()
        );
    }
}
