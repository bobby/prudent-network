//! [`SecretKeyBundle`] — the four-key secret half of one identity.
//!
//! Promoted from a Phase-0 OPEN item per ADR-0004. The earlier
//! `derive_keyset_from_seed` constructed the four secret keys
//! transiently and dropped them at function exit (relying on the
//! underlying crypto crates' `zeroize` impls to scrub the bytes). With
//! Phase-0.E's `crypto::primitives` and `crypto::hybrid` modules
//! landing, sign call sites need durable access to the secrets, so the
//! bundle is now part of the return type from
//! [`super::derive_keyset_from_seed`].
//!
//! # Zeroize discipline (lesson L10)
//!
//! `#[derive(ZeroizeOnDrop)]` is the load-bearing guarantee: dropping a
//! [`SecretKeyBundle`] scrubs every byte of every contained secret key.
//! The inner types from the four keygen crates already implement
//! `zeroize::Zeroize` via the workspace-pinned `zeroize` feature
//! (`DEPENDENCIES.md §4`), so the derive composes correctly — there is
//! no manual `Drop` impl and no `Zeroize` derive (which would zero
//! without dropping).
//!
//! # Why no `Clone` / `Debug` derives?
//!
//! - `Clone` is intentionally absent: duplicating a secret-key bundle
//!   silently grows the secret-material footprint. Callers that genuinely
//!   need a second copy can clone the inner types explicitly and accept
//!   the cost.
//! - `Debug` is intentionally absent: printing a `SecretKeyBundle`
//!   prints raw secret bytes. The future logging path takes
//!   [`super::PubkeyThumbprint`] instead.
//!
//! # Pairing with [`super::KeySetTyped`]
//!
//! `KeySetTyped` and `SecretKeyBundle` are returned as a pair from
//! [`super::derive_keyset_from_seed`]. The pairing invariant: each
//! public key in the keyset is the public projection of the secret in
//! the corresponding slot of the bundle. The
//! `derive_keyset_from_seed_pair_is_consistent` unit test pins this
//! by signing with the bundle and verifying with the keyset (once
//! `crypto::primitives` lands).
//!
//! The whole module is gated behind the crate's `crypto` feature via
//! the `pub mod secret` declaration in [`super`]; no `#![cfg]` is needed
//! here.

use zeroize::ZeroizeOnDrop;

/// All four secret keys for one identity, in the canonical order from
/// `PROTOCOLS §4.1`.
///
/// **Pairing.** Returned together with [`super::KeySetTyped`] from
/// [`super::derive_keyset_from_seed`]; each public key in the keyset
/// is the public projection of the corresponding secret here.
#[derive(ZeroizeOnDrop)]
pub struct SecretKeyBundle {
    /// Ed25519 signing key (RFC 8032). 32 secret bytes; `ed25519_dalek`
    /// derives `ZeroizeOnDrop` via its `zeroize` feature at the
    /// workspace pin.
    pub ed25519: ed25519_dalek::SigningKey,
    /// ML-DSA-44 signing key (FIPS 204). `ml-dsa` derives
    /// `ZeroizeOnDrop` via the workspace-pinned `zeroize` feature.
    pub mldsa: ml_dsa::SigningKey<ml_dsa::MlDsa44>,
    /// X25519 static secret (RFC 7748). 32 secret bytes; `x25519-dalek`
    /// derives `ZeroizeOnDrop` via the workspace-pinned `zeroize`
    /// feature.
    pub x25519: x25519_dalek::StaticSecret,
    /// ML-KEM-768 decapsulation key (FIPS 203). `ml-kem` derives
    /// `ZeroizeOnDrop` via the workspace-pinned `zeroize` feature.
    pub mlkem: ml_kem::DecapsulationKey768,
}

impl SecretKeyBundle {
    /// Public projection of the same L15 four-key identity. No seed or private
    /// bytes leave the bundle. Issuers use this to bind actual signing keys to
    /// their transparency commitment instead of accepting caller-supplied keys.
    pub fn public_keys(&self) -> super::KeySetTyped {
        use ml_dsa::Keypair as _;
        super::KeySetTyped {
            ed25519: self.ed25519.verifying_key(),
            mldsa: self.mldsa.verifying_key(),
            x25519: x25519_dalek::PublicKey::from(&self.x25519),
            mlkem: self.mlkem.encapsulation_key().clone(),
        }
    }
}
