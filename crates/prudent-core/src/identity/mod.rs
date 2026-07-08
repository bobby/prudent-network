//! Four-pubkey hybrid identity surface for Prudent.
//!
//! This module owns:
//!
//! * [`PubkeyThumbprint`] — the 32-byte SHA-256 over the canonical
//!   four-pubkey concatenation defined in `PROTOCOLS §4.1`. This is the
//!   load-bearing cross-protocol identifier: the admission-layer VC
//!   subject, the mesh-routing IPv6 IID HKDF input, the root-election ID,
//!   and the peer-advertisement ID all derive from the same value.
//! * [`KeySetBytes`] — the wire-format-equivalent four-pubkey shape that
//!   every consumer needs. No keygen-crate dependency on this path.
//! * [`KeySetTyped`] (feature `crypto`) — typed wrappers around the
//!   underlying crypto crates, available when the consumer already
//!   operates on parsed pubkeys.
//! * [`derive_keyset_from_seed`] (feature `crypto`) — deterministic
//!   four-keygen pipeline driven by a single `ChaCha20Rng`.
//!
//! # The canonical pubkey concatenation order (`PROTOCOLS §4.1`)
//!
//! ```text
//! pubkey_thumbprint = SHA-256(
//!     ed25519_pub ‖ mldsa44_pub ‖ x25519_pub ‖ mlkem768_pub
//! )
//! ```
//!
//! The concatenation order is **load-bearing** (lesson L15). Any
//! reordering produces a different thumbprint and breaks cross-protocol
//! identity binding. The L5 locked vector
//! [`PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS`] is the cross-language canary
//! for this order.
//!
//! # Source pedigree
//!
//! Extracted from `crates/sim-actor/src/identity_stub.rs` at Phase 0.A's
//! close (sim-actor commit `2a443bf`); promoted from a standalone
//! `prudent-identity` crate into a [`crate`] module at Phase 0.D's
//! crate consolidation (ADR-0003, 2026-05-18). The stub carried raw
//! pubkey bytes because the four crypto crates split across two
//! `rand_core` trait versions and the keygen call site lived in
//! sim-actor itself. Now that the keygen pipeline is concentrated here
//! behind the `crypto` feature, the typed surface lives alongside the
//! byte surface without forcing the split onto downstream verifiers.
//!
//! # `Zeroize` posture (lesson L10)
//!
//! Both [`KeySetBytes`] and [`KeySetTyped`] hold **public-key material
//! only** — there is no `Zeroize` derive on either, by design.
//!
//! Secret-key material (`SigningKey`, `StaticSecret`, `DecapsulationKey`)
//! is **not** carried by this module's public surface in Phase 0. Inside
//! [`derive_keyset_from_seed`] the secret keys are constructed
//! transiently, their public projections are captured, and the secret
//! material drops out of scope at function exit — relying on the
//! underlying crypto crates' own `Zeroize` impls (enabled via the
//! workspace pins' `zeroize` features per `DEPENDENCIES.md §4`). When a
//! future phase needs signing / decapsulation surface, the secret-bundle
//! return type lives in a dedicated module that derives
//! `ZeroizeOnDrop`. See `derive.rs` for the audit trail.

pub mod derive;
// The PKCS#8 keyfile I/O does real filesystem I/O, so it needs `std`
// (not just `crypto`) — the no_std+crypto lane must exclude it.
#[cfg(all(feature = "crypto", feature = "std"))]
pub mod keyfile;
pub mod keyset;
#[cfg(feature = "crypto")]
pub mod secret;
pub mod thumbprint;

pub use keyset::{four_pubkey_ikm, KeySetBytes};
pub use thumbprint::{
    PubkeyThumbprint, ThumbprintError, ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN,
    PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS, X25519_PUBKEY_LEN,
};

#[cfg(feature = "crypto")]
pub use derive::derive_keyset_from_seed;
#[cfg(all(feature = "crypto", feature = "std"))]
pub use keyfile::{keyset_from_secrets, load_keyset, write_keyset, KeyfileError};
#[cfg(feature = "crypto")]
pub use keyset::KeySetTyped;
#[cfg(feature = "crypto")]
pub use secret::SecretKeyBundle;
