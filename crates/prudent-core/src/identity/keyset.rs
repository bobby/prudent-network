//! Four-pubkey [`KeySetBytes`] and (under feature `crypto`)
//! [`KeySetTyped`].
//!
//! # Two shapes — both are public surface
//!
//! * [`KeySetBytes`] is feature-free and carries raw `[u8; 32]` /
//!   `Vec<u8>` buffers in the canonical concatenation order. Every
//!   consumer that does not call the keygen crates directly can hold
//!   this shape.
//! * [`KeySetTyped`] is gated behind `crypto` and holds the four
//!   crypto crates' verifying / public key types. It is the natural
//!   shape for consumers that already parse keys through those crates.
//!
//! # Zeroize posture (lesson L10)
//!
//! Both `KeySetBytes` and `KeySetTyped` hold **PUBLIC** key material
//! only. There is no `Zeroize` derive on either, by design — public
//! keys are not secret. Secret-key types are intentionally *not* part of
//! this crate's surface in Phase 0. When a future phase needs signing
//! or decapsulation, secret material lives in a dedicated module with
//! `ZeroizeOnDrop` derives.
//!
//! # Spec-check: the two shapes produce byte-identical thumbprint input
//!
//! `KeySetTyped::thumbprint()` projects to the same four byte buffers
//! that `KeySetBytes::thumbprint()` consumes. The unit test
//! `typed_and_bytes_produce_identical_thumbprint` asserts this; it is
//! the L15 invariant for the typed/bytes split.

use alloc::vec::Vec;

use super::thumbprint::{PubkeyThumbprint, ThumbprintError, ED25519_PUBKEY_LEN, X25519_PUBKEY_LEN};

/// The four-pubkey member identity as raw byte buffers, in the canonical
/// concatenation order from `PROTOCOLS §4.1`.
///
/// `mldsa` is owned `Vec<u8>` (1312 bytes) and `mlkem` is owned
/// `Vec<u8>` (1184 bytes) because const generic 4-figure sizes are
/// more friction than the simplicity is worth at this layer. Length
/// invariants are checked at thumbprint computation time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeySetBytes {
    /// 32 bytes — Ed25519 verifying key.
    pub ed25519: [u8; ED25519_PUBKEY_LEN],
    /// 1312 bytes — ML-DSA-44 encoded verifying key.
    pub mldsa: Vec<u8>,
    /// 32 bytes — X25519 public key.
    pub x25519: [u8; X25519_PUBKEY_LEN],
    /// 1184 bytes — ML-KEM-768 encapsulation key (encoded form).
    pub mlkem: Vec<u8>,
}

impl KeySetBytes {
    /// Compute the four-pubkey thumbprint per `PROTOCOLS §4.1`.
    ///
    /// Returns an error if any pubkey buffer has the wrong length
    /// (lesson L7). For keysets that were constructed inside this
    /// module's [`derive_keyset_from_seed`](super::derive_keyset_from_seed)
    /// pipeline, the lengths are guaranteed correct; for keysets built
    /// by external code, the validation runs at the boundary.
    pub fn thumbprint(&self) -> Result<PubkeyThumbprint, ThumbprintError> {
        PubkeyThumbprint::from_pubkeys(&self.ed25519, &self.mldsa, &self.x25519, &self.mlkem)
    }

    /// Produce the canonical four-pubkey concatenation per
    /// `PROTOCOLS §4.1` — `ed25519 ‖ mldsa ‖ x25519 ‖ mlkem` — with
    /// per-field length validation (L7).
    ///
    /// This is the **L15 cross-binding anchor input**: every Prudent
    /// artifact that hashes the four-pubkey identity (the thumbprint
    /// SHA-256, the mesh-routing IID HKDF, future address-derivation
    /// modes) reads from this exact byte string. Drift in the
    /// concatenation order between thumbprint + mesh address layers
    /// would silently break L15 — keeping one helper is the
    /// load-bearing discipline.
    ///
    /// Allocates one `Vec<u8>` of length 32 + 1312 + 32 + 1184 =
    /// 2560 bytes. Hot-path consumers ([`PubkeyThumbprint::from_pubkeys`])
    /// stream into SHA-256 directly without going through this
    /// helper; address-side consumers ([`crate::address`]) call it
    /// to feed HKDF.
    pub fn four_pubkey_ikm(&self) -> Result<Vec<u8>, ThumbprintError> {
        four_pubkey_ikm(&self.ed25519, &self.mldsa, &self.x25519, &self.mlkem)
    }
}

/// Free-function form of [`KeySetBytes::four_pubkey_ikm`] for callers
/// that hold the four byte slices directly (e.g. tests + the address
/// generator). Runs the same per-field length validation (L7).
pub fn four_pubkey_ikm(
    ed25519: &[u8],
    mldsa: &[u8],
    x25519: &[u8],
    mlkem: &[u8],
) -> Result<Vec<u8>, ThumbprintError> {
    use super::thumbprint::{
        PubkeySlot, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN,
    };
    if ed25519.len() != ED25519_PUBKEY_LEN {
        return Err(ThumbprintError::WrongLength {
            which: PubkeySlot::Ed25519,
            expected: ED25519_PUBKEY_LEN,
            actual: ed25519.len(),
        });
    }
    if mldsa.len() != MLDSA44_PUBKEY_LEN {
        return Err(ThumbprintError::WrongLength {
            which: PubkeySlot::MlDsa44,
            expected: MLDSA44_PUBKEY_LEN,
            actual: mldsa.len(),
        });
    }
    if x25519.len() != X25519_PUBKEY_LEN {
        return Err(ThumbprintError::WrongLength {
            which: PubkeySlot::X25519,
            expected: X25519_PUBKEY_LEN,
            actual: x25519.len(),
        });
    }
    if mlkem.len() != MLKEM768_PUBKEY_LEN {
        return Err(ThumbprintError::WrongLength {
            which: PubkeySlot::MlKem768,
            expected: MLKEM768_PUBKEY_LEN,
            actual: mlkem.len(),
        });
    }
    let mut out = Vec::with_capacity(
        ED25519_PUBKEY_LEN + MLDSA44_PUBKEY_LEN + X25519_PUBKEY_LEN + MLKEM768_PUBKEY_LEN,
    );
    out.extend_from_slice(ed25519);
    out.extend_from_slice(mldsa);
    out.extend_from_slice(x25519);
    out.extend_from_slice(mlkem);
    Ok(out)
}

/// Four-pubkey member identity carrying the crypto crates' typed
/// public/verifying-key structs. Only available with the `crypto`
/// feature, because constructing these requires the underlying crypto
/// crates to be in the dependency graph.
#[cfg(feature = "crypto")]
#[derive(Clone)]
pub struct KeySetTyped {
    /// Ed25519 verifying key.
    pub ed25519: ed25519_dalek::VerifyingKey,
    /// ML-DSA-44 verifying key.
    pub mldsa: ml_dsa::VerifyingKey<ml_dsa::MlDsa44>,
    /// X25519 public key.
    pub x25519: x25519_dalek::PublicKey,
    /// ML-KEM-768 encapsulation key.
    pub mlkem: ml_kem::EncapsulationKey768,
}

#[cfg(feature = "crypto")]
impl KeySetTyped {
    /// Project to four byte buffers and compute the thumbprint.
    ///
    /// **L15 invariant.** This MUST produce the same input to SHA-256
    /// that [`KeySetBytes::thumbprint`] produces for the same underlying
    /// key material. The unit test
    /// `typed_and_bytes_produce_identical_thumbprint` is the canary.
    pub fn thumbprint(&self) -> PubkeyThumbprint {
        let bytes = KeySetBytes::from(self);
        // INVARIANT: the typed→bytes projection by construction produces
        // canonical lengths; if `from_pubkeys` rejects, the encode
        // contract on the underlying crypto crates is broken (an
        // implementation-level bug, not user-facing).
        bytes
            .thumbprint()
            .expect("typed→bytes projection produces canonical pubkey lengths")
    }
}

#[cfg(feature = "crypto")]
impl From<&KeySetTyped> for KeySetBytes {
    fn from(typed: &KeySetTyped) -> Self {
        use super::thumbprint::{MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN};
        use ml_kem::KeyExport as _;
        let ed25519: [u8; ED25519_PUBKEY_LEN] = typed.ed25519.to_bytes();
        let mldsa: Vec<u8> = typed.mldsa.encode().as_slice().to_vec();
        let x25519: [u8; X25519_PUBKEY_LEN] = typed.x25519.to_bytes();
        let mlkem: Vec<u8> = typed.mlkem.to_bytes().as_slice().to_vec();
        debug_assert_eq!(mldsa.len(), MLDSA44_PUBKEY_LEN);
        debug_assert_eq!(mlkem.len(), MLKEM768_PUBKEY_LEN);
        KeySetBytes {
            ed25519,
            mldsa,
            x25519,
            mlkem,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::thumbprint::{MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN};
    use super::*;

    #[test]
    fn bytes_thumbprint_matches_locked_vector() {
        let ks = KeySetBytes {
            ed25519: [0u8; ED25519_PUBKEY_LEN],
            mldsa: vec![0u8; MLDSA44_PUBKEY_LEN],
            x25519: [0u8; X25519_PUBKEY_LEN],
            mlkem: vec![0u8; MLKEM768_PUBKEY_LEN],
        };
        let thumb = ks.thumbprint().expect("canonical lengths");
        assert_eq!(
            thumb.0,
            super::super::thumbprint::PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS
        );
    }

    #[test]
    fn bytes_thumbprint_surfaces_length_error() {
        let ks = KeySetBytes {
            ed25519: [0u8; ED25519_PUBKEY_LEN],
            mldsa: vec![0u8; MLDSA44_PUBKEY_LEN + 4],
            x25519: [0u8; X25519_PUBKEY_LEN],
            mlkem: vec![0u8; MLKEM768_PUBKEY_LEN],
        };
        assert!(ks.thumbprint().is_err());
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn typed_and_bytes_produce_identical_thumbprint() {
        // L15 canary: the typed and byte paths must produce the same
        // SHA-256 input for the same key material.
        let (typed, _secrets) = super::super::derive_keyset_from_seed([42u8; 32]);
        let from_typed: PubkeyThumbprint = typed.thumbprint();
        let bytes: KeySetBytes = KeySetBytes::from(&typed);
        let from_bytes: PubkeyThumbprint = bytes.thumbprint().expect("canonical lengths");
        assert_eq!(
            from_typed, from_bytes,
            "L15: typed→thumbprint and bytes→thumbprint diverged"
        );
    }
}
