//! [`PubkeyThumbprint`] — the SHA-256 thumbprint over four pubkeys per
//! `PROTOCOLS §4.1`.
//!
//! # Component pubkey byte budget
//!
//! | Component | Length | Standard |
//! |-----------|-------:|----------|
//! | Ed25519 verifying key   |   32 | RFC 8032 |
//! | ML-DSA-44 verifying key | 1312 | FIPS 204 |
//! | X25519 public key       |   32 | RFC 7748 |
//! | ML-KEM-768 encapsulation key | 1184 | FIPS 203 |
//! | **Total pre-SHA-256** | **2560** | |
//!
//! # Concatenation order is load-bearing
//!
//! `Ed25519 ‖ ML-DSA-44 ‖ X25519 ‖ ML-KEM-768` is fixed. Any reordering
//! produces a different thumbprint and breaks cross-protocol identity
//! binding (admission VC subject ↔ mesh-routing IPv6 IID ↔ root-election
//! ID). The [`PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS`] locked vector at
//! the bottom of this module is the L5 cross-language canary for this
//! order.

use alloc::format;
use alloc::string::String;
use core::fmt;

use sha2::{Digest, Sha256};

/// Length in bytes of an Ed25519 verifying key.
pub const ED25519_PUBKEY_LEN: usize = 32;
/// Length in bytes of an ML-DSA-44 verifying key.
pub const MLDSA44_PUBKEY_LEN: usize = 1312;
/// Length in bytes of an X25519 public key.
pub const X25519_PUBKEY_LEN: usize = 32;
/// Length in bytes of an ML-KEM-768 encapsulation key.
pub const MLKEM768_PUBKEY_LEN: usize = 1184;

/// Pre-SHA-256 concatenation length: `ED25519 + MLDSA44 + X25519 + MLKEM768`.
pub const PUBKEY_CONCAT_LEN: usize =
    ED25519_PUBKEY_LEN + MLDSA44_PUBKEY_LEN + X25519_PUBKEY_LEN + MLKEM768_PUBKEY_LEN;

/// Sanity-check the byte budget at compile time. If the four component
/// length constants drift, this assertion fails before any user code runs.
const _: () = assert!(
    PUBKEY_CONCAT_LEN == 2560,
    "PROTOCOLS §4.1 byte budget drifted"
);

/// L5 locked vector: the thumbprint computed over all-zero pubkey
/// stand-ins of the spec'd lengths
/// (`[0u8; 32 + 1312 + 32 + 1184] = [0u8; 2560]`).
///
/// **External witness.** This 32-byte literal is an *external witness* —
/// it was verified against an independent SHA-256 implementation
/// (Python's `hashlib`) and pinned here verbatim:
///
/// ```text
/// python3 -c "import hashlib; print(hashlib.sha256(b'\\x00' * 2560).hexdigest())"
/// 8ce8ba8e726ee8925e6560d86ac35be1097691d1cfac888e6bd20e804ea9eb15
/// ```
///
/// See `crates/identity/tests/witness_check.md` for the replay command.
///
/// **Self-circularity caveat.** The runtime test
/// `locked_vector_all_zero_stand_ins` below recomputes the thumbprint
/// via [`PubkeyThumbprint::from_pubkeys`] and asserts equality with this
/// constant. That catches *Rust-side drift* in the concatenation order
/// or component lengths, but does NOT validate the initial SHA-256
/// computation — the hand-typed bytes above are the authoritative
/// source. A future Python or Go conformance suite reproducing this
/// vector byte-for-byte closes the loop.
pub const PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS: [u8; 32] = [
    0x8c, 0xe8, 0xba, 0x8e, 0x72, 0x6e, 0xe8, 0x92, 0x5e, 0x65, 0x60, 0xd8, 0x6a, 0xc3, 0x5b, 0xe1,
    0x09, 0x76, 0x91, 0xd1, 0xcf, 0xac, 0x88, 0x8e, 0x6b, 0xd2, 0x0e, 0x80, 0x4e, 0xa9, 0xeb, 0x15,
];

/// Errors returned by [`PubkeyThumbprint::from_pubkeys`] when an input
/// pubkey buffer has the wrong length (lesson L7).
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ThumbprintError {
    /// One of the input pubkey buffers had the wrong length. The
    /// `expected` and `actual` fields name the slot.
    WrongLength {
        which: PubkeySlot,
        expected: usize,
        actual: usize,
    },
}

impl fmt::Debug for ThumbprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ThumbprintError::WrongLength {
                which,
                expected,
                actual,
            } => write!(
                f,
                "ThumbprintError::WrongLength {{ which: {which:?}, expected: {expected}, actual: {actual} }}"
            ),
        }
    }
}

impl fmt::Display for ThumbprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ThumbprintError::WrongLength {
                which,
                expected,
                actual,
            } => write!(
                f,
                "pubkey {which:?} has wrong length: expected {expected} bytes, got {actual}"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ThumbprintError {}

/// Tag for which pubkey slot mismatched length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PubkeySlot {
    Ed25519,
    MlDsa44,
    X25519,
    MlKem768,
}

/// The 32-byte SHA-256 thumbprint over the four-pubkey concatenation
/// from `PROTOCOLS §4.1`.
///
/// `Hash + Ord + PartialOrd` derive from the raw bytes — lex-min over
/// the 32 bytes is the deterministic elected-root tiebreaker in
/// `MESH_ROUTING §3.4`.
///
/// **L3 + L9.** The inner type is `[u8; 32]`, never `Vec<u8>`. dCBOR
/// encodes `Vec<u8>` as `Array<uint>`; sim-actor never serialises the
/// thumbprint itself, but a porter who casually swaps to `Vec<u8>` is
/// one PR away from cross-crate contamination. The full 32 bytes are
/// the security-grade identifier; truncating for log-readability via
/// [`PubkeyThumbprint::short_hex`] is fine, truncating for any
/// authority gate is not.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct PubkeyThumbprint(pub [u8; 32]);

impl PubkeyThumbprint {
    /// Borrow the raw bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Consume and return the raw bytes.
    #[inline]
    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Compute the thumbprint over four pubkey byte buffers in the
    /// canonical order `Ed25519 ‖ ML-DSA-44 ‖ X25519 ‖ ML-KEM-768`.
    ///
    /// Each buffer's length is validated at the boundary (lesson L7):
    /// silent acceptance of wrong-length input would let a caller bug
    /// produce a valid-looking but wrong thumbprint without warning.
    pub fn from_pubkeys(
        ed25519: &[u8],
        mldsa: &[u8],
        x25519: &[u8],
        mlkem: &[u8],
    ) -> Result<Self, ThumbprintError> {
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
        let mut hasher = Sha256::new();
        hasher.update(ed25519);
        hasher.update(mldsa);
        hasher.update(x25519);
        hasher.update(mlkem);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(PubkeyThumbprint(out))
    }

    /// First 8 hex characters of the thumbprint, for log lines.
    ///
    /// **Lesson L9.** Never use this truncation for any security gate.
    /// It is a *log-readability* projection, not an identifier.
    pub fn short_hex(&self) -> String {
        let mut out = String::with_capacity(8);
        for b in &self.0[..4] {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }
}

impl fmt::Debug for PubkeyThumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show a hex prefix for log-readability; consumers that need the
        // full bytes call `as_bytes()`.
        write!(
            f,
            "PubkeyThumbprint(0x{:02x}{:02x}{:02x}{:02x}…)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L5 locked vector: thumbprint over all-zero pubkey stand-ins of
    /// the spec'd lengths. If this fails on a port, the concatenation
    /// order or the component lengths are wrong.
    #[test]
    fn locked_vector_all_zero_stand_ins() {
        let ed = [0u8; ED25519_PUBKEY_LEN];
        let ml = vec![0u8; MLDSA44_PUBKEY_LEN];
        let x = [0u8; X25519_PUBKEY_LEN];
        let mk = vec![0u8; MLKEM768_PUBKEY_LEN];
        let thumb = PubkeyThumbprint::from_pubkeys(&ed, &ml, &x, &mk).expect("lengths are correct");
        assert_eq!(
            thumb.0, PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS,
            "PROTOCOLS §4.1 thumbprint order/lengths mismatch — see ADR-0002 §1 + §8 and witness_check.md"
        );
    }

    #[test]
    fn from_pubkeys_rejects_short_ed25519() {
        let short_ed = [0u8; ED25519_PUBKEY_LEN - 1];
        let ml = vec![0u8; MLDSA44_PUBKEY_LEN];
        let x = [0u8; X25519_PUBKEY_LEN];
        let mk = vec![0u8; MLKEM768_PUBKEY_LEN];
        let err = PubkeyThumbprint::from_pubkeys(&short_ed, &ml, &x, &mk).unwrap_err();
        match err {
            ThumbprintError::WrongLength {
                which: PubkeySlot::Ed25519,
                expected,
                actual,
            } => {
                assert_eq!(expected, ED25519_PUBKEY_LEN);
                assert_eq!(actual, ED25519_PUBKEY_LEN - 1);
            }
            _ => panic!("expected WrongLength for Ed25519, got {err:?}"),
        }
    }

    #[test]
    fn from_pubkeys_rejects_long_mldsa() {
        let ed = [0u8; ED25519_PUBKEY_LEN];
        let ml = vec![0u8; MLDSA44_PUBKEY_LEN + 1];
        let x = [0u8; X25519_PUBKEY_LEN];
        let mk = vec![0u8; MLKEM768_PUBKEY_LEN];
        let err = PubkeyThumbprint::from_pubkeys(&ed, &ml, &x, &mk).unwrap_err();
        assert!(matches!(
            err,
            ThumbprintError::WrongLength {
                which: PubkeySlot::MlDsa44,
                ..
            }
        ));
    }

    #[test]
    fn from_pubkeys_rejects_short_x25519() {
        let ed = [0u8; ED25519_PUBKEY_LEN];
        let ml = vec![0u8; MLDSA44_PUBKEY_LEN];
        let x = [0u8; X25519_PUBKEY_LEN - 1];
        let mk = vec![0u8; MLKEM768_PUBKEY_LEN];
        let err = PubkeyThumbprint::from_pubkeys(&ed, &ml, &x, &mk).unwrap_err();
        assert!(matches!(
            err,
            ThumbprintError::WrongLength {
                which: PubkeySlot::X25519,
                ..
            }
        ));
    }

    #[test]
    fn from_pubkeys_rejects_long_mlkem() {
        let ed = [0u8; ED25519_PUBKEY_LEN];
        let ml = vec![0u8; MLDSA44_PUBKEY_LEN];
        let x = [0u8; X25519_PUBKEY_LEN];
        let mk = vec![0u8; MLKEM768_PUBKEY_LEN + 1];
        let err = PubkeyThumbprint::from_pubkeys(&ed, &ml, &x, &mk).unwrap_err();
        assert!(matches!(
            err,
            ThumbprintError::WrongLength {
                which: PubkeySlot::MlKem768,
                ..
            }
        ));
    }

    #[test]
    fn order_matters_swapping_ed25519_with_x25519() {
        // Same component bytes but swap the ed25519 ↔ x25519 buffers
        // (both 32-byte slots). Different concatenation order → different
        // thumbprint. The mldsa and mlkem slots stay byte-identical.
        let ed_a = [1u8; ED25519_PUBKEY_LEN];
        let x_a = [3u8; X25519_PUBKEY_LEN];
        let ml = vec![2u8; MLDSA44_PUBKEY_LEN];
        let mk = vec![4u8; MLKEM768_PUBKEY_LEN];

        let thumb_a = PubkeyThumbprint::from_pubkeys(&ed_a, &ml, &x_a, &mk).unwrap();
        // Swap the 32-byte slots.
        let thumb_b = PubkeyThumbprint::from_pubkeys(&x_a, &ml, &ed_a, &mk).unwrap();
        assert_ne!(thumb_a, thumb_b, "order must matter (ed25519 ↔ x25519)");
    }

    #[test]
    fn short_hex_is_8_chars() {
        let t = PubkeyThumbprint([0xAB; 32]);
        assert_eq!(t.short_hex(), "abababab");
    }

    #[test]
    fn as_bytes_and_into_bytes_roundtrip() {
        let raw = [7u8; 32];
        let t = PubkeyThumbprint(raw);
        assert_eq!(t.as_bytes(), &raw);
        assert_eq!(t.into_bytes(), raw);
    }

    #[test]
    fn debug_prints_hex_prefix() {
        let t = PubkeyThumbprint([
            0x08, 0x73, 0x8c, 0xd1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ]);
        let s = format!("{t:?}");
        assert!(s.starts_with("PubkeyThumbprint(0x08738cd1"), "got {s}");
    }
}
