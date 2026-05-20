//! CGA `Sec` proof-of-work verification per **RFC 3972** —
//! `MESH_ROUTING.md §2.2`.
//!
//! CGA Sec extends address-key binding with a brute-force-resistance
//! hash extension: the address generator searches for a 128-bit
//! `counter` such that `SHA-1(counter ‖ ikm)` has its leftmost
//! `16 * Sec` bits all zero. Verifiers cheaply check the PoW; the
//! cost is amortised once at address-generation time.
//!
//! # Scope (Phase 2A.0)
//!
//! This module ships the **verify** path only. PoW *generation* is
//! slow (expected ≥2⁴⁸ iterations at Sec=3) and an operator-side
//! task; it lives outside `prudent-core`'s "pure helpers, no I/O,
//! no work loops" discipline.
//!
//! # RFC 3972 §4 interpretation
//!
//! Step 2: "the leftmost 16*Sec bits of Hash2 MUST be zero." Lock
//! that interpretation here — count bits across bytes left-to-right.

use alloc::vec::Vec;
use sha1::{Digest as _, Sha1};

use super::error::AddressError;
use crate::identity::{four_pubkey_ikm, KeySetBytes};

/// Maximum `Sec` parameter per RFC 3972 §1 (3-bit field, valid
/// values `0..=7`). Sec=7 corresponds to a 112-bit zero-prefix
/// requirement on `Hash2` — operationally unfeasible to generate
/// today; we accept the value range that the spec allows even
/// though Sec=3 is the recommended ceiling.
pub const CGA_SEC_MAX: u8 = 7;

/// Each unit of `Sec` requires 16 leftmost-bit zeros in `Hash2`.
pub const CGA_HASH2_PREFIX_BITS_PER_SEC: usize = 16;

/// CGA `Sec` parameter — 3 bits per RFC 3972 §1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct CgaSec(u8);

impl CgaSec {
    /// Construct from a raw `u8`. Rejects values past
    /// [`CGA_SEC_MAX`] per RFC 3972 §1.
    pub fn new(value: u8) -> Result<Self, AddressError> {
        if value > CGA_SEC_MAX {
            return Err(AddressError::InvalidCgaSec {
                sec: value,
                max: CGA_SEC_MAX,
            });
        }
        Ok(Self(value))
    }

    pub fn value(self) -> u8 {
        self.0
    }

    /// Total leading-zero-bit count required in `Hash2`.
    pub fn required_zero_bits(self) -> usize {
        (self.0 as usize) * CGA_HASH2_PREFIX_BITS_PER_SEC
    }
}

/// 128-bit counter the address generator brute-forced to satisfy
/// the `Sec` PoW. RFC 3972 §4 step 3 names this the "Modifier."
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct CgaCounter(pub [u8; 16]);

impl CgaCounter {
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Verify the CGA `Sec` proof-of-work for a keyset + counter.
///
/// Returns `Ok(())` if `SHA-1(counter ‖ ikm)` has its leftmost
/// `16 * Sec` bits all zero; otherwise
/// `AddressError::CgaPowFailed`. With `Sec = 0` (no PoW) this is
/// a trivial pass.
pub fn verify_cga_sec(
    sec: CgaSec,
    counter: CgaCounter,
    keyset: &KeySetBytes,
) -> Result<(), AddressError> {
    let required = sec.required_zero_bits();
    if required == 0 {
        return Ok(());
    }
    let ikm = four_pubkey_ikm(
        &keyset.ed25519,
        &keyset.mldsa,
        &keyset.x25519,
        &keyset.mlkem,
    )?;
    let mut input: Vec<u8> = Vec::with_capacity(16 + ikm.len());
    input.extend_from_slice(counter.as_bytes());
    input.extend_from_slice(&ikm);
    let digest: [u8; 20] = Sha1::digest(&input).into();

    // Count leading zero bits.
    let mut zeros: usize = 0;
    for byte in &digest {
        if *byte == 0 {
            zeros += 8;
            if zeros >= required {
                break;
            }
        } else {
            zeros += byte.leading_zeros() as usize;
            break;
        }
    }
    if zeros >= required {
        Ok(())
    } else {
        Err(AddressError::CgaPowFailed {
            expected_zero_bits: required,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    #[test]
    fn sec_new_rejects_above_max() {
        assert!(CgaSec::new(8).is_err());
        for v in 0..=CGA_SEC_MAX {
            assert_eq!(CgaSec::new(v).unwrap().value(), v);
        }
    }

    #[test]
    fn required_zero_bits_is_16_times_sec() {
        for v in 0..=CGA_SEC_MAX {
            let s = CgaSec::new(v).unwrap();
            assert_eq!(s.required_zero_bits(), 16 * v as usize);
        }
    }

    #[test]
    fn sec_zero_always_verifies() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let sec0 = CgaSec::new(0).unwrap();
        verify_cga_sec(sec0, CgaCounter::new([0u8; 16]), &ks).expect("Sec=0 trivially passes");
        verify_cga_sec(sec0, CgaCounter::new([0xFFu8; 16]), &ks)
            .expect("Sec=0 with any counter still passes");
    }

    /// Brute-force a small CGA Sec=1 PoW (16 leading zero bits =
    /// expected ~65k iterations). Locks the verify-side
    /// leading-zero-bit count interpretation.
    #[test]
    fn sec_one_verifies_with_brute_forced_counter() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let sec1 = CgaSec::new(1).unwrap();

        // Brute force a counter where SHA-1(counter ‖ ikm) starts
        // with two zero bytes.
        let mut counter_bytes = [0u8; 16];
        let mut iter: u64 = 0;
        let counter = loop {
            counter_bytes[..8].copy_from_slice(&iter.to_be_bytes());
            let cc = CgaCounter::new(counter_bytes);
            if verify_cga_sec(sec1, cc, &ks).is_ok() {
                break cc;
            }
            iter += 1;
            if iter > 1_000_000 {
                panic!("did not find Sec=1 counter in 1M iterations — coin-flip says ~99.99% chance of finding one");
            }
        };
        // The found counter MUST also verify on a re-check.
        verify_cga_sec(sec1, counter, &ks).expect("re-verify");
    }

    #[test]
    fn nonmatching_counter_at_sec_one_returns_pow_failed() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let sec1 = CgaSec::new(1).unwrap();

        // ADR-0040 review follow-up: rather than picking ONE counter
        // and tolerating a silent 1/65536 false-pass via
        // `if let Err(..)`, scan a deterministic prefix of counter
        // values (0..=15). At Sec=1 (16 zero bits required) the
        // probability that ALL 16 of these counters satisfy is
        // (1/65536)^16 ≈ 10^-77 — for practical purposes, zero.
        //
        // The first counter that fails MUST fail with the
        // `CgaPowFailed { expected_zero_bits: 16 }` variant (not
        // some other AddressError variant like a length mismatch),
        // pinning that the verify path's error discrimination is
        // intact.
        let mut found = false;
        for c in 0u128..16 {
            let counter = CgaCounter::new(c.to_be_bytes());
            match verify_cga_sec(sec1, counter, &ks) {
                Err(AddressError::CgaPowFailed {
                    expected_zero_bits: 16,
                }) => {
                    found = true;
                    break;
                }
                Err(other) => panic!(
                    "counter {c} failed but with wrong variant: {other:?} (expected CgaPowFailed {{ expected_zero_bits: 16 }})"
                ),
                Ok(()) => continue, // 1/65536 prior; try the next counter.
            }
        }
        assert!(
            found,
            "16 consecutive counters all satisfied Sec=1 under a fixed keyset — probability ~10^-77; the verify_cga_sec path or keygen pipeline has regressed"
        );
    }

    #[test]
    fn keyset_length_mismatch_propagates_for_sec_above_zero() {
        let mut ks = {
            let (typed, _) = derive_keyset_from_seed([0x42; 32]);
            KeySetBytes::from(&typed)
        };
        ks.mldsa.truncate(100);
        let sec1 = CgaSec::new(1).unwrap();
        let err = verify_cga_sec(sec1, CgaCounter::new([0u8; 16]), &ks).unwrap_err();
        assert!(matches!(err, AddressError::KeysetLengthMismatch(_)));
    }
}
