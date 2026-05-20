//! ORCHIDv2 IPv6 address derivation per **RFC 7343** —
//! `MESH_ROUTING.md §2.2`.
//!
//! ORCHIDv2 (`2001:20::/28`) gives a globally-coordinated prefix +
//! a 100-bit hash, sized for federation-scale collision resistance.
//! Selected when a network's threat model treats key collision under
//! birthday bound (~2⁴⁰ at RFC 4193's 80-bit IID) as inadequate.
//!
//! # Construction (RFC 7343 §4)
//!
//! 1. `ikm` = canonical four-pubkey concat (same input as the
//!    [`crate::identity::PubkeyThumbprint`]).
//! 2. `hash_input` = `Context_ID (16 bytes) ‖ ikm`.
//! 3. `digest` = `SHA-1(hash_input)`.
//! 4. Keep the leftmost 100 bits of `digest`.
//! 5. Prepend the ORCHIDv2 prefix `2001:20::/28` + 4-bit zero pad to
//!    produce a 128-bit address.
//!
//! # SHA-1 choice
//!
//! RFC 7343 §4 specifies SHA-1 by reference; the 100-bit truncation
//! is the operative collision-resistance bound (SHA-1's full output
//! isn't load-bearing here). A modernised SHA-256 variant would be
//! a future RFC; we match the RFC as written. See ADR-0039.

use alloc::vec::Vec;
use sha1::{Digest as _, Sha1};

use super::error::AddressError;
use super::iid::Ipv6Address;
use crate::identity::{four_pubkey_ikm, KeySetBytes};

/// First 4 bytes of the ORCHIDv2 prefix per RFC 7343 §3 (full
/// prefix is `2001:20::/28` — the leftmost 28 bits MUST be
/// `0x2001:0020` with the trailing 4 bits zero).
pub const ORCHIDV2_PREFIX_BYTES: [u8; 4] = [0x20, 0x01, 0x00, 0x20];
/// `2001:20::/28` — the leftmost 28 bits are the prefix.
pub const ORCHIDV2_PREFIX_BITS: usize = 28;
/// Bits of SHA-1 output kept in the ORCHIDv2 address.
pub const ORCHIDV2_HASH_LEN_BITS: usize = 100;

/// IANA Context Identifier per RFC 7343 §3 — 128 bits identifying
/// the application using ORCHID. For Prudent Mesh we use a
/// per-federation context (operator-assigned at network setup).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct OrchidContextId(pub [u8; 16]);

impl OrchidContextId {
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Derive a full 128-bit ORCHIDv2 IPv6 address per RFC 7343.
pub fn derive_address_orchidv2(
    context_id: OrchidContextId,
    keyset: &KeySetBytes,
) -> Result<Ipv6Address, AddressError> {
    let ikm = four_pubkey_ikm(
        &keyset.ed25519,
        &keyset.mldsa,
        &keyset.x25519,
        &keyset.mlkem,
    )?;
    let mut input: Vec<u8> = Vec::with_capacity(16 + ikm.len());
    input.extend_from_slice(context_id.as_bytes());
    input.extend_from_slice(&ikm);
    let digest: [u8; 20] = Sha1::digest(&input).into();

    // Build the 128-bit address: prefix (28 bits) ‖ digest[..100 bits].
    //
    // RFC 7343 §4 step 4: keep the leftmost 100 bits of the digest.
    // Layout in bytes:
    //   - bytes 0..3.5: prefix (`0x2001:0020`); the leftmost 28
    //     bits are `0x2001:0020`, and bits 28..32 are the high 4
    //     bits of the digest.
    //   - bytes 3.5..16: the remaining 96 bits of the digest's
    //     leftmost-100-bit slice.
    //
    // Concretely: bytes 0..3 = `0x20, 0x01, 0x00, 0x20`, byte 3's
    // low nibble = high nibble of digest[0], bytes 4..16 =
    // digest[0]'s low nibble + digest[1..13]'s leftmost 96 bits.
    //
    // Easier construction: write the prefix (4 bytes) verbatim, then
    // shift-and-paste the digest's leftmost 100 bits starting at
    // bit 28.
    let mut addr = [0u8; 16];
    // Prefix occupies bits 0..28. Bytes 0..3 are the high 24 bits.
    addr[0..3].copy_from_slice(&ORCHIDV2_PREFIX_BYTES[0..3]);
    // Byte 3's high nibble = `0x2` (the leftmost 4 bits of the
    // `0x20` byte in the /28 prefix); byte 3's low nibble = the high
    // nibble of digest[0] (the leftmost 4 bits of the 100-bit hash).
    let hash_hi_nibble = digest[0] >> 4;
    addr[3] = (ORCHIDV2_PREFIX_BYTES[3] & 0xF0) | hash_hi_nibble;
    // The remaining 96 bits of the 100-bit hash slice = digest[0]'s
    // low nibble ‖ digest[1..13]'s leftmost 96 bits.
    //
    // To produce bytes 4..16 we slide the digest left by 4 bits.
    let mut prev_low = digest[0] & 0x0F;
    for i in 0..12 {
        let cur = digest[i + 1];
        addr[4 + i] = (prev_low << 4) | (cur >> 4);
        prev_low = cur & 0x0F;
    }
    // The 12th byte's low nibble is bit 99..100; we want bits 96..100
    // = the LOW nibble of `digest[12]`. The loop above wrote byte 15
    // as (digest[11] & 0xF) << 4 | digest[12] >> 4 — i.e., bits
    // 92..100 of the 160-bit digest. That gives us the leftmost 100
    // bits of the hash spread across bits 28..128 of the address.
    Ok(Ipv6Address::new(addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    #[test]
    fn orchidv2_starts_with_2001_0020_prefix_28_bits() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let cid = OrchidContextId::new([0xAB; 16]);
        let addr = derive_address_orchidv2(cid, &ks).unwrap();
        let b = addr.as_bytes();
        assert_eq!(b[0], 0x20);
        assert_eq!(b[1], 0x01);
        assert_eq!(b[2], 0x00);
        // High nibble of byte 3 = 0x2 (rest of /28 prefix); low
        // nibble = first nibble of the 100-bit hash (variable).
        assert_eq!(b[3] & 0xF0, 0x20);
    }

    #[test]
    fn orchidv2_is_deterministic_for_same_context_id_and_keyset() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let cid = OrchidContextId::new([0xAB; 16]);
        let a = derive_address_orchidv2(cid, &ks).unwrap();
        let b = derive_address_orchidv2(cid, &ks).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn orchidv2_changes_with_context_id() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let cid1 = OrchidContextId::new([0xAB; 16]);
        let cid2 = OrchidContextId::new([0xCD; 16]);
        let a = derive_address_orchidv2(cid1, &ks).unwrap();
        let b = derive_address_orchidv2(cid2, &ks).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn orchidv2_changes_with_keyset() {
        let (typed_a, _) = derive_keyset_from_seed([0x11; 32]);
        let (typed_b, _) = derive_keyset_from_seed([0x22; 32]);
        let ks_a: KeySetBytes = (&typed_a).into();
        let ks_b: KeySetBytes = (&typed_b).into();
        let cid = OrchidContextId::new([0xAB; 16]);
        let a = derive_address_orchidv2(cid, &ks_a).unwrap();
        let b = derive_address_orchidv2(cid, &ks_b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn orchidv2_against_known_sha1_input() {
        // Lock the SHA-1(context_id ‖ ikm) → leftmost-100-bit slice
        // shape: hand-compute the expected high-bit pattern for a
        // fixed-seed keyset + context. If the digest's first byte is
        // `d0`, the high nibble appears in addr[3] low nibble and the
        // low nibble appears in addr[4] high nibble. This catches
        // off-by-one bit-shift bugs in the packing loop.
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let cid = OrchidContextId::new([0xAB; 16]);
        let addr = derive_address_orchidv2(cid, &ks).unwrap();

        let ikm = four_pubkey_ikm(&ks.ed25519, &ks.mldsa, &ks.x25519, &ks.mlkem).unwrap();
        let mut input = Vec::new();
        input.extend_from_slice(cid.as_bytes());
        input.extend_from_slice(&ikm);
        let digest: [u8; 20] = Sha1::digest(&input).into();
        // addr[3] low nibble == digest[0] high nibble
        assert_eq!(addr.as_bytes()[3] & 0x0F, digest[0] >> 4);
        // addr[4] high nibble == digest[0] low nibble
        assert_eq!((addr.as_bytes()[4] >> 4) & 0x0F, digest[0] & 0x0F);
        // addr[4] low nibble == digest[1] high nibble
        assert_eq!(addr.as_bytes()[4] & 0x0F, digest[1] >> 4);
    }
}
