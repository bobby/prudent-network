//! `Ipv6Prefix` — a canonical IPv6 address prefix (address bytes + length).
//!
//! Used by [`crate::routing::peer_advertisement::PeerAdvertisement`]'s
//! `federated_prefixes` (M5, scoped federation adverts): a node advertises the
//! peer-network prefixes it can reach across a federation boundary, so a member
//! whose destination falls in one routes toward that node — **without** the node
//! claiming the internet `is_gateway` role (which would blackhole `::/0` traffic
//! on a federation-only node). The prefix type is generic; the "federated"
//! meaning lives entirely in the advert field that carries a list of them.
//!
//! # Canonical form (L2)
//!
//! A prefix has exactly one byte encoding: `prefix_len ≤ 128`, and every bit
//! **below** the prefix length is zero. `fd00::/8` is `[0xfd, 0x00, …0]` at
//! `len = 8`; `[0xfd, 0x01, …]` at `len = 8` is rejected as non-canonical
//! rather than silently treated as `fd00::/8`. This keeps prefix equality a
//! byte comparison and denies a peer two spellings of the same federated route.

use super::error::AddressError;
use super::iid::Ipv6Address;

/// Number of bytes in an IPv6 address / the widest prefix.
const ADDR_LEN: usize = 16;

/// A canonical IPv6 prefix: the network bytes plus a bit-length in `0..=128`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Ipv6Prefix {
    /// The 16 prefix bytes with all host bits (below `prefix_len`) zeroed.
    prefix: [u8; ADDR_LEN],
    /// Prefix length in bits, `0..=128`.
    prefix_len: u8,
}

impl Ipv6Prefix {
    /// Build a prefix from raw bytes + length, **validating** canonical form:
    /// `prefix_len ≤ 128` and no host bits set. Use [`Self::masked`] to zero
    /// the host bits for the caller instead of rejecting.
    pub fn new(prefix: [u8; ADDR_LEN], prefix_len: u8) -> Result<Self, AddressError> {
        if prefix_len > 128 {
            return Err(AddressError::InvalidPrefixLen { len: prefix_len });
        }
        if !host_bits_zero(&prefix, prefix_len) {
            return Err(AddressError::NonCanonicalPrefix { prefix_len });
        }
        Ok(Self { prefix, prefix_len })
    }

    /// Build a prefix from raw bytes + length, **zeroing** any host bits (never
    /// fails except on `prefix_len > 128`). For constructing an advert from a
    /// possibly-unmasked source address.
    pub fn masked(mut prefix: [u8; ADDR_LEN], prefix_len: u8) -> Result<Self, AddressError> {
        if prefix_len > 128 {
            return Err(AddressError::InvalidPrefixLen { len: prefix_len });
        }
        mask_host_bits(&mut prefix, prefix_len);
        Ok(Self { prefix, prefix_len })
    }

    /// The 16 canonical prefix bytes (host bits zeroed).
    pub fn prefix_bytes(&self) -> &[u8; ADDR_LEN] {
        &self.prefix
    }

    /// The prefix length in bits (`0..=128`).
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Whether `addr` falls within this prefix (its leading `prefix_len` bits
    /// match). This is the per-prefix route-match used by the federation
    /// forwarding decision (M5): a destination in a peer's advertised prefix
    /// routes toward that peer.
    pub fn contains(&self, addr: &Ipv6Address) -> bool {
        let bytes = addr.as_bytes();
        let full = (self.prefix_len / 8) as usize;
        // Compare the whole bytes covered by the prefix.
        if self.prefix[..full] != bytes[..full] {
            return false;
        }
        // Compare the partial byte, if the prefix does not land on a byte
        // boundary.
        let rem = self.prefix_len % 8;
        if rem != 0 {
            let mask = 0xffu8 << (8 - rem);
            if (self.prefix[full] & mask) != (bytes[full] & mask) {
                return false;
            }
        }
        true
    }
}

/// True if every host bit (at or below `prefix_len`) in `bytes` is zero.
fn host_bits_zero(bytes: &[u8; ADDR_LEN], prefix_len: u8) -> bool {
    let full = (prefix_len / 8) as usize;
    let rem = prefix_len % 8;
    // The partial byte's low `8 - rem` bits must be zero.
    if rem != 0 {
        let host_mask = 0xffu8 >> rem; // low (8 - rem) bits set
        if bytes[full] & host_mask != 0 {
            return false;
        }
        // Bytes strictly after the partial byte must be all zero.
        bytes[full + 1..].iter().all(|&b| b == 0)
    } else {
        // Prefix lands on a byte boundary: all bytes from `full` on are host.
        bytes[full..].iter().all(|&b| b == 0)
    }
}

/// Zero every host bit (at or below `prefix_len`) in `bytes` in place.
fn mask_host_bits(bytes: &mut [u8; ADDR_LEN], prefix_len: u8) {
    let full = (prefix_len / 8) as usize;
    let rem = prefix_len % 8;
    if rem != 0 {
        let net_mask = 0xffu8 << (8 - rem); // high `rem` bits kept
        bytes[full] &= net_mask;
        for b in bytes[full + 1..].iter_mut() {
            *b = 0;
        }
    } else {
        for b in bytes[full..].iter_mut() {
            *b = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_len_over_128() {
        assert!(matches!(
            Ipv6Prefix::new([0; 16], 129),
            Err(AddressError::InvalidPrefixLen { len: 129 })
        ));
    }

    #[test]
    fn rejects_non_canonical_host_bits() {
        // /8 with the second byte set is non-canonical.
        let mut bytes = [0u8; 16];
        bytes[0] = 0xfd;
        bytes[1] = 0x01;
        assert!(matches!(
            Ipv6Prefix::new(bytes, 8),
            Err(AddressError::NonCanonicalPrefix { prefix_len: 8 })
        ));
    }

    #[test]
    fn accepts_canonical_slash_48() {
        // fd12:3456:789a::/48 — first 6 bytes network, rest zero.
        let mut bytes = [0u8; 16];
        bytes[..6].copy_from_slice(&[0xfd, 0x12, 0x34, 0x56, 0x78, 0x9a]);
        let p = Ipv6Prefix::new(bytes, 48).expect("canonical /48");
        assert_eq!(p.prefix_len(), 48);
    }

    #[test]
    fn masked_zeroes_host_bits() {
        let mut bytes = [0xffu8; 16];
        let p = Ipv6Prefix::masked(bytes, 48).expect("mask");
        // First 6 bytes kept (0xff), rest zeroed.
        assert_eq!(&p.prefix_bytes()[..6], &[0xff; 6]);
        assert!(p.prefix_bytes()[6..].iter().all(|&b| b == 0));
        // masked() of an unmasked input equals new() of the masked bytes.
        bytes[6..].iter_mut().for_each(|b| *b = 0);
        assert_eq!(p, Ipv6Prefix::new(bytes, 48).unwrap());
    }

    #[test]
    fn contains_matches_on_boundary_and_partial() {
        // /48 boundary case.
        let mut net = [0u8; 16];
        net[..6].copy_from_slice(&[0xfd, 0x12, 0x34, 0x56, 0x78, 0x9a]);
        let p = Ipv6Prefix::new(net, 48).unwrap();
        let mut inside = net;
        inside[7] = 0xbe;
        inside[15] = 0x01;
        assert!(p.contains(&Ipv6Address::new(inside)));
        let mut outside = net;
        outside[5] = 0x9b; // flips a network bit
        assert!(!p.contains(&Ipv6Address::new(outside)));

        // Partial-byte prefix (/7 — the Yggdrasil 0200::/7 range shape).
        let mut y = [0u8; 16];
        y[0] = 0x02;
        let yp = Ipv6Prefix::new(y, 7).unwrap();
        assert!(yp.contains(&Ipv6Address::new([0x03; 16])));
        assert!(!yp.contains(&Ipv6Address::new([0x04; 16])));
    }

    #[test]
    fn default_route_prefix_contains_everything() {
        let any = Ipv6Prefix::new([0; 16], 0).unwrap();
        assert!(any.contains(&Ipv6Address::new([0xff; 16])));
    }
}
