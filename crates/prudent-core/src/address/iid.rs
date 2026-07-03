//! RFC 4193 key-derived IPv6 IID + full address derivation per
//! `MESH_ROUTING.md §2.1`.
//!
//! Each network draws a random 40-bit Global ID (`NetworkGid`); the
//! prefix is `fd[GID]::/48`. Inside the `/48`, the 80-bit interface
//! ID is `HKDF-SHA256` over the canonical four-pubkey concatenation
//! (the same `ikm` as the `PubkeyThumbprint`, per the **L15 cross-
//! binding anchor** discipline).
//!
//! # Pinned constants (CLAUDE.md Key Constants)
//!
//! - `salt = network_GID ‖ "mesh-routing-v1-iid"`
//! - `ikm  = ed25519_pub ‖ ml-dsa-44_pub ‖ x25519_pub ‖ ml-kem-768_pub`
//! - `L    = 80 bits` (10 bytes)
//! - prefix: `fd[GID]::/48` (`RFC4193_PREFIX_BYTE = 0xFD`)
//!
//! Any drift in any of these breaks the L15 binding between admission-
//! side credentials and mesh-side IPv6 addresses.

use alloc::vec::Vec;

use hkdf::Hkdf;
use sha2::Sha256;

use super::error::AddressError;
use crate::identity::{four_pubkey_ikm, KeySetBytes};

/// Network Global ID — 40 bits per RFC 4193 §3.2.1. Each network
/// generates a fresh GID once at setup; the GID is then **stable
/// for the lifetime of the network**.
pub const NETWORK_GID_LEN_BYTES: usize = 5;

/// HKDF output length for the IID (80 bits = 10 bytes).
pub const RFC4193_IID_LEN_BITS: usize = 80;
/// Same as [`RFC4193_IID_LEN_BITS`] expressed in bytes.
pub const RFC4193_IID_LEN_BYTES: usize = RFC4193_IID_LEN_BITS / 8;

/// HKDF salt suffix — appended to the `NetworkGid` to produce the
/// full salt. Per `MESH_ROUTING.md §2.1` line 25 and `CLAUDE.md` Key
/// Constants.
pub const RFC4193_IID_SALT_SUFFIX: &[u8] = b"mesh-routing-v1-iid";

/// First byte of an `fd[GID]::/48` ULA prefix per RFC 4193 §3.
pub const RFC4193_PREFIX_BYTE: u8 = 0xFD;

/// 40-bit network identifier per RFC 4193 §3.2.1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct NetworkGid(pub [u8; NETWORK_GID_LEN_BYTES]);

impl NetworkGid {
    /// Construct from raw bytes.
    pub const fn new(bytes: [u8; NETWORK_GID_LEN_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 5-byte GID.
    pub fn as_bytes(&self) -> &[u8; NETWORK_GID_LEN_BYTES] {
        &self.0
    }
}

/// 80-bit IPv6 Interface ID derived from a member's four-pubkey
/// identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Ipv6Iid(pub [u8; RFC4193_IID_LEN_BYTES]);

impl Ipv6Iid {
    pub fn as_bytes(&self) -> &[u8; RFC4193_IID_LEN_BYTES] {
        &self.0
    }
}

/// Full 128-bit IPv6 address.
///
/// `Ord` + `PartialOrd` are derived over the inner `[u8; 16]` (lex
/// order = standard big-endian address comparison) — used as a
/// `BTreeMap` key by the address-to-thumbprint reverse index in
/// `prudent_mesh::peer::table::PeerTable` (Phase 2C.1, ADR-0048).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Ipv6Address(pub [u8; 16]);

impl Ipv6Address {
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// True when this address is an RFC 4193 Unique-Local Address
    /// (`fc00::/7`) — the space every Prudent mesh (a network's own
    /// `fd[GID]::/48` and every federated peer network's ULA) draws
    /// from, and which is by construction **not internet-routable**
    /// (RFC 4193 §4.3). Federation routing is bounded to this space
    /// (ADR-0082): a ULA destination is either routed federated or
    /// dropped — never handed to the internet gateway — and a non-ULA
    /// destination can never be captured by a federated-prefix advert.
    pub const fn is_unique_local(&self) -> bool {
        (self.0[0] & 0xfe) == 0xfc
    }
}

/// Compute the HKDF salt for a network's IID derivation:
/// `network_GID (5 bytes) ‖ "mesh-routing-v1-iid" (19 bytes)`.
fn hkdf_salt(gid: NetworkGid) -> Vec<u8> {
    let mut out = Vec::with_capacity(NETWORK_GID_LEN_BYTES + RFC4193_IID_SALT_SUFFIX.len());
    out.extend_from_slice(gid.as_bytes());
    out.extend_from_slice(RFC4193_IID_SALT_SUFFIX);
    out
}

/// Derive a member's 80-bit IPv6 IID from their four-pubkey
/// `KeySetBytes` per `MESH_ROUTING.md §2.1`.
///
/// Returns `AddressError::KeysetLengthMismatch` if any of the
/// four pubkeys has the wrong length (L7).
pub fn derive_iid_rfc4193(gid: NetworkGid, keyset: &KeySetBytes) -> Result<Ipv6Iid, AddressError> {
    let ikm = four_pubkey_ikm(
        &keyset.ed25519,
        &keyset.mldsa,
        &keyset.x25519,
        &keyset.mlkem,
    )?;
    let salt = hkdf_salt(gid);
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut iid = [0u8; RFC4193_IID_LEN_BYTES];
    // `Hkdf::expand` on a 10-byte output is well within the
    // HKDF-SHA256 single-block cap (32 bytes / 255×32 bytes); the
    // `Err` arm is statically unreachable for this length.
    hk.expand(b"", &mut iid).expect("HKDF expand to 10 bytes");
    Ok(Ipv6Iid(iid))
}

/// Build a full `fd[GID]::IID` address per RFC 4193.
///
/// Layout (16 bytes), where `NETWORK_GID_LEN_BYTES = 5`:
/// - byte 0:                       `0xFD`
/// - bytes 1..1 + 5 (= 1..6):      `NetworkGid` (5 bytes)
/// - bytes 1 + 5..16 (= 6..16):    IID (10 bytes)
pub fn derive_address_rfc4193(
    gid: NetworkGid,
    keyset: &KeySetBytes,
) -> Result<Ipv6Address, AddressError> {
    let iid = derive_iid_rfc4193(gid, keyset)?;
    let mut bytes = [0u8; 16];
    bytes[0] = RFC4193_PREFIX_BYTE;
    bytes[1..1 + NETWORK_GID_LEN_BYTES].copy_from_slice(gid.as_bytes());
    bytes[1 + NETWORK_GID_LEN_BYTES..].copy_from_slice(iid.as_bytes());
    Ok(Ipv6Address(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    #[test]
    fn is_unique_local_covers_exactly_fc00_slash_7() {
        // fc00::/7 = first byte 0xfc or 0xfd.
        let mut b = [0u8; 16];
        for (first, expect) in [
            (0xfdu8, true),  // the RFC 4193 locally-assigned half (all meshes)
            (0xfcu8, true),  // the reserved half — still ULA space
            (0xfeu8, false), // link-local neighbourhood
            (0x20u8, false), // global unicast (internet)
            (0x00u8, false), // includes ::/0 + the NAT64 64:ff9b::/96 well-known prefix
            (0xffu8, false), // multicast
        ] {
            b[0] = first;
            assert_eq!(
                Ipv6Address::new(b).is_unique_local(),
                expect,
                "first byte {first:#04x}"
            );
        }
    }

    #[test]
    fn iid_is_deterministic_for_same_gid_and_keyset() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let gid = NetworkGid::new([0xA1, 0xA2, 0xA3, 0xA4, 0xA5]);
        let iid1 = derive_iid_rfc4193(gid, &ks).unwrap();
        let iid2 = derive_iid_rfc4193(gid, &ks).unwrap();
        assert_eq!(iid1, iid2);
    }

    #[test]
    fn iid_changes_with_gid() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let gid1 = NetworkGid::new([0xA1; 5]);
        let gid2 = NetworkGid::new([0xB2; 5]);
        let iid1 = derive_iid_rfc4193(gid1, &ks).unwrap();
        let iid2 = derive_iid_rfc4193(gid2, &ks).unwrap();
        assert_ne!(iid1, iid2);
    }

    #[test]
    fn iid_changes_with_keyset() {
        let (typed_a, _) = derive_keyset_from_seed([0x11; 32]);
        let (typed_b, _) = derive_keyset_from_seed([0x22; 32]);
        let ks_a: KeySetBytes = (&typed_a).into();
        let ks_b: KeySetBytes = (&typed_b).into();
        let gid = NetworkGid::new([0xA1; 5]);
        let iid_a = derive_iid_rfc4193(gid, &ks_a).unwrap();
        let iid_b = derive_iid_rfc4193(gid, &ks_b).unwrap();
        assert_ne!(iid_a, iid_b);
    }

    #[test]
    fn full_address_has_fd_prefix_then_gid_then_iid() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let gid = NetworkGid::new([0xCA, 0xFE, 0xBA, 0xBE, 0x11]);
        let addr = derive_address_rfc4193(gid, &ks).unwrap();
        let bytes = addr.as_bytes();
        assert_eq!(bytes[0], 0xFD);
        assert_eq!(&bytes[1..6], &[0xCA, 0xFE, 0xBA, 0xBE, 0x11]);
        let iid = derive_iid_rfc4193(gid, &ks).unwrap();
        assert_eq!(&bytes[6..], iid.as_bytes());
    }

    #[test]
    fn wrong_length_keyset_field_returns_keyset_length_mismatch() {
        let mut ks = {
            let (typed, _) = derive_keyset_from_seed([0x42; 32]);
            KeySetBytes::from(&typed)
        };
        ks.mldsa.truncate(100); // bad length
        let gid = NetworkGid::new([0u8; 5]);
        let err = derive_iid_rfc4193(gid, &ks).unwrap_err();
        assert!(matches!(err, AddressError::KeysetLengthMismatch(_)));
    }
}
