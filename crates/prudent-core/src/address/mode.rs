//! Unified address-mode entry point.
//!
//! Networks operating under different addressing options
//! (`MESH_ROUTING.md §2.1` RFC 4193 vs §2.2 ORCHIDv2) call into
//! [`expected_address`] which dispatches by [`AddressMode`].
//! CGA Sec is a verify-side **modifier** (see [`super::cga`]); the
//! address itself is always one of the two modes.

use super::error::AddressError;
use super::iid::{derive_address_rfc4193, Ipv6Address, NetworkGid};
use super::orchidv2::{derive_address_orchidv2, OrchidContextId};
use crate::identity::KeySetBytes;

/// Which addressing scheme a network uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AddressMode {
    /// RFC 4193 ULA per `MESH_ROUTING.md §2.1`. The 40-bit Global
    /// ID identifies the network; the 80-bit IID derives from the
    /// member's four-pubkey identity via HKDF-SHA256.
    Rfc4193(NetworkGid),
    /// ORCHIDv2 per RFC 7343, `MESH_ROUTING.md §2.2`. The 128-bit
    /// Context Identifier identifies the federation; the 100-bit
    /// hash derives from the four-pubkey identity via SHA-1.
    Orchidv2(OrchidContextId),
}

/// Derive the expected 128-bit IPv6 address for a member identified
/// by `keyset` under the network's chosen [`AddressMode`].
///
/// Verifiers call this to confirm a presented credential's
/// `subject_keys` derives to the same address the peer used on the
/// QUIC connection — the **L15 mesh-side cross-binding check**.
pub fn expected_address(
    mode: AddressMode,
    keyset: &KeySetBytes,
) -> Result<Ipv6Address, AddressError> {
    match mode {
        AddressMode::Rfc4193(gid) => derive_address_rfc4193(gid, keyset),
        AddressMode::Orchidv2(cid) => derive_address_orchidv2(cid, keyset),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    #[test]
    fn dispatches_to_rfc4193() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let gid = NetworkGid::new([0xCA, 0xFE, 0xBA, 0xBE, 0x11]);
        let via_mode = expected_address(AddressMode::Rfc4193(gid), &ks).unwrap();
        let direct = derive_address_rfc4193(gid, &ks).unwrap();
        assert_eq!(via_mode, direct);
    }

    #[test]
    fn dispatches_to_orchidv2() {
        let (typed, _) = derive_keyset_from_seed([0x42; 32]);
        let ks: KeySetBytes = (&typed).into();
        let cid = OrchidContextId::new([0xAB; 16]);
        let via_mode = expected_address(AddressMode::Orchidv2(cid), &ks).unwrap();
        let direct = derive_address_orchidv2(cid, &ks).unwrap();
        assert_eq!(via_mode, direct);
    }
}
