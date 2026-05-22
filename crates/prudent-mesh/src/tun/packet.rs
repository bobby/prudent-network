//! IPv6 packet header parsing helpers for the TUN ingress path
//! (Phase 2C.5, ADR-0052).
//!
//! `MESH_ROUTING.md §4.4` step 4 — outbound: the mesh runtime reads an
//! IPv6 datagram from the TUN device, extracts the destination address
//! from bytes 24..40 of the header, and reverse-derives the peer
//! thumbprint via [`crate::peer::PeerTable::find_by_address`].
//!
//! This module owns the minimum-viable IPv6 parse: enough to extract
//! source + destination addresses and validate the version nibble.
//! Application-layer dissection (TCP / UDP / ICMP6) is the kernel's
//! job once the packet is back on the wire; the mesh stays at IPv6
//! layer 3.
//!
//! # Wire layout
//!
//! ```text
//!   0       7      15      23      31
//!  ┌───────┬───────┬───────────────┐
//!  │ ver+tc│       Flow Label      │   ← byte 0 high nibble: version
//!  ├───────┴───────┬───────┬───────┤
//!  │ Payload Length│ NxtHdr│ Limit │
//!  ├───────────────┴───────┴───────┤
//!  │                               │
//!  │       Source Address          │   ← bytes 8..24
//!  │           (16 B)              │
//!  │                               │
//!  ├───────────────────────────────┤
//!  │                               │
//!  │       Destination Address     │   ← bytes 24..40
//!  │           (16 B)              │
//!  │                               │
//!  └───────────────────────────────┘
//! ```

use prudent_core::address::Ipv6Address;
use thiserror::Error;

/// Length of an IPv6 base header (RFC 8200 §3). Mirrors
/// [`prudent_core::routing::framing::IPV6_HEADER_MIN_LEN`].
pub const IPV6_HEADER_LEN: usize = 40;

/// IPv6 version-nibble value (the high 4 bits of byte 0).
pub const IPV6_VERSION: u8 = 6;

/// Errors returned by the parsing helpers (L11).
#[derive(Debug, Eq, PartialEq, Error)]
pub enum PacketParseError {
    /// Packet too short to contain a complete IPv6 header.
    #[error("packet length {len} below IPv6 header floor {min}", min = IPV6_HEADER_LEN)]
    TooShort { len: usize },

    /// Packet's leading version nibble is not 6.
    #[error("packet version nibble {nibble} is not IPv6")]
    WrongVersion { nibble: u8 },
}

/// Validate that `packet` is at least a complete IPv6 header and
/// carries `version=6` in the leading nibble. Returns the version
/// nibble on success (always 6).
pub fn check_ipv6_header(packet: &[u8]) -> Result<u8, PacketParseError> {
    if packet.len() < IPV6_HEADER_LEN {
        return Err(PacketParseError::TooShort { len: packet.len() });
    }
    let nibble = packet[0] >> 4;
    if nibble != IPV6_VERSION {
        return Err(PacketParseError::WrongVersion { nibble });
    }
    Ok(nibble)
}

/// Extract the IPv6 destination address (bytes 24..40 of the header).
pub fn parse_destination(packet: &[u8]) -> Result<Ipv6Address, PacketParseError> {
    check_ipv6_header(packet)?;
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&packet[24..40]);
    Ok(Ipv6Address(bytes))
}

/// Extract the IPv6 source address (bytes 8..24 of the header).
pub fn parse_source(packet: &[u8]) -> Result<Ipv6Address, PacketParseError> {
    check_ipv6_header(packet)?;
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&packet[8..24]);
    Ok(Ipv6Address(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal-but-well-formed IPv6 packet: 40-byte header, version
    /// nibble 6, source `fd00::1`, destination `fd00::2`, then 0
    /// payload bytes.
    fn well_formed_ipv6() -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HEADER_LEN];
        p[0] = 0x60; // version=6, traffic class=0
                     // Payload length: 0
                     // Next header: 59 (no next header)
        p[6] = 59;
        // Hop limit: 64
        p[7] = 64;
        // Source: fd00::1
        p[8] = 0xfd;
        p[23] = 0x01;
        // Destination: fd00::2
        p[24] = 0xfd;
        p[39] = 0x02;
        p
    }

    #[test]
    fn check_ipv6_header_accepts_well_formed_packet() {
        let p = well_formed_ipv6();
        let nibble = check_ipv6_header(&p).unwrap();
        assert_eq!(nibble, 6);
    }

    #[test]
    fn check_ipv6_header_rejects_too_short() {
        let short = vec![0x60u8; IPV6_HEADER_LEN - 1];
        assert_eq!(
            check_ipv6_header(&short),
            Err(PacketParseError::TooShort {
                len: IPV6_HEADER_LEN - 1
            }),
        );
    }

    #[test]
    fn check_ipv6_header_rejects_ipv4_version() {
        let mut p = well_formed_ipv6();
        p[0] = 0x40; // version=4 (IPv4)
        assert_eq!(
            check_ipv6_header(&p),
            Err(PacketParseError::WrongVersion { nibble: 4 }),
        );
    }

    #[test]
    fn parse_destination_extracts_bytes_24_through_40() {
        let p = well_formed_ipv6();
        let dest = parse_destination(&p).unwrap();
        assert_eq!(dest.0[0], 0xfd);
        assert_eq!(dest.0[15], 0x02);
        // Rest are zero.
        for i in 1..15 {
            assert_eq!(dest.0[i], 0);
        }
    }

    #[test]
    fn parse_source_extracts_bytes_8_through_24() {
        let p = well_formed_ipv6();
        let src = parse_source(&p).unwrap();
        assert_eq!(src.0[0], 0xfd);
        assert_eq!(src.0[15], 0x01);
        for i in 1..15 {
            assert_eq!(src.0[i], 0);
        }
    }

    #[test]
    fn source_and_destination_round_trip_through_well_formed_packet() {
        let p = well_formed_ipv6();
        assert_eq!(parse_source(&p).unwrap().0[15], 0x01);
        assert_eq!(parse_destination(&p).unwrap().0[15], 0x02);
        // The two addresses must be distinct.
        assert_ne!(parse_source(&p).unwrap(), parse_destination(&p).unwrap());
    }

    #[test]
    fn parse_destination_rejects_short_packet() {
        let short = vec![0x60u8; 23];
        assert_eq!(
            parse_destination(&short),
            Err(PacketParseError::TooShort { len: 23 }),
        );
    }

    #[test]
    fn ipv6_header_len_matches_framing_module() {
        assert_eq!(
            IPV6_HEADER_LEN,
            prudent_core::routing::framing::IPV6_HEADER_MIN_LEN,
        );
    }
}
