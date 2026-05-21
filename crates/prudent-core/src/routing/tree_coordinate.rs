//! Tree coordinate wire type per `MESH_ROUTING.md §3.2`.
//!
//! A `TreeCoordinate` names a node's position in the elected spanning
//! tree by enumerating the **port numbers** of each link from the root
//! down to the node. The root's coordinate is `[]`; a node at depth
//! `d` has a coordinate of length `d`.
//!
//! Used by:
//! - [`super::PeerAdvertisement`] — embedded as the `tree_coord` field
//!   so direct-connected peers can update their local view of the
//!   advertising node's position.
//! - [`super::RootAnnouncement`] — implicitly via `root_pubkey_thumbprint`
//!   + `root_sequence` (the announcement itself doesn't carry a path).
//! - The QUIC handshake's TLS extension (Phase 2C).

use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::error::RoutingWireError;
use crate::credentials::{extract_bytes32, extract_protocol_version, extract_u64, insert_bytes};

/// Maximum depth of a tree coordinate (`path` length). 32 levels at
/// branching factor 8 ≈ 8³² ≈ 10²⁹ nodes — well above any operational
/// scale. Larger paths are an adversarial signal (L7).
pub const MAX_TREE_DEPTH: usize = 32;

/// Each port-number entry in a `path` fits in u16. A node with more
/// than `u16::MAX` directly-connected peers is operationally
/// implausible; the cap also bounds the in-memory selection-policy
/// table size.
pub const MAX_PORT_NUMBER: u16 = u16::MAX;

/// Per-artifact L7 cap on a [`TreeCoordinate`] CBOR payload (when
/// encoded standalone — typically only inside a larger envelope). At
/// `MAX_TREE_DEPTH` × 8 bytes per u64 + 32-byte thumbprint + framing,
/// a populated coordinate is ~400 bytes; 4 KiB is generous headroom.
pub const MAX_TREE_COORDINATE_PAYLOAD: usize = 4 * 1024;

/// Tree coordinate per `MESH_ROUTING.md §3.2`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TreeCoordinate {
    /// SHA-256 thumbprint of the root's four-pubkey identity per
    /// `PROTOCOLS §4.1`. Identifies the spanning tree.
    pub root_pubkey_thumbprint: [u8; 32],
    /// Root's monotonic sequence number for its current announcement.
    pub root_sequence: u64,
    /// Port-number path from root → this node. Empty `path` means
    /// `this node == root`. Each entry fits in u16
    /// (see [`MAX_PORT_NUMBER`]); the on-wire encoding uses `uint`
    /// and the decoder validates the bound.
    pub path: Vec<u16>,
}

impl TreeCoordinate {
    /// Serialize to canonical dCBOR bytes.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Decode from raw payload bytes.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, RoutingWireError> {
        let map = crate::credentials::open_map_with_limit(payload, MAX_TREE_COORDINATE_PAYLOAD)
            .map_err(RoutingWireError::Credential)?;
        Self::decode_from_map(&map)
    }

    /// Decode from an already-opened CBOR map. Used by parent types
    /// (e.g. [`super::PeerAdvertisement`]) that embed a `TreeCoordinate`
    /// as a nested map field.
    pub(crate) fn decode_from_map(map: &Map) -> Result<Self, RoutingWireError> {
        extract_protocol_version(map, 1).map_err(RoutingWireError::Credential)?;

        let root_pubkey_thumbprint =
            extract_bytes32(map, "root_pubkey_thumbprint").map_err(RoutingWireError::Credential)?;
        let root_sequence =
            extract_u64(map, "root_sequence").map_err(RoutingWireError::Credential)?;

        // `path` decodes as `Vec<u64>`; each entry validated to fit
        // in u16. Length cap is MAX_TREE_DEPTH.
        let path_raw: Vec<u64> = map.extract::<&str, Vec<u64>>("path").map_err(|e| {
            match map.get::<&str, CBOR>("path") {
                None => RoutingWireError::Credential(
                    crate::credentials::CredentialError::MissingField("path"),
                ),
                Some(_) => RoutingWireError::Credential(
                    crate::credentials::CredentialError::Dcbor(alloc::format!("field `path`: {e}")),
                ),
            }
        })?;
        if path_raw.len() > MAX_TREE_DEPTH {
            return Err(RoutingWireError::TreePathTooDeep {
                actual: path_raw.len(),
                max: MAX_TREE_DEPTH,
            });
        }
        let mut path: Vec<u16> = Vec::with_capacity(path_raw.len());
        for (index, value) in path_raw.into_iter().enumerate() {
            if value > MAX_PORT_NUMBER as u64 {
                return Err(RoutingWireError::PortNumberOutOfRange { index, value });
            }
            path.push(value as u16);
        }

        Ok(Self {
            root_pubkey_thumbprint,
            root_sequence,
            path,
        })
    }

    pub(crate) fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        insert_bytes(
            &mut map,
            "root_pubkey_thumbprint",
            &self.root_pubkey_thumbprint,
        );
        map.insert("root_sequence", self.root_sequence);
        // Encode `path` as `Vec<u64>` for canonical dCBOR.
        let path_u64: Vec<u64> = self.path.iter().map(|&p| p as u64).collect();
        map.insert("path", path_u64);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TreeCoordinate {
        TreeCoordinate {
            root_pubkey_thumbprint: [0xAA; 32],
            root_sequence: 7,
            path: vec![3, 1, 4, 1, 5, 9, 2, 6],
        }
    }

    #[test]
    fn round_trip() {
        let tc = sample();
        let bytes = tc.encode_payload();
        let decoded = TreeCoordinate::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, tc);
    }

    #[test]
    fn empty_path_is_legal_root_coordinate() {
        let tc = TreeCoordinate {
            root_pubkey_thumbprint: [0xBB; 32],
            root_sequence: 0,
            path: vec![],
        };
        let bytes = tc.encode_payload();
        let decoded = TreeCoordinate::decode_payload(&bytes).expect("decode");
        assert!(decoded.path.is_empty());
    }

    #[test]
    fn at_max_depth_is_legal() {
        let mut tc = sample();
        tc.path = (0..MAX_TREE_DEPTH).map(|i| i as u16).collect();
        let bytes = tc.encode_payload();
        let decoded = TreeCoordinate::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded.path.len(), MAX_TREE_DEPTH);
    }

    #[test]
    fn rejects_path_above_max_depth() {
        let mut tc = sample();
        tc.path = (0..=MAX_TREE_DEPTH as u16).collect();
        let bytes = tc.encode_payload();
        let err = TreeCoordinate::decode_payload(&bytes).expect_err("must reject");
        assert!(matches!(
            err,
            RoutingWireError::TreePathTooDeep { actual, max: MAX_TREE_DEPTH }
            if actual == MAX_TREE_DEPTH + 1
        ));
    }

    #[test]
    fn rejects_port_above_u16() {
        // Construct the encoded form manually with a too-large entry.
        let mut map = Map::new();
        map.insert("v", 1u64);
        insert_bytes(&mut map, "root_pubkey_thumbprint", &[0xCC; 32]);
        map.insert("root_sequence", 1u64);
        // 70_000 > u16::MAX.
        map.insert("path", vec![70_000u64]);
        let cbor: CBOR = map.into();
        let bytes = cbor.to_cbor_data();
        let err = TreeCoordinate::decode_payload(&bytes).expect_err("must reject");
        assert!(matches!(
            err,
            RoutingWireError::PortNumberOutOfRange {
                index: 0,
                value: 70_000
            }
        ));
    }
}
