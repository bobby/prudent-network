//! `PeerAdvertisement` wire type per `MESH_ROUTING.md §3.3`.
//!
//! Each node hybrid-signs and broadcasts a `PeerAdvertisement` to
//! every directly-connected peer at 30s ± 5s jitter. The advertisement
//! carries the node's identity, IPv6 address, current tree
//! coordinate, and freshness metadata. Receivers update their local
//! view of the peer's position and use it for greedy-routing
//! decisions.
//!
//! L25 day-one: the hybrid signature is over the canonical
//! [`peer_advertisement_signing_input`] digest. The node's hybrid
//! key signs many other artifacts (MemberVC, X-Site TC, etc.); the
//! per-artifact tag prevents cross-protocol signature replay.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{CBORCase, Map, CBOR};

use super::error::RoutingWireError;
use super::root_announcement::{decode_keyset_field_named, keyset_to_map};
use super::tree_coordinate::TreeCoordinate;
use crate::address::Ipv6Address;
use crate::codec::cose::HybridEnvelope44;
use crate::codec::domain_separated_digest;
use crate::credentials::{
    extract_bool, extract_bytes16, extract_bytes32, extract_protocol_version,
    extract_string_capped, extract_u64, insert_bytes, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::hybrid::HybridSignature44;
use crate::identity::KeySetBytes;

/// Per-artifact L7 cap on a [`PeerAdvertisement`] CBOR payload. Larger
/// than [`super::MAX_ROOT_ANNOUNCEMENT_PAYLOAD`] because the embedded
/// `tree_coord` carries up to [`super::MAX_TREE_DEPTH`] port numbers
/// + a hybrid keyset.
pub const MAX_PEER_ADVERTISEMENT_PAYLOAD: usize = 32 * 1024;

/// L25 domain-separation tag for [`PeerAdvertisement`] signing (ADR-0041).
pub const PEER_ADVERTISEMENT_DOMAIN_TAG: &[u8] = b"prudent-peer-advertisement-v1\0";

/// Compute the canonical 32-byte SHA-256 digest the node's hybrid key
/// signs for a [`PeerAdvertisement`] per ADR-0041.
pub fn peer_advertisement_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    domain_separated_digest(PEER_ADVERTISEMENT_DOMAIN_TAG, canonical_payload)
}

/// `PeerAdvertisement` per `MESH_ROUTING.md §3.3`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerAdvertisement {
    /// SHA-256 thumbprint of the node's four-pubkey identity.
    pub node_pubkey_thumbprint: [u8; 32],
    /// Node's four pubkeys.
    pub node_keyset: KeySetBytes,
    /// IPv6 address derived from `node_keyset` per `MESH_ROUTING §2.1`.
    /// Receivers MAY verify this matches `expected_address(mode, &keyset)`
    /// — the L15 cross-binding check on the mesh side (ADR-0039).
    pub node_address: Ipv6Address,
    /// Node's current tree position.
    pub tree_coord: TreeCoordinate,
    /// Number of directly-connected peers at advertisement time.
    pub neighbor_count: u32,
    /// Node uptime in ms.
    pub uptime_ms: u64,
    /// Epoch ms the advertisement was built.
    pub advertised_at: u64,
    /// ADR-0077: the node asserts it holds a live uplink and will
    /// egress non-member (internet) destinations on the mesh's behalf.
    /// Inside the signing input, so the claim is covered by the
    /// node's hybrid signature (cannot be stripped or forged off a
    /// legitimately-signed advert). The host role-manager owns the
    /// value; the daemon never probes interfaces (L26).
    pub is_gateway: bool,
}

impl PeerAdvertisement {
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    pub fn encode_to_envelope(&self, signature: HybridSignature44) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        }
    }

    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, RoutingWireError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, RoutingWireError> {
        let map = crate::credentials::open_map_with_limit(payload, MAX_PEER_ADVERTISEMENT_PAYLOAD)
            .map_err(RoutingWireError::Credential)?;
        extract_protocol_version(&map, 1).map_err(RoutingWireError::Credential)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)
            .map_err(RoutingWireError::Credential)?;
        if ty != "peer_advertisement" {
            return Err(RoutingWireError::WrongTypeDiscriminator {
                expected: "peer_advertisement",
                actual: ty,
            });
        }

        let node_pubkey_thumbprint = extract_bytes32(&map, "node_pubkey_thumbprint")
            .map_err(RoutingWireError::Credential)?;
        let node_keyset = decode_keyset_field_named(&map, "node_keyset")?;
        let addr_bytes =
            extract_bytes16(&map, "node_address").map_err(RoutingWireError::Credential)?;
        let node_address = Ipv6Address::new(addr_bytes);

        // Nested `tree_coord` map.
        let coord_cbor =
            map.get::<&str, CBOR>("tree_coord")
                .ok_or(RoutingWireError::Credential(
                    crate::credentials::CredentialError::MissingField("tree_coord"),
                ))?;
        let coord_map = match coord_cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => {
                return Err(RoutingWireError::Credential(
                    crate::credentials::CredentialError::NotAMap("tree_coord not a map"),
                ))
            }
        };
        let tree_coord = TreeCoordinate::decode_from_map(&coord_map)?;

        let neighbor_count_u64 =
            extract_u64(&map, "neighbor_count").map_err(RoutingWireError::Credential)?;
        let neighbor_count: u32 = neighbor_count_u64.try_into().map_err(|_| {
            RoutingWireError::Credential(crate::credentials::CredentialError::WrongField {
                field: "neighbor_count",
                reason: "exceeds u32 range",
            })
        })?;
        let uptime_ms = extract_u64(&map, "uptime_ms").map_err(RoutingWireError::Credential)?;
        let advertised_at =
            extract_u64(&map, "advertised_at").map_err(RoutingWireError::Credential)?;
        // ADR-0077: required field. Absent → discriminated MissingField
        // (L11); a decoder never silently defaults a stripped gateway
        // claim to false.
        let is_gateway = extract_bool(&map, "is_gateway").map_err(RoutingWireError::Credential)?;

        Ok(Self {
            node_pubkey_thumbprint,
            node_keyset,
            node_address,
            tree_coord,
            neighbor_count,
            uptime_ms,
            advertised_at,
            is_gateway,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "peer_advertisement".to_string());
        insert_bytes(
            &mut map,
            "node_pubkey_thumbprint",
            &self.node_pubkey_thumbprint,
        );
        map.insert("node_keyset", keyset_to_map(&self.node_keyset));
        insert_bytes(&mut map, "node_address", self.node_address.as_bytes());
        map.insert("tree_coord", self.tree_coord.to_map());
        map.insert("neighbor_count", self.neighbor_count as u64);
        map.insert("uptime_ms", self.uptime_ms);
        map.insert("advertised_at", self.advertised_at);
        map.insert("is_gateway", self.is_gateway);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{derive_address_rfc4193, NetworkGid};
    use crate::identity::derive_keyset_from_seed;

    fn sample() -> PeerAdvertisement {
        let (ks, _) = derive_keyset_from_seed([0x42; 32]);
        let kb: KeySetBytes = (&ks).into();
        let gid = NetworkGid::new([0xCA, 0xFE, 0xBA, 0xBE, 0x11]);
        let addr = derive_address_rfc4193(gid, &kb).expect("derive");
        PeerAdvertisement {
            node_pubkey_thumbprint: ks.thumbprint().0,
            node_keyset: kb,
            node_address: addr,
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: [0xAA; 32],
                root_sequence: 5,
                path: vec![1, 2, 3],
            },
            neighbor_count: 12,
            uptime_ms: 3_600_000,
            advertised_at: 1_700_000_000_000,
            is_gateway: false,
        }
    }

    #[test]
    fn round_trip() {
        let pa = sample();
        let bytes = pa.encode_payload();
        let decoded = PeerAdvertisement::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, pa);
    }

    #[test]
    fn gateway_flag_round_trips() {
        let mut pa = sample();
        pa.is_gateway = true;
        let bytes = pa.encode_payload();
        let decoded = PeerAdvertisement::decode_payload(&bytes).expect("decode");
        assert!(decoded.is_gateway);
        assert_eq!(decoded, pa);
    }

    #[test]
    fn rejects_missing_is_gateway() {
        // ADR-0077: `is_gateway` is required. An advert built without
        // it (e.g. a pre-ADR-0077 encoder) is rejected with the
        // discriminated MissingField error — never defaulted to false.
        // Build the canonical map omitting only `is_gateway`.
        let pa = sample();
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "peer_advertisement".to_string());
        insert_bytes(
            &mut map,
            "node_pubkey_thumbprint",
            &pa.node_pubkey_thumbprint,
        );
        map.insert("node_keyset", keyset_to_map(&pa.node_keyset));
        insert_bytes(&mut map, "node_address", pa.node_address.as_bytes());
        map.insert("tree_coord", pa.tree_coord.to_map());
        map.insert("neighbor_count", pa.neighbor_count as u64);
        map.insert("uptime_ms", pa.uptime_ms);
        map.insert("advertised_at", pa.advertised_at);
        // deliberately NO is_gateway
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PeerAdvertisement::decode_payload(&bytes).expect_err("must reject");
        assert!(matches!(
            err,
            RoutingWireError::Credential(crate::credentials::CredentialError::MissingField(
                "is_gateway"
            ))
        ));
    }

    #[test]
    fn gateway_flag_changes_signing_digest() {
        // ADR-0077 / L25: the flag is inside the signing input, so a
        // gateway claim cannot be stripped or forged off a legitimately
        // signed advert — flipping it changes the digest the hybrid
        // signature covers.
        let mut off = sample();
        off.is_gateway = false;
        let mut on = sample();
        on.is_gateway = true;
        let d_off = peer_advertisement_signing_input(&off.encode_payload());
        let d_on = peer_advertisement_signing_input(&on.encode_payload());
        assert_ne!(d_off, d_on);
    }

    #[test]
    fn rejects_wrong_type_discriminator() {
        let mut map = sample().to_map();
        map.insert("type", "root_announcement".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PeerAdvertisement::decode_payload(&bytes).expect_err("must reject");
        assert!(matches!(
            err,
            RoutingWireError::WrongTypeDiscriminator {
                expected: "peer_advertisement",
                ..
            }
        ));
    }

    #[test]
    fn rejects_overdeep_tree_coord_nested() {
        // The tree_coord field is a nested map; depth caps applied
        // in TreeCoordinate::decode_from_map propagate up.
        let mut pa = sample();
        pa.tree_coord.path = (0..=super::super::MAX_TREE_DEPTH as u16).collect();
        let bytes = pa.encode_payload();
        let err = PeerAdvertisement::decode_payload(&bytes).expect_err("must reject");
        assert!(matches!(err, RoutingWireError::TreePathTooDeep { .. }));
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        use crate::crypto::hybrid::{sign_hybrid_44, verify_hybrid_44};
        use crate::identity::derive_keyset_from_seed;
        let (ks, sks) = derive_keyset_from_seed([0x77; 32]);
        let payload = sample().encode_payload();
        let digest = peer_advertisement_signing_input(&payload);
        let bare_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &payload);
        let domain_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &digest);
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &bare_sig).is_err());
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &payload, &domain_sig).is_err());
        verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &domain_sig)
            .expect("matched domain-tagged pair verifies");
    }
}
