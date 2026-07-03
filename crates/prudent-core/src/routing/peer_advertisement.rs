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
use crate::address::{AddressError, Ipv6Address, Ipv6Prefix};
use crate::codec::cose::HybridEnvelope44;
use crate::codec::domain_separated_digest;
use crate::credentials::{
    extract_bool, extract_bytes16, extract_bytes32, extract_protocol_version,
    extract_string_capped, extract_u64, insert_bytes, CredentialError, MAX_TYPE_DISCRIMINATOR_LEN,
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

/// L7 cap on `federated_prefixes` (M5, scoped federation adverts). A node
/// federates to a handful of peer networks at most; a longer list is an
/// adversarial signal, bounded at decode time. Each entry carries 17 bytes of
/// content (a 16-byte address + a 1-byte length) encoded as a canonical CBOR map
/// `{"prefix": bstr .size 16, "prefix_len": uint}` (~37 wire bytes), so 16
/// entries stay well inside [`MAX_PEER_ADVERTISEMENT_PAYLOAD`].
pub const MAX_FEDERATED_PREFIXES: usize = 16;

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
    /// M5 (scoped federation adverts): peer-network prefixes this node can
    /// reach across a federation boundary (e.g. a peer Site's `fd<gid'>::/48`
    /// ULA). The wire accepts any canonical prefix; v1 consumers only ever
    /// *route* ULA-space (`fc00::/7`) prefixes — ADR-0082 bounds federation
    /// routing to ULA space so no advert can capture internet egress; a
    /// non-ULA entry is inert. A member whose destination falls
    /// in one of these routes toward this node — a **scoped** egress claim,
    /// distinct from [`is_gateway`](Self::is_gateway) (the unscoped internet
    /// `::/0` egress). This lets a federation-only node (peer-reachable, no
    /// internet) attract exactly the federated traffic it can serve without
    /// blackholing `::/0`. Empty = "I federate no prefixes" (the common case);
    /// a required field (not optional) so there is one canonical encoding of
    /// "no federation" (empty array), mirroring the [`is_gateway`](Self::is_gateway)
    /// required-bool rationale. Inside the signing input, so the claim is
    /// covered by the hybrid signature and cannot be stripped or forged; the
    /// verifier still gates each claimed prefix against the node's federation
    /// authorization on ingest (M5 routing side), never trusting the advert
    /// alone.
    pub federated_prefixes: Vec<Ipv6Prefix>,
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
        // claim to false. Extracted BEFORE `federated_prefixes` so a
        // pre-M5 advert missing both fields still fails on `is_gateway`
        // first (the older negative vector's expected error).
        let is_gateway = extract_bool(&map, "is_gateway").map_err(RoutingWireError::Credential)?;

        // M5: federated_prefixes — required array (empty = no federation),
        // L7-capped and per-entry canonical-validated.
        let prefixes_cbor =
            map.get::<&str, CBOR>("federated_prefixes")
                .ok_or(RoutingWireError::Credential(CredentialError::MissingField(
                    "federated_prefixes",
                )))?;
        let prefix_items = match prefixes_cbor.into_case() {
            CBORCase::Array(items) => items,
            _ => {
                return Err(RoutingWireError::Credential(CredentialError::WrongField {
                    field: "federated_prefixes",
                    reason: "not an array",
                }))
            }
        };
        if prefix_items.len() > MAX_FEDERATED_PREFIXES {
            return Err(RoutingWireError::FederatedPrefixesTooLong {
                actual: prefix_items.len(),
                max: MAX_FEDERATED_PREFIXES,
            });
        }
        let mut federated_prefixes = Vec::with_capacity(prefix_items.len());
        for item in prefix_items {
            federated_prefixes.push(decode_federated_prefix(item)?);
        }

        Ok(Self {
            node_pubkey_thumbprint,
            node_keyset,
            node_address,
            tree_coord,
            neighbor_count,
            uptime_ms,
            advertised_at,
            is_gateway,
            federated_prefixes,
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
        // M5: federated_prefixes as an array of `{prefix, prefix_len}` maps.
        // Produce-side L7 parity (mirrors the decoder's `FederatedPrefixesTooLong`
        // and the sibling `wrap_handshake` / `MemberSetRefTooLong` cap): an advert
        // with more than `MAX_FEDERATED_PREFIXES` entries would be signed +
        // broadcast only to be rejected by every receiver, silently advertising
        // none. The M5.1b `set_federated_prefixes` source must enforce the cap;
        // this assert catches a construction-site regression in dev/test.
        debug_assert!(
            self.federated_prefixes.len() <= MAX_FEDERATED_PREFIXES,
            "federated_prefixes ({}) exceeds MAX_FEDERATED_PREFIXES ({MAX_FEDERATED_PREFIXES}); \
             receivers will reject this advert",
            self.federated_prefixes.len(),
        );
        let prefixes: Vec<CBOR> = self
            .federated_prefixes
            .iter()
            .map(|p| CBOR::from(federated_prefix_to_map(p)))
            .collect();
        map.insert("federated_prefixes", prefixes);
        map
    }
}

/// Canonical CBOR sub-map for one federated prefix:
/// `{"prefix": bstr .size 16, "prefix_len": uint .size 1}`.
fn federated_prefix_to_map(p: &Ipv6Prefix) -> Map {
    let mut m = Map::new();
    insert_bytes(&mut m, "prefix", p.prefix_bytes());
    m.insert("prefix_len", p.prefix_len() as u64);
    m
}

/// Decode + L2-canonical-validate one federated-prefix sub-map. The
/// [`Ipv6Prefix::new`] constructor rejects a non-canonical prefix (host bits
/// set) and an out-of-range length, so a peer cannot smuggle two spellings of
/// one federated route or an absurd length past the decoder.
fn decode_federated_prefix(cbor: CBOR) -> Result<Ipv6Prefix, RoutingWireError> {
    let m = match cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => {
            return Err(RoutingWireError::Credential(CredentialError::NotAMap(
                "federated_prefixes entry not a map",
            )))
        }
    };
    let prefix = extract_bytes16(&m, "prefix").map_err(RoutingWireError::Credential)?;
    let len_u64 = extract_u64(&m, "prefix_len").map_err(RoutingWireError::Credential)?;
    let prefix_len: u8 = len_u64.try_into().map_err(|_| {
        RoutingWireError::Credential(CredentialError::WrongField {
            field: "prefix_len",
            reason: "exceeds u8 range",
        })
    })?;
    // Preserve the discriminated cause (L11): an out-of-range length and a
    // non-canonical prefix (host bits set) are distinct rejections, so an
    // operator debugging a federation-advert rejection keeps the information the
    // `AddressError` variants already carry rather than a single flattened reason.
    Ipv6Prefix::new(prefix, prefix_len).map_err(|e| {
        let reason = match e {
            AddressError::InvalidPrefixLen { .. } => "IPv6 prefix_len exceeds 128",
            AddressError::NonCanonicalPrefix { .. } => {
                "non-canonical IPv6 prefix: host bits set below prefix_len"
            }
            // `Ipv6Prefix::new` only returns the two variants above; any other
            // is a construction-invariant change, surfaced generically.
            _ => "invalid IPv6 prefix",
        };
        RoutingWireError::Credential(CredentialError::WrongField {
            field: "prefix_len",
            reason,
        })
    })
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
            federated_prefixes: Vec::new(),
        }
    }

    // A canonical /48 peer-Site prefix + the Yggdrasil 0200::/7 range.
    fn sample_prefixes() -> Vec<Ipv6Prefix> {
        let mut site = [0u8; 16];
        site[..6].copy_from_slice(&[0xfd, 0xAB, 0xCD, 0xEF, 0x00, 0x01]);
        let mut ygg = [0u8; 16];
        ygg[0] = 0x02;
        vec![
            Ipv6Prefix::new(site, 48).unwrap(),
            Ipv6Prefix::new(ygg, 7).unwrap(),
        ]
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

    // ---- M5: scoped federation adverts (federated_prefixes) ----

    #[test]
    fn federated_prefixes_round_trip() {
        let mut pa = sample();
        pa.federated_prefixes = sample_prefixes();
        let bytes = pa.encode_payload();
        let decoded = PeerAdvertisement::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded.federated_prefixes, sample_prefixes());
        assert_eq!(decoded, pa);
    }

    #[test]
    fn empty_federated_prefixes_round_trips() {
        // The common case (no federation) is the empty array, not an absent
        // field — one canonical encoding of "no federation".
        let pa = sample();
        assert!(pa.federated_prefixes.is_empty());
        let decoded = PeerAdvertisement::decode_payload(&pa.encode_payload()).expect("decode");
        assert!(decoded.federated_prefixes.is_empty());
    }

    #[test]
    fn rejects_missing_federated_prefixes() {
        // Required field (mirrors is_gateway): a pre-M5 advert carrying
        // is_gateway but not federated_prefixes is rejected, not defaulted.
        // Build the canonical map omitting only `federated_prefixes`.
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
        map.insert("is_gateway", pa.is_gateway);
        // deliberately NO federated_prefixes
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PeerAdvertisement::decode_payload(&bytes).expect_err("must reject");
        assert!(matches!(
            err,
            RoutingWireError::Credential(CredentialError::MissingField("federated_prefixes"))
        ));
    }

    #[test]
    fn rejects_overlong_federated_prefixes() {
        // Hand-build the over-cap array in raw CBOR rather than via `to_map`:
        // the encoder's produce-side `debug_assert` (L7 producer/consumer parity)
        // would trip on an over-cap `PeerAdvertisement`, so we bypass it to prove
        // the DECODER independently rejects an over-cap array on the wire.
        let pa = sample();
        let mut map = pa.to_map();
        let mut p = [0u8; 16];
        p[0] = 0xfd;
        let canonical = Ipv6Prefix::new(p, 8).unwrap();
        let over_cap: Vec<CBOR> = (0..=MAX_FEDERATED_PREFIXES)
            .map(|_| CBOR::from(federated_prefix_to_map(&canonical)))
            .collect();
        assert_eq!(over_cap.len(), MAX_FEDERATED_PREFIXES + 1);
        map.insert("federated_prefixes", over_cap);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PeerAdvertisement::decode_payload(&bytes).expect_err("must reject over-cap");
        assert!(matches!(
            err,
            RoutingWireError::FederatedPrefixesTooLong { max, .. } if max == MAX_FEDERATED_PREFIXES
        ));
    }

    #[test]
    fn rejects_non_canonical_prefix_on_decode() {
        // Hand-build an advert whose federated_prefixes entry has host bits set
        // (non-canonical). Ipv6Prefix::new would reject it, so we bypass it and
        // build the raw CBOR to prove the DECODER rejects it (L2 at the wire).
        let pa = sample();
        let mut map = pa.to_map();
        let mut bad = Map::new();
        let mut bytes16 = [0u8; 16];
        bytes16[0] = 0xfd;
        bytes16[1] = 0x01; // host bit set for a /8
        insert_bytes(&mut bad, "prefix", &bytes16);
        bad.insert("prefix_len", 8u64);
        map.insert("federated_prefixes", vec![CBOR::from(bad)]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PeerAdvertisement::decode_payload(&bytes).expect_err("must reject non-canonical");
        assert!(matches!(
            err,
            RoutingWireError::Credential(CredentialError::WrongField {
                field: "prefix_len",
                ..
            })
        ));
    }

    #[test]
    fn rejects_out_of_range_prefix_len_on_decode() {
        // A prefix_len in u8 range but > 128 fails Ipv6Prefix::new with the
        // InvalidPrefixLen cause (distinct from the non-canonical host-bits
        // rejection). Hand-build so we can carry the out-of-range length past the
        // encoder (L11: the discriminated cause survives to the decode reason).
        let pa = sample();
        let mut map = pa.to_map();
        let mut bad = Map::new();
        insert_bytes(&mut bad, "prefix", &[0u8; 16]);
        bad.insert("prefix_len", 200u64); // in u8 range, > 128
        map.insert("federated_prefixes", vec![CBOR::from(bad)]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err =
            PeerAdvertisement::decode_payload(&bytes).expect_err("must reject out-of-range len");
        assert!(matches!(
            err,
            RoutingWireError::Credential(CredentialError::WrongField {
                field: "prefix_len",
                reason: "IPv6 prefix_len exceeds 128",
            })
        ));
    }

    #[test]
    fn federated_prefixes_change_signing_digest() {
        // L25: the prefixes are inside the signing input, so a federation claim
        // cannot be stripped or forged off a legitimately-signed advert.
        let mut without = sample();
        without.federated_prefixes = Vec::new();
        let mut with = sample();
        with.federated_prefixes = sample_prefixes();
        let d0 = peer_advertisement_signing_input(&without.encode_payload());
        let d1 = peer_advertisement_signing_input(&with.encode_payload());
        assert_ne!(d0, d1);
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
