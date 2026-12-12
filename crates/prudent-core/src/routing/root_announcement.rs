//! `RootAnnouncement` wire type per `MESH_ROUTING.md §3.4`.
//!
//! A candidate root broadcasts a hybrid-signed announcement claiming
//! itself as the spanning-tree root. Receivers compare the announced
//! `root_pubkey_thumbprint` against their local current-root value;
//! lowest-thumbprint-wins per §3.4.
//!
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::error::RoutingWireError;
use crate::address::NetworkGid;
use crate::codec::{cose::HybridEnvelope44, CoseContext, CosePurpose};
use crate::credentials::{
    extract_bytes16, extract_bytes32, extract_protocol_version, extract_string_capped, extract_u64,
    insert_bytes, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::hybrid::HybridSignature44;
use crate::identity::{KeySetBytes, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN};

/// Per-artifact L7 cap on a [`RootAnnouncement`] CBOR payload.
/// RootAnnouncement is small (~3 KiB with hybrid keyset); 16 KiB is
/// generous headroom for future fields.
pub const MAX_ROOT_ANNOUNCEMENT_PAYLOAD: usize = 16 * 1024;

/// `RootAnnouncement` per `MESH_ROUTING.md §3.4`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootAnnouncement {
    /// SHA-256 thumbprint of the root's four-pubkey identity.
    pub root_pubkey_thumbprint: [u8; 32],
    /// Root's four pubkeys.
    pub root_keyset: KeySetBytes,
    /// Monotonic per-root sequence number. Receivers reject
    /// announcements whose `root_sequence` ≤ the last-accepted from
    /// the same root.
    pub root_sequence: u64,
    /// Epoch ms the announcement was issued.
    pub announced_at: u64,
    /// 16-byte UUIDv7 identifying this election epoch.
    pub epoch_id: [u8; 16],
}

impl RootAnnouncement {
    /// Select this artifact's COSE purpose and the locally configured GID.
    pub const fn signing_context(network: &NetworkGid) -> CoseContext<'_> {
        CoseContext::for_network(CosePurpose::RootAnnouncement, network)
    }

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
        let map = crate::credentials::open_map_with_limit(payload, MAX_ROOT_ANNOUNCEMENT_PAYLOAD)
            .map_err(RoutingWireError::Credential)?;
        extract_protocol_version(&map, 1).map_err(RoutingWireError::Credential)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)
            .map_err(RoutingWireError::Credential)?;
        if ty != "root_announcement" {
            return Err(RoutingWireError::WrongTypeDiscriminator {
                expected: "root_announcement",
                actual: ty,
            });
        }

        let root_pubkey_thumbprint = extract_bytes32(&map, "root_pubkey_thumbprint")
            .map_err(RoutingWireError::Credential)?;
        let root_keyset = decode_keyset_field(&map)?;
        let root_sequence =
            extract_u64(&map, "root_sequence").map_err(RoutingWireError::Credential)?;
        let announced_at =
            extract_u64(&map, "announced_at").map_err(RoutingWireError::Credential)?;
        let epoch_id = extract_bytes16(&map, "epoch_id").map_err(RoutingWireError::Credential)?;

        Ok(Self {
            root_pubkey_thumbprint,
            root_keyset,
            root_sequence,
            announced_at,
            epoch_id,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "root_announcement".to_string());
        insert_bytes(
            &mut map,
            "root_pubkey_thumbprint",
            &self.root_pubkey_thumbprint,
        );
        map.insert("root_keyset", keyset_to_map(&self.root_keyset));
        map.insert("root_sequence", self.root_sequence);
        map.insert("announced_at", self.announced_at);
        insert_bytes(&mut map, "epoch_id", &self.epoch_id);
        map
    }
}

// --- shared keyset encode/decode helpers (also used by PeerAdvertisement) ---

/// Canonical four-pubkey keyset map for both `RootAnnouncement.root_keyset`
/// and `PeerAdvertisement.node_keyset`.
pub(super) fn keyset_to_map(ks: &KeySetBytes) -> Map {
    let mut m = Map::new();
    insert_bytes(&mut m, "ed25519", &ks.ed25519);
    insert_bytes(&mut m, "mldsa", &ks.mldsa);
    insert_bytes(&mut m, "x25519", &ks.x25519);
    insert_bytes(&mut m, "mlkem", &ks.mlkem);
    m
}

/// Decode the `root_keyset` field. Shared with [`super::PeerAdvertisement`]
/// (under the field name `node_keyset`); pass the field name in.
pub(super) fn decode_keyset_field(map: &Map) -> Result<KeySetBytes, RoutingWireError> {
    decode_keyset_field_named(map, "root_keyset")
}

pub(super) fn decode_keyset_field_named(
    map: &Map,
    field: &'static str,
) -> Result<KeySetBytes, RoutingWireError> {
    use dcbor::CBORCase;
    let cbor = map
        .get::<&str, CBOR>(field)
        .ok_or(RoutingWireError::Credential(
            crate::credentials::CredentialError::MissingField(field),
        ))?;
    let inner = match cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => {
            return Err(RoutingWireError::Credential(
                crate::credentials::CredentialError::NotAMap("keyset field not a map"),
            ))
        }
    };
    let ed25519 = extract_bytes32(&inner, "ed25519").map_err(|e| keyset_field_err(e, "ed25519"))?;
    let mldsa = crate::credentials::extract_bytes_capped(&inner, "mldsa", MLDSA44_PUBKEY_LEN)
        .map_err(|e| keyset_field_err(e, "mldsa"))?;
    let x25519 = extract_bytes32(&inner, "x25519").map_err(|e| keyset_field_err(e, "x25519"))?;
    let mlkem = crate::credentials::extract_bytes_capped(&inner, "mlkem", MLKEM768_PUBKEY_LEN)
        .map_err(|e| keyset_field_err(e, "mlkem"))?;
    if mldsa.len() != MLDSA44_PUBKEY_LEN {
        return Err(RoutingWireError::KeysetFieldWrongLen {
            field: "mldsa",
            expected: MLDSA44_PUBKEY_LEN,
            actual: mldsa.len(),
        });
    }
    if mlkem.len() != MLKEM768_PUBKEY_LEN {
        return Err(RoutingWireError::KeysetFieldWrongLen {
            field: "mlkem",
            expected: MLKEM768_PUBKEY_LEN,
            actual: mlkem.len(),
        });
    }
    Ok(KeySetBytes {
        ed25519,
        mldsa,
        x25519,
        mlkem,
    })
}

/// Map a `CredentialError::WrongByteLen` on a keyset pubkey field up
/// to the top-level `RoutingWireError::KeysetFieldWrongLen` so
/// negative-vector tests match a single discriminator (L11).
fn keyset_field_err(
    err: crate::credentials::CredentialError,
    field: &'static str,
) -> RoutingWireError {
    match err {
        crate::credentials::CredentialError::WrongByteLen {
            expected, actual, ..
        } => RoutingWireError::KeysetFieldWrongLen {
            field,
            expected,
            actual,
        },
        other => RoutingWireError::Credential(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    fn sample() -> RootAnnouncement {
        let (ks, _) = derive_keyset_from_seed([0xA0; 32]);
        let kb: KeySetBytes = (&ks).into();
        RootAnnouncement {
            root_pubkey_thumbprint: ks.thumbprint().0,
            root_keyset: kb,
            root_sequence: 42,
            announced_at: 1_700_000_000_000,
            epoch_id: [0xBE; 16],
        }
    }

    #[test]
    fn round_trip() {
        let ra = sample();
        let bytes = ra.encode_payload();
        let decoded = RootAnnouncement::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, ra);
    }

    #[test]
    fn rejects_wrong_type_discriminator() {
        let mut map = sample().to_map();
        map.insert("type", "not_a_root".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = RootAnnouncement::decode_payload(&bytes).expect_err("must reject");
        assert!(matches!(
            err,
            RoutingWireError::WrongTypeDiscriminator {
                expected: "root_announcement",
                ..
            }
        ));
    }
}
