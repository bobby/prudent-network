//! `RootAnnouncement` wire type per `MESH_ROUTING.md §3.4`.
//!
//! A candidate root broadcasts a hybrid-signed announcement claiming
//! itself as the spanning-tree root. Receivers compare the announced
//! `root_pubkey_thumbprint` against their local current-root value;
//! lowest-thumbprint-wins per §3.4.
//!
//! L25 day-one: the hybrid signature is over the canonical
//! [`root_announcement_signing_input`] digest, not the bare payload.
//! Mirror of the ADR-0038 + ADR-0040 discipline for every other
//! Site-root-signed artifact.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::error::RoutingWireError;
use crate::codec::cose::HybridEnvelope44;
use crate::codec::domain_separated_digest;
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

/// L25 domain-separation tag for [`RootAnnouncement`] signing
/// (ADR-0041). The Site root hybrid key signs many Prudent artifacts;
/// the announcement's signing input MUST carry the explicit
/// `prudent-root-announcement-v1` tag.
pub const ROOT_ANNOUNCEMENT_DOMAIN_TAG: &[u8] = b"prudent-root-announcement-v1\0";

/// Compute the canonical 32-byte SHA-256 digest the Site root hybrid
/// pair signs for a [`RootAnnouncement`] per ADR-0041. Routes through
/// the shared
/// [`prudent_core::codec::domain_separated_digest`](crate::codec::domain_separated_digest)
/// helper so every Prudent signing input shares one code path
/// (ADR-0040).
pub fn root_announcement_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    domain_separated_digest(ROOT_ANNOUNCEMENT_DOMAIN_TAG, canonical_payload)
}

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

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        // ADR-0041 lock at the helper layer for RootAnnouncement.
        use crate::crypto::hybrid::{sign_hybrid_44, verify_hybrid_44};
        use crate::identity::derive_keyset_from_seed;
        let (ks, sks) = derive_keyset_from_seed([0x66; 32]);
        let payload = sample().encode_payload();
        let digest = root_announcement_signing_input(&payload);
        let bare_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &payload);
        let domain_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &digest);
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &bare_sig).is_err());
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &payload, &domain_sig).is_err());
        verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &domain_sig)
            .expect("matched domain-tagged pair verifies");
    }
}
