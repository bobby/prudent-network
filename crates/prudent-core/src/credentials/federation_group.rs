//! Federation Group Credential (`ADMISSION.md §5.2`).
//!
//! Explicitly enumerates a transitive federation group's member Sites
//! and the unified capability scope. The spec leaves the wire-format
//! under-specified at §5.2; the shape here follows the credential
//! pattern with `member_sites` (a `Vec` of `DidUri`) and
//! `unified_capabilities` (a `ScopeSet`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::{
    extract_bytes16, extract_protocol_version, extract_scope_set, extract_string_capped,
    extract_u64, insert_bytes, scope_set_strings, CredentialError, DidUri, MAX_DID_URI_LEN,
};
use crate::capability::ScopeSet;
use crate::codec::cose::HybridEnvelope44;
use crate::crypto::hybrid::HybridSignature44;

/// Maximum number of member sites in a federation group credential.
/// L7. Larger groups stress the chain-discovery cache and aren't a
/// real-world use case (federation cardinalities typically fit in
/// dozens).
pub const MAX_GROUP_MEMBERS: usize = 64;

/// Federation Group Credential per `ADMISSION.md §5.2`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederationGroup {
    /// UUIDv7 identifying this group credential.
    pub group_id: [u8; 16],
    /// Site DIDs forming the transitive federation.
    pub member_sites: Vec<DidUri>,
    /// Unified capability scope exposed by the group.
    pub unified_capabilities: ScopeSet,
    /// Validity window.
    pub valid_from: u64,
    pub valid_until: u64,
    /// Group admin Site that issued this credential.
    pub issuer: DidUri,
}

impl FederationGroup {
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

    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, CredentialError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = super::open_map(payload)?;
        extract_protocol_version(&map, 1)?;

        let group_id = extract_bytes16(&map, "group_id")?;
        let member_dids_raw: Vec<String> = map
            .extract::<&str, Vec<String>>("member_sites")
            .map_err(|e| match map.get::<&str, CBOR>("member_sites") {
                None => CredentialError::MissingField("member_sites"),
                Some(_) => CredentialError::Dcbor(alloc::format!("member_sites: {e}")),
            })?;
        if member_dids_raw.len() > MAX_GROUP_MEMBERS {
            return Err(CredentialError::TooManyGroupMembers(member_dids_raw.len()));
        }
        let mut member_sites: Vec<DidUri> = Vec::with_capacity(member_dids_raw.len());
        for s in member_dids_raw {
            let did = DidUri::new(s)?;
            if member_sites.iter().any(|m| m == &did) {
                return Err(CredentialError::DuplicateGroupMember(
                    did.as_str().to_string(),
                ));
            }
            member_sites.push(did);
        }
        let unified_capabilities = extract_scope_set(&map, "unified_capabilities")?;
        let valid_from = extract_u64(&map, "valid_from")?;
        let valid_until = extract_u64(&map, "valid_until")?;
        let issuer = DidUri::new(extract_string_capped(&map, "issuer", MAX_DID_URI_LEN)?)?;

        let claim = Self {
            group_id,
            member_sites,
            unified_capabilities,
            valid_from,
            valid_until,
            issuer,
        };
        if claim.encode_payload() != payload {
            return Err(CredentialError::WrongField {
                field: "credential",
                reason: "unexpected fields or noncanonical claim shape",
            });
        }
        Ok(claim)
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        insert_bytes(&mut map, "group_id", &self.group_id);
        let member_strings: Vec<String> = self
            .member_sites
            .iter()
            .map(|d| d.as_str().to_string())
            .collect();
        map.insert("member_sites", member_strings);
        map.insert(
            "unified_capabilities",
            scope_set_strings(&self.unified_capabilities),
        );
        map.insert("valid_from", self.valid_from);
        map.insert("valid_until", self.valid_until);
        map.insert("issuer", self.issuer.as_str().to_string());

        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_group() -> FederationGroup {
        FederationGroup {
            group_id: [0xFE; 16],
            member_sites: vec![
                DidUri::new("did:web:a.example").unwrap(),
                DidUri::new("did:web:b.example").unwrap(),
                DidUri::new("did:web:c.example").unwrap(),
            ],
            unified_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            valid_from: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + 365 * 24 * 60 * 60 * 1000,
            issuer: DidUri::new("did:web:admin.example").unwrap(),
        }
    }

    #[test]
    fn round_trip() {
        let g = sample_group();
        let bytes = g.encode_payload();
        let decoded = FederationGroup::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, g);
    }

    #[test]
    fn decode_rejects_duplicate_member_sites() {
        let mut g = sample_group();
        g.member_sites = vec![
            DidUri::new("did:web:a.example").unwrap(),
            DidUri::new("did:web:b.example").unwrap(),
            DidUri::new("did:web:a.example").unwrap(), // dup
        ];
        let bytes = g.encode_payload();
        let err = FederationGroup::decode_payload(&bytes).unwrap_err();
        assert!(
            matches!(err, CredentialError::DuplicateGroupMember(ref d) if d == "did:web:a.example"),
            "expected DuplicateGroupMember, got {err:?}"
        );
    }

    #[test]
    fn decode_rejects_too_many_members() {
        let mut g = sample_group();
        g.member_sites = (0..=MAX_GROUP_MEMBERS)
            .map(|i| DidUri::new(format!("did:web:m{i}.example")).unwrap())
            .collect();
        let bytes = g.encode_payload();
        let err = FederationGroup::decode_payload(&bytes).unwrap_err();
        assert!(
            matches!(err, CredentialError::TooManyGroupMembers(_)),
            "expected TooManyGroupMembers, got {err:?}"
        );
    }
}
