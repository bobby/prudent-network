//! Federation Group Credential (`ADMISSION.md §5.2`).
//!
//! Explicitly enumerates a transitive federation group's member Sites
//! and the unified capability scope, with a mandatory signed revocation
//! reference per ADMISSION §5.2.1 / ADR-0096. There is no legacy format.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcbor::{CBORCase, Map, CBOR};

use super::member_vc::decode_status_list_ref;
use super::{
    extract_bytes16, extract_protocol_version, extract_scope_set, extract_string_capped,
    extract_u64, insert_bytes, scope_set_strings, CredentialError, DidUri, StatusListRef,
    MAX_DID_URI_LEN,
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
    /// Mandatory administrator-issued revocation entry (ADR-0096).
    pub status_list_ref: StatusListRef,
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
        let member_value = map
            .get::<&str, CBOR>("member_sites")
            .ok_or(CredentialError::MissingField("member_sites"))?;
        let CBORCase::Array(member_dids_raw) = member_value.as_case() else {
            return Err(CredentialError::WrongField {
                field: "member_sites",
                reason: "expected array",
            });
        };
        if member_dids_raw.is_empty() {
            return Err(CredentialError::WrongField {
                field: "member_sites",
                reason: "group must have members",
            });
        }
        if member_dids_raw.len() > MAX_GROUP_MEMBERS {
            return Err(CredentialError::TooManyGroupMembers(member_dids_raw.len()));
        }
        let mut member_sites: Vec<DidUri> = Vec::with_capacity(member_dids_raw.len());
        for value in member_dids_raw {
            let CBORCase::Text(s) = value.as_case() else {
                return Err(CredentialError::WrongField {
                    field: "member_sites",
                    reason: "expected text DID",
                });
            };
            if s.len() > MAX_DID_URI_LEN {
                return Err(CredentialError::DidUriTooLong(s.len()));
            }
            let did = DidUri::new(s.clone())?;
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
        let status_list_ref = decode_status_list_ref(&map)?;
        if valid_until <= valid_from {
            return Err(CredentialError::WrongField {
                field: "valid_until",
                reason: "must follow valid_from",
            });
        }

        let claim = Self {
            group_id,
            member_sites,
            unified_capabilities,
            valid_from,
            valid_until,
            issuer,
            status_list_ref,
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
        let mut status = Map::new();
        status.insert("bucket_url", self.status_list_ref.bucket_url.clone());
        status.insert("bucket_index", self.status_list_ref.bucket_index as u64);
        map.insert("status_list_ref", status);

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
            status_list_ref: StatusListRef::new("https://admin.example/group-status/0.cbor", 7)
                .unwrap(),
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

    #[test]
    fn no_legacy_group_without_a_status_reference_is_accepted() {
        let mut legacy = Map::new();
        for (key, value) in sample_group().to_map().iter() {
            if !matches!(key.as_case(), CBORCase::Text(s) if s == "status_list_ref") {
                legacy.insert(key.clone(), value.clone());
            }
        }
        let payload: CBOR = legacy.into();
        assert!(matches!(
            FederationGroup::decode_payload(&payload.to_cbor_data()),
            Err(CredentialError::MissingField("status_list_ref"))
        ));
    }

    #[test]
    fn member_shape_and_string_caps_apply_before_typed_conversion() {
        for members in [
            CBOR::from(Vec::<String>::new()),
            CBOR::from(vec![42u64]),
            CBOR::from(vec!["x".repeat(MAX_DID_URI_LEN + 1)]),
        ] {
            let mut map = sample_group().to_map();
            map.insert("member_sites", members);
            let payload: CBOR = map.into();
            assert!(FederationGroup::decode_payload(&payload.to_cbor_data()).is_err());
        }
    }

    #[test]
    fn status_reference_limits_and_positive_validity_are_enforced() {
        let mut group = sample_group();
        group.status_list_ref.bucket_url = "x".repeat(super::super::MAX_BUCKET_URL_LEN + 1);
        assert!(matches!(
            FederationGroup::decode_payload(&group.encode_payload()),
            Err(CredentialError::StringTooLong {
                field: "bucket_url",
                ..
            })
        ));
        let mut group = sample_group();
        group.valid_until = group.valid_from;
        assert!(matches!(
            FederationGroup::decode_payload(&group.encode_payload()),
            Err(CredentialError::WrongField {
                field: "valid_until",
                ..
            })
        ));
    }
}
