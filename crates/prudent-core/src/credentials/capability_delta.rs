//! Capability Delta Credential (`ADMISSION.md §11`).
//!
//! Augments or restricts an existing VC's scope without re-issuance.
//! Verifiers union the original VC's scope with active deltas before
//! evaluating. ADMISSION.md leaves the wire-format under-specified;
//! the shape here follows the credential pattern with delta-specific
//! `added_capabilities` / `removed_capabilities` fields.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::member_vc::decode_inclusion_proof;
use super::{
    extract_bytes16, extract_protocol_version, extract_scope_set, extract_string_capped,
    extract_u64, insert_bytes, scope_set_strings, CredentialError, DidUri, InclusionProof,
    MAX_DID_URI_LEN,
};
use crate::capability::ScopeSet;
use crate::codec::cose::HybridEnvelope44;
use crate::crypto::hybrid::HybridSignature44;

/// Capability Delta per `ADMISSION.md §11`.
///
/// References a base VC by `vc_id_ref`; carries scope diffs that the
/// verifier applies on top of the base credential's `capabilities`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityDelta {
    /// UUIDv7 identifying this delta.
    pub delta_id: [u8; 16],
    /// UUIDv7 of the base VC this delta modifies.
    pub vc_id_ref: [u8; 16],
    /// Scopes added to the base VC's set.
    pub added_capabilities: ScopeSet,
    /// Scopes removed from the base VC's set.
    pub removed_capabilities: ScopeSet,
    /// Validity window (independent of the base VC's window).
    pub valid_from: u64,
    pub valid_until: u64,
    /// Issuing Site's DID.
    pub issuer: DidUri,
    /// Rekor v2 inclusion proof.
    pub transparency_proof: InclusionProof,
}

impl CapabilityDelta {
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

        let delta_id = extract_bytes16(&map, "delta_id")?;
        let vc_id_ref = extract_bytes16(&map, "vc_id_ref")?;
        let added_capabilities = extract_scope_set(&map, "added_capabilities")?;
        let removed_capabilities = extract_scope_set(&map, "removed_capabilities")?;
        let valid_from = extract_u64(&map, "valid_from")?;
        let valid_until = extract_u64(&map, "valid_until")?;
        let issuer = DidUri::new(extract_string_capped(&map, "issuer", MAX_DID_URI_LEN)?)?;
        let transparency_proof = decode_inclusion_proof(&map)?;

        Ok(Self {
            delta_id,
            vc_id_ref,
            added_capabilities,
            removed_capabilities,
            valid_from,
            valid_until,
            issuer,
            transparency_proof,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        insert_bytes(&mut map, "delta_id", &self.delta_id);
        insert_bytes(&mut map, "vc_id_ref", &self.vc_id_ref);
        map.insert(
            "added_capabilities",
            scope_set_strings(&self.added_capabilities),
        );
        map.insert(
            "removed_capabilities",
            scope_set_strings(&self.removed_capabilities),
        );
        map.insert("valid_from", self.valid_from);
        map.insert("valid_until", self.valid_until);
        map.insert("issuer", self.issuer.as_str().to_string());

        let mut tp_map = Map::new();
        insert_bytes(&mut tp_map, "log_id", &self.transparency_proof.log_id);
        tp_map.insert("log_index", self.transparency_proof.log_index);
        let path_bytes: Vec<dcbor::ByteString> = self
            .transparency_proof
            .merkle_path
            .iter()
            .map(|h| dcbor::ByteString::from(h.as_slice()))
            .collect();
        tp_map.insert("merkle_path", path_bytes);
        let mut sth_map = Map::new();
        sth_map.insert("tree_size", self.transparency_proof.sth_ref.tree_size);
        insert_bytes(
            &mut sth_map,
            "root_hash",
            &self.transparency_proof.sth_ref.root_hash,
        );
        sth_map.insert("timestamp", self.transparency_proof.sth_ref.timestamp);
        insert_bytes(&mut sth_map, "sig", &self.transparency_proof.sth_ref.sig);
        tp_map.insert("sth_ref", sth_map);
        map.insert("transparency_proof", tp_map);

        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::SthRef;

    fn sample_delta() -> CapabilityDelta {
        CapabilityDelta {
            delta_id: [0xCC; 16],
            vc_id_ref: [0xAA; 16],
            added_capabilities: ScopeSet::from_strings(["service.host"]).unwrap(),
            removed_capabilities: ScopeSet::from_strings(["audit.read"]).unwrap(),
            valid_from: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + 30 * 24 * 60 * 60 * 1000,
            issuer: DidUri::new("did:web:site.example").unwrap(),
            transparency_proof: InclusionProof {
                log_id: [0x11; 32],
                log_index: 100,
                merkle_path: vec![[0x22; 32]],
                sth_ref: SthRef {
                    tree_size: 500,
                    root_hash: [0x33; 32],
                    timestamp: 1_700_000_100_000,
                    sig: vec![0x44; 64],
                },
            },
        }
    }

    #[test]
    fn round_trip() {
        let d = sample_delta();
        let bytes = d.encode_payload();
        let decoded = CapabilityDelta::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, d);
    }
}
