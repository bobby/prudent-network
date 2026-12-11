//! Re-Affirmation Credential (`ADMISSION.md §7.1`).
//!
//! Short-validity (1 hour default) credential issued by a Site to
//! re-affirm that a member's underlying VC is still current. Wrapped
//! in [`Ed25519Envelope`] — `COSE_Sign1` with Ed25519 only per
//! `PROTOCOLS §3.1`: "PQ resistance bounded by short validity; size
//! matters at QR scale."
//!
//! The full 3-message Re-Affirmation challenge-response protocol is a
//! Phase 1B deliverable (`prudent_admission::issuer`). 1A.1 ships the
//! credential wire type only.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::{
    extract_bytes16, extract_bytes32, extract_protocol_version, extract_string_capped, extract_u64,
    insert_bytes, CredentialError, DidUri, MemberCredentialDigest, MAX_DID_URI_LEN,
    MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::codec::cose_sign1::Ed25519Envelope;
use crate::crypto::primitives::ED25519_SIG_LEN;

/// Absolute COSE single-algorithm lifetime ceiling (PROTOCOLS §3.1).
pub const MAX_RAC_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;

/// Re-Affirmation Credential per `ADMISSION.md §7.1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rac {
    /// UUIDv7 identifying this RAC.
    pub rac_id: [u8; 16],
    /// UUIDv7 of the VC this RAC affirms.
    pub vc_id_ref: [u8; 16],
    /// Exact inner hybrid member envelope; detached receipts may be refreshed.
    pub credential_digest: MemberCredentialDigest,
    /// Issuance time (epoch ms).
    pub issued_at: u64,
    /// Expiry (typically `issued_at + 3_600_000` — 1 hour).
    pub valid_until: u64,
    /// Issuing Site's DID.
    pub issuer_did: DidUri,
}

impl Rac {
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    pub fn encode_to_envelope(&self, signature: [u8; ED25519_SIG_LEN]) -> Ed25519Envelope {
        Ed25519Envelope {
            payload: self.encode_payload(),
            signature,
        }
    }

    pub fn decode_from_envelope(env: &Ed25519Envelope) -> Result<Self, CredentialError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = super::open_map(payload)?;
        if map.len() != 8 {
            return Err(CredentialError::WrongField {
                field: "rac",
                reason: "expected exactly eight fields",
            });
        }
        extract_protocol_version(&map, 1)?;

        // Per the spec the `type` field is the literal text
        // `"reaffirmation_credential"`. We validate it for discriminator
        // purposes — a verifier that gets a request-shaped message
        // here should reject (L11 visibility, no silent coercion).
        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "reaffirmation_credential" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected `reaffirmation_credential`",
            });
        }

        let rac_id = extract_bytes16(&map, "rac_id")?;
        let vc_id_ref = extract_bytes16(&map, "vc_id_ref")?;
        let credential_digest = MemberCredentialDigest(extract_bytes32(&map, "credential_digest")?);
        let issued_at = extract_u64(&map, "issued_at")?;
        let valid_until = extract_u64(&map, "valid_until")?;
        if valid_until <= issued_at || valid_until - issued_at > MAX_RAC_LIFETIME_MS {
            return Err(CredentialError::WrongField {
                field: "valid_until",
                reason: "RAC lifetime must be positive and at most 24 hours",
            });
        }
        let issuer_did = DidUri::new(extract_string_capped(&map, "issuer_did", MAX_DID_URI_LEN)?)?;

        Ok(Self {
            rac_id,
            vc_id_ref,
            credential_digest,
            issued_at,
            valid_until,
            issuer_did,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "reaffirmation_credential".to_string());
        insert_bytes(&mut map, "rac_id", &self.rac_id);
        insert_bytes(&mut map, "vc_id_ref", &self.vc_id_ref);
        insert_bytes(&mut map, "credential_digest", &self.credential_digest.0);
        map.insert("issued_at", self.issued_at);
        map.insert("valid_until", self.valid_until);
        map.insert("issuer_did", self.issuer_did.as_str().to_string());
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rac() -> Rac {
        Rac {
            rac_id: [0xA1; 16],
            vc_id_ref: [0xB2; 16],
            credential_digest: MemberCredentialDigest([0xC3; 32]),
            issued_at: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + 60 * 60 * 1000, // 1 hour
            issuer_did: DidUri::new("did:web:site.example").unwrap(),
        }
    }

    #[test]
    fn round_trip() {
        let rac = sample_rac();
        let bytes = rac.encode_payload();
        let decoded = Rac::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, rac);
    }

    #[test]
    fn decode_rejects_wrong_type_field() {
        let mut map = sample_rac().to_map();
        map.insert("type", "not_a_rac".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = Rac::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongField { field: "type", .. }
        ));
    }
}
