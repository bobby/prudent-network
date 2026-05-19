//! Re-Affirmation Message 2: `ReAffirmChallenge` (site → member).
//!
//! Wrapped in [`crate::codec::cose_sign1::Ed25519Envelope`] — the
//! site root key signs the canonical message bytes. The member
//! verifies the envelope sig against the site's published root key
//! before continuing to Message 3.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::{open_message_with_limit, ReAffirmError};
use crate::codec::cose_sign1::Ed25519Envelope;
use crate::credentials::{
    extract_bytes16, extract_protocol_version, extract_string_capped, extract_u64, insert_bytes,
    CredentialError, DidUri, MAX_DID_URI_LEN, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::primitives::ED25519_SIG_LEN;

/// `ReAffirmChallenge` — Message 2 (site → member, signed).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReAffirmChallenge {
    /// 16 bytes of cryptographically-random nonce. Single-use per
    /// challenge; the server's bloom filter tracks recently-issued
    /// nonces to detect replay (`ADMISSION.md §7.2`).
    pub nonce: [u8; 16],
    /// Server's wall-clock at challenge issuance (epoch ms).
    pub site_timestamp: u64,
    /// Site DID — member cross-checks against the target Site DID
    /// from Message 1.
    pub site_did: DidUri,
    /// `site_timestamp + DEFAULT_CHALLENGE_VALIDITY_MS` (5 min by
    /// default). Member rejects challenges with `now > valid_until`;
    /// server rejects Message 3 with the same check.
    pub valid_until: u64,
    /// UUIDv7 — server's in-memory cache marks this single-use to
    /// prevent the same challenge being redeemed twice.
    pub challenge_id: [u8; 16],
}

impl ReAffirmChallenge {
    /// Serialize the challenge map to canonical dCBOR bytes.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Wrap in [`Ed25519Envelope`] given a signature over the
    /// encoded payload.
    pub fn encode_to_envelope(&self, signature: [u8; ED25519_SIG_LEN]) -> Ed25519Envelope {
        Ed25519Envelope {
            payload: self.encode_payload(),
            signature,
        }
    }

    /// Decode from the envelope's payload bytes. Caller is responsible
    /// for verifying the envelope's signature against the issuing
    /// Site's root key before trusting the decoded fields.
    pub fn decode_from_envelope(env: &Ed25519Envelope) -> Result<Self, ReAffirmError> {
        Self::decode_payload(&env.payload)
    }

    /// Decode from canonical dCBOR bytes.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, ReAffirmError> {
        let map = open_message_with_limit(payload)?;
        extract_protocol_version(&map, 1)?;
        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "reaffirm_challenge" {
            return Err(ReAffirmError::Credential(CredentialError::WrongField {
                field: "type",
                reason: "expected `reaffirm_challenge`",
            }));
        }
        let nonce = extract_bytes16(&map, "nonce")?;
        let site_timestamp = extract_u64(&map, "site_timestamp")?;
        let site_did = DidUri::new(extract_string_capped(&map, "site_did", MAX_DID_URI_LEN)?)?;
        let valid_until = extract_u64(&map, "valid_until")?;
        let challenge_id = extract_bytes16(&map, "challenge_id")?;
        Ok(Self {
            nonce,
            site_timestamp,
            site_did,
            valid_until,
            challenge_id,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "reaffirm_challenge".to_string());
        insert_bytes(&mut map, "nonce", &self.nonce);
        map.insert("site_timestamp", self.site_timestamp);
        map.insert("site_did", self.site_did.as_str().to_string());
        map.insert("valid_until", self.valid_until);
        insert_bytes(&mut map, "challenge_id", &self.challenge_id);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ReAffirmChallenge {
        ReAffirmChallenge {
            nonce: [0xAB; 16],
            site_timestamp: 1_700_000_000_000,
            site_did: DidUri::new("did:web:site.example").unwrap(),
            valid_until: 1_700_000_000_000 + 5 * 60 * 1000,
            challenge_id: [0xCD; 16],
        }
    }

    #[test]
    fn round_trip() {
        let c = sample();
        let bytes = c.encode_payload();
        let decoded = ReAffirmChallenge::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, c);
    }

    #[test]
    fn decode_rejects_wrong_type_field() {
        let mut map = sample().to_map();
        map.insert("type", "not_a_challenge".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = ReAffirmChallenge::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            ReAffirmError::Credential(CredentialError::WrongField { field: "type", .. })
        ));
    }
}
