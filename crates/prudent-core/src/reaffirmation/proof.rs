//! Re-Affirmation Message 3: `ReAffirmProof` (member → site).
//!
//! Carries the member's Ed25519 signature over
//! the digest returned by [`super::proof_signing_input`]. NOT
//! wrapped in a COSE envelope — at QR scale every byte matters and
//! the message is structurally tied to a specific challenge by the
//! echoed `(challenge_id, nonce, site_timestamp)` triple.
//!
//! The server validates Message 3 by:
//!
//! 1. Looking up `challenge_id` in its in-memory cache; absent or
//!    already-redeemed → reject (replay).
//! 2. Checking `site_timestamp <= now < valid_until` (5-min window).
//! 3. Confirming `nonce_echo == challenge.nonce` and
//!    `site_timestamp_echo == challenge.site_timestamp` so the
//!    member can't have built this proof against a different
//!    challenge.
//! 4. Looking up the member's Ed25519 pubkey by `vc_id` in its
//!    `MemberKeyStore`; missing → reject.
//! 5. Verifying `member_sig` against the SHA-256 input via the
//!    member's pubkey.
//! 6. Preparing the response, then atomically redeeming the original
//!    challenge snapshot; only successful redemption releases the response.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::{open_message_with_limit, ReAffirmError};
use crate::credentials::{
    extract_bytes, extract_bytes16, extract_protocol_version, extract_string_capped, extract_u64,
    insert_bytes, CredentialError, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::primitives::ED25519_SIG_LEN;

/// `ReAffirmProof` — Message 3 (member → site).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReAffirmProof {
    /// Echoes [`super::ReAffirmChallenge::challenge_id`] — server
    /// uses this to look up the matching cached challenge.
    pub challenge_id: [u8; 16],
    /// Echoes [`super::ReAffirmChallenge::nonce`] — server confirms
    /// equality with the cached challenge's nonce.
    pub nonce_echo: [u8; 16],
    /// Echoes [`super::ReAffirmChallenge::site_timestamp`] — server
    /// confirms equality, then uses this as one component of the
    /// canonical signing input.
    pub site_timestamp_echo: u64,
    /// UUIDv7 of the VC being re-affirmed.
    pub vc_id: [u8; 16],
    /// 64-byte Ed25519 signature over
    /// the digest from [`super::proof_signing_input`].
    pub member_sig: [u8; ED25519_SIG_LEN],
}

impl ReAffirmProof {
    /// Serialize to canonical dCBOR bytes.
    pub fn encode(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Decode from canonical dCBOR bytes.
    pub fn decode(payload: &[u8]) -> Result<Self, ReAffirmError> {
        let map = open_message_with_limit(payload)?;
        extract_protocol_version(&map, 1)?;
        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "reaffirm_proof" {
            return Err(ReAffirmError::Credential(CredentialError::WrongField {
                field: "type",
                reason: "expected `reaffirm_proof`",
            }));
        }
        let challenge_id = extract_bytes16(&map, "challenge_id")?;
        let nonce_echo = extract_bytes16(&map, "nonce_echo")?;
        let site_timestamp_echo = extract_u64(&map, "site_timestamp_echo")?;
        let vc_id = extract_bytes16(&map, "vc_id")?;
        let sig_vec = extract_bytes(&map, "member_sig", Some(ED25519_SIG_LEN))?;
        // `extract_bytes(map, key, Some(N))` already enforces the
        // fixed length — surface as a typed array.
        let mut member_sig = [0u8; ED25519_SIG_LEN];
        member_sig.copy_from_slice(&sig_vec);
        Ok(Self {
            challenge_id,
            nonce_echo,
            site_timestamp_echo,
            vc_id,
            member_sig,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "reaffirm_proof".to_string());
        insert_bytes(&mut map, "challenge_id", &self.challenge_id);
        insert_bytes(&mut map, "nonce_echo", &self.nonce_echo);
        map.insert("site_timestamp_echo", self.site_timestamp_echo);
        insert_bytes(&mut map, "vc_id", &self.vc_id);
        insert_bytes(&mut map, "member_sig", &self.member_sig);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ReAffirmProof {
        ReAffirmProof {
            challenge_id: [0xC1; 16],
            nonce_echo: [0xC2; 16],
            site_timestamp_echo: 1_700_000_000_000,
            vc_id: [0xC3; 16],
            member_sig: [0xC4; ED25519_SIG_LEN],
        }
    }

    #[test]
    fn round_trip() {
        let p = sample();
        let bytes = p.encode();
        let decoded = ReAffirmProof::decode(&bytes).expect("decode");
        assert_eq!(decoded, p);
    }

    #[test]
    fn decode_rejects_wrong_type_field() {
        let mut map = sample().to_map();
        map.insert("type", "not_a_proof".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = ReAffirmProof::decode(&bytes).unwrap_err();
        assert!(matches!(
            err,
            ReAffirmError::Credential(CredentialError::WrongField { field: "type", .. })
        ));
    }

    #[test]
    fn decode_rejects_wrong_sig_length() {
        // Build a custom map with a 32-byte member_sig (wrong size).
        let mut map = sample().to_map();
        let bad_sig: Vec<u8> = (0..32).map(|i| i as u8).collect();
        map.insert("member_sig", dcbor::ByteString::from(bad_sig.as_slice()));
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = ReAffirmProof::decode(&bytes).unwrap_err();
        assert!(matches!(
            err,
            ReAffirmError::Credential(CredentialError::WrongByteLen { .. })
        ));
    }
}
