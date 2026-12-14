//! Compact Message 3. The signature binds all fields of the authenticated
//! signed challenge; redundant nonce/time/VC echoes are removed (ADR-0100).
use super::{
    open_message_with_limit, proof_signing_input_with_audience, ReAffirmChallenge, ReAffirmError,
    DEFAULT_CHALLENGE_VALIDITY_MS, DEFAULT_TIMESTAMP_TOLERANCE_MS,
};
use crate::{
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{
        extract_bytes, extract_bytes16, extract_protocol_version, extract_string_capped,
        insert_bytes, AdmissionAudience, CredentialError, DidUri, MemberCredentialDigest, MemberVC,
        MAX_TYPE_DISCRIMINATOR_LEN,
    },
};
use alloc::{string::ToString, vec::Vec};
use dcbor::{Map, CBOR};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ReAffirmProof {
    pub challenge_id: [u8; 16],
    pub member_sig: [u8; 64],
}
impl core::fmt::Debug for ReAffirmProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReAffirmProof { .. }")
    }
}
impl ReAffirmProof {
    /// Verify the pinned Site/purpose and the expected credential before
    /// signing. This proves Ed25519 possession, not hybrid TLS possession (#65).
    pub fn from_challenge(
        envelope: &Ed25519Envelope,
        expected_site: &DidUri,
        site_key: &VerifyingKey,
        member_envelope: &HybridEnvelope44,
        member_key: &SigningKey,
        now_ms: u64,
    ) -> Result<Self, ReAffirmError> {
        Self::from_expected_challenge(
            envelope,
            expected_site,
            site_key,
            member_envelope,
            member_key,
            now_ms,
            None,
        )
    }

    /// Verify a challenge against the local deployment and pinned Site before using the member key.
    pub fn from_challenge_for_audience(
        envelope: &Ed25519Envelope,
        expected_site: &DidUri,
        site_key: &VerifyingKey,
        member_envelope: &HybridEnvelope44,
        member_key: &SigningKey,
        now_ms: u64,
        audience: &AdmissionAudience,
    ) -> Result<Self, ReAffirmError> {
        Self::from_expected_challenge(
            envelope,
            expected_site,
            site_key,
            member_envelope,
            member_key,
            now_ms,
            Some(audience),
        )
    }

    fn from_expected_challenge(
        envelope: &Ed25519Envelope,
        expected_site: &DidUri,
        site_key: &VerifyingKey,
        member_envelope: &HybridEnvelope44,
        member_key: &SigningKey,
        now_ms: u64,
        audience: Option<&AdmissionAudience>,
    ) -> Result<Self, ReAffirmError> {
        let challenge = ReAffirmChallenge::decode_from_envelope(envelope)?;
        let purpose = CosePurpose::ReaffirmationChallenge;
        let context = audience.map_or(purpose.into(), |value| value.context(purpose));
        envelope.verify(context, site_key)?;
        let member = MemberVC::decode_from_envelope(member_envelope)?;
        if &challenge.site_did != expected_site {
            return Err(ReAffirmError::ChallengeMismatch("Site DID"));
        }
        let digest = MemberCredentialDigest::from_envelope(member_envelope)?;
        if digest != challenge.credential_digest || member.vc_id != challenge.vc_id {
            return Err(ReAffirmError::ChallengeMismatch("credential content"));
        }
        if member.subject_keys.ed25519.as_slice() != member_key.verifying_key().as_bytes() {
            return Err(ReAffirmError::ChallengeMismatch("member signing key"));
        }
        let max_expiry = challenge
            .site_timestamp
            .checked_add(DEFAULT_CHALLENGE_VALIDITY_MS)
            .ok_or(ReAffirmError::ChallengeTime)?;
        if challenge.site_timestamp.saturating_sub(now_ms) > DEFAULT_TIMESTAMP_TOLERANCE_MS
            || now_ms >= challenge.valid_until
            || now_ms < member.valid_from
            || now_ms >= member.valid_until
            || challenge.valid_until <= challenge.site_timestamp
            || challenge.valid_until > max_expiry
            || challenge.valid_until > challenge.authority_valid_until
            || challenge.authority_valid_until > member.valid_until
        {
            return Err(ReAffirmError::ChallengeTime);
        }
        let input = zeroize::Zeroizing::new(proof_signing_input_with_audience(
            &challenge,
            site_key.as_bytes(),
            audience,
        ));
        Ok(Self {
            challenge_id: challenge.challenge_id,
            member_sig: member_key.sign(input.as_ref()).to_bytes(),
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "reaffirm_proof".to_string());
        insert_bytes(&mut map, "challenge_id", &self.challenge_id);
        insert_bytes(&mut map, "member_sig", &self.member_sig);
        CBOR::from(map).to_cbor_data()
    }
    pub fn decode(payload: &[u8]) -> Result<Self, ReAffirmError> {
        let map = open_message_with_limit(payload, 4)?;
        extract_protocol_version(&map, 1)?;
        if extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)? != "reaffirm_proof" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected reaffirm_proof",
            }
            .into());
        }
        let challenge_id = extract_bytes16(&map, "challenge_id")?;
        let signature = extract_bytes(&map, "member_sig", Some(64))?;
        let mut member_sig = [0; 64];
        member_sig.copy_from_slice(&signature);
        Ok(Self {
            challenge_id,
            member_sig,
        })
    }
}
