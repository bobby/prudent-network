//! Bounded, credential-bound RAC challenge flow (ADR-0100).
//! Member proofs bind every signed challenge field using the raw L25 layout.

use alloc::vec::Vec;

use dcbor::{CBORCase, Map};
use thiserror::Error;

use crate::codec::cbor::{decode_with_limit, CodecError};
use crate::credentials::{AdmissionAudience, CredentialError};

pub mod challenge;
pub mod proof;
pub mod request;

pub use challenge::ReAffirmChallenge;
pub use proof::ReAffirmProof;
pub use request::ReAffirmRequest;

/// Maximum byte length of a single Re-Affirmation protocol message
/// (request, challenge, or proof). L7 cap at the decode boundary.
pub const MAX_REAFFIRM_MESSAGE_BYTES: usize = 4 * 1024;

/// Maximum permitted request/locally future challenge clock skew (60 seconds).
pub const DEFAULT_TIMESTAMP_TOLERANCE_MS: u64 = 60_000;

/// Maximum local challenge lifetime.
pub const DEFAULT_CHALLENGE_VALIDITY_MS: u64 = 5 * 60 * 1000;

/// Default validity for the issued [`crate::credentials::Rac`] in
/// milliseconds (1 hour per `ADMISSION.md §7.1`).
pub const DEFAULT_RAC_VALIDITY_MS: u64 = 60 * 60 * 1000;

/// Errors returned by Re-Affirmation message decode.
///
/// Re-uses [`CredentialError`] for field-shape errors so the
/// decode-helper surface stays consistent with the credential
/// types; adds a single message-cap discriminator since the
/// per-message cap differs from `MAX_CREDENTIAL_PAYLOAD`.
#[derive(Debug, Error)]
pub enum ReAffirmError {
    #[error("re-affirmation map has {actual} fields, expected {expected}")]
    FieldCount { expected: usize, actual: usize },
    #[error("challenge signature rejected: {0}")]
    ChallengeSignature(#[from] crate::codec::cose_sign1::CoseSign1Error),
    #[error("member envelope rejected: {0}")]
    MemberEnvelope(#[from] crate::codec::cose::EnvelopeError),
    #[error("challenge does not match expected {0}")]
    ChallengeMismatch(&'static str),
    #[error("challenge is outside its bounded validity interval")]
    ChallengeTime,

    /// Message exceeded the L7 size cap.
    #[error("re-affirmation message exceeds {MAX_REAFFIRM_MESSAGE_BYTES} bytes: {0} bytes")]
    MessageTooLarge(usize),

    /// Field-shape error surfaced from the shared decode helpers.
    #[error("re-affirmation message field error: {0}")]
    Credential(#[from] CredentialError),

    /// CBOR-layer rejection (canonical form, framing, etc.).
    #[error("re-affirmation message CBOR rejected: {0}")]
    Cbor(#[from] CodecError),
}

/// Open a re-affirmation protocol message: enforce the L7 size cap
/// then decode the outer CBOR map.
pub(crate) fn open_message_with_limit(
    payload: &[u8],
    expected_fields: usize,
) -> Result<Map, ReAffirmError> {
    let cbor = decode_with_limit(payload, MAX_REAFFIRM_MESSAGE_BYTES)?;
    match cbor.into_case() {
        CBORCase::Map(m) if m.len() == expected_fields => Ok(m),
        CBORCase::Map(m) => Err(ReAffirmError::FieldCount {
            expected: expected_fields,
            actual: m.len(),
        }),
        _ => Err(ReAffirmError::Credential(CredentialError::NotAMap(
            "re-affirmation top-level CBOR is not a map",
        ))),
    }
}

/// Literal member proof signing prefix (L25). All fields are individually
/// u32-length-prefixed, including each eight-byte big-endian timestamp.
pub const RAC_PROOF_DOMAIN_TAG: &[u8] = b"prudent-rac-proof-v2\0";
pub const RAC_DEPLOYMENT_PROOF_DOMAIN_TAG: &[u8] = b"prudent-rac-proof-v3\0";

/// Ed25519 signing bytes containing the tag and length-prefixed challenge ID,
/// nonce, Site timestamp, challenge expiry, authority expiry, VC ID,
/// credential digest, Site DID and pinned Site Ed25519 public key.
/// Both the production member builder and issuer use this exact helper.
pub fn proof_signing_input(challenge: &ReAffirmChallenge, site_ed25519: &[u8; 32]) -> Vec<u8> {
    proof_signing_input_with_audience(challenge, site_ed25519, None)
}

/// The scoped proof appends the full deployment audience under its own raw
/// domain tag. Every field, including the audience, has a u32 length prefix.
pub fn proof_signing_input_with_audience(
    challenge: &ReAffirmChallenge,
    site_ed25519: &[u8; 32],
    audience: Option<&AdmissionAudience>,
) -> Vec<u8> {
    let issued = challenge.site_timestamp.to_be_bytes();
    let expires = challenge.valid_until.to_be_bytes();
    let authority = challenge.authority_valid_until.to_be_bytes();
    let fields: [&[u8]; 9] = [
        &challenge.challenge_id,
        &challenge.nonce,
        &issued,
        &expires,
        &authority,
        &challenge.vc_id,
        &challenge.credential_digest.0,
        challenge.site_did.as_str().as_bytes(),
        site_ed25519,
    ];
    let mut input = if audience.is_some() {
        RAC_DEPLOYMENT_PROOF_DOMAIN_TAG.to_vec()
    } else {
        RAC_PROOF_DOMAIN_TAG.to_vec()
    };
    for field in fields
        .into_iter()
        .chain(audience.map(|value| value.as_bytes().as_slice()))
    {
        input.extend_from_slice(&(field.len() as u32).to_be_bytes());
        input.extend_from_slice(field);
    }
    input
}
