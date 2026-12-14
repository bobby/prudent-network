//! Prepare logged Capability Delta issuance for a configured Admission audience.

use prudent_core::{
    codec::{cose::HybridEnvelope44, CosePurpose},
    credentials::{AdmissionAudience, CapabilityDelta, CredentialError, MAX_BUCKET_URL_LEN},
    identity::{KeySetBytes, SecretKeyBundle},
    transparency::{AnchorEntropy, CommitmentOpening},
};
use thiserror::Error;

use crate::transparency::{ContentLogError, LogId, PendingLogged44};

#[derive(Debug, Error)]
pub enum CapabilityDeltaIssueError {
    #[error("capability delta validity window must be positive")]
    InvalidValidityWindow,
    #[error(transparent)]
    Claim(#[from] CredentialError),
    #[error(transparent)]
    Signature(#[from] prudent_core::codec::cose::EnvelopeError),
    #[error(transparent)]
    Transparency(#[from] ContentLogError),
}

/// Sign an operator-authorized delta and prepare its audience-bound log request.
/// The verifier checks the delta against the base credential and authority path.
pub fn prepare_capability_delta(
    delta: &CapabilityDelta,
    issuer_secret: &SecretKeyBundle,
    audience: &AdmissionAudience,
    log: LogId,
    opening: CommitmentOpening,
    entropy: AnchorEntropy,
) -> Result<PendingLogged44, CapabilityDeltaIssueError> {
    if delta.valid_until <= delta.valid_from {
        return Err(CapabilityDeltaIssueError::InvalidValidityWindow);
    }
    if delta.status_list_ref.bucket_url.len() > MAX_BUCKET_URL_LEN {
        return Err(
            CredentialError::BucketUrlTooLong(delta.status_list_ref.bucket_url.len()).into(),
        );
    }
    let context = audience.context(CosePurpose::CapabilityDelta);
    let envelope = HybridEnvelope44::sign(
        delta.encode_payload(),
        context,
        &issuer_secret.ed25519,
        &issuer_secret.mldsa,
    )?;
    let keys = KeySetBytes::from(&issuer_secret.public_keys());
    Ok(PendingLogged44::prepare(
        envelope, context, &keys, log, opening, entropy,
    )?)
}
