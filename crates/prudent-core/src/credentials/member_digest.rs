//! Exact signed member credential binding, independent of detachable receipts.
use crate::codec::{
    cose::{EnvelopeError, HybridEnvelope44},
    domain_separated_digest,
};

pub const MEMBER_CREDENTIAL_DOMAIN_TAG: &[u8] = b"prudent-member-credential-v1\0";

/// Full content identifier, not a UUID or truncated reconciliation identifier.
/// Computing it does not authenticate the envelope: separately verify membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq, zeroize::Zeroize)]
pub struct MemberCredentialDigest(pub [u8; 32]);

impl MemberCredentialDigest {
    pub fn from_envelope(envelope: &HybridEnvelope44) -> Result<Self, EnvelopeError> {
        let canonical = envelope.encode()?;
        Ok(Self(domain_separated_digest(
            MEMBER_CREDENTIAL_DOMAIN_TAG,
            &canonical,
        )))
    }
}
