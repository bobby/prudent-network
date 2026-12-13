//! Bounded serialization of Site root transition evidence from ADR-0142.

use alloc::{vec, vec::Vec};
use dcbor::{ByteString, CBORCase, Map, CBOR};

use super::{CredentialError, SiteRootTransition, SiteRootTransitionKind};
use crate::{
    codec::{
        cbor::{decode_with_limit, CodecError},
        cose::{EnvelopeError, HybridEnvelope44},
    },
    transparency::{BundleError, LoggedEnvelope44},
};

pub const MAX_RECOVERY_APPROVERS: usize = 16;
pub const MAX_SITE_ROOT_TRANSITION_BUNDLE_BYTES: usize = 64 * 1024;
const MAX_SUCCESSOR_BYTES: usize = 12 * 1024;
const MAX_APPROVAL_BYTES: usize = 4096;

#[derive(Clone)]
pub struct SiteRootRecoveryApproval {
    pub approver_index: u8,
    pub envelope: HybridEnvelope44,
}

/// The successor signs the canonical claim. The other roles sign its event ID.
#[derive(Clone)]
pub struct SiteRootTransitionProofs {
    pub successor: LoggedEnvelope44,
    pub predecessor: Option<HybridEnvelope44>,
    pub recovery: Vec<SiteRootRecoveryApproval>,
}

#[derive(Debug, thiserror::Error)]
pub enum SiteRootProofBundleError {
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    LogBundle(#[from] BundleError),
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error(transparent)]
    Claim(#[from] CredentialError),
    #[error("invalid Site root transition proof bundle: {0}")]
    Shape(&'static str),
}

impl SiteRootTransitionProofs {
    pub fn encode(&self) -> Result<Vec<u8>, SiteRootProofBundleError> {
        let claim = SiteRootTransition::decode_payload(&self.successor.envelope.payload)?;
        if self.recovery.is_empty() || self.recovery.len() > MAX_RECOVERY_APPROVERS {
            return Err(SiteRootProofBundleError::Shape("recovery count"));
        }
        if (claim.kind == SiteRootTransitionKind::Scheduled) != self.predecessor.is_some() {
            return Err(SiteRootProofBundleError::Shape("predecessor role"));
        }
        let successor = self.successor.encode()?;
        check_size(&successor, MAX_SUCCESSOR_BYTES)?;
        let mut map = Map::new();
        map.insert(0u64, 1u64);
        map.insert(1u64, ByteString::from(successor));
        if let Some(approval) = &self.predecessor {
            map.insert(2u64, ByteString::from(encode_approval(approval)?));
        }
        let mut previous = 0;
        let mut recovery = Vec::with_capacity(self.recovery.len());
        for approval in &self.recovery {
            let index = u64::from(approval.approver_index);
            check_index(index, previous)?;
            let envelope = ByteString::from(encode_approval(&approval.envelope)?);
            recovery.push(CBOR::from(vec![CBOR::from(index), CBOR::from(envelope)]));
            previous = index;
        }
        map.insert(3u64, CBOR::from(recovery));
        let wire = CBOR::from(map).to_cbor_data();
        check_size(&wire, MAX_SITE_ROOT_TRANSITION_BUNDLE_BYTES)?;
        Ok(wire)
    }

    pub fn decode(wire: &[u8]) -> Result<Self, SiteRootProofBundleError> {
        let value = decode_with_limit(wire, MAX_SITE_ROOT_TRANSITION_BUNDLE_BYTES)?;
        let CBORCase::Map(map) = value.as_case() else {
            return Err(SiteRootProofBundleError::Shape("expected a map"));
        };
        if !matches!(map.len(), 3 | 4) || map.get::<u64, u64>(0) != Some(1) {
            return Err(SiteRootProofBundleError::Shape("version 1 fields"));
        }
        let successor = map
            .get::<u64, ByteString>(1)
            .ok_or(SiteRootProofBundleError::Shape("successor proof"))?;
        let successor = LoggedEnvelope44::decode_with_limit(successor.data(), MAX_SUCCESSOR_BYTES)?;
        let predecessor = map
            .get::<u64, CBOR>(2)
            .map(|value| decode_approval(&value))
            .transpose()?;
        let approvals = map
            .get::<u64, CBOR>(3)
            .ok_or(SiteRootProofBundleError::Shape("recovery proofs"))?;
        let CBORCase::Array(approvals) = approvals.as_case() else {
            return Err(SiteRootProofBundleError::Shape("recovery proofs array"));
        };
        if approvals.is_empty() || approvals.len() > MAX_RECOVERY_APPROVERS {
            return Err(SiteRootProofBundleError::Shape("recovery count"));
        }
        let mut previous = 0;
        let mut recovery = Vec::with_capacity(approvals.len());
        for approval in approvals {
            let CBORCase::Array(fields) = approval.as_case() else {
                return Err(SiteRootProofBundleError::Shape("recovery proof entry"));
            };
            let [index, envelope] = fields.as_slice() else {
                return Err(SiteRootProofBundleError::Shape("recovery proof entry"));
            };
            let index = u64::try_from(index.clone())
                .map_err(|_| SiteRootProofBundleError::Shape("recovery index"))?;
            check_index(index, previous)?;
            recovery.push(SiteRootRecoveryApproval {
                approver_index: index as u8,
                envelope: decode_approval(envelope)?,
            });
            previous = index;
        }
        let proofs = Self {
            successor,
            predecessor,
            recovery,
        };
        if proofs.encode()?.as_slice() != wire {
            return Err(CodecError::NonCanonical.into());
        }
        Ok(proofs)
    }
}

fn check_index(index: u64, previous: u64) -> Result<(), SiteRootProofBundleError> {
    if index <= previous || index > MAX_RECOVERY_APPROVERS as u64 {
        return Err(SiteRootProofBundleError::Shape("recovery index order"));
    }
    Ok(())
}

fn check_size(bytes: &[u8], limit: usize) -> Result<(), SiteRootProofBundleError> {
    if bytes.len() > limit {
        return Err(CodecError::TooLarge {
            actual: bytes.len(),
            limit,
        }
        .into());
    }
    Ok(())
}

fn check_approval_payload(payload: &[u8]) -> Result<(), SiteRootProofBundleError> {
    // The shortest deterministic encoding of bstr .size 32.
    if payload.len() != 34 || !payload.starts_with(&[0x58, 0x20]) {
        return Err(SiteRootProofBundleError::Shape("approval event ID"));
    }
    Ok(())
}

fn encode_approval(envelope: &HybridEnvelope44) -> Result<Vec<u8>, SiteRootProofBundleError> {
    check_approval_payload(&envelope.payload)?;
    let wire = envelope.encode()?;
    check_size(&wire, MAX_APPROVAL_BYTES)?;
    Ok(wire)
}

fn decode_approval(value: &CBOR) -> Result<HybridEnvelope44, SiteRootProofBundleError> {
    let CBORCase::ByteString(bytes) = value.as_case() else {
        return Err(SiteRootProofBundleError::Shape("approval envelope bytes"));
    };
    let envelope = HybridEnvelope44::decode_with_limit(bytes.data(), MAX_APPROVAL_BYTES)?;
    check_approval_payload(&envelope.payload)?;
    Ok(envelope)
}
