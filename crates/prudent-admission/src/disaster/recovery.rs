//! Independently retained evidence of the original signed disaster log prefix.

use prudent_core::{
    credentials::DidUri,
    disaster::{DisasterBinding, MAX_LOG_ENTRIES_PER_BATCH},
};
use sha2::{Digest, Sha256};

use super::DisasterIssuerError;

/// Independently retained identity of an exact signed log prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisasterLogFloor {
    pub record_count: usize,
    pub fingerprint: [u8; 32],
}

impl DisasterLogFloor {
    /// The floor for a newly provisioned round.
    pub const EMPTY: Self = Self {
        record_count: 0,
        fingerprint: [0; 32],
    };

    pub(super) fn validate(self) -> Result<(), DisasterIssuerError> {
        if self.record_count > MAX_LOG_ENTRIES_PER_BATCH
            || (self.record_count == 0 && self != Self::EMPTY)
        {
            return Err(DisasterIssuerError::LogFloor);
        }
        Ok(())
    }
}

/// Round identifier and signed prefix retained before reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedDisasterRound {
    pub round_id: [u8; 8],
    pub floor: DisasterLogFloor,
}

pub(super) struct DisasterLogFingerprint {
    digest: Sha256,
    count: usize,
}

impl DisasterLogFingerprint {
    pub(super) fn new(
        site: &DidUri,
        thumbprint: [u8; 32],
        round: [u8; 8],
        binding: Option<&DisasterBinding>,
    ) -> Self {
        let mut digest = Sha256::new();
        if let Some(binding) = binding {
            digest.update(b"prudent-disaster-log-recovery-v2\0");
            hash_field(&mut digest, binding.as_bytes());
        } else {
            digest.update(b"prudent-disaster-log-recovery-v1\0");
        }
        digest.update(thumbprint);
        digest.update(round);
        hash_field(&mut digest, site.as_str().as_bytes());
        Self { digest, count: 0 }
    }

    pub(super) fn append(&mut self, bytes: &[u8]) {
        hash_field(&mut self.digest, bytes);
        self.count += 1;
    }

    pub(super) fn floor(&self) -> DisasterLogFloor {
        if self.count == 0 {
            return DisasterLogFloor::EMPTY;
        }
        DisasterLogFloor {
            record_count: self.count,
            fingerprint: self.digest.clone().finalize().into(),
        }
    }

    pub(super) fn check_at(&self, expected: DisasterLogFloor) -> Result<(), DisasterIssuerError> {
        if self.count == expected.record_count && self.floor() != expected {
            return Err(DisasterIssuerError::LogFloor);
        }
        Ok(())
    }
}

fn hash_field(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}
