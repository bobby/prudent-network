//! Independently configured deployment policy for emergency issuance.

use sha2::{Digest, Sha256};

use super::{DisasterError, DisasterOfficerSet};
use crate::address::NetworkGid;
use crate::codec::{CoseContext, CosePurpose};
use crate::credentials::{AdmissionAudience, DidUri};
use crate::identity::PubkeyThumbprint;

/// One authorized deployment and exact officer roster generation.
#[derive(Clone, Copy)]
pub struct DisasterDeployment {
    pub audience: AdmissionAudience,
    pub network: NetworkGid,
    pub officer_generation: [u8; 32],
    pub round: [u8; 8],
}

const BINDING_LEN: usize = 133;

/// Fixed-width signing context derived from local policy and the current Site pin.
pub struct DisasterBinding {
    bytes: [u8; BINDING_LEN],
    officer_generation: [u8; 32],
    round: [u8; 8],
}

impl DisasterDeployment {
    pub fn bind(self, site: &DidUri, root: PubkeyThumbprint) -> DisasterBinding {
        let mut bytes = [0; BINDING_LEN];
        bytes[..32].copy_from_slice(self.audience.as_bytes());
        bytes[32..37].copy_from_slice(self.network.as_bytes());
        bytes[37..69].copy_from_slice(&Sha256::digest(site.as_str().as_bytes()));
        bytes[69..101].copy_from_slice(root.as_bytes());
        bytes[101..].copy_from_slice(&self.officer_generation);
        DisasterBinding {
            bytes,
            officer_generation: self.officer_generation,
            round: self.round,
        }
    }
}

impl DisasterBinding {
    pub fn as_bytes(&self) -> &[u8; BINDING_LEN] {
        &self.bytes
    }

    pub fn context(&self, purpose: CosePurpose) -> CoseContext<'_> {
        CoseContext::for_disaster(purpose, self.as_bytes())
    }

    pub fn context_for(binding: Option<&Self>, purpose: CosePurpose) -> CoseContext<'_> {
        binding.map_or_else(|| purpose.into(), |binding| binding.context(purpose))
    }

    pub fn check_round(&self, round: [u8; 8]) -> Result<(), DisasterError> {
        if self.round != round {
            return Err(DisasterError::DeploymentRoundMismatch);
        }
        Ok(())
    }

    pub(super) fn check_roster(&self, roster: &DisasterOfficerSet) -> Result<(), DisasterError> {
        if roster.generation()? != self.officer_generation {
            return Err(DisasterError::OfficerGenerationMismatch);
        }
        Ok(())
    }
}
