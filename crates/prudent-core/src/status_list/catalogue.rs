//! Status-list namespace shared by a signed snapshot and its mutation feed.

use sha2::{Digest, Sha256};

use crate::codec::{CoseContext, CosePurpose};
use crate::credentials::{CredentialError, DidUri};

/// Identifies one independently provisioned status-list bucket and sequence namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusCatalogueId([u8; 32]);

/// A catalogue definition bound to its issuing Site.
pub struct StatusCatalogueBinding([u8; 64]);

impl StatusCatalogueId {
    pub fn new(id: [u8; 32]) -> Result<Self, CredentialError> {
        if id == [0; 32] {
            return Err(CredentialError::WrongField {
                field: "status_catalogue",
                reason: "must be nonzero",
            });
        }
        Ok(Self(id))
    }

    pub fn bind(self, issuer: &DidUri) -> StatusCatalogueBinding {
        let mut binding = [0; 64];
        binding[..32].copy_from_slice(&Sha256::digest(issuer.as_str().as_bytes()));
        binding[32..].copy_from_slice(&self.0);
        StatusCatalogueBinding(binding)
    }
}

impl StatusCatalogueBinding {
    pub fn snapshot_context(&self) -> CoseContext<'_> {
        CoseContext::for_status_catalogue(CosePurpose::StatusSnapshot, &self.0)
    }

    pub fn mutation_context(&self) -> CoseContext<'_> {
        CoseContext::for_status_catalogue(CosePurpose::StatusMutation, &self.0)
    }
}
