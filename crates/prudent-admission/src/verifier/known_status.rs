//! Bounded local status queries; neither a membership proof nor new authority.
use std::sync::Arc;

use prudent_core::credentials::{DidUri, StatusListRef, MAX_BUCKET_URL_LEN};

use super::status::StatusError;

/// VC + every bounded TC, Delta and Group in one authenticated presentation.
pub const MAX_KNOWN_STATUS_REFERENCES: usize =
    1 + super::chain::MAX_CHAIN_HOPS + super::MAX_PRESENTED_DELTAS + super::MAX_PRESENTED_GROUPS;

#[derive(Clone, Debug)]
pub struct KnownStatusRef {
    pub issuer: DidUri,
    pub reference: StatusListRef,
}

/// Validated immutable references. There is no empty/default or mutable form.
#[derive(Clone)]
pub struct KnownStatusReferences(Arc<[KnownStatusRef]>);

impl std::fmt::Debug for KnownStatusReferences {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnownStatusReferences")
            .field("count", &self.0.len())
            .finish()
    }
}

impl KnownStatusReferences {
    pub fn new(references: Vec<KnownStatusRef>) -> Result<Self, StatusError> {
        if references.is_empty() || references.len() > MAX_KNOWN_STATUS_REFERENCES {
            return Err(StatusError::KnownReferenceCount(references.len()));
        }
        for query in &references {
            if query.reference.bucket_url.len() > MAX_BUCKET_URL_LEN {
                return Err(StatusError::ReferenceTooLong(
                    query.reference.bucket_url.len(),
                ));
            }
        }
        Ok(Self(references.into()))
    }

    pub fn as_slice(&self) -> &[KnownStatusRef] {
        &self.0
    }
}

/// Restrictive expiry from retained local observations, never a fresh grant.
/// Callers must intersect it with original authority and recheck live time.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct KnownStatusCeiling {
    valid_until: u64,
}

impl KnownStatusCeiling {
    /// Provider assertion about retained state; not cryptographic authentication.
    pub fn new(valid_until: u64) -> Self {
        Self { valid_until }
    }

    pub fn valid_until(self) -> u64 {
        self.valid_until
    }
}
