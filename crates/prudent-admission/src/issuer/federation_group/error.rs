//! Discriminated [`FederationGroupIssueError`] enum (L11).

use thiserror::Error;

/// Errors returned by [`super::build_federation_group`].
#[derive(Debug, Error)]
pub enum FederationGroupIssueError {
    #[error("could not prepare transparency submission: {0}")]
    Transparency(#[from] crate::transparency::ContentLogError),
    #[error("COSE signing rejected: {0}")]
    Cose(#[from] prudent_core::codec::cose::EnvelopeError),
    #[error("invalid group status reference: {0}")]
    InvalidStatusReference(#[from] prudent_core::credentials::CredentialError),
    /// `valid_until <= valid_from`. A zero-or-negative validity window
    /// is meaningless; refuse pre-sign so the issuer never emits a
    /// credential the verifier would reject on temporal grounds.
    #[error("invalid validity window: valid_until={valid_until} <= valid_from={valid_from}")]
    InvalidValidityWindow { valid_from: u64, valid_until: u64 },

    /// `member_sites` is empty. A federation with zero members has no
    /// semantic content — the verifier's `expand_groups` walker would
    /// silently skip it. Surface as a discriminated error so a caller
    /// who passes an empty list gets a loud signal rather than
    /// shipping a useless credential.
    #[error("federation group has zero members")]
    EmptyMemberList,

    /// `member_sites.len() > MAX_GROUP_MEMBERS`. Mirrors the
    /// `CredentialError::TooManyGroupMembers` wire-decoder cap (L7).
    /// Catching pre-sign so the caller gets an issuer-side error
    /// rather than a wire-format rejection after signing.
    #[error("too many federation group members: {actual} (max {max})")]
    TooManyMembers { actual: usize, max: usize },

    /// `member_sites` contains the same DID twice. Mirrors the
    /// `CredentialError::DuplicateGroupMember` decoder check.
    #[error("duplicate federation group member: {did}")]
    DuplicateMember { did: String },
}
