//! Discriminated [`XSiteTCIssueError`] enum (L11).

use prudent_core::credentials::DidUri;
use thiserror::Error;

/// Errors returned by [`super::build_x_site_tc`].
///
/// Every variant carries enough context to surface in a log or a
/// developer-error metric without needing the full inputs.
#[derive(Debug, Error)]
pub enum XSiteTCIssueError {
    #[error("could not prepare transparency submission: {0}")]
    Transparency(#[from] crate::transparency::ContentLogError),
    #[error("COSE signing rejected: {0}")]
    Cose(#[from] prudent_core::codec::cose::EnvelopeError),
    #[error("invalid trust credential status reference: {0}")]
    InvalidStatusReference(#[from] prudent_core::credentials::CredentialError),
    /// `recognised_capabilities` is NOT a subset of the issuer's own
    /// parent capability scope. The wire-format decode is permissive
    /// (the chain walker enforces L8 against the *parent* chain link),
    /// but the issuer itself MUST refuse to mint a credential that
    /// would violate that gate at the first hop. L8.
    #[error(
        "recognised_capabilities not subset of issuer parent scope (L8): \
         {extra_count} extra scope(s) — issuer cannot grant what it doesn't hold"
    )]
    L8SubsetViolation { extra_count: usize },

    /// `issuer_did == subject_did`. The X-Site TC wire-format decoder
    /// rejects this at decode time (`CredentialError::SelfIssuedXSiteTC`);
    /// the issuer enforces it pre-encode so the caller gets a
    /// discriminated issuer-side error rather than a wire-format
    /// rejection after signing.
    #[error("self-issued X-Site TC: issuer DID == subject DID ({did})")]
    SelfIssued { did: DidUri },

    /// `valid_until <= valid_from`. A zero-or-negative validity window
    /// is meaningless — refuse pre-sign so we never emit a credential
    /// the verifier would reject on temporal grounds.
    #[error("invalid validity window: valid_until={valid_until} <= valid_from={valid_from}")]
    InvalidValidityWindow { valid_from: u64, valid_until: u64 },
}
