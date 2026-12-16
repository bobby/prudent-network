//! Cross-Site Trust Credential issuance (ADR-0031, Phase 1D.1).
//!
//! Issuer-side helper for federating two Sites. Site A's operator says
//! "I recognise Site B for capabilities {x, y, z}", this module emits
//! the signed [`HybridEnvelope44`](prudent_core::codec::cose::HybridEnvelope44)
//! that downstream verifiers walk via `verifier::chain` (Phase 1A.5).
//!
//! # Surface
//!
//! - [`issuer::XSiteTCIssuanceInput`] — grouped inputs (DIDs, scope
//!   sets, validity window, status-list pointer, Rekor inclusion proof)
//!   so the call site doesn't need a 10-arg positional helper.
//! - [`issuer::build_x_site_tc`] — pre-sign validates (L8 subset, no
//!   self-issued, positive validity window), then hybrid-signs the
//!   canonical payload with the issuing Site's root
//!   [`SecretKeyBundle`](prudent_core::identity::SecretKeyBundle).
//! - [`issuer::SignedXSiteTC`] — typed credential + envelope so callers
//!   can hand one to the verifier (cache, gossip) and serialise the
//!   other (Rekor submission, federation publish).
//! - [`error::XSiteTCIssueError`] — discriminated rejections (L11).
//!
//! Deployment-scoped issuers use [`prepare_x_site_tc`] to bind the signature
//! and its log request to one approved audience. The publisher uses
//! [`encode_x_site_publication`] to produce the audience-scoped bundle that
//! the discovery module fetches from the Site's DID service endpoint.

pub mod error;
pub mod issuer;
mod publication;

pub use error::XSiteTCIssueError;
pub use issuer::{build_x_site_tc, prepare_x_site_tc, SignedXSiteTC, XSiteTCIssuanceInput};
pub use publication::{encode_x_site_publication, XSitePublicationError};
