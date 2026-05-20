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
//! - [`issuer::IssuedXSiteTC`] — typed credential + envelope so callers
//!   can hand one to the verifier (cache, gossip) and serialise the
//!   other (Rekor submission, federation publish).
//! - [`error::XSiteTCIssueError`] — discriminated rejections (L11).
//!
//! # Scope (this sub-phase)
//!
//! - Issuer-side helper only. Push/pull chain discovery (the
//!   transport that fetches an X-Site TC chain from a peer Site
//!   via did:web service entries) lands in Phase 1D.3.
//! - Signing input is the canonical
//!   [`XSiteTC::encode_payload`](prudent_core::credentials::XSiteTC::encode_payload)
//!   bytes directly (no L25 domain tag). See `issuer.rs` module docs
//!   §"Signing input" for the L25 caveat — the cross-credential
//!   domain-separation fix is tracked as an open issue in ADR-0031
//!   and addressed via a coordinated wire-spec amendment that re-spins
//!   MemberVC, XSiteTC, FederationGroup, and CapabilityDelta together.

pub mod error;
pub mod issuer;

pub use error::XSiteTCIssueError;
pub use issuer::{build_x_site_tc, IssuedXSiteTC, XSiteTCIssuanceInput};
