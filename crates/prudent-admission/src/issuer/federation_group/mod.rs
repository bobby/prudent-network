//! Federation Group Credential issuance (ADR-0032, Phase 1D.2).
//!
//! Issuer-side helper for declaring a transitive federation. The
//! group admin Site says "Sites {A, B, C, …} collectively form a
//! federation with unified scope {x, y, z}", and this module emits
//! the signed [`HybridEnvelope44`](prudent_core::codec::cose::HybridEnvelope44)
//! that the verifier's
//! [`expand_groups`](crate::verifier::federation::expand_groups)
//! walker consumes via one-way declaration semantics
//! (`ADMISSION.md §5.2`).
//!
//! # Surface
//!
//! - [`issuer::FederationGroupIssuanceInput`] — grouped inputs
//!   (admin DID, member list, unified scope, validity window,
//!   mandatory caller-allocated status reference)
//! - [`issuer::build_federation_group`] — pre-sign validates
//!   (positive validity window, non-empty member list,
//!   `member_sites.len() <= MAX_GROUP_MEMBERS`, no duplicate members,
//!   bounded status reference)
//!   and hybrid-signs the canonical payload
//! - [`issuer::SignedFederationGroup`] — typed credential + envelope
//!   awaiting the detached logging step, not an admissible credential yet
//! - [`error::FederationGroupIssueError`] — discriminated rejections
//!
//! # Semantics — one-way declaration, scope intersection at verify
//!
//! Unlike X-Site TC (where the issuer claims to recognise the
//! subject's scope and L8 subset enforcement is load-bearing),
//! `unified_capabilities` is **not** bounded by the admin's own
//! capability scope. A federation can legitimately expose a unified
//! scope that exceeds any single member's grant, because the
//! verifier always intersects the unified scope with each member's
//! own credential scope (`expand_groups` intersection semantics).
//! The admin's role is enumerative, not authoritative-over-scope.
//!
//! This means the issuer takes NO `admin_parent_caps` argument and
//! performs NO L8 subset check on `unified_capabilities`.
//!
//! # Signing input
//!
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

pub mod error;
pub mod issuer;

pub use error::FederationGroupIssueError;
pub use issuer::{
    build_federation_group, prepare_federation_group, FederationGroupIssuanceInput,
    SignedFederationGroup,
};
