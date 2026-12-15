//! `prudent-admission` — control-plane runtime for the Prudent
//! admission protocol.
//!
//! The [`verifier`] checks signed membership and federation paths,
//! capability ceilings, status evidence and transparency receipts.
//! [`did_resolver`] and [`transparency`] supply source integrations. The
//! native daemon can use configured HTTPS status and pinned checkpoint
//! refresh with authenticated durable history. See `docs/readiness.md`
//! for the source, recovery and deployment gates.
//! [`issuer`] includes Prudent-profile enrollment and Re-Affirmation.
//! [`disaster`] provides local-quorum issuance and log reconciliation.
//!
//! Feature-gated consumer agents project caller-provided state into downstream
//! artifacts. Deployment-specific apply and traffic tests establish the
//! actual enforcement boundary. See `docs/consumer-enforcement.md`.
//!
//! This crate uses the shared identity and wire types from
//! [`prudent_core`]. Keep identity derivations and signing inputs in
//! that crate to preserve the cross-protocol binding.

#[cfg(test)]
extern crate self as prudent_admission;

#[cfg(test)]
#[path = "../tests/support/content.rs"]
pub(crate) mod content_test;

#[doc(hidden)]
pub mod _phase_1a_scaffold_marker {}

pub mod did_resolver;
pub mod transparency;
pub mod verifier;

/// Disaster Mode local-quorum issuance + verifier acceptance
/// (Phase 1B.5 / ADR-0022). The wire types and verification
/// primitives live in [`prudent_core::disaster`]; this module
/// provides the issuer state machine, the local append-only log,
/// and the retroactive Rekor batch submitter.
pub mod disaster;

pub mod issuer;

/// Consumer-agent drivers, each feature-gated (Phase 1C / ADR-0024).
pub mod agents;

/// Push/pull X-Site TC chain discovery (Phase 1D.3 / ADR-0034). BFS
/// through the federation graph by following each Site's published
/// `XSiteTrustBundle`, producing a chain ready for
/// [`verifier::chain::walk_chain`].
pub mod discovery;

/// Operational helpers — daily snapshot signing (Phase 1D.4 / ADR-0035)
/// and operator metrics (Phase 1D.5).
pub mod operations;

#[cfg(all(feature = "authority-time", unix, not(madsim)))]
pub mod local_time;

#[cfg(all(feature = "authority-time", unix, not(madsim)))]
pub mod authenticated_time;
