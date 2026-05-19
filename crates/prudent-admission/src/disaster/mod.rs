//! Disaster Mode issuer + log orchestrator + Rekor batch submitter +
//! verifier extension (Phase 1B.5, ADR-0022).
//!
//! The wire types and verification primitives live in
//! [`prudent_core::disaster`]; this module ties them into the
//! admission-layer runtime surface:
//!
//! - [`crate::disaster::issuer::DisasterIssuer`] — orchestrates a
//!   disaster round (open / record_issuance / close) against a
//!   pluggable [`crate::disaster::log::DisasterLog`].
//! - [`crate::disaster::log::DisasterLog`] trait +
//!   [`crate::disaster::log::InMemoryDisasterLog`] — append-only
//!   storage of `(entry, envelope)` pairs.
//! - [`crate::disaster::batch::build_batch`] — bundles a closed log
//!   into a hybrid-signed [`prudent_core::disaster::DisasterBatch`].
//! - [`crate::disaster::batch::BatchSubmitter`] trait +
//!   [`crate::disaster::batch::InMemoryBatchSubmitter`] — pluggable
//!   Rekor batch submission surface (the production Rekor-backed
//!   implementation is a Phase 1C / 2 follow-up).
//! - [`crate::verifier::Verifier::verify_disaster_issued`] extension
//!   method that validates a disaster-issued credential against the
//!   supplied officer set + temporal window + trusted roots, and
//!   flips the STH cache into `disaster_mode = true` on acceptance.
//!
//! # Lifecycle
//!
//! ```text
//! issuer = DisasterIssuer::new(site_did, site_secrets, officer_set, log)
//! issuer.open_round(...)
//! issuer.record_issuance(target_a, sigs_a, ...)
//! issuer.record_issuance(target_b, sigs_b, ...)
//! issuer.close_round(...)
//! (batch, envelope) = build_batch(&log, site_did, &site_secrets)
//! submitter.submit(&envelope)  ; once connectivity recovers
//! ```
//!
//! Relying party side:
//!
//! ```text
//! auth: DisasterAuthorization  ; presented by member or from the disaster log
//! officer_set: DisasterOfficerSet  ; fetched from Site's `#disaster-officers`
//! claim = verifier.verify_disaster_issued(&auth, &officer_set, now_ms)?
//! ```

pub mod batch;
pub mod error;
pub mod issuer;
pub mod log;
pub mod verify;

pub use batch::{build_batch, BatchSubmissionReceipt, BatchSubmitter, InMemoryBatchSubmitter};
pub use error::DisasterIssuerError;
pub use issuer::DisasterIssuer;
pub use log::{DisasterLog, InMemoryDisasterLog};
pub use verify::VerifiedDisasterClaim;
