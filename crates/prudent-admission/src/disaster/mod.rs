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
//! - [`crate::transparency::ContentLogSubmitter`] trait +
//!   [`crate::transparency::MemoryContentLog`] — pluggable
//!   blinded submission surface; production uses `HttpContentLog` with a
//!   validated pin. The memory log is a conformance model.
//! - [`crate::verifier::Verifier::verify_disaster_issued`] extension
//!   method that validates a disaster-issued credential against the
//!   supplied officer set, bounded clock and trusted roots. A successful
//!   claim leaves the ordinary checkpoint policy in force. When using
//!   recovered state, `verify_recovered_disaster_peer` also requires the
//!   exact issuance in the protected log, checks for round close, and
//!   limits the decision to local peer access.
//!
//! # Lifecycle
//!
//! ```text
//! issuer = DisasterIssuer::new_scoped(site_did, site_secrets, officer_set, log, deployment)?
//! issuer.open_round(...)
//! issuer.record_issuance(target_a, sigs_a, ...)
//! issuer.record_issuance(target_b, sigs_b, ...)
//! issuer.close_round(...)
//! (batch, envelope) = build_batch_scoped(&log, site_did, &site_secrets, deployment)?
//! pending = PendingLogged44::prepare(envelope, binding.context(DisasterBatch), actual_site_keys, log_id, opening, entropy)
//! logged = pending.submit(&content_log, now_secs).await?  ; retain for authorized audit
//! ```
//!
//! Relying party side:
//!
//! ```text
//! auth: DisasterAuthorization  ; presented by member or from the disaster log
//! signed_roster: Ed25519Envelope
//! signed_round_open: Ed25519Envelope
//! claim = verifier.verify_disaster_issued_scoped(&auth, &signed_roster, &signed_round_open, time, deployment)?
//! ```

pub mod batch;
pub mod error;
pub mod issuer;
pub mod log;
mod recovery;
#[cfg(feature = "durable-status")]
mod sqlite;
pub mod verify;

pub use batch::{
    build_batch, build_batch_scoped, reconcile_logged_batch, reconcile_logged_batch_scoped,
    verify_logged_batch, verify_logged_batch_scoped,
};
pub use error::DisasterIssuerError;
pub use issuer::DisasterIssuer;
pub use log::{DisasterLog, InMemoryDisasterLog};
pub use recovery::{DisasterLogFloor, RetainedDisasterRound};
pub use verify::VerifiedDisasterClaim;

#[cfg(feature = "durable-status")]
pub use sqlite::SqliteDisasterLog;
