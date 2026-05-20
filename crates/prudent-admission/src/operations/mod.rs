//! Operational support modules (Phase 1D.4+).
//!
//! Houses Site-operator-side helpers that are neither part of the
//! issuance flow nor part of the verifier state machine:
//!
//! - [`snapshot_signer`] — daily-signing automation for the
//!   `StatusSnapshot` artifact per `ADMISSION.md §8.1`. **Phase
//!   1D.4 / ADR-0035.**
//! - [`metrics`] — typed operator counters + Prometheus text-format
//!   `/metrics` HTTP scrape endpoint per `ROADMAP §5.1` "basic
//!   operator dashboard." **Phase 1D.5 / ADR-0036.**

pub mod metrics;
pub mod snapshot_signer;

pub use metrics::{
    DisasterModeState, MetricsRegistry, MetricsServer, ACCEPT_BACKOFF_MS, MAX_REQUEST_BYTES,
    REQUEST_TIMEOUT_MS, RESPONSE_TIMEOUT_MS,
};
pub use snapshot_signer::{
    SnapshotSigner, SnapshotSignerError, DEFAULT_SNAPSHOT_INTERVAL_MS, MAX_SIGNER_BUCKETS,
    MAX_SIGNER_ROUGHTIME_PROOF,
};
