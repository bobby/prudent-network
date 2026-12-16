//! Credential verifier state machine (ADR-0016, Phase 1A.5).
//!
//! Decode → verify → admit. The verifier is the orchestrator that
//! the 1A.0–1A.4 primitives feed into:
//!
//! - `prudent_core::codec::cose::HybridEnvelope44` decodes the wire
//!   envelope (L4 stripping defence, L7 caps, detached-payload
//!   rejection — Phase 0.F).
//! - `prudent_core::credentials::MemberVC` extracts the typed claim
//!   and enforces L15 at the decode boundary (Phase 1A.1 + ADR-0014).
//! - `prudent_core::crypto::hybrid::verify_hybrid_44` validates the
//!   envelope's hybrid Ed25519 + ML-DSA-44 signature.
//! - `prudent_admission::did_resolver` resolves the issuer DID
//!   (Phase 1A.3) — the verifier consumes pre-resolved roots in this
//!   batch; the HTTP-bearing resolver path is exercised by the 1A.5
//!   wiremock e2e tests.
//! - `prudent_core::status_list::StatusListBucket` decompresses +
//!   queries the revocation bit (Phase 1A.2).
//! - `prudent_admission::transparency` verifies the Rekor v2
//!   inclusion proof against a pre-warmed STH cache (Phase 1A.4).
//! - `verifier::chain` walks the X-Site TC chain enforcing L8
//!   capability subsetting at each hop (this module).
//!
//! # Original 1A.5 surface
//!
//! - [`Verifier`] holds trusted-root pubkeys, the status provider,
//!   the STH cache, and the pinned Rekor `LogId`.
//! - [`VerifierInput`] carries the credential envelope, optional
//!   chain, required capability, and `now`.
//! - [`Verifier::verify`] is the synchronous, deterministic
//!   pipeline. All HTTP-bearing work happens before the call (cache
//!   pre-warm + chain prefetch) in that original fixture-only configuration.
//!   Current providers may perform blocking source/history I/O; async callers
//!   use the dispatching APIs described below.
//! - [`VerifierError`] discriminates every failure mode per L11 —
//!   one variant per pipeline step.
//!
//! # Out of 1A.5 scope (deferred)
//!
//! - HTTP fetch of status buckets / DID Documents inside `verify()`.
//!   The 1A.5 wiremock surface wires the pre-warm steps;
//!   production-shaped fetch lives in the consumer caller.
//! - Multi-log federation in the Rekor surface. Phase 1D.
//!
//! # 1B.0 additions (ADR-0017)
//!
//! - Capability Delta consumption in `MembershipEvidence::active_deltas`,
//!   applied via `prudent_core::credentials::capability_delta::apply_deltas`
//!   with `(base ∪ added) \ removed` semantics in `valid_from` order.
//! - Federation Group transitive expansion in
//!   `MembershipEvidence::federation_groups`, applied via
//!   [`federation::expand_groups`] (one-way declaration).
//!   ADR-0096 requires one current, unrevoked anchor-issued group covering
//!   every Site in a multi-hop path, and validates all presented group evidence.
//! - [`status::SignedStatusProvider`] wrapper enforcing bucket
//!   site-signature verify at the provider boundary.

//! # Membership and liveness (ADR-0100)
//!
//! [`MembershipEvidence`] is shared by full scope authorization and mandatory
//! RAC request/proof authentication. [`AuthenticatedMembership`] cannot be
//! fabricated from a raw key; [`VerifiedRac`] supplies bounded liveness only.
//! ADR-0106 privately retains every checked VC/TC/Delta/Group reference and
//! rechecks retained local status at final authentication and every RAC use.
//! [`Verifier::verify_rac_async`] dispatches durable reads off async workers.
//! Full stale-trust/time/recovery and continuous-session policy remains #63/#80/#72.

pub mod admission_snapshot;
pub mod chain;
pub mod engine;
pub mod error;
pub mod federation;
pub mod known_status;
#[cfg(feature = "durable-status")]
pub mod root_lineage;
pub mod root_transition;
pub mod status;
pub mod status_history;
#[cfg(not(madsim))]
mod status_https;
pub use status_history::{
    RetainedStatusSummary, StatusHistory, StatusHistoryError, StatusHistoryId,
};
#[cfg(not(madsim))]
pub use status_https::{HttpsStatusProvider, ObservedStatusBuckets, StatusRefreshSummary};

pub use admission_snapshot::{
    build_file_status_provider, AdmissionSnapshot, AdmissionSnapshotError, SnapshotBucket,
    SnapshotFileStatusSource, ADMISSION_SNAPSHOT_TYPE, ADMISSION_SNAPSHOT_VERSION,
    MAX_ADMISSION_SNAPSHOT_BYTES, MAX_BUCKET_ENVELOPE_BYTES, MAX_SNAPSHOT_BUCKETS,
    MAX_SNAPSHOT_BUCKET_URL_LEN,
};
pub use chain::{walk_chain, ChainLink, ChainOutcome, TrustedRoot};
pub use engine::{
    AdmissionValidity, AuthenticatedMembership, MembershipEvidence, VerifiedClaim, VerifiedRac,
    Verifier, VerifierInput, MAX_MEMBERSHIP_ARTIFACT_BYTES, MAX_MEMBERSHIP_EVIDENCE_BYTES,
};
pub use error::VerifierError;
pub use federation::expand_groups;
pub use known_status::{
    KnownStatusCeiling, KnownStatusRef, KnownStatusReferences, MAX_KNOWN_STATUS_REFERENCES,
};
pub use status::{
    InMemoryRawStatusProvider, InMemoryStatusProvider, RawStatusBucketProvider,
    SignedStatusProvider, StatusBucketProvider, StatusError, StatusRollback, WithdrawalEvidence,
};

/// Maximum number of Capability Delta envelopes a single
/// `VerifierInput` may carry. L7 cap on caller-controlled iteration
/// cost; mirrors `chain::MAX_CHAIN_HOPS`. A single member's active
/// Deltas in any realistic deployment is < 8 (per ADMISSION.md §11
/// expected churn); 32 leaves room for unusual topologies while
/// bounding adversarial cost.
pub const MAX_PRESENTED_DELTAS: usize = 32;

/// Maximum number of Federation Group envelopes a single
/// `VerifierInput` may carry. Same rationale as
/// [`MAX_PRESENTED_DELTAS`].
pub const MAX_PRESENTED_GROUPS: usize = prudent_core::credentials::MAX_PRESENTED_GROUPS;
