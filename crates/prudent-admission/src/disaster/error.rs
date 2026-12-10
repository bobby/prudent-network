//! Discriminated error surface for the Phase 1B.5 issuer + log
//! orchestrator + Rekor batch submitter (L11).

use prudent_core::disaster::DisasterError;
use thiserror::Error;

/// Errors returned by [`super::DisasterIssuer`] /
/// [`super::DisasterLog`] / [`super::build_batch`].
///
/// The 1B.5 follow-up pruned three speculative variants —
/// `WrongRound`, `SiteDidMismatch`, `AuthRoundMismatch` — that the
/// review (L11 reverse-check, security-review checklist item 17)
/// found were defined but never emitted by any code path. The
/// issuer constructs every authorization's `site_did` and `round_id`
/// from its own state, so by construction no mismatch can arise; if
/// a future API exposes caller-supplied versions of those fields,
/// re-add the variants then.
#[derive(Debug, Error)]
pub enum DisasterIssuerError {
    #[error("disaster audit rejected: {0}")]
    Audit(&'static str),
    #[error(transparent)]
    ContentLog(#[from] crate::transparency::ContentLogError),
    #[error("disaster batch bounds rejected: {0}")]
    Credential(#[from] prudent_core::credentials::CredentialError),
    /// The caller invoked `record_issuance` / `close_round` against
    /// a log that hasn't had `open_round` called yet.
    #[error("disaster log is in pre-genesis state: open_round must be called first")]
    RoundNotOpen,

    /// The caller invoked `open_round` against a log that already
    /// has a round open. Phase 1B.5 supports one open round at a
    /// time per issuer instance; multi-round bookkeeping is Phase 1C.
    #[error("disaster log already has an open round")]
    RoundAlreadyOpen,

    /// The officer quorum on the presented [`prudent_core::disaster::DisasterAuthorization`]
    /// failed verification — the issuer refuses to log an authorization
    /// whose officer signatures don't satisfy `quorum_N`.
    #[error("disaster issuance officer quorum invalid: {0}")]
    QuorumInvalid(DisasterError),

    /// `build_batch` called against a log that has not been closed
    /// (the last entry is not a `RoundClose`).
    #[error("cannot build disaster batch: round is still open")]
    RoundNotClosed,

    /// `build_batch` called against an empty log (no `open_round`
    /// has been recorded yet — the batch would have no genesis).
    /// Distinct from `RoundNotClosed`: a closed batch has at least a
    /// `RoundOpen` and `RoundClose`, an empty batch has nothing at
    /// all.
    #[error("cannot build disaster batch: log is empty")]
    EmptyLog,

    /// Forwarded from `prudent_core::disaster` (canonical encoding
    /// failures, byte-length mismatches, etc.).
    #[error("disaster artifact encode/decode error: {0}")]
    Wire(#[from] DisasterError),
}
