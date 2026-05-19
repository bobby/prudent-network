//! Discriminated error surface for the Phase 1B.5 issuer + log
//! orchestrator + Rekor batch submitter (L11).

use prudent_core::disaster::DisasterError;
use thiserror::Error;

/// Errors returned by [`super::DisasterIssuer`] /
/// [`super::DisasterLog`] / [`super::build_batch`].
#[derive(Debug, Error)]
pub enum DisasterIssuerError {
    /// The supplied `round_id` did not match the log's current
    /// round. Round transitions are explicit — the issuer rejects
    /// out-of-band reassignments.
    #[error("round_id mismatch: log is on round {current}, caller supplied {supplied}")]
    WrongRound { current: String, supplied: String },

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

    /// The authorization's `target.site_did` doesn't match the
    /// issuer's configured `site_did`. Defends against a caller
    /// importing an authorization from a different Site.
    #[error("site_did mismatch on authorization: issuer={issuer}, authorization={authorization}")]
    SiteDidMismatch {
        issuer: String,
        authorization: String,
    },

    /// The authorization's `round_id` doesn't match the log's
    /// current round.
    #[error("authorization round_id mismatch: log round={log_round}, auth round={auth_round}")]
    AuthRoundMismatch {
        log_round: String,
        auth_round: String,
    },

    /// `build_batch` called against a log that has not been closed
    /// (the last entry is not a `RoundClose`).
    #[error("cannot build disaster batch: round is still open")]
    RoundNotClosed,

    /// Forwarded from `prudent_core::disaster` (canonical encoding
    /// failures, byte-length mismatches, etc.).
    #[error("disaster artifact encode/decode error: {0}")]
    Wire(#[from] DisasterError),
}
