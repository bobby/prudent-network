//! Discriminated errors for the [`crate::aem`] reconciliation engine
//! (Phase 2D.0, ADR-0055).
//!
//! Two layers of failure:
//!
//! - **`AemError`** — wire-level + I/O failures that the engine
//!   surfaces to its caller (e.g., the runner's event loop).
//!   Includes parse failures, oversize artifacts, and propagated
//!   transport errors.
//! - **`AemRejection`** — protocol-level outcomes the engine
//!   produces in its [`super::engine::AemOutput::Rejected`] variant.
//!   These represent "valid wire bytes, but the engine refuses to
//!   act on them" — out-of-phase inputs, unknown peers, demerit
//!   trips, etc.
//!
//! The split keeps L11 visibility honest: the runner's caller can
//! distinguish "the wire was malformed" from "the wire was well-
//! formed but the engine has decided this input doesn't apply
//! right now."

use thiserror::Error;

use super::transition::PinSketchFailureReason;

/// Wire-level + I/O errors raised by the [`crate::aem`] module (L11).
#[derive(Debug, Error)]
pub enum AemError {
    /// The wire artifact exceeded its per-message L7 cap (currently
    /// 64 KiB — matches the inter-peer QUIC datagram body cap from
    /// `prudent_core::routing::framing::MAX_FRAME_BODY_LEN`).
    #[error("aem wire artifact size {size} exceeds L7 cap {max}")]
    PayloadTooLarge { size: usize, max: usize },

    /// The wire artifact failed canonical dCBOR decoding (per
    /// `prudent_core::codec::cbor`). Kept as a free-form string so
    /// the error surface does not couple to the admission credentials
    /// module.
    #[error("aem wire decode failed: {0}")]
    Decode(String),

    /// The wire artifact's `type` discriminator did not match the
    /// expected value. Surfaces an L11-visible cause rather than
    /// silently dropping the message.
    #[error("aem wire type mismatch: expected {expected:?}, got {actual:?}")]
    WrongTypeDiscriminator {
        expected: &'static str,
        actual: String,
    },

    /// The wire artifact carried a known field with an unknown
    /// discriminator value (e.g., a `PinSketchFailureReason` future
    /// protocol revision added without bumping the protocol `v` field).
    #[error("aem unknown discriminator for field {field:?}: {value}")]
    UnknownDiscriminator { field: &'static str, value: u64 },
}

/// Protocol-level rejection outcomes the engine surfaces in
/// [`super::engine::AemOutput::Rejected`] (L11).
///
/// These represent "the wire is fine, but the engine refuses to act
/// on this input right now." Distinct from [`AemError`] (parse /
/// I/O failures) so the runner's caller can route them differently
/// — typically logging them as operator events rather than as bugs.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum AemRejection {
    /// An inbound PinSketch or Negentropy frame arrived for a peer
    /// whose engine state isn't in the matching `*Inflight` phase.
    /// Either the cycle completed before this frame was processed,
    /// or the peer is sending unsolicited frames.
    #[error("aem received {frame_kind:?} from peer in phase {phase:?} (expected inflight phase)")]
    OutOfPhase {
        frame_kind: FrameKind,
        phase: PhaseKind,
    },

    /// `PeerDemerit` observation arrived for a peer the engine
    /// doesn't track (membership view doesn't contain the peer).
    #[error("aem peer-demerit observation for unknown peer")]
    UnknownPeerForDemerit,

    /// `PinSketchFailure` arrived but the reason field is a known
    /// discriminator that the engine has no transition rule for
    /// (e.g., a future-protocol reason backported via a downgrade
    /// — defensive guard).
    #[error("aem PinSketchFailure with reason {reason:?} has no transition rule")]
    UnhandledFailureReason { reason: PinSketchFailureReason },

    /// Engine `peer_state` map is at `MAX_TRACKED_PEERS` and the
    /// inbound input came from a peer not already tracked. Caller
    /// must evict before this input can be re-processed.
    #[error("aem peer-state table at capacity ({cap})")]
    PeerStateAtCapacity { cap: usize },

    /// A reconciliation cycle was requested for a peer less than
    /// `MIN_RECONCILIATION_INTERVAL_MS` after the last attempt.
    /// The caller should schedule the next tick for
    /// `retry_after_ms`.
    #[error("aem rate limit: peer reconciliation too soon, retry after {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },

    /// The number of simultaneously-inflight reconciliation
    /// sessions has reached `MAX_SIMULTANEOUS_SESSIONS`. New
    /// baseline/expedited cycles are rejected until an existing
    /// session completes or fails.
    #[error("aem simultaneous sessions at capacity ({cap})")]
    SimultaneousSessionsAtCap { cap: usize },
}

/// Frame-kind discriminator for [`AemRejection::OutOfPhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    PinSketch,
    PinSketchFailure,
    NegentropyFrame,
}

/// Engine-phase discriminator for [`AemRejection::OutOfPhase`].
/// Mirrors [`super::schedule::SchedulePhase`] without depending on it
/// (so the error surface stays in `error.rs` without circular
/// re-imports).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhaseKind {
    Idle,
    PinSketchInflight,
    NegentropyInflight,
    Backoff,
}
