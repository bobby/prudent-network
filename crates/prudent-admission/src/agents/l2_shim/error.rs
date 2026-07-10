//! Discriminated error surface for the `agent-l2-shim` control plane
//! (L11). Cross-cutting agent failures forward into [`AgentError`] via
//! the `#[from]` impl.

use thiserror::Error;

use crate::agents::common::AgentError;

/// Errors from the prudent-l2 shim agent's control-plane state
/// machines.
#[derive(Debug, Error)]
pub enum L2ShimError {
    /// A pairwise control frame referenced an `init_id` with no
    /// matching in-flight exchange, or arrived in a state that cannot
    /// consume it (e.g. a resp for an exchange already established).
    #[error("pairwise exchange state error: {0}")]
    PairwiseState(&'static str),

    /// A verified [`PairwiseInit`](prudent_core::l2::PairwiseInit) carried an
    /// `issued_at_ms` strictly older than the last init accepted from that
    /// initiator — a replay of a captured valid init (bounded rekey-DoS,
    /// ADR-0084 §3). Distinct from [`PairwiseState`](Self::PairwiseState)
    /// (benign not-for-us / simultaneous-init yield) so the caller can count
    /// it as a replay drop rather than treat it as a benign no-op (L28).
    #[error("pairwise init replay: issued_at not newer than last accepted")]
    PairwiseInitReplay,

    /// The hybrid-KEM layer rejected an encapsulation / decapsulation.
    #[error("hybrid kem: {0}")]
    Kem(#[from] prudent_core::crypto::hybrid_kem::HybridKemError),

    /// An HKDF expand failed (only possible on an absurd output length;
    /// surfaced rather than panicking).
    #[error("hkdf expand failed for {context}")]
    Hkdf { context: &'static str },

    /// Forwarded cross-cutting agent error (too many members, etc.).
    #[error(transparent)]
    Common(#[from] AgentError),
}
