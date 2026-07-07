//! Discriminated error surface for the `agent-l2-shim` control plane
//! (L11). Cross-cutting agent failures forward into [`AgentError`] via
//! the `#[from]` impl.

use thiserror::Error;

use crate::agents::common::AgentError;

/// Errors from the prudent-l2 shim agent's control-plane state
/// machines.
#[derive(Debug, Error)]
pub enum L2ShimError {
    /// A peer's `subject_keys` did not yield a valid hybrid-KEM public
    /// key (wrong-length x25519/mlkem halves). The agent skips the
    /// peer and counts it, rather than taking the whole tick down.
    #[error("peer {thumbprint_hex} has a malformed hybrid-KEM public key")]
    MalformedPeerKemKey { thumbprint_hex: String },

    /// A pairwise control frame referenced an `init_id` with no
    /// matching in-flight exchange, or arrived in a state that cannot
    /// consume it (e.g. a resp for an exchange already established).
    #[error("pairwise exchange state error: {0}")]
    PairwiseState(&'static str),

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
