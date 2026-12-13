//! Discriminated [`NebulaError`] enum (L11).

use super::super::AgentError;
use thiserror::Error;

/// Errors specific to the Nebula agent. Wraps the cross-cutting
/// [`AgentError`] for shared variants; carries Nebula-specific
/// failure modes here.
#[derive(Debug, Error)]
pub enum NebulaError {
    /// Forwarded from the cross-agent surface.
    #[error("agent error: {0}")]
    Common(#[from] AgentError),

    /// YAML serialization of a manifest failed. Surfaces if the
    /// manifest types ever pick up a non-serializable field via a
    /// refactor.
    #[error("nebula manifest YAML encode failed: {0}")]
    YamlEncode(String),

    /// The IO write of a manifest or removal file failed. The
    /// underlying error gets wrapped here AND in
    /// [`AgentError::EmitFailed`] from the caller's perspective;
    /// keeping the Nebula-shape error here lets the per-agent tests
    /// match against the specific variant.
    #[error("nebula agent failed to write `{path}`: {source}")]
    WriteFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// A `MemberView` reached the agent with `valid_until <= now_ms`.
    /// The poller's contract is to cull expired members before
    /// publishing an [`super::super::AgentState`]; surfacing this
    /// variant (rather than silently emitting a `duration_secs: 0`
    /// manifest) makes the poller-contract violation visible (L11).
    #[error("nebula agent: member `{thumbprint_hex}` already expired at now_ms")]
    ExpiredMember { thumbprint_hex: String },

    /// A current decision has less than one whole second remaining.
    #[error("Nebula member has insufficient remaining validity for a host certificate")]
    InsufficientLifetime,

    /// The configured maximum must allow at least one whole second.
    #[error("Nebula maximum certificate duration must be positive")]
    ZeroDurationCap,
}
