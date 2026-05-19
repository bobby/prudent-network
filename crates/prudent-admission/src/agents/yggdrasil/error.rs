//! Discriminated [`YggdrasilError`] enum (L11).

use super::super::AgentError;
use thiserror::Error;

/// Errors specific to the Yggdrasil agent. Wraps the cross-cutting
/// [`AgentError`] for shared variants; carries Yggdrasil-specific
/// failure modes here.
#[derive(Debug, Error)]
pub enum YggdrasilError {
    /// Forwarded from the cross-agent surface.
    #[error("agent error: {0}")]
    Common(#[from] AgentError),

    /// JSON serialization of the allowlist failed. Surfaces if the
    /// emission type ever picks up a non-serializable field via
    /// refactor.
    #[error("yggdrasil allowlist JSON encode failed: {0}")]
    JsonEncode(String),

    /// Filesystem write of the allowlist failed. The underlying
    /// error gets wrapped here AND mapped to
    /// [`AgentError::EmitFailed`] from the trait surface.
    #[error("yggdrasil agent failed to write `{path}`: {source}")]
    WriteFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },
}
