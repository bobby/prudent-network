//! Discriminated [`TorError`] enum (L11).

use super::super::AgentError;
use thiserror::Error;

/// Errors specific to the Tor v3 agent. Wraps the cross-cutting
/// [`AgentError`] for shared variants; carries Tor-specific failure
/// modes here.
#[derive(Debug, Error)]
pub enum TorError {
    /// Forwarded from the cross-agent surface.
    #[error("agent error: {0}")]
    Common(#[from] AgentError),

    /// IO write of an auth-client file failed. Surfaces the path so
    /// operator logs are debuggable; the trait surface remaps to
    /// [`AgentError::EmitFailed`].
    #[error("tor agent failed to write `{path}`: {source}")]
    WriteFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },
}
