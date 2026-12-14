//! Discriminated [`MeshCoreError`] enum (L11).

use super::super::AgentError;
use thiserror::Error;

/// Errors specific to the MeshCore agent.
#[derive(Debug, Error)]
pub enum MeshCoreError {
    /// Forwarded from the cross-agent surface.
    #[error("agent error: {0}")]
    Common(#[from] AgentError),

    /// The recipient's `subject_keys.mlkem` did not parse as a valid
    /// ML-KEM-768 encapsulation key. Surfaces if a member view
    /// reached the poller with malformed key material.
    #[error("recipient `{thumbprint_hex}`: malformed ML-KEM-768 pubkey")]
    MalformedRecipientPubkey { thumbprint_hex: String },

    /// HKDF expand failed (output length out of range). Should not
    /// happen with the fixed-length output we request; surfaces as
    /// L11 if it does so an operator can debug.
    #[error("HKDF derive failed: {0}")]
    HkdfFailed(String),

    /// ChaCha20-Poly1305 encrypt failed. Per the crate's docs the
    /// only failure is a 0-length plaintext at the boundary; we never
    /// hit that.
    #[error("AEAD encrypt failed: {0}")]
    AeadEncryptFailed(String),

    #[error("MeshCore PSK envelope: {0}")]
    Envelope(#[from] prudent_core::credentials::MeshCorePskError),

    #[error(transparent)]
    Time(#[from] prudent_core::clock::DecisionTimeError),

    #[error("MeshCore PSK ciphertext did not authenticate for the local recipient")]
    Recovery,

    /// Filesystem write of an envelope failed.
    #[error("meshcore agent failed to write `{path}`: {source}")]
    WriteFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },
}
