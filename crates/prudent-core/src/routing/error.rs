//! Discriminated [`RoutingWireError`] enum (L11).

use thiserror::Error;

use crate::credentials::CredentialError;

/// Errors returned by the `prudent_core::routing` wire-type encoders /
/// decoders. Shared decode failures (missing field, wrong type, dcbor
/// errors, oversize bytes/strings) flow through `CredentialError` via
/// the `#[from]` impl below — that's the canonical decode error in
/// `prudent-core` and routing types reuse it rather than fork.
///
/// `Eq + PartialEq` are NOT derived because the wrapped
/// `CredentialError` doesn't implement them (its `Cbor` /
/// `Scope` / `Dcbor` variants wrap third-party error types that
/// don't expose equality). Tests use `matches!` for variant pattern
/// checks rather than `assert_eq!`.
#[derive(Debug, Error)]
pub enum RoutingWireError {
    /// The decoded `path` length exceeds [`super::MAX_TREE_DEPTH`]
    /// (L7). A tree deeper than 32 spans > 4 billion nodes at
    /// branching factor 8 — operationally implausible + an adversarial
    /// signal.
    #[error("tree path depth {actual} exceeds MAX_TREE_DEPTH={max}")]
    TreePathTooDeep { actual: usize, max: usize },

    /// The decoded `federated_prefixes` list exceeds
    /// [`super::MAX_FEDERATED_PREFIXES`] (L7, M5). A node federating to more
    /// peer networks than the cap is an adversarial signal, bounded at decode.
    #[error("federated_prefixes length {actual} exceeds MAX_FEDERATED_PREFIXES={max}")]
    FederatedPrefixesTooLong { actual: usize, max: usize },

    /// One entry in the `path` exceeds `u16::MAX`. Routing port
    /// numbers must fit in u16 (a node with > 65535 peers would
    /// saturate the selection-policy memory).
    #[error("tree path port {value} at index {index} exceeds u16::MAX")]
    PortNumberOutOfRange { index: usize, value: u64 },

    /// `type` discriminator field carried the wrong literal (e.g., a
    /// `RootAnnouncement` decoder saw `"peer_advertisement"`).
    #[error("wrong type discriminator: expected `{expected}`, got `{actual}`")]
    WrongTypeDiscriminator {
        expected: &'static str,
        actual: alloc::string::String,
    },

    /// One of the four pubkey fields inside an embedded keyset
    /// (`root_keyset` / `node_keyset`) decoded with the wrong byte
    /// length. Promoted to a top-level discriminated variant (L11) so
    /// negative-vector consumers don't have to two-level-match into
    /// `Credential(WrongByteLen { .. })`.
    #[error("keyset field `{field}` has wrong byte length: expected {expected}, got {actual}")]
    KeysetFieldWrongLen {
        field: &'static str,
        expected: usize,
        actual: usize,
    },

    /// Forwarded from the shared `prudent_core::credentials` decode
    /// surface — missing field, wrong CBOR shape, oversize string,
    /// dcbor parse failure, etc.
    #[error("credential layer rejected routing wire-type payload: {0}")]
    Credential(#[from] CredentialError),
}
