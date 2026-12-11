//! Bounded COSE TLS-key delegation (ADR-0108/0109). No raw signing fallback.
mod delegation;
pub use delegation::{
    TlsDelegationError, TlsKeyDelegation, MAX_TLS_DELEGATION_ENVELOPE_BYTES,
    MAX_TLS_DELEGATION_PAYLOAD_BYTES, MAX_TLS_UNIX_SECONDS, TLS_MLDSA44_SIGNATURE_SCHEME,
};
