//! Strict-subset dCBOR encode/decode discipline.
//!
//! Thin wrapper around the `dcbor 0.25.2` workspace pin. `dcbor` already
//! enforces:
//!
//! - Definite-length encoding only (no indefinite arrays/maps/strings)
//! - Shortest-form integer encoding
//! - Canonical map-key ordering (shorter encoding first, then bytewise lex)
//! - No invalid UTF-8 in text strings
//! - No semantically-unnecessary CBOR tags
//!
//! per `PROTOCOLS §2` and §6. This module adds three things on top:
//!
//! 1. **Adversary-time resource caps (L7).** [`decode_with_limit`] uses
//!    [`validate_resources`] to bound bytes, nesting, container sizes, and
//!    object counts before invoking dcbor's recursive decoder (ADR-0086).
//!    Default byte cap is [`MAX_DECODE_BYTES`] (1 MiB); boundary callers
//!    supply artifact-specific caps.
//! 2. **Uniform error surface ([`CodecError`]).** dcbor's error is
//!    structurally rich but inconsistently flavoured; [`CodecError`]
//!    discriminates decode / encode / non-canonical / too-large / wrong-type
//!    so downstream code can produce precise L11 diagnostics.
//! 3. **`ByteString` re-export (L3 reminder).** dcbor's `ByteString`
//!    is the type every byte-string field in our wire types MUST use —
//!    bare `Vec<u8>` encodes as `Array<uint>` under dCBOR, silent type
//!    confusion that signature verification doesn't catch until cross-
//!    language interop. Re-exported here so consumers don't import
//!    `dcbor::ByteString` directly and accidentally bypass our
//!    [`CodecError`] surface.

// `Vec`/`String` come from `alloc` under no_std; via the std prelude
// when std is on. The explicit import works in both modes — std
// re-exports the same types — and is mandatory for the `--no-default-
// features` build to compile per ADR-0008.
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub use dcbor::ByteString;
use thiserror::Error;

mod resources;
pub use resources::{
    validate_resources, MAX_CBOR_CONTAINER_ENTRIES, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS,
    MAX_COSE_PROTECTED_HEADER_BYTES,
};

/// Default adversary-time size cap for decode operations: 1 MiB.
///
/// Caller-supplied limits via [`decode_with_limit`] take precedence;
/// this default exists for ergonomics + as a guard against
/// accidentally-unbounded decode call sites. Per L7 the cap MUST be
/// applied at the *decode* boundary, not after.
pub const MAX_DECODE_BYTES: usize = 1024 * 1024;

/// Errors produced by the codec layer.
///
/// Variants discriminate the failure class so downstream code (admission
/// verifier, mesh receive path, conformance harness) can produce precise
/// diagnostics per L11. Modelled after [`crate::crypto::primitives::VerifyError`]
/// in shape: a "wrong structure" variant for shape failures distinct
/// from a "wrong value" variant for content failures.
#[derive(Debug, Error)]
pub enum CodecError {
    /// Input bytes exceeded the caller's size limit. Caught before
    /// invoking dcbor's decoder.
    #[error("input size {actual} bytes exceeds limit of {limit} bytes")]
    TooLarge { actual: usize, limit: usize },

    /// Container/tag nesting exceeded the fixed-stack parsing budget (L7).
    #[error("CBOR nesting exceeds limit of {limit} containers/tags")]
    NestingTooDeep { limit: usize },

    /// Too many CBOR objects would be materialized even within the byte cap.
    #[error("CBOR item count exceeds limit of {limit}")]
    TooManyItems { limit: usize },

    /// One array or map advertised too many entries before any allocation.
    #[error("CBOR container has {actual} entries, exceeding limit of {limit}")]
    ContainerTooLarge { actual: u64, limit: usize },

    /// The allocation-free preflight found incomplete or unsupported structure.
    #[error("invalid, truncated, indefinite, or trailing CBOR structure")]
    MalformedStructure,

    /// dcbor rejected the input as non-canonical or malformed. Catches
    /// indefinite-length encoding, non-shortest integers, non-canonical
    /// map ordering, invalid UTF-8, and other strict-subset violations
    /// — exactly the dCBOR profile rules from `PROTOCOLS §2`/§6.
    #[error("CBOR decode failed: {0}")]
    Decode(String),

    /// dcbor encode failed. Rare in practice (encoding from a typed
    /// value is essentially infallible for the value types we use) but
    /// surfaced for completeness.
    #[error("CBOR encode failed: {0}")]
    Encode(String),

    /// Decoded structure had the wrong type at a position the caller
    /// asserted should be a different type (e.g., expected `bstr` got
    /// `tstr`). Used by the COSE envelope decoder when it expects an
    /// array but receives a map (or similar).
    #[error("wrong CBOR type: expected {expected}, got {actual}")]
    WrongType {
        expected: &'static str,
        actual: &'static str,
    },

    /// Round-trip verification failed: decode → re-encode produced
    /// different bytes than the input. Used by [`roundtrip_check`]
    /// and the conformance harness as the canonicality oracle.
    #[error("non-canonical encoding: decode/re-encode round-trip changed the byte representation")]
    NonCanonical,
}

/// Decode `bytes` as a [`dcbor::CBOR`] value with an explicit size cap.
///
/// L7 in action: the cap is checked *before* invoking dcbor. Pass a
/// limit sized to the artifact class the caller expects (a Member VC
/// is bounded much tighter than a generic wire blob).
pub fn decode_with_limit(bytes: &[u8], max_bytes: usize) -> Result<dcbor::CBOR, CodecError> {
    validate_resources(bytes, max_bytes)?;
    dcbor::CBOR::try_from_data(bytes).map_err(|e| CodecError::Decode(e.to_string()))
}

/// Decode bounded canonical outer and embedded protected-header CBOR.
/// Received bytes never pass through a permissive COSE parser.
/// Signed payloads may be JSON or arbitrary bytes and are deliberately opaque.
#[cfg(feature = "crypto")]
pub(crate) fn validate_cose_resources(
    bytes: &[u8],
    max_bytes: usize,
    multiple_signatures: bool,
) -> Result<dcbor::CBOR, CodecError> {
    use dcbor::CBORCase;

    fn header(value: Option<&dcbor::CBOR>) -> Result<(), CodecError> {
        if let Some(value) = value {
            if let CBORCase::ByteString(encoded) = value.as_case() {
                if !encoded.is_empty() {
                    let decoded =
                        decode_with_limit(encoded.data(), MAX_COSE_PROTECTED_HEADER_BYTES)?;
                    if decoded.to_cbor_data() != encoded.data() {
                        return Err(CodecError::NonCanonical);
                    }
                }
            }
        }
        Ok(())
    }

    let outer = decode_with_limit(bytes, max_bytes)?;
    if outer.to_cbor_data() != bytes {
        return Err(CodecError::NonCanonical);
    }
    if let CBORCase::Array(fields) = outer.as_case() {
        header(fields.first())?;
        if multiple_signatures {
            if let Some(signatures) = fields.get(3) {
                if let CBORCase::Array(signatures) = signatures.as_case() {
                    // The outer decoder already bounded this collection's size.
                    for signature in signatures {
                        if let CBORCase::Array(fields) = signature.as_case() {
                            header(fields.first())?;
                        }
                    }
                }
            }
        }
    }
    Ok(outer)
}

/// Decode with the default [`MAX_DECODE_BYTES`] cap (1 MiB).
pub fn decode(bytes: &[u8]) -> Result<dcbor::CBOR, CodecError> {
    decode_with_limit(bytes, MAX_DECODE_BYTES)
}

/// Encode a [`dcbor::CBORCase`]-encodable value to canonical dCBOR bytes.
pub fn encode<T: Into<dcbor::CBOR>>(value: T) -> Vec<u8> {
    let cbor: dcbor::CBOR = value.into();
    // dcbor's `to_cbor_data` is infallible for well-typed values; if
    // it ever fails, that's an implementation bug, not a user-facing
    // error.
    cbor.to_cbor_data()
}

/// Round-trip canonicality check: `bytes` → decode → re-encode →
/// byte-compare against `bytes`. The conformance harness uses this as
/// the dCBOR canonicality oracle (Phase 0.G); call sites use it as an
/// optional defence-in-depth check on incoming bytes.
pub fn roundtrip_check(bytes: &[u8]) -> Result<(), CodecError> {
    let decoded = decode(bytes)?;
    let re_encoded = decoded.to_cbor_data();
    if re_encoded.as_slice() == bytes {
        Ok(())
    } else {
        Err(CodecError::NonCanonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_rejects_oversize_input() {
        let oversize = vec![0u8; 100];
        let err = decode_with_limit(&oversize, 50).unwrap_err();
        assert!(matches!(
            err,
            CodecError::TooLarge {
                actual: 100,
                limit: 50
            }
        ));
    }

    #[test]
    fn decode_accepts_at_limit() {
        // A simple CBOR integer encodes as a single byte; well within any limit.
        // 0x01 is unsigned int 1.
        let bytes = vec![0x01u8];
        let cbor = decode_with_limit(&bytes, 1).expect("at-limit input must decode");
        // Round-trip check.
        assert_eq!(cbor.to_cbor_data(), bytes);
    }

    #[test]
    fn decode_rejects_indefinite_length_array() {
        // The preflight rejects indefinite lengths before dependency decoding.
        let indefinite_array = vec![0x9f, 0x01, 0x02, 0xff];
        let err = decode(&indefinite_array).unwrap_err();
        assert!(
            matches!(err, CodecError::MalformedStructure),
            "expected structural error, got {err:?}"
        );
    }

    #[test]
    fn roundtrip_check_accepts_canonical() {
        // A canonical CBOR encoding of the integer 1.
        let bytes = vec![0x01u8];
        roundtrip_check(&bytes).expect("canonical input must pass");
    }

    #[test]
    fn encode_then_decode_round_trip() {
        let cbor: dcbor::CBOR = 42u64.into();
        let bytes = encode(cbor.clone());
        let decoded = decode(&bytes).expect("encoded bytes must decode");
        assert_eq!(decoded.to_cbor_data(), bytes);
    }
}
