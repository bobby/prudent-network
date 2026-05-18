//! Named paths to every locked vector under `spec/vectors/`.
//!
//! Tests refer to a `pub const` here rather than a literal string;
//! this gives a single grep-point if a vector ever moves and keeps
//! per-test code free of path strings. Add a new entry when a vector
//! lands.

// --- COSE_Sign hybrid envelopes (Phase 0.F / ADR-0005) -----------------

pub const COSE_POSITIVE_HYBRID44_EMPTY: &str = "cose/positive/hybrid44-empty-payload.cbor";
pub const COSE_POSITIVE_HYBRID44_32: &str = "cose/positive/hybrid44-32byte-payload.cbor";
pub const COSE_POSITIVE_HYBRID44_1KB: &str = "cose/positive/hybrid44-1kb-payload.cbor";
pub const COSE_POSITIVE_HYBRID65_EMPTY: &str = "cose/positive/hybrid65-empty-payload.cbor";
pub const COSE_POSITIVE_HYBRID65_32: &str = "cose/positive/hybrid65-32byte-payload.cbor";

pub const COSE_NEGATIVE_STRIPPING_MLDSA: &str = "cose/negative/stripping-mldsa-removed.cbor";
pub const COSE_NEGATIVE_STRIPPING_ED25519: &str = "cose/negative/stripping-ed25519-removed.cbor";
pub const COSE_NEGATIVE_WRONG_OUTER_ALG: &str = "cose/negative/wrong-outer-alg.cbor";
pub const COSE_NEGATIVE_INNER_ALG_MISMATCH: &str = "cose/negative/inner-alg-mismatch.cbor";
pub const COSE_NEGATIVE_WRONG_INNER_SIG_LEN: &str = "cose/negative/wrong-inner-sig-length.cbor";
pub const COSE_NEGATIVE_DETACHED_PAYLOAD: &str = "cose/negative/detached-payload.cbor";

/// Convenience array of the five positive COSE vectors.
pub const COSE_POSITIVE_ALL: &[&str] = &[
    COSE_POSITIVE_HYBRID44_EMPTY,
    COSE_POSITIVE_HYBRID44_32,
    COSE_POSITIVE_HYBRID44_1KB,
    COSE_POSITIVE_HYBRID65_EMPTY,
    COSE_POSITIVE_HYBRID65_32,
];
