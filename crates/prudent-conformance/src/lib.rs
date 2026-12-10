//! Vector loader + byte-equality harness for Prudent.
//!
//! Phase 0.G per ADR-0006. The conformance crate's role:
//!
//! 1. **Load locked vectors from `spec/vectors/`** in a language-agnostic
//!    way. Each vector is a file on disk keyed by its category +
//!    filename; consumers (Rust here, Go in `reference-impl-go/`
//!    when that lands) read the same bytes through the same paths.
//! 2. **Host the byte-equality harness** that L5 + L6 require. KAT
//!    oracle tests (libcrux as the independent implementation) live here;
//!    codec round-trip canonicality tests live here.
//! 3. **Be the single home for the independent primitive-oracle dev-deps** so
//!    `prudent-core` stays lean. ADR-0004 §"KAT-oracle strategy"
//!    captured that the pqcrypto-* presence in `prudent-core` dev-deps
//!    was temporary until this crate landed. The pinned libcrux crates are
//!    `[dev-dependencies]` here too — only the `kat_oracle` integration
//!    test consumes them, and library consumers of the loader + harness
//!    types don't compile the oracle dependencies.
//!
//! # Modules
//!
//! - [`loader`] — workspace-root-relative vector paths + a read helper.
//! - [`harness`] — assertion helpers ([`harness::assert_bytes_eq`],
//!   [`harness::assert_roundtrip`]) shared across the test set. The
//!   byte-equality helper is the one that downstream cross-language
//!   gates (Go reference impl, future implementations) will call into.
//! - [`vectors`] — `pub const` paths for every locked vector, so test
//!   code refers to a name not a path string.
//!
//! # No production runtime role
//!
//! Despite being a `[lib]` crate, `prudent-conformance` is consumed
//! exclusively by `tests/` and the future `reference-impl-go/` cross-
//! language harness. The library exists so the loader + harness logic
//! is testable; the actual gates live in `crates/prudent-conformance/tests/`.

pub mod harness;
pub mod loader;
pub mod vectors;

pub use loader::{load_vector, vector_root, LoaderError};
