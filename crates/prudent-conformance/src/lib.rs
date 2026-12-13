//! Vector loader and byte-equality harness for Prudent.
//!
//! The Go peer's README inventories the independently implemented profiles.
//! Full retained-protocol byte equality remains a v1 freeze gate. See
//! `docs/readiness.md` for deployment evidence and independent review status.
//!
//! Phase 0.G per ADR-0006. The conformance crate's role:
//!
//! 1. **Load locked vectors from `spec/vectors/`** in a language-agnostic
//!    way. Each vector is a file on disk keyed by its category +
//!    filename. The independent Go module under `crates/reference-impl-go/`
//!    reads the locked bytes for the artifacts it covers.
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
//!   Rust suite and the Go module run their own checks against the shared
//!   corpus.
//! - [`vectors`] — `pub const` paths for every locked vector, so test
//!   code refers to a name not a path string.
//!
//! # No production runtime role
//!
//! Despite being a `[lib]` crate, `prudent-conformance` is consumed
//! by Rust test suites. See the Conformance workflow for the independent
//! Go and format checks that complement those tests.

pub mod harness;
pub mod loader;
pub mod vectors;

pub use loader::{load_vector, vector_root, LoaderError};
