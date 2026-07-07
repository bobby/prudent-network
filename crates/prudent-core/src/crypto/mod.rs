//! Cryptographic operations: signing, verifying, key encapsulation, and
//! the hybrid composition that combines them per `PROTOCOLS §3`.
//!
//! # Module layout (ADR-0004)
//!
//! - [`primitives`] — thin per-algorithm wrappers around the four
//!   keygen crates (`ed25519-dalek`, `ml-dsa`, `x25519-dalek`,
//!   `ml-kem`). Deterministic signing where the algorithm supports
//!   it (Ed25519 always, ML-DSA via `sign_deterministic`), so KAT
//!   byte-equality is testable (L5). Bounded-length signature outputs
//!   per `MLDSA44_SIG_LEN` / `MLDSA65_SIG_LEN` / [`primitives::ED25519_SIG_LEN`].
//! - [`hybrid`] — typed [`hybrid::HybridSignature44`] /
//!   [`hybrid::HybridSignature65`] enforcing the two-entry COSE_Sign
//!   discipline (L4) at the type level: there is no constructor that
//!   builds a hybrid with one inner signature missing. Verifier
//!   functions return discriminated `HybridVerifyError` variants so
//!   the future `codec::cose` envelope layer can produce precise
//!   diagnostics.
//! - [`hybrid_kem`] — the X25519 + ML-KEM-768 concatenation-combiner
//!   KEM (ADR-0078, promoted from `prudent-mesh::group::kem` for
//!   ADR-0084). Deterministic, caller-supplied randomness (L26).
//!
//! # Why deterministic ML-DSA?
//!
//! `ml-dsa 0.1.0` exposes both `sign_deterministic` (FIPS 204 §3.7
//! with `rnd = 0x00…00`) and the randomized `sign_randomized` variant.
//! Phase 0.E pins the **deterministic** path so KAT vectors are
//! byte-stable: the same `(SK, M, ctx)` triple produces the same
//! signature bytes across runs and across implementations. Randomized
//! signing is fine for production — both verify identically — but the
//! byte-equality conformance gate (L5) needs determinism.
//!
//! # Feature gating
//!
//! The whole [`crypto`](self) module is gated behind the crate's
//! `crypto` feature via the `pub mod crypto` declaration in
//! [`crate`]; no `#![cfg]` is needed here. The parser-only build
//! (`--no-default-features`, L22) sees nothing under this module.

pub mod hybrid;
pub mod hybrid_kem;
pub mod primitives;

pub use hybrid::{HybridSigError, HybridSignature44, HybridSignature65, HybridVerifyError};
pub use primitives::{
    KemError, VerifyError, ED25519_SIG_LEN, MLDSA44_SIG_LEN, MLDSA65_SIG_LEN, MLKEM768_CT_LEN,
    MLKEM768_SHARED_LEN,
};
