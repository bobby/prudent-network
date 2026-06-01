//! Actor-based simulator for the Prudent mesh.
//!
//! Each simulated node is one tokio task running a production `TreeRunner`
//! (or, in Phase 0.A, a [`runner::StubTreeRunner`]) against an in-process
//! [`transport::VirtualTransport`] that delivers frames between actors via
//! `mpsc` channels. The [`aggregator`] task collects per-actor
//! [`aggregator::TickReport`]s and detects convergence with a stability
//! window.
//!
//! # Two runtime modes from one source
//!
//! Phase 0.H (ADR-0007) wired both lanes end-to-end:
//!
//! - **Default build (`cargo build`)** — real tokio with
//!   `rt-multi-thread`. Parallel execution across cores, wall-clock
//!   timers, non-deterministic interleaving. Use for scale runs.
//! - **Replay build (`RUSTFLAGS="--cfg madsim" cargo build`)** —
//!   `madsim-tokio` swapped in via `[target.'cfg(madsim)'.dependencies]`
//!   in this crate's `Cargo.toml`. Single-threaded deterministic
//!   scheduler, virtual time, byte-reproducible cross-actor
//!   interleaving for the same `top_seed`. Tests use the conditional-
//!   attr pattern (`#[cfg_attr(madsim, madsim::test)]
//!   #[cfg_attr(not(madsim), tokio::test)]`) so both lanes compile
//!   from one source.
//!
//! Per-actor RNG is seed-deterministic in both modes (each actor
//! seeds its own `ChaCha20Rng` from the workspace top seed + node
//! index). Cross-actor event interleaving is now also deterministic
//! under cfg(madsim): a failing seed reproduces byte-identically
//! across machines and toolchain versions, becoming a regression
//! vector per L18.
//!
//! # Identity
//!
//! Sim-actor carries [`PubkeyThumbprint`] as the node identifier — the
//! 32-byte SHA-256 over the four-pubkey concatenation per
//! `PROTOCOLS §4.1`. The four-keygen pipeline and the thumbprint type
//! both live in [`prudent_core`]; sim-actor re-exports the common
//! identity surface at the crate root for ergonomics. The earlier
//! `identity_stub` module (Phase 0.A inline stub) was extracted into
//! `crates/identity/` and is no longer present.
//!
//! # Source pedigree
//!
//! This crate is a careful PORT_ADAPT / REWRITE of `sylvan/sim-actor/`
//! (commits through `f13c7b5`, 2026-05-12). The contract for the port
//! lives in `decisions/ADR-0002-sim-actor-port.md`. The two load-bearing
//! deviations from sylvan are (a) the four-pubkey thumbprint widening
//! the identifier from 8 → 32 bytes, and (b) the `TreeRunnerLike` trait
//! parameterising the runner so sim-actor compiles ahead of
//! `mesh-routing-core` landing.

pub mod actor;
pub mod aggregator;
pub mod churn;
pub mod fleet;
pub mod link;
pub mod peer;
pub mod runner;
pub mod schedule;
pub mod topology;
pub mod transport;

/// JSONL event sink for browser-playable demo timelines. Gated behind
/// the `viz` feature so the default no-default-features lane stays
/// free of serde / serde_json.
#[cfg(feature = "viz")]
pub mod jsonl_sink;

// Re-export the identity surface so existing call sites (and the test
// suite) can refer to `prudent_sim::PubkeyThumbprint` etc.
// without depending directly on `prudent-core`. The four-pubkey
// thumbprint, the keyset shapes, and the canonical pubkey lengths all
// live in [`prudent_core`]; this re-export is the L15 binding point.
pub use prudent_core::{
    derive_keyset_from_seed, KeySetBytes, KeySetTyped, PubkeyThumbprint, ThumbprintError,
    ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN,
    PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS, X25519_PUBKEY_LEN,
};
