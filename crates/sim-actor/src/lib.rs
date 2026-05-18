//! Actor-based simulator for the Prudent mesh.
//!
//! Each simulated node is one tokio task running a production `TreeRunner`
//! (or, in Phase 0.A, a [`runner::StubTreeRunner`]) against an in-process
//! [`transport::VirtualTransport`] that delivers frames between actors via
//! `mpsc` channels. The [`aggregator`] task collects per-actor
//! [`aggregator::TickReport`]s and detects convergence with a stability
//! window.
//!
//! # Two runtime modes from one source — *aspirational*
//!
//! - **Default build (`cargo build`)** — uses real tokio with
//!   `rt-multi-thread`. Parallel execution across cores, wall-clock
//!   timers, non-deterministic interleaving. Use for scale runs. **This
//!   is the only build mode currently wired up end-to-end.**
//! - **Replay build (`RUSTFLAGS="--cfg madsim" cargo build`)** —
//!   *deferred to Phase 0.X*. The intended pattern is a per-crate
//!   `[target.'cfg(madsim)'.dependencies]` switch that swaps real tokio
//!   for `madsim-tokio` and a `#[tokio::test]` → `#[madsim::test]`
//!   migration. The workspace-level `[patch.crates-io]` shortcut that
//!   was tried at workspace bring-up does NOT work — see the
//!   "DEFERRED" block in the workspace Cargo.toml for why. Until that
//!   lands, `--cfg madsim` is a compile-check only — `tokio::time::Instant`
//!   is still wall-clock and cross-actor interleaving is still
//!   non-deterministic.
//!
//! Per-actor RNG is seed-deterministic in both modes today (each actor
//! seeds its own `ChaCha20Rng` from the workspace top seed + node index).
//! Cross-actor event interleaving will only become deterministic once
//! the Phase 0.X madsim wiring above is complete.
//!
//! # Identity
//!
//! Sim-actor carries [`PubkeyThumbprint`] as the node identifier — the
//! 32-byte SHA-256 over the four-pubkey concatenation per
//! `PROTOCOLS §4.1`. The four-keygen pipeline and the thumbprint type
//! both live in [`prudent_identity`]; sim-actor re-exports the common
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
pub mod topology;
pub mod transport;

// Re-export the identity surface so existing call sites (and the test
// suite) can refer to `prudent_sim_actor::PubkeyThumbprint` etc.
// without depending directly on `prudent-identity`. The four-pubkey
// thumbprint, the keyset shapes, and the canonical pubkey lengths all
// live in [`prudent_identity`]; this re-export is the L15 binding point.
pub use prudent_identity::{
    derive_keyset_from_seed, KeySetBytes, KeySetTyped, PubkeyThumbprint, ThumbprintError,
    ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN,
    PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS, X25519_PUBKEY_LEN,
};
