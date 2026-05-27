//! Shared test fixtures for `prudent-mesh` integration tests.
//!
//! Relocated from `prudent-mesh::aem::sim_runner` +
//! `prudent-mesh::bootstrap::sim_runner` per ADR-0070 Wave B.0 — these
//! sim-only runner impls used to live in `src/` as unconditional public
//! library modules, which forced `prudent-mesh` to take a runtime
//! dependency on `prudent-sim`. They're test fixtures, so this is
//! their proper home; production builds never see them.
//!
//! Consumed by integration tests via `mod common;` declarations + a
//! `use common::{aem_stub_runner, bootstrap_stub_runner}::*` import.

pub mod aem_stub_runner;
pub mod bootstrap_stub_runner;
