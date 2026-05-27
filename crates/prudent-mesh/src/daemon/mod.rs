//! `prudent-meshd` daemon support — ADR-0068.
//!
//! The daemon binary itself lands at `src/bin/prudent-meshd.rs` in
//! sub-batch 3-D.2. This module is the library half: config parsing,
//! PEM keyfile I/O, signal handling (3-D.2), and the local-UDS stats
//! surface (3-D.2). Carving them out as library code (vs. inlining in
//! the binary) means each piece is testable through normal `cargo
//! test`, not just by spawning a subprocess.
//!
//! All four PKCS#8 PEM paths land here so the binary stays a thin
//! clap-dispatch shell.
//!
//! Gated behind the `daemon` feature; library consumers that only
//! want the routing surface don't pay the toml / pkcs8 / serde cost
//! (L22 lane stays clean).

pub mod config;
pub mod keyfile;
