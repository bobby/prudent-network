//! Bootstrap — peer discovery for Prudent Mesh (`MESH_ROUTING.md §5`).
//!
//! Three mechanisms, in priority order:
//!
//! 1. **mDNS** — local-network discovery via `_mesh-routing._udp.local.`
//!    (RFC 6762). See [`mdns`] submodule.
//! 2. **Static bootstrap list** — operator-configured CBOR file. See
//!    [`static_list`] submodule.
//! 3. **Admission-layer-served bootstrap** — DID Document service entry
//!    (`MeshRoutingBootstrap2025`). See [`admission`] submodule
//!    (feature-gated on `admission-bootstrap`).
//!
//! The [`manager::BootstrapManager`] coordinates all three sources and
//! emits [`types::BootstrapCandidate`] structs via an `mpsc` channel.
//! The caller (runner or transport layer) drains the channel and
//! initiates connections.
//!
//! # Discipline
//!
//! - **L7** — `MAX_BOOTSTRAP_PEERS = 256`, `MAX_ADDRESSES_PER_PEER = 8`,
//!   `MAX_COMMENT_LEN = 256`, `MAX_BOOTSTRAP_LIST_BYTES = 64 KiB`.
//! - **L11** — every failure path is a discriminated [`types::BootstrapError`]
//!   variant; no silent drops.
//! - **L3** — dCBOR deterministic encoding for the static list file format;
//!   `dcbor::ByteString` for all byte-string fields.

pub mod manager;
pub mod mdns;
pub mod public_directory;
pub mod sign;
// `sim_runner` (the BootstrapStubRunner test fixture) relocated to
// `prudent-mesh/tests/common/bootstrap_stub_runner.rs` per ADR-0070
// Wave B.0 — removed from src/ to break the production-depends-on-sim
// layering inversion.
pub mod static_list;
pub mod test_fixtures;
pub mod types;

#[cfg(feature = "admission-bootstrap")]
pub mod admission;

pub use manager::BootstrapManager;
pub use types::{
    BootstrapCandidate, BootstrapConfig, BootstrapError, BootstrapList, BootstrapPeer,
    BootstrapSource, MAX_ADDRESSES_PER_PEER, MAX_BOOTSTRAP_LIST_BYTES, MAX_BOOTSTRAP_PEERS,
    MAX_COMMENT_LEN,
};
