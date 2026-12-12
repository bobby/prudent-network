//! `prudent-mesh` — Prudent Mesh data-plane runtime.
//!
//! This crate consumes the wire types from
//! [`prudent_core::routing`] (ADR-0041) and houses the runtime state
//! machines + transport integration that turn those bytes into a
//! working single-tier Yggdrasil-class overlay (`MESH_ROUTING.md`).
//!
//! # Runtime boundaries
//!
//! [`routing`] and [`aem`] maintain overlay routes and reconcile routing
//! state. [`quic`] and [`tls`] protect adjacent links and authenticate
//! devices. [`trust`] provides TOFU and admission modes. [`bootstrap`]
//! provides discovery and [`tun`] connects the overlay to an IP device.
//!
//! The feature-gated stock daemon wires these components together.
//! Applications needing confidentiality from relays must provide end-to-end
//! protection above the mesh. The deployment gates are in `docs/readiness.md`.
//!
//! # Discipline anchors
//!
//! - **L14** — `peer::SelectionPolicy` trait + `PeerTier` enum land
//!   day-one in 2B.1; non-default impls follow in 2B.3.
//! - **L18** — every async surface compiles under both `tokio` and
//!   `madsim-tokio` per ADR-0007; the determinism lane (ADR-0009)
//!   gates every PR.
//! - **L25** — the runner signs / verifies via
//!   the strict RFC COSE profile with the expected `RootAnnouncement` or
//!   `PeerAdvertisement` purpose (ADR-0090); no
//!   bare-payload signing anywhere.
//! - **L26** — the election state machine takes `now_ms: u64` as an
//!   explicit parameter; the runner holds `Arc<dyn Clock>`
//!   ([`prudent_core::clock::Clock`]); `epoch_id` minted from
//!   caller-supplied [`routing::election::NonceMaterial`].
//! - **L7 / L11** — discriminated [`routing::election::ElectionRejection`]
//!   variants; bounded `seen_sequences` + `recent_epoch_ids` LRU.

pub mod aem;
pub mod bootstrap;
pub mod data_plane;
pub mod metrics;
pub mod peer;
pub mod quic;
pub mod routing;
pub mod tls;
pub mod transport;
pub mod trust;
pub mod tun;

/// `prudent-meshd` daemon support (ADR-0068). Gated behind the
/// `daemon` feature so library consumers that only need the routing
/// stack don't pull in `toml` / `pkcs8` / `serde`.
#[cfg(feature = "daemon")]
pub mod daemon;

/// MLS-keyed group-transport channel (ADR-0078). Gated behind the
/// `group` feature; pulls `mls-rs` + a custom hybrid-PQ
/// `CipherSuiteProvider`. The `GroupFrame` wire envelope it rides on
/// lives in `prudent_core::routing::group`.
#[cfg(feature = "group")]
pub mod group;

pub use peer::selection::{
    PeerCandidate, PeerTier, RandomReachable, RoundRobin, SelectionFailure, SelectionPolicy,
    SignalStrengthTopK, DEFAULT_REACHABLE_WINDOW_MS, DEFAULT_SIGNAL_STRENGTH_K,
};
pub use peer::table::PeerTable;
pub use routing::election::{
    ElectedRoot, ElectionInput, ElectionOutput, ElectionRejection, ElectionState, NonceMaterial,
    VerifiedRootAnnouncement, MAX_KNOWN_ROOT_SEQUENCES, MAX_RECENT_EPOCH_IDS,
    REELECTION_HYSTERESIS_MS, ROOT_ANNOUNCEMENT_MAX_AGE_MS, ROOT_TIMEOUT_MS,
};
pub use routing::runner::{RunnerConfig, RunnerSnapshot, TreeRunner};
