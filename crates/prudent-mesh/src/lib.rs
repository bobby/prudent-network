//! `prudent-mesh` — Prudent Mesh data-plane runtime.
//!
//! This crate consumes the wire types from
//! [`prudent_core::routing`] (ADR-0041) and houses the runtime state
//! machines + transport integration that turn those bytes into a
//! working single-tier Yggdrasil-class overlay (`MESH_ROUTING.md`).
//!
//! # Module layout
//!
//! | Module | Role | Phase |
//! |--------|------|-------|
//! | [`routing::election`] | Pure root election state machine | **Landed** (Phase 2B.1, ADR-0042) |
//! | [`routing::runner`] | `prudent_sim::TreeRunnerLike` impl wrapping the election state machine | **Landed** (Phase 2B.1) |
//! | [`peer::selection`] | `SelectionPolicy` trait + `RoundRobin` reference impl (L14 day-one) | **Landed** (Phase 2B.1) |
//! | `routing::forward` | Greedy + snake forwarding | Phase 2B.2 |
//! | `peer::selection` (other impls) | `RandomReachable`, `SignalStrengthTopK` | Phase 2B.3 |
//! | `routing::grinding` | Root-grinding detector | Phase 2B.4 |
//! | [`tls`] | Hybrid TLS 1.3 (X25519MLKEM768) config builders | **Landed** (Phase 2C.2, ADR-0049) |
//! | `quic` | `quinn` + `PeerTransport` glue | Phase 2C.4 |
//! | `tun` | User-facing IPv6 interface (Linux + macOS) | Phase 2C.5 |
//! | `aem` | Anti-entropy (PinSketch + Negentropy) | Phase 2D |
//! | `bootstrap` | mDNS + static + admission-served bootstrap | Phase 2E |
//! | [`trust`] | TOFU + admission-integrated trust modes | **Landed** (Phase 3A, ADR-0059) |
//!
//! # Discipline anchors
//!
//! - **L14** — `peer::SelectionPolicy` trait + `PeerTier` enum land
//!   day-one in 2B.1; non-default impls follow in 2B.3.
//! - **L18** — every async surface compiles under both `tokio` and
//!   `madsim-tokio` per ADR-0007; the determinism lane (ADR-0009)
//!   gates every PR.
//! - **L25** — the runner signs / verifies via
//!   [`prudent_core::routing::root_announcement_signing_input`] +
//!   [`prudent_core::routing::peer_advertisement_signing_input`]; no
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
