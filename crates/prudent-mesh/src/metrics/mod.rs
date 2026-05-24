//! Operator metrics + root-grinding detector for the mesh runtime
//! (Phase 2B.4, ADR-0045).
//!
//! Two surfaces:
//!
//! - [`MeshMetrics`] — typed `AtomicU64` counter registry covering
//!   the load-bearing decision points the runner exercises (root
//!   election, RootAnnouncement flood, peer table admission,
//!   forwarding outcome). Mirrors the
//!   `prudent_admission::operations::metrics::MetricsRegistry`
//!   pattern (Phase 1D.5 / ADR-0036): typed `inc_*` methods, no
//!   stringly-typed labels, `Render`/`render` for the Prometheus
//!   text-format scrape body.
//! - [`RootGrindingDetector`] — sliding-window observer per
//!   `MESH_ROUTING §6.4`: an operator alert fires when >10
//!   re-elections occur per hour for any single claimed root
//!   thumbprint. Detection, not prevention (the rate-limiter from
//!   ADR-0042 §"Per-root accept-and-flood rate-limit" is the
//!   prevention path).
//!
//! Both are intentionally crate-internal-but-public types: the
//! runner instantiates them at spawn time; operators compose
//! `Arc<MeshMetrics>` into their own scrape endpoint or read the
//! counters directly via the typed getters. No HTTP server is
//! shipped here — `prudent-admission`'s `metrics::scrape` is one
//! way to serve them, but the mesh side stays transport-agnostic.

pub mod detector;
pub mod format;
pub mod registry;
pub mod scrape;

pub use detector::{
    RootGrindingDetector, MAX_REELECTIONS_PER_HOUR, MAX_TRACKED_ROOTS, ROOT_GRINDING_WINDOW_MS,
};
pub use format::render;
pub use registry::{ForwardingOutcome, FrameKind, MeshMetrics, RootAnnouncementRejectionKind};
pub use scrape::MeshMetricsServer;
