//! Operator metrics + `/metrics` HTTP scrape (ADR-0036, Phase 1D.5).
//!
//! Implements the `ROADMAP §5.1` "operator dashboard (basic)" gate:
//! typed counters + a Disaster-Mode gauge surfaced as a Prometheus
//! text-format payload at `GET /metrics`. The dashboard itself is
//! the operator's existing Prometheus + Grafana stack; this module
//! provides the data source.
//!
//! # Surface
//!
//! - [`registry::MetricsRegistry`] — typed counters + gauge,
//!   thread-safe via atomics, `Arc`-shareable across tokio tasks.
//! - [`registry::DisasterModeState`] — `{Normal, Declared, Resuming}`
//!   gauge enum.
//! - [`format::render`] — Prometheus text-format 0.0.4 emitter
//!   (hand-rolled, no `prometheus` crate dependency).
//! - [`scrape::MetricsServer`] — `tokio::net::TcpListener`-based
//!   HTTP/1.1 server serving `GET /metrics`.
//!
//! # Wiring sketch
//!
//! ```text
//! let registry = Arc::new(MetricsRegistry::new());
//! // Each subsystem holds an Arc<MetricsRegistry> and calls
//! // inc_*/set_* at the relevant points.
//! let server = MetricsServer::bind("127.0.0.1:9090".parse()?,
//!                                  registry.clone()).await?;
//! tokio::spawn(server.serve_forever());
//! ```
//!
//! Production daemons (`prudent-site-daemon`) bind the server next
//! to the per-agent pollers in their tokio runtime; tests bind to
//! `127.0.0.1:0` to let the OS pick a port for isolation.

pub mod format;
pub mod registry;
pub mod scrape;

pub use format::render;
pub use registry::{DisasterModeState, MetricsRegistry};
pub use scrape::{
    MetricsServer, ACCEPT_BACKOFF_MS, MAX_REQUEST_BYTES, REQUEST_TIMEOUT_MS, RESPONSE_TIMEOUT_MS,
};
