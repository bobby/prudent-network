//! `prudent-meshd` production runtime — `TreeRunner` ↔ QUIC ↔ data
//! plane wiring (ADR-0069 + ADR-0070).
//!
//! The 3-D.2 daemon (`prudent_mesh::daemon::run_daemon`) is "the outer
//! ring": it loads keys, builds the hybrid cert, binds the QUIC
//! endpoint, exposes the stats UDS, and blocks on signals. It does
//! **not** participate in the mesh. This module fills in the inner
//! ring — the accept loop, the bootstrap connect loop, the per-peer
//! inbound tasks, and the `TreeRunner` spawn — turning the
//! end-to-end binary into an actual mesh participant.
//!
//! # Sub-batch landing scope
//!
//! Per ADR-0069's L24 split:
//!
//! - **3-D.3a.0 (this commit)**: module skeleton; [`run_runtime`]
//!   returns `Ok(())` immediately. ADR-0069 §9 counters land alongside
//!   so the operator-visible counter set is stable before the code
//!   that increments them.
//! - **3-D.3a.1**: production [`PeerDelivery`] impl (`QuicDelivery`)
//!   + peer connection registry.
//! - **3-D.3a.2**: accept loop + per-peer inbound task; `PeerUp` /
//!   `PeerDown` flow into the runner mailbox.
//! - **3-D.3a.3**: bootstrap connect loop with 32-concurrent cap,
//!   5 s timeout, 60 s ± 10 s jitter retry.
//! - **3-D.3a.4**: refactor [`run_daemon`] to delegate here; integration
//!   test exits the sub-batch on two daemons observing each other in
//!   the runner snapshot.
//!
//! # ADR-0070 deviation from ADR-0069
//!
//! ADR-0069 §3 (D3) specified two tokio tasks per peer — inbound +
//! outbound — connected by an mpsc. ADR-0070 (2026-05-27) superseded
//! D3 once we discovered that `PeerConnection::send_*` is synchronous
//! (it wraps the non-blocking `quinn::Connection::send_datagram`).
//! Outbound dispatch is now driven directly from the runner's event
//! loop via the [`crate::transport::PeerDelivery`] trait. The
//! production runtime therefore spawns ONE task per peer (inbound),
//! not two. The previously-listed ADR-0069 §9 counter
//! `production_per_peer_outbound_loop_errors_total` is dropped:
//! send failures are already covered per FrameKind by
//! `inter_peer_frame_*_send_failed_total` (added in `a7315fb`).
//!
//! # Layering
//!
//! `runtime` is `cfg(all(unix, not(madsim)))` — production-only, like
//! `signals` and `stats`. The actor-sim path keeps using `NodeActor` +
//! `TransportRegistry`; nothing in the sim takes a dependency on
//! this module. The L18 determinism lane stays clean.
//!
//! [`run_daemon`]: super::run_daemon

#![cfg(all(unix, not(madsim)))]

use std::sync::Arc;

use prudent_core::identity::SecretKeyBundle;

use crate::metrics::MeshMetrics;
use crate::quic::PeerEndpoint;

use super::{DaemonConfig, DaemonError};

/// Entry point for the production mesh runtime.
///
/// Consumes the prepared `secrets` + `endpoint` from
/// [`super::run_daemon`] and drives the `TreeRunner` end-to-end:
/// spawn the accept loop, bootstrap-connect to operator-listed
/// peers, fan inbound frames into the runner mailbox, and propagate
/// shutdown deterministically when [`super::run_daemon`] signals exit.
///
/// **Skeleton (3-D.3a.0):** this function currently returns
/// `Ok(())` immediately. The runner spawn, accept loop, and
/// bootstrap loop arrive in 3-D.3a.1–3 (see the sub-batch table in
/// the module docs above). The signature is stabilised now so the
/// daemon binary's call site does not change as the inner machinery
/// fills in.
///
/// # Errors
///
/// Returns `DaemonError` only for unrecoverable startup failures
/// — e.g., the TUN device cannot be opened (3-D.3b). Per-peer
/// failures are logged and counted (`production_peer_disconnected
/// _total`, `production_bootstrap_connect_failures_total`) but do
/// not return.
pub async fn run_runtime(
    _cfg: DaemonConfig,
    _secrets: SecretKeyBundle,
    _endpoint: PeerEndpoint,
    _metrics: Arc<MeshMetrics>,
) -> Result<(), DaemonError> {
    // Intentionally empty in 3-D.3a.0. The accept loop, bootstrap
    // loop, and per-peer inbound tasks arrive in subsequent
    // sub-batches; landing the public surface + the counter set
    // first keeps the binary's call site stable and lets the
    // counter scrape shape be exercised by tests before any
    // task-spawn behaviour lands.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All six production_* counters are accessible via the
    /// `MeshMetrics` public surface; each starts at zero and is
    /// independently incrementable. Pins the registry wiring so a
    /// future refactor that drops one of the counter fields is
    /// caught here.
    #[test]
    fn production_counters_are_wired_into_mesh_metrics() {
        let m = MeshMetrics::new();

        assert_eq!(m.production_accept_loop_iterations_total(), 0);
        m.inc_production_accept_loop_iterations();
        assert_eq!(m.production_accept_loop_iterations_total(), 1);

        assert_eq!(m.production_peer_connected_total(), 0);
        m.inc_production_peer_connected();
        assert_eq!(m.production_peer_connected_total(), 1);

        assert_eq!(m.production_peer_disconnected_total(), 0);
        m.inc_production_peer_disconnected();
        assert_eq!(m.production_peer_disconnected_total(), 1);

        assert_eq!(m.production_bootstrap_connect_attempts_total(), 0);
        m.inc_production_bootstrap_connect_attempts();
        assert_eq!(m.production_bootstrap_connect_attempts_total(), 1);

        assert_eq!(m.production_bootstrap_connect_failures_total(), 0);
        m.inc_production_bootstrap_connect_failures();
        assert_eq!(m.production_bootstrap_connect_failures_total(), 1);

        assert_eq!(m.production_vc_negotiation_failed_total(), 0);
        m.inc_production_vc_negotiation_failed();
        assert_eq!(m.production_vc_negotiation_failed_total(), 1);
    }
}
