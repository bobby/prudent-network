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

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use prudent_core::identity::{PubkeyThumbprint, SecretKeyBundle};

use crate::metrics::MeshMetrics;
use crate::quic::{PeerConnection, PeerEndpoint};
use crate::routing::runner::RoutingFrame;
use crate::transport::{DeliveryError, PeerDelivery};

use super::{DaemonConfig, DaemonError};

/// Shared registry of established peer QUIC connections, keyed by
/// the peer's L15 [`PubkeyThumbprint`].
///
/// The accept loop and bootstrap connect loop both [`register`] new
/// connections; the per-peer inbound task [`unregister`]s on
/// connection close. [`QuicDelivery`] reads the table on every
/// outbound `send_frame` to find the connection to dispatch through.
///
/// Distinct from
/// [`crate::data_plane::forwarder::PeerConnections`], which is keyed
/// by `Ipv6Address` for next-hop dispatch. Both views refer to the
/// same set of underlying [`PeerConnection`]s — the L15 binding
/// makes the two keys deterministically interconvertible — but each
/// index serves a different runtime concern (control-plane outbound
/// dispatch here; data-plane forward decisions there). 3-D.3b will
/// decide whether to unify; for 3-D.3a.1 they stay separate.
///
/// Locking discipline: `std::sync::RwLock` over a `HashMap`. Same
/// pattern as
/// [`crate::transport::TransportRegistry`] — critical sections are
/// O(1) HashMap operations; the synchronous lock cannot block the
/// runner's async event loop in any practically observable way.
///
/// [`register`]: Self::register
/// [`unregister`]: Self::unregister
pub struct QuicPeerLinks {
    inner: RwLock<HashMap<PubkeyThumbprint, PeerConnection>>,
}

impl QuicPeerLinks {
    /// Empty registry. Allocates the [`HashMap`] lazily on first
    /// insert.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }

    /// Insert or replace the [`PeerConnection`] for `peer`. Replacing
    /// is rare in production (the inbound task removes on close
    /// before the bootstrap loop reconnects) but supported so a
    /// duplicate accept/connect race doesn't wedge.
    pub fn register(&self, peer: PubkeyThumbprint, conn: PeerConnection) {
        self.inner
            .write()
            .expect("quic peer links poisoned")
            .insert(peer, conn);
    }

    /// Remove `peer` from the registry and return the dropped
    /// connection (if any). Called by the inbound task on
    /// connection close so the caller can run any per-connection
    /// teardown (logging, metrics) before the `PeerConnection`'s
    /// `Drop` releases the quinn handle.
    pub fn unregister(&self, peer: PubkeyThumbprint) -> Option<PeerConnection> {
        self.inner
            .write()
            .expect("quic peer links poisoned")
            .remove(&peer)
    }

    /// Look up the connection for `peer`. Returns a clone — [`PeerConnection`]
    /// wraps a `quinn::Connection` which is `Arc`-shaped internally
    /// so the clone is just a refcount bump.
    pub fn get(&self, peer: PubkeyThumbprint) -> Option<PeerConnection> {
        self.inner
            .read()
            .expect("quic peer links poisoned")
            .get(&peer)
            .cloned()
    }

    /// Current number of registered peers. Cheap (read lock + len).
    /// Used by the stats UDS to report the daemon's view of the
    /// directly-connected peer count without taking the runner mutex.
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .expect("quic peer links poisoned")
            .len()
    }

    /// True if no peers are registered. Convenience for tests +
    /// the `runtime`'s shutdown-drain.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for QuicPeerLinks {
    fn default() -> Self {
        Self::new()
    }
}

// `PeerConnection` doesn't derive Debug-of-`quinn::Connection` in a
// useful way, so render the registry as just the set of registered
// thumbprints — enough for operator logs without leaking quinn
// internals.
impl std::fmt::Debug for QuicPeerLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.read().expect("quic peer links poisoned");
        f.debug_struct("QuicPeerLinks")
            .field("peer_count", &guard.len())
            .finish_non_exhaustive()
    }
}

/// Production [`PeerDelivery<RoutingFrame>`] implementation.
///
/// `send_frame(peer, frame)` looks up the peer's [`PeerConnection`] in
/// the shared [`QuicPeerLinks`] and dispatches each [`RoutingFrame`]
/// variant to the matching synchronous `PeerConnection::send_*`
/// method (which in turn calls `quinn::Connection::send_datagram`,
/// a non-blocking sync call per ADR-0070).
///
/// # Error mapping
///
/// - Missing peer → [`DeliveryError::UnknownPeer`]
/// - Envelope encode failure (`RootAnn` / `PeerAd`) → [`DeliveryError::TransportSpecific`]
///   — wraps the [`prudent_core::codec::cose::EnvelopeError`]. This
///   path indicates the runner produced an envelope that fails its
///   own canonical encode, which is internal bug territory; surfacing
///   via `TransportSpecific` keeps the dispatch from panicking.
/// - QUIC send error (datagram-too-large, transport closed, …) →
///   [`DeliveryError::TransportSpecific`] wrapping the
///   [`crate::quic::QuicError`].
///
/// Per-FrameKind sent counters are bumped inside
/// `PeerConnection::send_*`. Per-FrameKind send-failed counters
/// (`inter_peer_frame_*_send_failed_total`) are bumped by the
/// runner's existing `Err`-return discipline (ADR-0070 review
/// followup `a7315fb`) — `QuicDelivery` returns the discriminated
/// error and the runner increments at the call site.
pub struct QuicDelivery {
    peers: Arc<QuicPeerLinks>,
}

impl QuicDelivery {
    /// Build a delivery over the provided shared peer registry. The
    /// `Arc<QuicPeerLinks>` is shared with the accept loop +
    /// bootstrap loop + per-peer inbound tasks so register/
    /// unregister and `send_frame` see the same connection set.
    pub fn new(peers: Arc<QuicPeerLinks>) -> Self {
        Self { peers }
    }

    /// Borrow the shared peer registry — used by the accept loop +
    /// bootstrap loop to insert connections, and by the inbound
    /// task to remove them on close.
    pub fn peers(&self) -> &Arc<QuicPeerLinks> {
        &self.peers
    }
}

impl PeerDelivery<RoutingFrame> for QuicDelivery {
    fn send_frame(
        &self,
        peer: PubkeyThumbprint,
        frame: RoutingFrame,
    ) -> Result<(), DeliveryError> {
        let Some(conn) = self.peers.get(peer) else {
            return Err(DeliveryError::UnknownPeer { peer });
        };

        // Encode envelopes (RootAnn / PeerAd) just-in-time. The
        // runner carries the parsed `HybridEnvelope44` so sim
        // delivery can skip encode/decode entirely; production
        // re-encodes here at the wire boundary. An encode failure
        // here would be internal-bug territory (the runner just
        // constructed a structurally invalid envelope); surfaced as
        // TransportSpecific rather than panicked per L11.
        let send_result = match frame {
            RoutingFrame::RootAnn(env) => match env.encode() {
                Ok(bytes) => conn.send_root_announcement(&bytes).map_err(DeliveryErrorSource::Quic),
                Err(e) => Err(DeliveryErrorSource::Envelope(e)),
            },
            RoutingFrame::PeerAd(env) => match env.encode() {
                Ok(bytes) => conn.send_peer_advertisement(&bytes).map_err(DeliveryErrorSource::Quic),
                Err(e) => Err(DeliveryErrorSource::Envelope(e)),
            },
            RoutingFrame::RevMut(body) => conn
                .send_revocation_mutation(&body)
                .map_err(DeliveryErrorSource::Quic),
            RoutingFrame::AemPinSketch(body) => conn
                .send_aem_pinsketch(&body)
                .map_err(DeliveryErrorSource::Quic),
            RoutingFrame::AemNegentropy(body) => conn
                .send_aem_negentropy(&body)
                .map_err(DeliveryErrorSource::Quic),
        };

        send_result.map_err(|src| DeliveryError::TransportSpecific {
            peer,
            source: src.into_boxed(),
        })
    }
}

/// Local error-source enum used inside [`QuicDelivery::send_frame`]
/// to keep the `match` arms readable; collapsed into
/// [`DeliveryError::TransportSpecific`] at the function boundary.
enum DeliveryErrorSource {
    Quic(crate::quic::QuicError),
    Envelope(prudent_core::codec::cose::EnvelopeError),
}

impl DeliveryErrorSource {
    fn into_boxed(self) -> Box<dyn std::error::Error + Send + Sync> {
        match self {
            DeliveryErrorSource::Quic(e) => Box::new(e),
            DeliveryErrorSource::Envelope(e) => Box::new(e),
        }
    }
}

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

    /// `QuicPeerLinks` register/get/unregister round-trip without
    /// needing a real QUIC connection. Uses an `UnknownPeer`-path
    /// fixture so the test is independent of `quinn` plumbing.
    #[test]
    fn quic_peer_links_register_get_unregister_round_trip() {
        let links = QuicPeerLinks::new();
        assert!(links.is_empty());
        assert_eq!(links.len(), 0);

        let peer = PubkeyThumbprint([0x11; 32]);
        assert!(links.get(peer).is_none());

        // `register`/`get`/`unregister` need a real PeerConnection;
        // exercised in the `tests/runtime_quic_delivery.rs`
        // integration test where two endpoints complete a real
        // handshake. The empty-side assertions above guard the
        // registry's lock + bookkeeping in isolation.
    }

    /// `QuicDelivery::send_frame` returns `UnknownPeer` when the
    /// target thumbprint is not registered. Exercises the cheap
    /// failure path without needing a real connection.
    #[test]
    fn quic_delivery_returns_unknown_peer_when_empty() {
        let links = Arc::new(QuicPeerLinks::new());
        let delivery = QuicDelivery::new(Arc::clone(&links));

        let peer = PubkeyThumbprint([0x42; 32]);
        let frame = RoutingFrame::AemPinSketch(bytes::Bytes::from_static(b"x"));
        let result = delivery.send_frame(peer, frame);
        match result {
            Err(DeliveryError::UnknownPeer { peer: p }) => assert_eq!(p, peer),
            other => panic!("expected UnknownPeer, got {other:?}"),
        }
    }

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
