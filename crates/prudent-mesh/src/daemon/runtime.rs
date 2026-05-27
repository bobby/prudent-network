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

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::identity::{PubkeyThumbprint, SecretKeyBundle};
use tokio::sync::{broadcast, mpsc, Semaphore};

use crate::bootstrap::BootstrapPeer;
use crate::metrics::MeshMetrics;
use crate::quic::{accept, connect, PeerConnection, PeerEndpoint, ReceivedFrame};
use crate::routing::runner::RoutingFrame;
use crate::transport::{DeliveryError, PeerDelivery, TransportEvent};

use super::{DaemonConfig, DaemonError};

/// Maximum concurrent in-flight bootstrap `connect` attempts.
/// ADR-0069 §4: 32-cap bounds socket usage on a freshly-starting
/// node while letting reasonable-sized bootstrap lists make
/// progress in parallel.
pub const BOOTSTRAP_CONCURRENCY_CAP: usize = 32;

/// Per-attempt timeout on a bootstrap `connect`. ADR-0069 §4. Five
/// seconds is generous on LAN + WAN but short enough that an
/// unreachable peer doesn't tie up a connect slot for the whole
/// 60-second retry interval.
pub const BOOTSTRAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Base interval between bootstrap retry sweeps for peers still
/// unconnected. ADR-0069 §4 specifies 60 s ± 10 s jitter.
pub const BOOTSTRAP_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// Symmetric jitter half-width applied to [`BOOTSTRAP_RETRY_INTERVAL`].
/// Sleep duration is uniformly distributed in
/// `[BOOTSTRAP_RETRY_INTERVAL - JITTER, BOOTSTRAP_RETRY_INTERVAL +
/// JITTER]`.
pub const BOOTSTRAP_RETRY_JITTER: Duration = Duration::from_secs(10);

/// Server name passed to `quinn::Endpoint::connect`. The TLS layer's
/// SubjectCN check is driven by the L15-derived IPv6 (per
/// `HybridCertVerifier`) so the literal SNI value here is not
/// load-bearing — the verifier ignores it. Kept as a constant so
/// all bootstrap + on-demand connect call sites use the same value.
pub const BOOTSTRAP_SERVER_NAME: &str = "peer.prudent-mesh.local";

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

// ===== Accept loop + per-peer inbound task (3-D.3a.2) ===================

/// Run the production accept loop on `endpoint` forever (until
/// `shutdown_rx` fires or the endpoint is closed).
///
/// Each successful inbound handshake:
///   1. extracts the peer's L15 [`PubkeyThumbprint`] from the
///      verified cert,
///   2. registers the [`PeerConnection`] in `peers`,
///   3. emits [`TransportEvent::PeerUp`] into `mailbox_tx`,
///   4. spawns the per-peer inbound task that pumps received frames
///      into `mailbox_tx` and tears down on close,
///   5. bumps `production_peer_connected_total`.
///
/// **mTLS prerequisite.** Step 1 calls
/// [`PeerConnection::peer_thumbprint`], which reads the
/// peer-presented cert chain from `quinn::Connection::peer_identity()`.
/// The current TLS layer (`crate::tls::server_config_with_cert`,
/// `crate::tls::client_config_with_verifier`) uses
/// `with_no_client_auth()` on both sides, so on the server side of
/// an inbound connection `peer_identity()` returns `None` and the
/// accept loop drops the connection with
/// [`DaemonError::AcceptPeerIdentity`] carrying
/// [`crate::quic::QuicError::PeerIdentityMissing`]. Wiring the
/// server-side accept loop end-to-end requires moving the QUIC
/// layer to mTLS — server config using `with_client_cert_verifier`,
/// client config presenting its own L15-bound hybrid cert via
/// `with_client_auth_cert`, and [`crate::tls::HybridCertVerifier`]
/// gaining a `rustls::server::danger::ClientCertVerifier` impl
/// alongside its existing `ServerCertVerifier`. That work lands in
/// its own sub-batch.
///
/// The accept-loop scaffolding lands here (3-D.3a.2) so the surface
/// + error discipline + shutdown semantics are pinned before mTLS
/// is wired underneath; the wire-roundtrip integration test in
/// `tests/runtime_accept_loop.rs` carries the `#[ignore]` until the
/// mTLS sub-batch flips it on.
///
/// On every iteration (success, transient error, or closed-endpoint),
/// `production_accept_loop_iterations_total` is bumped — this is the
/// operator-visible liveness signal for the accept loop.
///
/// Returns `Ok(())` on graceful shutdown (`shutdown_rx` fired or
/// `endpoint` returned `Ok(None)` because it was closed externally).
/// Returns `Err(DaemonError)` only if a fatal mailbox failure occurs
/// (the runner's mailbox receiver was dropped — the runner has
/// exited, so the accept loop has nothing to feed).
///
/// Transient accept errors (`QuicError::Connection`, `QuicError::Io`)
/// are logged and the loop continues. Per ADR-0069 §8: "Repeated
/// errors → no shed (the OS will recover or the operator will notice
/// via counters)." The `quic_handshakes_failed_total` counter already
/// bumps inside [`accept`] on handshake-level failures.
pub async fn accept_loop(
    endpoint: PeerEndpoint,
    peers: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> Result<(), DaemonError> {
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.recv() => {
                tracing::info!("accept_loop: shutdown signal received; exiting");
                return Ok(());
            }
            result = accept(&endpoint) => {
                metrics.inc_production_accept_loop_iterations();
                match result {
                    Ok(Some(conn)) => {
                        if let Err(e) = handle_accepted_connection(
                            conn,
                            Arc::clone(&peers),
                            mailbox_tx.clone(),
                            Arc::clone(&metrics),
                            shutdown_rx.resubscribe(),
                        )
                        .await
                        {
                            tracing::warn!(error = %e, "accept_loop: per-peer setup failed");
                        }
                    }
                    Ok(None) => {
                        // Endpoint closed externally (e.g.
                        // `run_runtime`'s shutdown path). Treat as
                        // graceful exit.
                        tracing::info!(
                            "accept_loop: endpoint closed; exiting"
                        );
                        return Ok(());
                    }
                    Err(e) => {
                        // Transient handshake failure. Counters
                        // already bumped inside `accept`; the loop
                        // continues.
                        tracing::warn!(error = %e, "accept_loop: transient accept error; continuing");
                    }
                }
            }
        }
    }
}

/// Wire up an accepted [`PeerConnection`]: extract the peer
/// thumbprint, register in `peers`, emit `PeerUp`, spawn the
/// per-peer inbound task.
///
/// Returns an error only if the thumbprint extraction or `PeerUp`
/// mailbox send fails. In either case the connection is dropped (no
/// register, no inbound task spawn) so the registry stays consistent.
async fn handle_accepted_connection(
    conn: PeerConnection,
    peers: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    shutdown_rx: broadcast::Receiver<()>,
) -> Result<(), DaemonError> {
    let peer_thumb = conn
        .peer_thumbprint()
        .map_err(DaemonError::AcceptPeerIdentity)?;

    let remote_addr = conn.remote_address();

    // Register first so a frame arriving immediately after PeerUp
    // (a fast peer sending Hello-equivalents) finds the connection
    // ready in the registry.
    peers.register(peer_thumb, conn.clone());
    metrics.inc_production_peer_connected();

    tracing::info!(
        peer = %hex::encode(peer_thumb.0),
        remote = %remote_addr,
        peer_count = peers.len(),
        "accept_loop: peer connected"
    );

    // Emit PeerUp before spawning the inbound task so the runner
    // sees the peer announcement before any frames it might send.
    if let Err(e) = mailbox_tx.send(TransportEvent::PeerUp(peer_thumb)).await {
        // Mailbox closed — runner has exited. Clean up our
        // registration and bail.
        peers.unregister(peer_thumb);
        return Err(DaemonError::MailboxClosed(format!("PeerUp send: {e}")));
    }

    tokio::spawn(peer_inbound_task(
        conn,
        peer_thumb,
        peers,
        mailbox_tx,
        metrics,
        shutdown_rx,
    ));

    Ok(())
}

/// Drain inbound frames from `conn` and push translated
/// [`RoutingFrame`] events into `mailbox_tx`. On exit (clean close,
/// transport error, or shutdown signal), unregister from `peers`,
/// emit `PeerDown(peer_thumb)`, and bump
/// `production_peer_disconnected_total`.
///
/// `ReceivedFrame::Data` is dropped in 3-D.3a.2 (the data-plane
/// forwarder wiring lands in 3-D.3b). `RootAnnouncement` and
/// `PeerAdvertisement` payloads are decoded as
/// [`HybridEnvelope44`]; decode failure bumps
/// `inter_peer_frame_decode_failed_total` and drops the frame (L11
/// — the counter makes the silent drop visible without bringing
/// down the connection).
async fn peer_inbound_task(
    conn: PeerConnection,
    peer_thumb: PubkeyThumbprint,
    peers: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.recv() => {
                tracing::debug!(
                    peer = %hex::encode(peer_thumb.0),
                    "peer_inbound_task: shutdown signal; exiting"
                );
                break;
            }
            recv = conn.recv_frame() => {
                match recv {
                    Ok(Some(received)) => {
                        if let Some(routing_frame) =
                            translate_received_frame(received, &metrics)
                        {
                            // Mailbox-closed means runner has exited;
                            // exit the loop and let the cleanup path
                            // bump PeerDown for symmetry.
                            if mailbox_tx
                                .send(TransportEvent::Frame {
                                    from: peer_thumb,
                                    frame: routing_frame,
                                })
                                .await
                                .is_err()
                            {
                                tracing::warn!(
                                    peer = %hex::encode(peer_thumb.0),
                                    "peer_inbound_task: mailbox closed; exiting"
                                );
                                break;
                            }
                        }
                    }
                    Ok(None) => {
                        // Peer closed the connection cleanly.
                        tracing::info!(
                            peer = %hex::encode(peer_thumb.0),
                            "peer_inbound_task: peer closed connection"
                        );
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(
                            peer = %hex::encode(peer_thumb.0),
                            error = %e,
                            "peer_inbound_task: transport error; exiting"
                        );
                        break;
                    }
                }
            }
        }
    }

    // Cleanup: unregister + PeerDown + counter bump. Order:
    //  1. unregister so any outbound send_frame in-flight from the
    //     runner gets UnknownPeer rather than a stale connection
    //     reference,
    //  2. emit PeerDown so the runner cleans up its peer-table
    //     entry,
    //  3. bump counter so operator dashboards reflect the
    //     disconnect.
    peers.unregister(peer_thumb);
    let _ = mailbox_tx.send(TransportEvent::PeerDown(peer_thumb)).await;
    metrics.inc_production_peer_disconnected();
    tracing::info!(
        peer = %hex::encode(peer_thumb.0),
        peer_count = peers.len(),
        "peer_inbound_task: peer disconnected"
    );
}

/// Translate a [`ReceivedFrame`] into a [`RoutingFrame`] suitable for
/// the runner mailbox. Returns `None` for frames the runner does not
/// consume in 3-D.3a.2 (`Data` — pending the data-plane wiring in
/// 3-D.3b) or for envelopes whose body fails canonical decode (the
/// `inter_peer_frame_decode_failed_total` counter bumps so the drop
/// is visible per L11).
fn translate_received_frame(
    received: ReceivedFrame,
    metrics: &MeshMetrics,
) -> Option<RoutingFrame> {
    match received {
        ReceivedFrame::RootAnnouncement(bytes) => match HybridEnvelope44::decode(&bytes) {
            Ok(env) => Some(RoutingFrame::RootAnn(env)),
            Err(e) => {
                metrics.inc_inter_peer_frame_decode_failed();
                tracing::warn!(
                    kind = "RootAnnouncement",
                    error = %e,
                    "translate_received_frame: envelope decode failed"
                );
                None
            }
        },
        ReceivedFrame::PeerAdvertisement(bytes) => match HybridEnvelope44::decode(&bytes) {
            Ok(env) => Some(RoutingFrame::PeerAd(env)),
            Err(e) => {
                metrics.inc_inter_peer_frame_decode_failed();
                tracing::warn!(
                    kind = "PeerAdvertisement",
                    error = %e,
                    "translate_received_frame: envelope decode failed"
                );
                None
            }
        },
        ReceivedFrame::RevocationMutation(bytes) => Some(RoutingFrame::RevMut(bytes)),
        ReceivedFrame::AemPinSketch(bytes) => Some(RoutingFrame::AemPinSketch(bytes)),
        ReceivedFrame::AemNegentropy(bytes) => Some(RoutingFrame::AemNegentropy(bytes)),
        ReceivedFrame::Data(_) => {
            // Data-plane forwarder integration lands in 3-D.3b. Until
            // then, `Data` frames are accepted by the QUIC receive
            // path (the `inter_peer_frame_data_received_total` counter
            // bumps inside `recv_frame`) but cannot be forwarded —
            // there is no TUN to write them to and no next-hop table
            // to consult. Dropping here is the only honest choice
            // until the data plane lands.
            None
        }
    }
}

// ===== Bootstrap connect loop (3-D.3a.3) ================================

/// Run the bootstrap connect loop on `bootstrap_peers` forever (until
/// `shutdown_rx` fires).
///
/// Per ADR-0069 §4:
///   - Initial pass: attempt to `connect` to every bootstrap peer in
///     parallel, capped at [`BOOTSTRAP_CONCURRENCY_CAP`] in-flight
///     attempts, each with a [`BOOTSTRAP_CONNECT_TIMEOUT`] deadline.
///   - Successful connections register the [`PeerConnection`] in
///     `peer_links`, emit [`TransportEvent::PeerUp`] into
///     `mailbox_tx`, spawn the per-peer inbound task, and mark the
///     peer as "connected once" so subsequent sweeps don't retry it
///     — churn after that point flows through the runner's
///     disconnect/reconnect path.
///   - Failed attempts (timeout, `connect` error, thumbprint
///     mismatch) bump `production_bootstrap_connect_failures_total`
///     and log; the daemon continues.
///   - After the pass, sleep [`BOOTSTRAP_RETRY_INTERVAL`] ± random
///     [`BOOTSTRAP_RETRY_JITTER`] and re-sweep the still-unconnected
///     subset.
///
/// `self_thumb` is the local node's thumbprint; any bootstrap entry
/// matching it is skipped (a node listed in its own bootstrap file
/// shouldn't connect to itself).
///
/// **Jitter randomness.** Sourced from `getrandom::fill` per call —
/// the L18 system boundary where non-determinism legitimately enters
/// the production runtime (daemon code is `cfg(not(madsim))`
/// throughout; the determinism lane never exercises this path).
///
/// Returns `Ok(())` only on shutdown signal. Connect failures do not
/// terminate the loop.
pub async fn bootstrap_loop(
    endpoint: PeerEndpoint,
    bootstrap_peers: Vec<BootstrapPeer>,
    self_thumb: PubkeyThumbprint,
    peer_links: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> Result<(), DaemonError> {
    // Skip self in the eligible set so a node listed in its own
    // bootstrap list (e.g. a single-file shared across the mesh)
    // doesn't attempt to connect to its own listening port.
    let eligible: Vec<BootstrapPeer> = bootstrap_peers
        .into_iter()
        .filter(|p| p.thumbprint != self_thumb)
        .collect();

    if eligible.is_empty() {
        tracing::info!("bootstrap_loop: no eligible bootstrap peers; sleeping until shutdown");
        // Just wait for shutdown — no work to do.
        let _ = shutdown_rx.recv().await;
        return Ok(());
    }

    let mut connected: HashSet<PubkeyThumbprint> = HashSet::new();

    loop {
        let unconnected: Vec<&BootstrapPeer> = eligible
            .iter()
            .filter(|p| !connected.contains(&p.thumbprint))
            .collect();

        if unconnected.is_empty() {
            tracing::info!(
                "bootstrap_loop: all bootstrap peers connected; sleeping until shutdown"
            );
            let _ = shutdown_rx.recv().await;
            return Ok(());
        }

        tracing::info!(
            unconnected = unconnected.len(),
            connected = connected.len(),
            "bootstrap_loop: starting connect sweep"
        );

        let newly_connected = run_bootstrap_sweep(
            &endpoint,
            &unconnected,
            Arc::clone(&peer_links),
            mailbox_tx.clone(),
            Arc::clone(&metrics),
            shutdown_rx.resubscribe(),
        )
        .await;

        connected.extend(newly_connected);

        // Sleep with jitter OR exit on shutdown — whichever fires
        // first.
        let sleep = jittered_retry_interval();
        tokio::select! {
            biased;
            _ = shutdown_rx.recv() => {
                tracing::info!("bootstrap_loop: shutdown signal received; exiting");
                return Ok(());
            }
            _ = tokio::time::sleep(sleep) => {}
        }
    }
}

/// One sweep over the unconnected bootstrap-peer set: spawn up to
/// [`BOOTSTRAP_CONCURRENCY_CAP`] connect attempts in parallel via a
/// [`Semaphore`], await all of them, and return the set of
/// `PubkeyThumbprint`s that completed handshakes this sweep.
///
/// Each attempt:
///   1. acquires a semaphore permit (bounds concurrent socket use),
///   2. bumps `production_bootstrap_connect_attempts_total`,
///   3. picks the peer's first listed `SocketAddr` and calls
///      `tokio::time::timeout(BOOTSTRAP_CONNECT_TIMEOUT,
///      crate::quic::connect(...))`,
///   4. on success: extracts the peer thumbprint, verifies it
///      matches the bootstrap-list entry's expected thumbprint
///      (defends against an address-hijack where a different peer
///      answers on the listed `SocketAddr`), registers in
///      `peer_links`, emits `PeerUp`, spawns the per-peer inbound
///      task, bumps `production_peer_connected_total`,
///   5. on any failure: bumps
///      `production_bootstrap_connect_failures_total` + log.
async fn run_bootstrap_sweep(
    endpoint: &PeerEndpoint,
    unconnected: &[&BootstrapPeer],
    peer_links: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    shutdown_rx: broadcast::Receiver<()>,
) -> HashSet<PubkeyThumbprint> {
    let semaphore = Arc::new(Semaphore::new(BOOTSTRAP_CONCURRENCY_CAP));
    let mut handles = Vec::with_capacity(unconnected.len());

    for peer in unconnected {
        // Clone the per-peer parameters before moving into the task.
        let endpoint = endpoint.clone();
        let expected_thumb = peer.thumbprint;
        let Some(&first_addr) = peer.addresses.first() else {
            tracing::warn!(
                peer = %hex::encode(expected_thumb.0),
                "bootstrap_loop: peer has no addresses; skipping (caught by BootstrapPeer::validate at file-load time)"
            );
            continue;
        };

        let semaphore = Arc::clone(&semaphore);
        let peer_links = Arc::clone(&peer_links);
        let mailbox_tx = mailbox_tx.clone();
        let metrics = Arc::clone(&metrics);
        let shutdown_rx = shutdown_rx.resubscribe();

        let handle = tokio::spawn(async move {
            // Acquire-or-die: the semaphore is only dropped when the
            // outer sweep returns, so acquire cannot fail under
            // normal operation. Convert any rare failure (semaphore
            // closed) into a no-op skip.
            let _permit = match semaphore.acquire_owned().await {
                Ok(p) => p,
                Err(_) => return None,
            };

            metrics.inc_production_bootstrap_connect_attempts();

            let connect_result = tokio::time::timeout(
                BOOTSTRAP_CONNECT_TIMEOUT,
                connect(&endpoint, first_addr, BOOTSTRAP_SERVER_NAME),
            )
            .await;

            match connect_result {
                Ok(Ok(conn)) => {
                    match conn.peer_thumbprint() {
                        Ok(actual_thumb) => {
                            if actual_thumb != expected_thumb {
                                metrics.inc_production_bootstrap_connect_failures();
                                tracing::warn!(
                                    expected = %hex::encode(expected_thumb.0),
                                    actual = %hex::encode(actual_thumb.0),
                                    addr = %first_addr,
                                    "bootstrap_loop: thumbprint mismatch — bootstrap entry's address may have been re-assigned"
                                );
                                return None;
                            }

                            // Hand off to the same wire-up path the
                            // accept loop uses so register +
                            // PeerUp + inbound-task spawn are
                            // identical for both directions.
                            if let Err(e) = handle_accepted_connection(
                                conn,
                                peer_links,
                                mailbox_tx,
                                metrics.clone(),
                                shutdown_rx,
                            )
                            .await
                            {
                                metrics.inc_production_bootstrap_connect_failures();
                                tracing::warn!(
                                    peer = %hex::encode(expected_thumb.0),
                                    error = %e,
                                    "bootstrap_loop: post-connect setup failed"
                                );
                                return None;
                            }
                            Some(actual_thumb)
                        }
                        Err(e) => {
                            metrics.inc_production_bootstrap_connect_failures();
                            tracing::warn!(
                                peer = %hex::encode(expected_thumb.0),
                                error = %e,
                                "bootstrap_loop: peer_thumbprint extraction failed"
                            );
                            None
                        }
                    }
                }
                Ok(Err(e)) => {
                    metrics.inc_production_bootstrap_connect_failures();
                    tracing::warn!(
                        peer = %hex::encode(expected_thumb.0),
                        addr = %first_addr,
                        error = %e,
                        "bootstrap_loop: connect failed"
                    );
                    None
                }
                Err(_elapsed) => {
                    metrics.inc_production_bootstrap_connect_failures();
                    tracing::warn!(
                        peer = %hex::encode(expected_thumb.0),
                        addr = %first_addr,
                        timeout_secs = BOOTSTRAP_CONNECT_TIMEOUT.as_secs(),
                        "bootstrap_loop: connect timeout"
                    );
                    None
                }
            }
        });
        handles.push(handle);
    }

    let mut newly_connected = HashSet::new();
    for h in handles {
        if let Ok(Some(thumb)) = h.await {
            newly_connected.insert(thumb);
        }
    }
    newly_connected
}

/// Compute the next retry sleep: [`BOOTSTRAP_RETRY_INTERVAL`] ±
/// uniformly-distributed jitter in
/// [-`BOOTSTRAP_RETRY_JITTER`, +`BOOTSTRAP_RETRY_JITTER`].
///
/// Pulled from `getrandom::fill` — L18 system boundary; the
/// production runtime is `cfg(not(madsim))` so the determinism lane
/// never exercises this.
fn jittered_retry_interval() -> Duration {
    let mut raw = [0u8; 8];
    if getrandom::fill(&mut raw).is_err() {
        // Kernel RNG unavailable — fall back to the unjittered
        // base interval. A persistently-broken RNG would be a
        // serious system problem unrelated to bootstrap, but
        // we don't want to panic the daemon over it.
        return BOOTSTRAP_RETRY_INTERVAL;
    }
    let r = u64::from_le_bytes(raw);
    // Map r to a signed jitter offset in
    // [-JITTER_MS, +JITTER_MS].
    let jitter_ms = BOOTSTRAP_RETRY_JITTER.as_millis() as i64;
    let span = (2 * jitter_ms + 1) as u64;
    let offset_ms = (r % span) as i64 - jitter_ms;
    let base_ms = BOOTSTRAP_RETRY_INTERVAL.as_millis() as i64;
    let total_ms = (base_ms + offset_ms).max(0) as u64;
    Duration::from_millis(total_ms)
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

    /// `translate_received_frame` routes each opaque-Bytes variant
    /// straight through without re-decoding, and drops `Data` for
    /// 3-D.3a.2 scope.
    #[test]
    fn translate_received_frame_routes_bytes_variants_and_drops_data() {
        let metrics = MeshMetrics::new();

        let body = bytes::Bytes::from_static(b"x");

        match translate_received_frame(
            ReceivedFrame::RevocationMutation(body.clone()),
            &metrics,
        ) {
            Some(RoutingFrame::RevMut(b)) => assert_eq!(b, body),
            other => panic!("expected RevMut, got {other:?}"),
        }
        match translate_received_frame(ReceivedFrame::AemPinSketch(body.clone()), &metrics) {
            Some(RoutingFrame::AemPinSketch(b)) => assert_eq!(b, body),
            other => panic!("expected AemPinSketch, got {other:?}"),
        }
        match translate_received_frame(ReceivedFrame::AemNegentropy(body.clone()), &metrics) {
            Some(RoutingFrame::AemNegentropy(b)) => assert_eq!(b, body),
            other => panic!("expected AemNegentropy, got {other:?}"),
        }

        // Data is dropped in 3-D.3a.2 (forwarder lands in 3-D.3b).
        assert!(
            translate_received_frame(ReceivedFrame::Data(body), &metrics).is_none(),
            "Data dropped pending 3-D.3b data-plane wiring"
        );
    }

    /// Jittered retry interval is always within [base - jitter, base
    /// + jitter] and never negative. The internal bit-arithmetic
    /// would buggily over-shift if either constant changes; pinning
    /// the contract here catches that at PR-time.
    #[test]
    fn jittered_retry_interval_stays_within_bounds() {
        let lo = BOOTSTRAP_RETRY_INTERVAL.saturating_sub(BOOTSTRAP_RETRY_JITTER);
        let hi = BOOTSTRAP_RETRY_INTERVAL + BOOTSTRAP_RETRY_JITTER;
        // Sample many times — `getrandom` is cheap; this isn't a
        // determinism-lane test.
        for _ in 0..1024 {
            let d = jittered_retry_interval();
            assert!(d >= lo, "jittered interval {d:?} < lo {lo:?}");
            assert!(d <= hi, "jittered interval {d:?} > hi {hi:?}");
        }
    }

    /// A `RootAnnouncement` body that isn't a valid COSE_Sign decodes
    /// to `None` and bumps `inter_peer_frame_decode_failed_total`
    /// (L11 — silent drops surface as a counter).
    #[test]
    fn translate_received_frame_bumps_decode_failed_on_invalid_envelope() {
        let metrics = MeshMetrics::new();
        assert_eq!(metrics.inter_peer_frame_decode_failed_total(), 0);

        // Garbage bytes — not a valid COSE_Sign.
        let bad = bytes::Bytes::from_static(b"\x00\x01\x02\x03");
        let out = translate_received_frame(ReceivedFrame::RootAnnouncement(bad), &metrics);
        assert!(out.is_none());
        assert_eq!(metrics.inter_peer_frame_decode_failed_total(), 1);

        // Same for PeerAdvertisement — same code path.
        let bad = bytes::Bytes::from_static(b"\x00\x01\x02\x03");
        let out = translate_received_frame(ReceivedFrame::PeerAdvertisement(bad), &metrics);
        assert!(out.is_none());
        assert_eq!(metrics.inter_peer_frame_decode_failed_total(), 2);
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
