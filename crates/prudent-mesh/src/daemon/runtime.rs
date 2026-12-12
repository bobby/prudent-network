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
//! - **3-D.3a.2**: accept loop + per-peer inbound task; `PeerReady` /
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::identity::{PubkeyThumbprint, SecretKeyBundle};
use tokio::sync::{broadcast, mpsc, watch, Semaphore};

use crate::bootstrap::{BootstrapCandidate, BootstrapPeer};
use crate::metrics::MeshMetrics;
use crate::quic::{accept, connect, PeerConnection, PeerEndpoint, ReceivedFrame};
use crate::routing::runner::RoutingFrame;
use crate::transport::{DeliveryError, PeerDelivery, TransportEvent};

use super::DaemonError;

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

/// Control-plane half of [`QuicPeerLinks`]'s dual index: `by_thumb`
/// and its reverse pointer `by_thumb_to_ipv6` (the L15 binding
/// guarantees this mapping is injective). Guarded under one
/// `std::sync::RwLock` so register/unregister stay atomic across
/// the pair.
struct ThumbIndex {
    by_thumb: HashMap<PubkeyThumbprint, PeerConnection>,
    /// Reverse pointer from thumbprint to the IPv6 it was registered
    /// under. Lets [`QuicPeerLinks::unregister`] remove from both
    /// indexes in O(1) without scanning `by_ipv6` for a matching
    /// `remote_address()` — which would be ambiguous when two peers
    /// share a remote address (NAT) and would silently leak a
    /// `by_ipv6` entry if the scan found no match. The L15 binding
    /// guarantees the thumbprint→IPv6 mapping is injective for a
    /// given `network_gid`, so this map is always 1:1 with `by_thumb`.
    by_thumb_to_ipv6: HashMap<PubkeyThumbprint, prudent_core::address::Ipv6Address>,
}

impl ThumbIndex {
    fn new() -> Self {
        Self {
            by_thumb: HashMap::new(),
            by_thumb_to_ipv6: HashMap::new(),
        }
    }
}

/// Shared registry of established peer QUIC connections, dual-indexed
/// by the peer's L15 [`PubkeyThumbprint`] (control-plane lookup,
/// used by [`QuicDelivery`]) AND
/// [`prudent_core::address::Ipv6Address`] (data-plane lookup, used
/// by [`crate::data_plane::forwarder::outbound_loop`] +
/// [`crate::data_plane::forwarder::inbound_loop_for_connection`]).
///
/// The L15 binding (`MESH_ROUTING §2.1`) makes the two keys
/// deterministically interconvertible — both derive from the same
/// four-pubkey set — so a single underlying `PeerConnection` is
/// registered once and recoverable from either index. Both indexes
/// stay in sync because every mutation goes through
/// [`Self::register`] / [`Self::unregister`].
///
/// The accept loop and bootstrap connect loop both call
/// [`Self::register`]; the per-peer inbound task
/// [`Self::unregister`]s on connection close.
///
/// Locking discipline: `std::sync::RwLock` over the dual-index
/// inner state. Same pattern as
/// [`crate::transport::TransportRegistry`] — critical sections are
/// O(1) HashMap operations; the synchronous lock cannot block the
/// runner's async event loop in any practically observable way.
///
/// **`network_gid` is constructor-required.** The L15 IPv6
/// derivation needs it, and a `QuicPeerLinks` instance is always
/// tied to one network — sharing it across networks would conflate
/// addressing.
pub struct QuicPeerLinks {
    network_gid: prudent_core::address::NetworkGid,
    /// Control-plane half. Guarded under `std::sync::RwLock`.
    thumb: RwLock<ThumbIndex>,
    /// Data-plane half. Lives under the same shared
    /// [`crate::data_plane::forwarder::PeerConnections`] alias
    /// (`Arc<std::sync::RwLock<HashMap<Ipv6Address, PeerConnection>>>`)
    /// that the data-plane forwarder consumes — so handing
    /// `Arc::clone(&self.ipv6)` to a forwarder loop gives a LIVE
    /// view: subsequent `register`/`unregister` calls mutate the
    /// shared inner map and the forwarder sees them on the next
    /// dispatch (3-D.3b.2). No snapshot, no staleness.
    ipv6: crate::data_plane::forwarder::PeerConnections,
}

#[cfg(feature = "admission-trust")]
enum CommitGateError {
    Time(prudent_admission::verifier::VerifierError),
    PolicyChanged,
}

enum InstallOutcome {
    Installed(Option<PeerConnection>),
    Duplicate,
    AtCapacity,
    Conflict,
    Closed,
}

impl QuicPeerLinks {
    /// Empty registry tied to a specific [`NetworkGid`](prudent_core::address::NetworkGid). The GID is
    /// used by native admission to derive each peer's L15 address from
    /// its complete authenticated keyset before committing either index.
    pub fn new(network_gid: prudent_core::address::NetworkGid) -> Self {
        Self {
            network_gid,
            thumb: RwLock::new(ThumbIndex::new()),
            ipv6: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// The `NetworkGid` this registry is tied to. Used by
    /// `handle_accepted_connection` (and tests) so the IPv6
    /// derivation passed to [`crate::quic::PeerConnection::
    /// peer_thumbprint_and_address`] matches the registry's view.
    pub fn network_gid(&self) -> prudent_core::address::NetworkGid {
        self.network_gid
    }

    /// Insert or replace a connection projection under both indexes.
    /// This helper supports lookup/forwarding fixtures and explicit projections;
    /// native daemon admission uses the ownership-checked `install` commit.
    /// `ipv6` must be the L15-derived address for the full `peer` identity.
    /// Lock order is thumbprint then IPv6. This method publishes no lifecycle
    /// event and is not an admission boundary.
    pub fn register(
        &self,
        peer: PubkeyThumbprint,
        ipv6: prudent_core::address::Ipv6Address,
        conn: PeerConnection,
    ) {
        let mut thumb = self.thumb.write().expect("quic peer links thumb poisoned");
        let mut ipv6_map = self.ipv6.write().expect("quic peer links ipv6 poisoned");
        // If a prior entry for this thumb is being replaced under a
        // different IPv6 (shouldn't happen given L15 injectivity,
        // but possible if a caller passes mismatched args), drop
        // the stale ipv6 entry so the maps stay 1:1.
        if let Some(prior_ipv6) = thumb.by_thumb_to_ipv6.get(&peer).copied() {
            if prior_ipv6 != ipv6 {
                ipv6_map.remove(&prior_ipv6);
            }
        }
        thumb.by_thumb.insert(peer, conn.clone());
        thumb.by_thumb_to_ipv6.insert(peer, ipv6);
        ipv6_map.insert(ipv6, conn);
    }

    /// Native publication: validation, both indexes and the lifecycle event
    /// share one local critical section. All source I/O precedes this call.
    fn install<E>(
        &self,
        peer: PubkeyThumbprint,
        ipv6: prudent_core::address::Ipv6Address,
        conn: PeerConnection,
        check: impl FnOnce() -> Result<(), E>,
        publish: impl FnOnce(),
    ) -> Result<InstallOutcome, E> {
        let mut thumb = self.thumb.write().expect("quic peer links thumb poisoned");
        let mut ipv6_map = self.ipv6.write().expect("quic peer links ipv6 poisoned");
        if conn.is_retired() || conn.quinn().close_reason().is_some() {
            return Ok(InstallOutcome::Closed);
        }
        let old = thumb.by_thumb.get(&peer);
        if let Some(at_address) = ipv6_map.get(&ipv6) {
            if !old.is_some_and(|current| {
                current.quinn().stable_id() == at_address.quinn().stable_id()
            }) {
                return Ok(InstallOutcome::Conflict);
            }
        }
        if let Some(current) = old {
            if !current.is_retired()
                && current.quinn().close_reason().is_none()
                && conn.selection_id() >= current.selection_id()
            {
                return Ok(InstallOutcome::Duplicate);
            }
        } else if thumb.by_thumb.len() >= crate::routing::runner::MAX_DIRECT_PEERS {
            return Ok(InstallOutcome::AtCapacity);
        }
        check()?;
        if let Some(old_address) = thumb.by_thumb_to_ipv6.insert(peer, ipv6) {
            if old_address != ipv6 {
                ipv6_map.remove(&old_address);
            }
        }
        let displaced = thumb.by_thumb.insert(peer, conn.clone());
        if let Some(old) = &displaced {
            old.mark_retired();
        }
        ipv6_map.insert(ipv6, conn);
        publish();
        Ok(InstallOutcome::Installed(displaced))
    }

    /// A physical task owns cleanup only while its exact connection is current.
    /// Keep a connection handle alive during this comparison (stable IDs are local).
    fn remove_owner(
        &self,
        peer: PubkeyThumbprint,
        conn: &PeerConnection,
        publish: impl FnOnce(),
    ) -> Option<PeerConnection> {
        let mut thumb = self.thumb.write().expect("quic peer links thumb poisoned");
        let mut ipv6_map = self.ipv6.write().expect("quic peer links ipv6 poisoned");
        if thumb
            .by_thumb
            .get(&peer)
            .is_none_or(|current| current.quinn().stable_id() != conn.quinn().stable_id())
        {
            return None;
        }
        let removed = thumb.by_thumb.remove(&peer)?;
        removed.mark_retired();
        if let Some(address) = thumb.by_thumb_to_ipv6.remove(&peer) {
            ipv6_map.remove(&address);
        }
        publish();
        Some(removed)
    }

    /// Serialize control-frame publication against replacement and PeerDown.
    fn with_owner<R>(
        &self,
        peer: PubkeyThumbprint,
        conn: &PeerConnection,
        action: impl FnOnce() -> R,
    ) -> Option<R> {
        let thumb = self.thumb.read().expect("quic peer links thumb poisoned");
        if conn.is_retired()
            || thumb
                .by_thumb
                .get(&peer)
                .is_none_or(|current| current.quinn().stable_id() != conn.quinn().stable_id())
        {
            return None;
        }
        Some(action())
    }

    /// Remove an explicit projection by identity under both indexes.
    /// Native inbound-task cleanup must use `remove_owner`, so a displaced
    /// physical task cannot delete a replacement connection or its admission.
    pub fn unregister(&self, peer: PubkeyThumbprint) -> Option<PeerConnection> {
        let mut thumb = self.thumb.write().expect("quic peer links thumb poisoned");
        let mut ipv6_map = self.ipv6.write().expect("quic peer links ipv6 poisoned");
        let removed = thumb.by_thumb.remove(&peer)?;
        if let Some(ipv6) = thumb.by_thumb_to_ipv6.remove(&peer) {
            ipv6_map.remove(&ipv6);
        }
        Some(removed)
    }

    /// Look up the connection for `peer` via the thumbprint index.
    /// Returns a clone — [`PeerConnection`] wraps a
    /// `quinn::Connection` which is `Arc`-shaped internally so the
    /// clone is just a refcount bump.
    pub fn get(&self, peer: PubkeyThumbprint) -> Option<PeerConnection> {
        self.thumb
            .read()
            .expect("quic peer links thumb poisoned")
            .by_thumb
            .get(&peer)
            .cloned()
    }

    /// Snapshot the thumbprints of all currently-registered peers.
    ///
    /// A point-in-time clone (not a live view) — the group task uses it to
    /// broadcast a `GroupFrame` to every direct peer (ADR-0078 M3.4c v0
    /// delivery: fan-out to direct peers; tree replication is the scaling
    /// form). A peer that disconnects between the snapshot and the send
    /// surfaces as a discriminated `UnknownPeer` send failure, not a panic.
    pub fn thumbs(&self) -> Vec<PubkeyThumbprint> {
        self.thumb
            .read()
            .expect("quic peer links thumb poisoned")
            .by_thumb
            .keys()
            .copied()
            .collect()
    }

    /// Look up the connection for `ipv6` via the data-plane index.
    /// Used by the data-plane forwarder's dispatch.
    pub fn get_by_ipv6(&self, ipv6: prudent_core::address::Ipv6Address) -> Option<PeerConnection> {
        self.ipv6
            .read()
            .expect("quic peer links ipv6 poisoned")
            .get(&ipv6)
            .cloned()
    }

    /// Hand out a clone of the SHARED data-plane IPv6 → connection
    /// map as a [`crate::data_plane::forwarder::PeerConnections`].
    /// This is a **live** view — the returned `Arc` and `self`
    /// point at the same inner `RwLock<HashMap>`, so subsequent
    /// `register`/`unregister` calls on `self` are immediately
    /// visible to forwarder loops holding the clone.
    ///
    /// Replaces the 3-D.3b.0 frozen `data_plane_snapshot` shim
    /// (which was visible only to a single point-in-time
    /// snapshot and would have routed packets to disconnected
    /// peers / missed newly-connected peers).
    pub fn data_plane_view(&self) -> crate::data_plane::forwarder::PeerConnections {
        Arc::clone(&self.ipv6)
    }

    /// Current number of registered peers. Cheap (read lock + len).
    /// Used by the stats UDS to report the daemon's view of the
    /// directly-connected peer count without taking the runner mutex.
    pub fn len(&self) -> usize {
        self.thumb
            .read()
            .expect("quic peer links thumb poisoned")
            .by_thumb
            .len()
    }

    /// True if no peers are registered. Convenience for tests +
    /// the `runtime`'s shutdown-drain.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// No `Default` impl — `QuicPeerLinks` requires a `NetworkGid` at
// construction time (callers must pick one explicitly so the
// dual-index never silently uses an all-zero GID).

// `PeerConnection` doesn't derive Debug-of-`quinn::Connection` in a
// useful way, so render the registry as just the set of registered
// thumbprints — enough for operator logs without leaking quinn
// internals.
impl std::fmt::Debug for QuicPeerLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.thumb.read().expect("quic peer links thumb poisoned");
        f.debug_struct("QuicPeerLinks")
            .field("network_gid", &self.network_gid)
            .field("peer_count", &guard.by_thumb.len())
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
/// - Envelope encode failure (`RootAnn` / `PeerAd`) →
///   [`DeliveryError::EncodeFailure`] wrapping the
///   [`prudent_core::codec::cose::EnvelopeError`]. Distinct from
///   [`DeliveryError::TransportSpecific`] so operators can
///   distinguish "the wire rejected the bytes" from "we built bytes
///   the wire layer was never given a chance to send"
///   (`feedback_dedicated_failure_counters.md`). The dedicated
///   `production_envelope_encode_failed_total` counter is bumped
///   here at the failure site.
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
    metrics: Arc<MeshMetrics>,
}

impl QuicDelivery {
    /// Build a delivery over the provided shared peer registry. The
    /// `Arc<QuicPeerLinks>` is shared with the accept loop +
    /// bootstrap loop + per-peer inbound tasks so register/
    /// unregister and `send_frame` see the same connection set.
    /// The shared `metrics` handle lets `send_frame` bump
    /// `production_envelope_encode_failed_total` at the failure
    /// site without routing it through the runner's per-FrameKind
    /// aggregate.
    pub fn new(peers: Arc<QuicPeerLinks>, metrics: Arc<MeshMetrics>) -> Self {
        Self { peers, metrics }
    }

    /// Borrow the shared peer registry — used by the accept loop +
    /// bootstrap loop to insert connections, and by the inbound
    /// task to remove them on close.
    pub fn peers(&self) -> &Arc<QuicPeerLinks> {
        &self.peers
    }

    /// Borrow the shared metrics handle — used by broadcast call sites
    /// (e.g. the group task's fan-out) to bump the per-kind
    /// `_send_failed` counter on the synchronous `UnknownPeer` path,
    /// which returns before `send_frame` reaches the async send that
    /// would otherwise count it (L28).
    pub fn metrics(&self) -> &Arc<MeshMetrics> {
        &self.metrics
    }
}

impl PeerDelivery<RoutingFrame> for QuicDelivery {
    fn send_frame(&self, peer: PubkeyThumbprint, frame: RoutingFrame) -> Result<(), DeliveryError> {
        let Some(conn) = self.peers.get(peer) else {
            return Err(DeliveryError::UnknownPeer { peer });
        };

        // Encode envelopes (RootAnn / PeerAd) just-in-time. The
        // runner carries the parsed `HybridEnvelope44` so sim
        // delivery can skip encode/decode entirely; production
        // re-encodes here at the wire boundary. Encode failures are
        // surfaced as the dedicated EncodeFailure variant (NOT
        // collapsed into TransportSpecific) so the runner's
        // generic per-FrameKind send-failed counter doesn't hide
        // a runner regression behind a transport-failure signal.
        let send_result = match frame {
            RoutingFrame::RootAnn(env) => match env.encode() {
                Ok(bytes) => conn
                    .send_root_announcement(&bytes)
                    .map_err(DeliveryErrorSource::Quic),
                Err(e) => Err(DeliveryErrorSource::Envelope(e)),
            },
            RoutingFrame::PeerAd(env) => match env.encode() {
                Ok(bytes) => conn
                    .send_peer_advertisement(&bytes)
                    .map_err(DeliveryErrorSource::Quic),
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
            RoutingFrame::Group(body) => conn.send_group(&body).map_err(DeliveryErrorSource::Quic),
        };

        send_result.map_err(|src| match src {
            DeliveryErrorSource::Quic(e) => DeliveryError::TransportSpecific {
                peer,
                source: Box::new(e),
            },
            DeliveryErrorSource::Envelope(e) => {
                self.metrics.inc_production_envelope_encode_failed();
                tracing::warn!(
                    peer = %hex::encode(peer.0),
                    error = %e,
                    "QuicDelivery: envelope encode failed (runner regression)"
                );
                DeliveryError::EncodeFailure {
                    peer,
                    source: Box::new(e),
                }
            }
        })
    }
}

/// Local error-source enum used inside [`QuicDelivery::send_frame`]
/// to keep the `match` arms readable. Quic errors collapse into
/// [`DeliveryError::TransportSpecific`]; envelope errors collapse
/// into [`DeliveryError::EncodeFailure`] at the function boundary.
enum DeliveryErrorSource {
    Quic(crate::quic::QuicError),
    Envelope(prudent_core::codec::cose::EnvelopeError),
}

// ===== DirectPeersNextHopTable (3-D.3b.1) ================================

/// Live, [`QuicPeerLinks`]-backed
/// [`crate::data_plane::next_hop::NextHopTable`] impl: every
/// directly-connected peer is reachable as a one-hop
/// [`crate::data_plane::next_hop::NextHopDecision::Forward`]
/// to its own IPv6.
///
/// Lookup semantics:
///   - `dest == self_address` → `Local`
///   - `peer_links.get_by_ipv6(dest).is_some()` → `Forward(dest)`
///   - otherwise → `Drop`
///
/// **Live, not snapshotted.** Each `lookup` does a fresh
/// `QuicPeerLinks::get_by_ipv6` — so disconnects + re-connects
/// since the table was constructed are visible to the very next
/// forwarding decision. The data-plane forwarder loops hold this
/// `Arc<dyn NextHopTable>` for their entire lifetimes; the
/// dual-indexed registry under the hood is what makes the
/// liveness work.
///
/// This is the production routing table for 3-D.3a — every direct
/// peer can be reached in one hop, no multi-hop tree forwarding
/// yet. Wiring the spanning-tree routing protocol's multi-hop
/// output (greedy + snake fallback from `routing::forward`) into a
/// dynamic `NextHopTable` impl is a later sub-batch; until then
/// the daemon's data plane is "forward to direct peers only," which
/// matches the routing protocol's behavior pre-convergence and is
/// the minimum useful posture for ping6-between-direct-peers.
pub struct DirectPeersNextHopTable {
    self_address: prudent_core::address::Ipv6Address,
    peer_links: Arc<QuicPeerLinks>,
    /// ADR-0077: shared peer table, consulted on an unknown destination
    /// to find a direct-peer gateway. `None` keeps the pre-ADR-0077
    /// "Drop unknown destinations" behaviour (tests that don't exercise
    /// the gateway path).
    peer_table: Option<Arc<crate::peer::PeerTable>>,
    /// ADR-0077: whether THIS node is a gateway. An unknown destination
    /// resolves to `Egress` (hand to local kernel) when set. An
    /// `AtomicBool` rather than a plain `bool` so the SIGHUP hot-reload
    /// path ([`Self::set_gateway`]) can flip the role on the live table
    /// — the data-plane forwarder loops hold this `Arc` for their whole
    /// lifetime, so an uplink appearing/disappearing must mutate in place
    /// (no reconstruction, no QUIC teardown). `lookup` reads it per call.
    is_gateway: AtomicBool,
    /// M5 (scoped federation adverts): **this node's own** federated
    /// prefixes (host-supplied, same provenance as `is_gateway`). A
    /// non-member destination inside one resolves to
    /// `FederationEgress`. Behind an `RwLock` for the same reason
    /// `is_gateway` is atomic: the SIGHUP hot-reload path must be able
    /// to swap the live set without reconstructing the table the
    /// forwarder loops hold. Bounded by `MAX_FEDERATED_PREFIXES`
    /// upstream (the runner setter / advert decode cap, L7).
    self_federated_prefixes: std::sync::RwLock<Vec<prudent_core::address::Ipv6Prefix>>,
    /// Shared metrics so the gateway drop path bumps its dedicated
    /// counter (L11). `None` in legacy constructions.
    metrics: Option<Arc<MeshMetrics>>,
}

impl DirectPeersNextHopTable {
    /// Build a next-hop table against the shared peer registry.
    /// `self_address` is the local node's L15-derived IPv6
    /// (compute once at runtime startup via
    /// [`prudent_core::address::derive_address_rfc4193`] against
    /// the node's own keyset + network GID).
    ///
    /// This legacy constructor has no gateway support — unknown
    /// destinations always `Drop`. Use [`Self::with_gateway`] to wire
    /// the ADR-0077 default-route / egress path.
    pub fn new(
        self_address: prudent_core::address::Ipv6Address,
        peer_links: Arc<QuicPeerLinks>,
    ) -> Self {
        Self {
            self_address,
            peer_links,
            peer_table: None,
            is_gateway: AtomicBool::new(false),
            self_federated_prefixes: std::sync::RwLock::new(Vec::new()),
            metrics: None,
        }
    }

    /// ADR-0077 gateway-aware constructor. `peer_table` is the runner's
    /// shared table (so gateway flags are read from the same advert
    /// ingest); `is_gateway` is this node's own role (host-supplied via
    /// the daemon config); `metrics` carries the dedicated counters.
    pub fn with_gateway(
        self_address: prudent_core::address::Ipv6Address,
        peer_links: Arc<QuicPeerLinks>,
        peer_table: Arc<crate::peer::PeerTable>,
        is_gateway: bool,
        metrics: Arc<MeshMetrics>,
    ) -> Self {
        Self {
            self_address,
            peer_links,
            peer_table: Some(peer_table),
            is_gateway: AtomicBool::new(is_gateway),
            self_federated_prefixes: std::sync::RwLock::new(Vec::new()),
            metrics: Some(metrics),
        }
    }

    /// ADR-0077 hot-reload: atomically flip this node's gateway role on
    /// the *live* table without reconstructing it. Called from the SIGHUP
    /// config-reload path ([`super::run_daemon`]) when the host role-manager
    /// reports an uplink appeared/disappeared. The data-plane forwarder
    /// loops keep forwarding throughout — the only change is that the very
    /// next `lookup` of a non-member destination resolves to `Egress`
    /// (now a gateway) or `Forward`-toward-a-peer-gateway / `Drop` (no
    /// longer one). No QUIC peering is torn down. `Release` pairs with the
    /// `Acquire` load in `lookup`.
    pub fn set_gateway(&self, is_gateway: bool) {
        self.is_gateway.store(is_gateway, Ordering::Release);
    }

    /// Read the live gateway role. Used by the hot-reload path to guard
    /// against a no-op transition (so the dedicated reload counter only
    /// counts real changes) and by tests.
    pub fn is_gateway(&self) -> bool {
        self.is_gateway.load(Ordering::Acquire)
    }

    /// M5: swap this node's own federated prefixes on the *live* table —
    /// the federation analogue of [`Self::set_gateway`], same hot-reload
    /// contract (no reconstruction, no QUIC teardown; the very next
    /// `lookup` sees the new set). The caller (the runner setter / the
    /// daemon config path) enforces the `MAX_FEDERATED_PREFIXES` cap.
    pub fn set_federated_prefixes(&self, prefixes: Vec<prudent_core::address::Ipv6Prefix>) {
        *self
            .self_federated_prefixes
            .write()
            .expect("federated prefixes rwlock poisoned") = prefixes;
    }

    /// Read the live federated-prefix set (hot-reload no-op guard +
    /// tests), mirroring [`Self::is_gateway`].
    pub fn federated_prefixes(&self) -> Vec<prudent_core::address::Ipv6Prefix> {
        self.self_federated_prefixes
            .read()
            .expect("federated prefixes rwlock poisoned")
            .clone()
    }

    /// Borrow the local node's IPv6 — useful for tests + the
    /// runtime's diagnostic logging.
    pub fn self_address(&self) -> prudent_core::address::Ipv6Address {
        self.self_address
    }

    /// ADR-0077: pick a direct-peer gateway's IPv6 to forward an
    /// unknown (non-member) destination toward. Deterministic:
    /// lex-min gateway address among direct-peer gateways. Returns
    /// `None` when no direct-peer gateway is currently linked.
    fn direct_gateway_ipv6(&self) -> Option<prudent_core::address::Ipv6Address> {
        let table = self.peer_table.as_ref()?;
        table
            .gateway_addresses()
            .into_iter()
            .filter(|addr| self.peer_links.get_by_ipv6(*addr).is_some())
            .min()
    }

    /// M5 / ADR-0082: federation routing, **total over ULA space**.
    ///
    /// Returns `None` exactly when `dest` is not an RFC 4193 ULA
    /// (`fc00::/7`) — a globally-routable destination that belongs to
    /// the internet-gateway path. For a ULA destination the decision is
    /// FINAL (`Some(_)` always): routed federated, or dropped — a ULA
    /// is by construction not internet-routable, so handing it to the
    /// gateway path would leak it toward the uplink AND silently fail
    /// to deliver. Two dedicated drop counters keep the failure modes
    /// distinct (L28): `federation_no_carrier_drop` (a covering carrier
    /// is advertised but not a live link) vs `ula_no_route_drop` (no
    /// coverage at all — typically a `FED_REMOTE_PREFIXES`-steered
    /// destination whose carrier's advert has been withdrawn, or a
    /// foreign ULA the mesh never carried).
    ///
    /// The ULA bound is also the breadth bound: advert ingest
    /// count-caps `federated_prefixes` but never bounds their
    /// *breadth*, so without it a single broad advert (e.g. `::/0`)
    /// from any peer would capture — or, once its link drops,
    /// blackhole — the whole mesh's internet egress. It also returns
    /// before the peer-table scan + Vec allocation, so the common
    /// internet-forwarding case pays one O(1) byte test.
    ///
    /// Carrier choice is deterministic: longest matching prefix (most
    /// specific claim), then lex-min address — mirroring
    /// [`Self::direct_gateway_ipv6`]. Loop-free by the ADR-0077
    /// construction: a carrier whose own prefix covers `dest` egresses
    /// locally and never forwards. The routing-core mirror is
    /// `crate::routing::forward::route_to_federation` — same semantics
    /// (ULA-bounded, LPM-first, never falls back to the internet path);
    /// only the final tie key differs by layer-available data (tree
    /// distance there, lex-min address here — the same split as the
    /// gateway pair, ADR-0082). The contract is EXECUTABLE:
    /// `tests/federation_parity.rs` sweeps both implementations over
    /// shared scenarios — if you change semantics here, that test is
    /// where drift surfaces (issue #20).
    fn federation_lookup(
        &self,
        dest: prudent_core::address::Ipv6Address,
    ) -> Option<crate::data_plane::next_hop::NextHopDecision> {
        use crate::data_plane::next_hop::NextHopDecision;
        if !dest.is_unique_local() {
            return None;
        }
        if self
            .self_federated_prefixes
            .read()
            .expect("federated prefixes rwlock poisoned")
            .iter()
            .any(|p| p.contains(&dest))
        {
            return Some(NextHopDecision::FederationEgress);
        }
        let carriers = self
            .peer_table
            .as_ref()
            .map(|t| t.federation_carrier_addresses(dest))
            .unwrap_or_default();
        if carriers.is_empty() {
            // ADR-0082: no coverage anywhere — drop, never egress.
            if let Some(m) = self.metrics.as_ref() {
                m.inc_ula_no_route_drop();
            }
            return Some(NextHopDecision::Drop);
        }
        let live = carriers
            .into_iter()
            .filter(|(addr, _)| self.peer_links.get_by_ipv6(*addr).is_some())
            // Longest prefix first, then lex-min address. `min_by` with
            // reversed length ordering keeps it a single pass.
            .min_by(|(a_addr, a_len), (b_addr, b_len)| {
                b_len.cmp(a_len).then_with(|| a_addr.cmp(b_addr))
            });
        Some(match live {
            Some((addr, _len)) => {
                if let Some(m) = self.metrics.as_ref() {
                    m.inc_federation_selected();
                }
                NextHopDecision::Forward(addr)
            }
            None => {
                if let Some(m) = self.metrics.as_ref() {
                    m.inc_federation_no_carrier_drop();
                }
                NextHopDecision::Drop
            }
        })
    }

    /// ADR-0077: true when `dest` falls inside this mesh's own
    /// `fd[GID]::/48` ULA (RFC 4193 prefix byte ‖ the 40-bit network
    /// GID). Such an address names a mesh member; a non-matching address
    /// is a non-member (internet) destination. The gateway/egress path
    /// is reserved for non-members — an in-mesh ULA we have no route to
    /// must be dropped, never egressed toward the uplink.
    fn is_mesh_local(&self, dest: prudent_core::address::Ipv6Address) -> bool {
        use prudent_core::address::{NETWORK_GID_LEN_BYTES, RFC4193_PREFIX_BYTE};
        let gid = self.peer_links.network_gid();
        let bytes = dest.as_bytes();
        bytes[0] == RFC4193_PREFIX_BYTE && bytes[1..1 + NETWORK_GID_LEN_BYTES] == *gid.as_bytes()
    }
}

/// Order-insensitive equality of two `federated_prefixes` lists. Both
/// the SIGHUP hot-reload guard here and the daemon-side watch guard
/// (`daemon/mod.rs`) treat the prefix list as a SET: routing is
/// longest-prefix-match, so element order is irrelevant. A reorder-only
/// config edit is therefore a genuine no-op — it must neither re-apply
/// the set nor bump `federation_reload_applied` (whose metric doc
/// promises "a no-op reload to the same set does not increment"). A
/// plain `Vec` `!=` would treat `[A, B]` and `[B, A]` as a change,
/// contradicting that contract.
pub(crate) fn federated_prefix_sets_eq(
    a: &[prudent_core::address::Ipv6Prefix],
    b: &[prudent_core::address::Ipv6Prefix],
) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    a.sort_unstable();
    b.sort_unstable();
    a == b
}

impl crate::data_plane::next_hop::NextHopTable for DirectPeersNextHopTable {
    fn lookup(
        &self,
        dest: prudent_core::address::Ipv6Address,
    ) -> crate::data_plane::next_hop::NextHopDecision {
        use crate::data_plane::next_hop::NextHopDecision;
        if dest == self.self_address {
            return NextHopDecision::Local;
        }
        if self.peer_links.get_by_ipv6(dest).is_some() {
            return NextHopDecision::Forward(dest);
        }
        // ADR-0077: a destination inside this mesh's own `fd[GID]::/48`
        // ULA is a mesh member we hold no direct link to (a multi-hop
        // member, or one currently unreachable). It MUST NOT be treated
        // as an internet destination: egressing/forwarding it toward a
        // gateway would both leak the in-mesh ULA toward the uplink and
        // silently fail to deliver. Drop it locally (the pre-ADR-0077
        // behavior for an unroutable member dest). Only a destination
        // OUTSIDE the mesh /48 is a genuine non-member (internet) address.
        if self.is_mesh_local(dest) {
            if let Some(m) = self.metrics.as_ref() {
                m.inc_mesh_no_route_drop();
            }
            return NextHopDecision::Drop;
        }
        // M5 / ADR-0082: federation owns ULA space — a non-member ULA
        // destination is routed federated (self's prefix →
        // FederationEgress; a live peer carrier's → Forward toward it)
        // or DROPPED, and never reaches the internet-gateway path below
        // (a ULA is not internet-routable; egressing it would leak it
        // toward the uplink and silently fail). `federation_lookup`
        // returns `None` only for a globally-routable destination.
        if let Some(decision) = self.federation_lookup(dest) {
            return decision;
        }
        // Non-member (internet) destination. A gateway egresses it
        // locally; a client forwards it toward a known direct-peer
        // gateway; otherwise it drops with the dedicated counter (loop
        // guard 1 keeps this loop-free — a gateway never forwards an
        // unknown dest).
        if self.is_gateway.load(Ordering::Acquire) {
            return NextHopDecision::Egress;
        }
        if let Some(gw) = self.direct_gateway_ipv6() {
            // This node is a client routing toward someone else's uplink.
            // Bump the dedicated counter here (the data-plane Forward arm
            // counts it as an ordinary forward, so this is the only place
            // gateway_selected_total becomes live in production).
            if let Some(m) = self.metrics.as_ref() {
                m.inc_gateway_selected();
            }
            return NextHopDecision::Forward(gw);
        }
        if let Some(m) = self.metrics.as_ref() {
            m.inc_gateway_no_gateway_known_drop();
        }
        NextHopDecision::Drop
    }
}

// ===== Per-peer inbound data-plane deps (3-D.3b.3) ======================

/// Per-peer inbound data-plane parameters shared by [`accept_loop`],
/// [`bootstrap_loop`], and the per-peer inbound task they spawn via
/// `handle_accepted_connection`.
///
/// Bundled into a single struct so the loop function signatures
/// stay readable as the data plane fleshes out — without this the
/// accept-loop signature alone would push past 8 parameters. Each
/// per-peer inbound task hands these into
/// [`crate::data_plane::forwarder::inbound_loop_for_connection`]
/// verbatim.
pub struct InboundDataPlaneDeps<T: crate::tun::TunDevice + 'static> {
    pub tun: Arc<T>,
    pub next_hop: Arc<dyn crate::data_plane::next_hop::NextHopTable>,
}

impl<T: crate::tun::TunDevice + 'static> Clone for InboundDataPlaneDeps<T> {
    fn clone(&self) -> Self {
        Self {
            tun: Arc::clone(&self.tun),
            next_hop: Arc::clone(&self.next_hop),
        }
    }
}

// ===== Admission context (3-D.3c.3) =====================================
//
// Bundles everything the per-peer accept/connect path needs to run
// `vc_negotiate` against an inbound or outbound peer before emitting
// `PeerReady`. Feature-gated on `admission-trust`: in builds without the
// feature the `Verifier` type doesn't link, the gate code path is
// cfg-stripped, and the parameter doesn't exist on the loop signatures
// — keeping the L22 lane (no-default-features) clean.
//
// Cloned by the per-task code paths; the inner `Arc<VcPresentation>`
// share-clones the on-disk-derived presentation across every peer
// without reallocating the underlying CBOR bytes per connection.

/// Admission-trust context handed to the accept + bootstrap loops so
/// they can run `PeerConnection::vc_negotiate` before emitting
/// `PeerReady`. Built once at boot from the daemon's single Member VC
/// (per ADR-0068's "one identity per daemon" deployment shape).
/// Multi-VC selection-by-peer-scope is a deferred follow-up;
/// `run_daemon` fails-fast at startup if `cfg.member_vc_paths.len() > 1`
/// rather than silently picking `[0]`.
/// M4.2b: the live revocation source the daemon's poll loop drives. The
/// `provider` is a file-backed status provider (shares the snapshot file with
/// the admission verifier — see [`crate::trust::build_file_status_provider`]),
/// so out-of-band operator revocations propagate to eviction without a
/// restart. `poll_interval` is the tick cadence (production
/// [`REVOCATION_POLL_INTERVAL_MS`]; tests use a short interval + `FixedClock`).
#[cfg(feature = "admission-trust")]
#[derive(Clone)]
pub struct RevocationSource {
    /// Live status provider the RevocationPoller fetches buckets from.
    pub provider: std::sync::Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
    /// Poll cadence.
    pub poll_interval: std::time::Duration,
}

/// M4.2b: daemon-layer registry of currently-connected VC-admitted peers'
/// [`MemberView`](prudent_admission::agents::MemberView)s, keyed by
/// thumbprint. Written at the admission chokepoint
/// (`handle_accepted_connection`, on a successful `vc_negotiate`) and read by
/// the RevocationPoller driver (`revocation_poll_loop`) to keep the poller
/// registry in sync. Pruned on peer disconnect (`peer_inbound_task` cleanup)
/// so it tracks only currently-connected admitted peers: an insert-only
/// registry would grow unboundedly and — once departed peers' stale entries
/// pushed the poller past its issuer/member caps — would make newly-admitted
/// peers fail to register and become un-evictable. A transiently-stale entry
/// (between disconnect and prune) is harmless — the sweep's
/// `disconnect_revoked` filters against the live `direct_peers` and the poller
/// drops expired members.
#[cfg(feature = "admission-trust")]
pub type AdmittedMemberRegistry = Arc<
    std::sync::Mutex<
        std::collections::HashMap<PubkeyThumbprint, prudent_admission::agents::MemberView>,
    >,
>;

#[cfg(feature = "admission-trust")]
#[derive(Clone)]
pub struct AdmissionContext {
    /// The VC presentation this daemon offers to every peer. Wrapped
    /// in `Arc` so the per-task clones don't reallocate the
    /// underlying CBOR bytes.
    pub local_vc: Arc<crate::trust::VcPresentation>,
    /// Wall-clock source for `vc_negotiate`. Held behind
    /// `Arc<dyn Clock>` so the gate site never reads
    /// `std::time::SystemTime::now()` directly — production passes
    /// `SystemClock`; tests / determinism lanes pass `FixedClock`.
    /// Matches the L26 / `feedback_no_internal_random` discipline:
    /// non-deterministic inputs to library code are caller-supplied
    /// so a future flip of `daemon::runtime` into the madsim lane
    /// stays sound. (Today `daemon::runtime` is
    /// `#[cfg(all(unix, not(madsim)))]`, so the determinism check
    /// doesn't exercise it — but threading the clock now keeps the
    /// surface honest before more call sites accrete around the
    /// direct-`SystemTime` shape.)
    pub clock: Arc<dyn prudent_core::clock::Clock>,
    /// Mid-session revocation signal (ADR-0075, issue #11). The current
    /// set of revoked `PubkeyThumbprint`s; `run_runtime` spawns a sweep
    /// task that, on each change, calls
    /// [`crate::routing::runner::TreeRunner::disconnect_revoked`] to
    /// evict any connected peer now in the set. The **source** is a
    /// `RevocationPoller` (ADR-0024) in production — the same status-list
    /// polling machinery the consumer agents consume. A configured file-backed
    /// snapshot supplies live changes; without a configured source the poll
    /// loop remains dormant. Online authoritative refresh remains #14.
    pub revoked_rx: watch::Receiver<Arc<std::collections::HashSet<PubkeyThumbprint>>>,
    /// M4.2b: the poll loop publishes revoked deltas here — this feeds
    /// `revoked_rx` → `revocation_sweep_loop` → `disconnect_revoked`.
    /// Separated from `revoked_rx` so the daemon keeps the sender alive
    /// independently of the poll loop, and tests can fire it directly.
    pub revoked_tx: watch::Sender<Arc<std::collections::HashSet<PubkeyThumbprint>>>,
    /// M4.2b: live status source the RevocationPoller polls. `None` leaves the
    /// sweep dormant (no snapshot configured / fail-closed stub). `Some`
    /// spawns the poll loop that reconciles the poller registry with the
    /// `admitted_members` registry and evicts revoked peers mid-session.
    pub revocation_source: Option<RevocationSource>,
    /// M4.2b: registry of currently-connected VC-admitted peers' MemberViews,
    /// populated at the admission chokepoint and read by the poll loop.
    pub admitted_members: AdmittedMemberRegistry,
}

/// Render a [`prudent_core::capability::ScopeSet`] as a
/// comma-separated list for the boot / admission log lines. Bounded
/// by `MAX_SCOPES_PER_SET` upstream so the formatted string is
/// itself bounded.
#[cfg(feature = "admission-trust")]
fn fmt_scopes(set: &prudent_core::capability::ScopeSet) -> String {
    set.as_slice()
        .iter()
        .map(|s| s.as_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Map a [`crate::trust::TrustError`] returned by `vc_negotiate` to
/// the per-variant counter bump per L28 /
/// `feedback_dedicated_failure_counters.md`. Every runtime-
/// observable variant has its own counter; the programmer-bug
/// `NotApplicable` and the post-success `DirectPeerCapReached`
/// variants are not counted here (`NotApplicable` is a logic bug
/// that hits `debug_assert!` in `vc_negotiate`; `DirectPeerCapReached`
/// is not surfaced by `vc_negotiate` itself).
#[cfg(feature = "admission-trust")]
fn bump_vc_negotiation_counter(metrics: &MeshMetrics, err: &crate::trust::TrustError) {
    use crate::trust::TrustError;
    match err {
        TrustError::PeerRejected { .. } => metrics.inc_production_vc_negotiation_peer_rejected(),
        TrustError::PeerVcInvalid => metrics.inc_production_vc_negotiation_peer_vc_invalid(),
        TrustError::Stream(_) => metrics.inc_production_vc_negotiation_stream_failed(),
        TrustError::Codec(_) => metrics.inc_production_vc_negotiation_codec_failed(),
        TrustError::Timeout => metrics.inc_production_vc_negotiation_timeout(),
        TrustError::ConnectionClosed => metrics.inc_production_vc_negotiation_connection_closed(),
        // Both `NotApplicable` and `DirectPeerCapReached` are logic
        // bugs at this call site — `vc_negotiate` is only called
        // after `requires_vc_exchange()` returns true (so
        // `NotApplicable` cannot fire), and `DirectPeerCapReached`
        // is produced by the runner's admit path, not by
        // `vc_negotiate`. If either reaches here, log at error so a
        // dispatch regression surfaces.
        TrustError::NotApplicable | TrustError::DirectPeerCapReached => {
            tracing::error!(
                error = %err,
                "vc_negotiate returned a variant the gate site does not produce — \
                 dispatch logic bug; no counter bumped (would taint per-reason alerting)"
            );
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
///   3. emits [`TransportEvent::PeerReady`] into `mailbox_tx`,
///   4. spawns the per-peer inbound task that pumps received frames
///      into `mailbox_tx` and tears down on close,
///   5. bumps `production_peer_connected_total`.
///
/// Step 1 calls [`PeerConnection::peer_thumbprint`], which reads the
/// peer-presented cert chain from `quinn::Connection::peer_identity()`.
/// Post-3-D.3a.2.5 the QUIC layer is mTLS — both sides present an
/// L15-bound hybrid cert and the server's `ClientCertVerifier`
/// validates the inbound peer's cert — so `peer_identity()` returns
/// the cert chain and thumbprint extraction succeeds.
///
/// On every iteration (success, transient error, or closed-endpoint),
/// `production_accept_loop_iterations_total` is bumped — this is the
/// operator-visible liveness signal for the accept loop.
///
/// Returns `Ok(())` on graceful shutdown (`shutdown_rx` fired or
/// `endpoint` returned `Ok(None)` because it was closed externally).
/// Returns `Err(DaemonError::MailboxClosed)` if the runner's mailbox
/// receiver has been dropped — the runner has exited, so the accept
/// loop has nothing to feed and absorbing the error would just
/// spin-log warns forever. Per-peer thumbprint extraction failures
/// (`AcceptPeerIdentity`) are non-fatal — they're logged and the
/// loop continues since they only affect the one connection.
///
/// Transient accept errors (`QuicError::Connection`, `QuicError::Io`)
/// are logged and the loop continues. Per ADR-0069 §8: "Repeated
/// errors → no shed (the OS will recover or the operator will notice
/// via counters)." The `quic_handshakes_failed_total` counter already
/// bumps inside [`accept`] on handshake-level failures.
#[allow(clippy::too_many_arguments)]
pub async fn accept_loop<T: crate::tun::TunDevice + 'static>(
    endpoint: PeerEndpoint,
    peers: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    data_plane: InboundDataPlaneDeps<T>,
    #[cfg(feature = "admission-trust")] admission: Option<AdmissionContext>,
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
                        match handle_accepted_connection(
                            conn,
                            Arc::clone(&peers),
                            mailbox_tx.clone(),
                            Arc::clone(&metrics),
                            data_plane.clone(),
                            #[cfg(feature = "admission-trust")]
                            admission.clone(),
                            // inbound: the remote initiated the handshake
                            #[cfg(feature = "admission-trust")]
                            false,
                        )
                        .await
                        {
                            Ok(()) => {}
                            // Fatal: runner has exited, mailbox is
                            // gone. Continuing would just spin-log
                            // warns on every new inbound connection
                            // for as long as the OS keeps delivering
                            // SYNs. Propagate so the supervisor sees
                            // it and tears the whole runtime down.
                            Err(e @ DaemonError::MailboxClosed(_)) => {
                                tracing::error!(
                                    error = %e,
                                    "accept_loop: mailbox closed; runner has exited; aborting"
                                );
                                return Err(e);
                            }
                            // Non-fatal: per-peer failure (typically
                            // `AcceptPeerIdentity` from a botched
                            // cert in the rare case where mTLS
                            // wiring drifts). Affects only this
                            // connection — keep accepting.
                            Err(e) => {
                                tracing::warn!(error = %e, "accept_loop: per-peer setup failed");
                            }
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

/// Wire up an established [`PeerConnection`] coming from either
/// direction — inbound (server-side `accept_loop`) or outbound
/// (client-side `bootstrap_loop`). Extracts the peer thumbprint,
/// registers in `peers`, emits `PeerReady`, spawns the per-peer
/// inbound task.
///
/// The 3-D.3a.2 implementation was inbound-only; widened by
/// 3-D.3a.3 to serve both directions so register / PeerReady /
/// inbound-task spawn are identical regardless of who initiated.
///
/// Returns an error only if the thumbprint extraction or `PeerReady`
/// mailbox send fails. In either case the connection is dropped (no
/// register, no inbound task spawn) so the registry stays consistent.
///
/// **3-D.3c.3 — admission gate.** With the `admission-trust` feature
/// on and the endpoint's `TrustMode` requiring VC exchange, this
/// function runs `PeerConnection::vc_negotiate` **before** register +
/// `PeerReady`. The `is_initiator` flag carries the connection direction
/// (`true` = outbound bootstrap connect; `false` = inbound accept).
/// On failure: per-variant counter bumped (per L28 /
/// `feedback_dedicated_failure_counters.md`), connection closed with
/// QUIC code `1` and a short reason byte string, function returns
/// `Ok(())` — VC rejection is a per-peer event, not a daemon-level
/// failure; we keep the loop running.
async fn handle_accepted_connection<T: crate::tun::TunDevice + 'static>(
    conn: PeerConnection,
    peers: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    data_plane: InboundDataPlaneDeps<T>,
    #[cfg(feature = "admission-trust")] admission: Option<AdmissionContext>,
    #[cfg(feature = "admission-trust")] is_initiator: bool,
) -> Result<(), DaemonError> {
    // Single cert parse → both indexes (control-plane thumbprint +
    // data-plane IPv6) so they cannot drift apart.
    let (peer_thumb, peer_ipv6) = conn
        .peer_thumbprint_and_address(peers.network_gid())
        .map_err(DaemonError::AcceptPeerIdentity)?;

    let remote_addr = conn.remote_address();
    #[cfg(feature = "admission-trust")]
    let decision_mode = conn.endpoint().trust_mode();
    #[cfg(feature = "admission-trust")]
    if decision_mode.requires_vc_exchange() && admission.is_none() {
        metrics.inc_production_connection_missing_context();
        tracing::error!("admission-gated endpoint has no admission context; connection rejected");
        conn.retire();
        return Ok(());
    }

    // 3-D.3c.3: admission gate. Runs before register + PeerReady so a
    // failed VC negotiation never reaches the runner's PeerTable —
    // the dropped connection is invisible from the routing layer's
    // perspective, exactly as if the TLS handshake itself had
    // failed. `requires_vc_exchange()` cheaply rules out TofuOpen
    // mode (the only case where the gate is a true no-op).
    #[cfg(feature = "admission-trust")]
    let mut verified_admission = None;
    #[cfg(feature = "admission-trust")]
    if let Some(admission) = &admission {
        if conn.endpoint().trust_mode().requires_vc_exchange() {
            // L26: now_ms is sourced from the caller-supplied
            // `Arc<dyn Clock>` on `AdmissionContext`, not from a
            // direct `SystemTime::now()` read. Production wires
            // `SystemClock` at `run_daemon` boot; the determinism
            // lane (if a future change ever lands the gate under
            // madsim) would wire `FixedClock`.
            let time = prudent_core::clock::DecisionTime::new(admission.clock.clone());
            match conn
                .vc_negotiate(is_initiator, &admission.local_vc, time)
                .await
            {
                Ok(claim) => {
                    tracing::info!(
                        peer = %hex::encode(peer_thumb.0),
                        is_initiator,
                        issuer = %claim.issuer.as_str(),
                        granted_scopes = claim.effective_capabilities.len(),
                        scopes = %fmt_scopes(&claim.effective_capabilities),
                        "vc_negotiate: admission OK"
                    );
                    verified_admission = Some(claim);
                }
                Err(err) => {
                    bump_vc_negotiation_counter(&metrics, &err);
                    tracing::warn!(
                        peer = %hex::encode(peer_thumb.0),
                        remote = %remote_addr,
                        is_initiator,
                        error = %err,
                        "vc_negotiate: admission rejected; dropping connection (no register, no PeerReady)"
                    );
                    // The peer-delivery sync point lives in
                    // `negotiate_vc_inner`: its `send.finish()` +
                    // `send.stopped().await` pair ensures the
                    // VcResult has been transport-ACKed before
                    // negotiate_vc returns, so dropping the
                    // connection here cannot race the close frame
                    // ahead of buffered stream data.
                    return Ok(());
                }
            }
        }
    }

    // Reserve one atomic lifecycle event before taking any registry lock.
    let peer_ready = mailbox_tx
        .clone()
        .reserve_owned()
        .await
        .map_err(|e| DaemonError::MailboxClosed(format!("PeerReady reserve: {e}")))?;
    #[cfg(feature = "admission-trust")]
    let outcome = {
        let mut registry =
            match &admission {
                Some(context) => Some(context.admitted_members.lock().map_err(|_| {
                    DaemonError::MailboxClosed("admission registry poisoned".into())
                })?),
                None => None,
            };
        let roles = verified_admission
            .as_ref()
            .map(|claim| crate::transport::PeerRoles {
                gateway: crate::trust::vc_authorizes_gateway(&claim.effective_capabilities),
                federation: crate::trust::vc_authorizes_federation(&claim.effective_capabilities),
            });
        let result = peers.install(
            peer_thumb,
            peer_ipv6,
            conn.clone(),
            || {
                if !Arc::ptr_eq(&decision_mode, &conn.endpoint().trust_mode()) {
                    return Err(CommitGateError::PolicyChanged);
                }
                if let Some(claim) = &verified_admission {
                    claim.check_time().map_err(CommitGateError::Time)?;
                }
                Ok(())
            },
            || {
                if let Some(registry) = registry.as_mut() {
                    if let Some(claim) = &verified_admission {
                        registry.insert(
                            peer_thumb,
                            prudent_admission::agents::MemberView {
                                vc_id: claim.claim.vc_id,
                                issuer: claim.issuer.clone(),
                                subject_pubkey_thumbprint: claim.claim.subject_pubkey_thumbprint,
                                subject_keys: claim.claim.subject_keys.clone(),
                                capabilities: claim.effective_capabilities.clone(),
                                valid_until: claim.valid_until(),
                                status_list_ref: claim.claim.status_list_ref.clone(),
                            },
                        );
                    } else {
                        registry.remove(&peer_thumb);
                    }
                }
                peer_ready.send(TransportEvent::PeerReady {
                    thumb: peer_thumb,
                    roles,
                });
            },
        );
        match result {
            Ok(outcome) => outcome,
            Err(CommitGateError::Time(error)) => {
                metrics.inc_production_vc_negotiation_peer_vc_invalid();
                tracing::warn!(%error, "admission deadline rejected at connection commit");
                conn.retire();
                return Ok(());
            }
            Err(CommitGateError::PolicyChanged) => {
                metrics.inc_production_connection_policy_changed();
                conn.retire();
                return Ok(());
            }
        }
    };
    #[cfg(not(feature = "admission-trust"))]
    let outcome = match peers.install(
        peer_thumb,
        peer_ipv6,
        conn.clone(),
        || Ok::<(), core::convert::Infallible>(()),
        || {
            peer_ready.send(TransportEvent::PeerReady {
                thumb: peer_thumb,
                roles: None,
            });
        },
    ) {
        Ok(outcome) => outcome,
        Err(never) => match never {},
    };
    match outcome {
        InstallOutcome::Installed(displaced) => {
            if let Some(old) = displaced {
                old.retire();
                metrics.inc_production_connection_replaced();
            }
        }
        InstallOutcome::Duplicate => {
            metrics.inc_production_connection_duplicate_rejected();
            conn.retire();
            return Ok(());
        }
        InstallOutcome::AtCapacity => {
            metrics.inc_production_connection_cap_rejected();
            conn.retire();
            return Ok(());
        }
        InstallOutcome::Conflict => {
            metrics.inc_production_connection_conflict_rejected();
            conn.retire();
            return Ok(());
        }
        InstallOutcome::Closed => {
            metrics.inc_production_connection_closed_rejected();
            conn.retire();
            return Ok(());
        }
    }
    metrics.inc_production_peer_connected();
    tracing::info!(peer = %hex::encode(peer_thumb.0), remote = %remote_addr, peer_count = peers.len(), "accept_loop: peer connected");

    // M4.2b: hand the per-peer task a handle to the admitted-member registry
    // so it can prune this peer's MemberView on disconnect. Without this the
    // registry is insert-only and grows unboundedly; worse, once a departed
    // peer's stale entry pushes the RevocationPoller past its issuer/member
    // caps, newly-admitted peers fail to register and become un-evictable.
    #[cfg(feature = "admission-trust")]
    let admitted_members = admission.as_ref().map(|a| Arc::clone(&a.admitted_members));

    tokio::spawn(peer_inbound_task(
        conn,
        peer_thumb,
        peers,
        mailbox_tx,
        metrics,
        data_plane,
        #[cfg(feature = "admission-trust")]
        admitted_members,
    ));

    Ok(())
}

/// Per-peer inbound task: drives
/// [`crate::data_plane::forwarder::inbound_loop_for_connection`]
/// against the connection, with a sync `on_control` callback that
/// translates each control [`ReceivedFrame`] into a
/// [`RoutingFrame`] and pushes it into the runner mailbox.
///
/// The data-plane forwarder handles `ReceivedFrame::Data` itself:
/// destinations matching the local node's L15 address are written
/// to `data_plane.tun`; destinations matching another connected
/// peer's L15 address are forwarded over that peer's
/// `PeerConnection` (the relay case); unknown destinations bump
/// `forwarding_drop_total`. Control frames (`RootAnnouncement`,
/// `PeerAdvertisement`, `RevocationMutation`, `AemPinSketch`,
/// `AemNegentropy`) are routed to the callback.
///
/// **Sync callback + `try_send`.**
/// [`inbound_loop_for_connection`]'s callback signature is
/// `FnMut(ReceivedFrame) + Send + 'static`, so the mailbox push
/// must be non-blocking. On `TrySendError::Full`, the frame is
/// dropped and `production_runner_mailbox_full_total` ticks. On
/// `TrySendError::Closed`, the runner has exited — we can't
/// abort the inbound loop from inside the callback, but the
/// callback's drops here are bounded (any further closed-mailbox
/// sends are no-ops); the daemon's runtime shutdown path will
/// abort the per-peer task shortly.
///
/// On loop exit (clean close, transport error): unregister from
/// `peers`, emit `PeerDown(peer_thumb)`, bump
/// `production_peer_disconnected_total`. There is no per-task
/// shutdown channel — `endpoint.close()` at runtime shutdown drives
/// `recv_frame()` to return cleanly so this task naturally exits.
/// A wedged peer connection that does not respond to the endpoint
/// close is covered by QUIC's idle timeout; if a tighter per-task
/// shutdown becomes necessary, wrap the inbound loop in a
/// `tokio::select!` against a `broadcast::Receiver<()>` here. (3-D.3b
/// review followup F3: the prior signature carried an unused
/// `_shutdown_rx` placeholder — removed so the call sites don't
/// imply an interface contract the code doesn't honor.)
async fn peer_inbound_task<T: crate::tun::TunDevice + 'static>(
    conn: PeerConnection,
    peer_thumb: PubkeyThumbprint,
    peers: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    data_plane: InboundDataPlaneDeps<T>,
    #[cfg(feature = "admission-trust")] admitted_members: Option<AdmittedMemberRegistry>,
) {
    let callback_metrics = Arc::clone(&metrics);
    let callback_mailbox = mailbox_tx.clone();
    let callback_thumb = peer_thumb;
    let callback_peers = peers.clone();
    let callback_connection = conn.clone();
    let on_control = move |received: crate::quic::ReceivedFrame| {
        let routing_frame = match translate_received_frame(received, &callback_metrics) {
            Some(f) => f,
            None => return,
        };
        let event = TransportEvent::Frame {
            from: callback_thumb,
            frame: routing_frame,
        };
        let sent = callback_peers.with_owner(callback_thumb, &callback_connection, || {
            callback_mailbox.try_send(event)
        });
        let Some(sent) = sent else {
            callback_metrics.inc_production_connection_retired_frame();
            return;
        };
        match sent {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                callback_metrics.inc_production_runner_mailbox_full();
                tracing::warn!(
                    peer = %hex::encode(callback_thumb.0),
                    "peer_inbound_task: runner mailbox full; dropping control frame"
                );
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                tracing::warn!(
                    peer = %hex::encode(callback_thumb.0),
                    "peer_inbound_task: runner mailbox closed; subsequent control frames will be dropped until task exits"
                );
            }
        }
    };

    let result = crate::data_plane::forwarder::inbound_loop_for_connection(
        conn.clone(),
        Arc::clone(&data_plane.tun),
        Arc::clone(&data_plane.next_hop),
        peers.data_plane_view(),
        Arc::clone(&metrics),
        on_control,
    )
    .await;

    match result {
        Ok(()) => {
            tracing::info!(
                peer = %hex::encode(peer_thumb.0),
                "peer_inbound_task: peer closed connection"
            );
        }
        Err(e) if conn.is_retired() => {
            tracing::debug!(error = %e, "peer_inbound_task: retired connection ended");
        }
        Err(e) => {
            tracing::warn!(
                peer = %hex::encode(peer_thumb.0),
                error = %e,
                "peer_inbound_task: inbound loop exited with error"
            );
        }
    }

    // Reserve before locking; re-check exact ownership after any queue wait.
    let peer_down = mailbox_tx.clone().reserve_owned().await.ok();
    #[cfg(feature = "admission-trust")]
    let mut registry = match &admitted_members {
        Some(registry) => match registry.lock() {
            Ok(registry) => Some(registry),
            Err(_) => {
                metrics.inc_revocation_poll_failed();
                tracing::warn!("connection cleanup: admission registry poisoned");
                None
            }
        },
        None => None,
    };
    let removed = peers.remove_owner(peer_thumb, &conn, || {
        #[cfg(feature = "admission-trust")]
        if let Some(registry) = registry.as_mut() {
            registry.remove(&peer_thumb);
        }
        if let Some(permit) = peer_down {
            permit.send(TransportEvent::PeerDown(peer_thumb));
        } else {
            metrics.inc_production_peer_down_send_failed();
            tracing::warn!("connection cleanup: runner mailbox closed");
        }
    });
    if removed.is_none() {
        metrics.inc_production_connection_stale_cleanup();
    }
    metrics.inc_production_peer_disconnected();
    tracing::info!(
        peer = %hex::encode(peer_thumb.0),
        peer_count = peers.len(),
        "peer_inbound_task: peer disconnected"
    );
}

/// Translate a [`ReceivedFrame`] into a [`RoutingFrame`] suitable for
/// the runner mailbox. Returns `None` for envelopes whose body fails
/// canonical decode (`inter_peer_frame_decode_failed_total` bumps so
/// the drop is visible per L11) and for `Data` frames (defense in
/// depth — see below).
///
/// **`Data` arm is unreachable in production.** Post-3-D.3b.3,
/// [`crate::data_plane::forwarder::inbound_loop_for_connection`]
/// routes `ReceivedFrame::Data` to its own dispatch path (TUN write
/// for Local destinations, peer-forward for Forward destinations,
/// `forwarding_drop_total` for unreachable destinations) and never
/// hands `Data` to the `on_control` callback. Keeping the
/// `Data → None` arm here as defense in depth: if a future refactor
/// changes the forwarder's contract and starts routing `Data` to
/// `on_control`, the runtime won't translate it to a `RoutingFrame`
/// it doesn't have a variant for; instead the frame is silently
/// dropped at this boundary. A future audit that finds the `Data`
/// arm firing in production is a hint that the forwarder's contract
/// has drifted.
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
        ReceivedFrame::Group(bytes) => Some(RoutingFrame::Group(bytes)),
        ReceivedFrame::Data(_) => {
            // Defense in depth (3-D.3b.3): inbound_loop_for_connection
            // routes Data to its own dispatch and never hands it to
            // on_control. If this arm ever fires in production the
            // forwarder's contract has drifted — see the function
            // docstring.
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
///     `peer_links`, emit [`TransportEvent::PeerReady`] into
///     `mailbox_tx`, and spawn the per-peer inbound task.
///   - Failed attempts (timeout, `connect` error, thumbprint
///     mismatch) bump `production_bootstrap_connect_failures_total`
///     and log; the daemon continues.
///   - After the pass, sleep [`BOOTSTRAP_RETRY_INTERVAL`] ± random
///     [`BOOTSTRAP_RETRY_JITTER`] and re-sweep.
///
/// **Re-eligibility on disconnect.** Per-sweep eligibility is derived
/// directly from `peer_links` membership: a bootstrap peer is in the
/// next sweep's connect set iff it is not currently registered in
/// `peer_links`. When a peer's `peer_inbound_task` exits (clean
/// close, transport error, shutdown) it unregisters from
/// `peer_links` before the cleanup PeerDown — so the next bootstrap
/// sweep naturally re-attempts the connect without needing any
/// runner-side signalling. The earlier "connected-once → never
/// retry" design (review followup `426712e`-pre) coupled this loop
/// to a hypothetical runner-owned reconnect path that did not exist
/// and would have silently stranded permanently-dropped bootstrap
/// peers.
///
/// `self_thumb` is the local node's thumbprint; any bootstrap entry
/// matching it is skipped (a node listed in its own bootstrap file
/// shouldn't connect to itself).
///
/// # Caller-supplied Vec cap
///
/// Per `feedback_cap_caller_iteration.md`, `bootstrap_peers.len()`
/// must not exceed [`crate::bootstrap::MAX_BOOTSTRAP_PEERS`].
/// Loader-built lists (`BootstrapList::validate`) already enforce
/// this; the cap is re-checked here so a directly-constructed Vec
/// cannot ride past the file-load layer's L7 cap. Returns
/// [`DaemonError::TooManyBootstrapPeers`] on overrun.
///
/// **Jitter randomness.** Sourced from `getrandom::fill` per call —
/// the L18 system boundary where non-determinism legitimately enters
/// the production runtime (daemon code is `cfg(not(madsim))`
/// throughout; the determinism lane never exercises this path).
///
/// Returns `Ok(())` only on shutdown signal. Connect failures do not
/// terminate the loop.
#[allow(clippy::too_many_arguments)]
pub async fn bootstrap_loop<T: crate::tun::TunDevice + 'static>(
    endpoint: PeerEndpoint,
    bootstrap_peers: Vec<BootstrapPeer>,
    // Topology 2 self-assembly (M1): mDNS-discovered neighbors arrive here and
    // are merged into the eligible set at runtime. `None` when mDNS is disabled
    // — the loop then dials only the static `bootstrap_peers`.
    mut candidates_rx: Option<mpsc::Receiver<BootstrapCandidate>>,
    self_thumb: PubkeyThumbprint,
    peer_links: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    data_plane: InboundDataPlaneDeps<T>,
    #[cfg(feature = "admission-trust")] admission: Option<AdmissionContext>,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> Result<(), DaemonError> {
    if bootstrap_peers.len() > crate::bootstrap::MAX_BOOTSTRAP_PEERS {
        return Err(DaemonError::TooManyBootstrapPeers(
            bootstrap_peers.len(),
            crate::bootstrap::MAX_BOOTSTRAP_PEERS,
        ));
    }

    // Eligible set, keyed by thumbprint so mDNS-discovered candidates can be
    // merged in at runtime (Topology 2). Seeded from the static list, skipping
    // self so a node listed in its own bootstrap list (e.g. a single shared
    // file) doesn't dial its own listening port.
    let mut eligible: HashMap<PubkeyThumbprint, BootstrapPeer> = bootstrap_peers
        .into_iter()
        .filter(|p| p.thumbprint != self_thumb)
        .map(|p| (p.thumbprint, p))
        .collect();

    // Nothing to dial AND no discovery source → just wait for shutdown. (With
    // mDNS enabled we proceed even with an empty static list — the loop parks
    // on the candidate channel until a neighbour is discovered.)
    if eligible.is_empty() && candidates_rx.is_none() {
        tracing::info!(
            "bootstrap_loop: no eligible bootstrap peers and no discovery; sleeping until shutdown"
        );
        let _ = shutdown_rx.recv().await;
        return Ok(());
    }

    loop {
        // Drain any pending mDNS-discovered candidates into the eligible set
        // before computing this sweep (Topology 2 self-assembly).
        if let Some(rx) = candidates_rx.as_mut() {
            while let Ok(cand) = rx.try_recv() {
                if merge_candidate(&mut eligible, cand, self_thumb) {
                    metrics.inc_production_bootstrap_discovered();
                }
            }
        }

        // Eligibility per sweep: not currently in peer_links — the single
        // source of truth for "currently connected", so a peer that
        // disconnected since the last sweep becomes a retry target with no
        // PeerDown / runner signalling. The immutable borrow of `eligible` is
        // scoped to this block so it ends before the select below (which may
        // mutate `eligible` via a freshly-arrived candidate).
        {
            let unconnected: Vec<&BootstrapPeer> = eligible
                .values()
                .filter(|p| peer_links.get(p.thumbprint).is_none())
                .collect();

            if unconnected.is_empty() {
                tracing::info!(
                    connected = peer_links.len(),
                    eligible = eligible.len(),
                    "bootstrap_loop: all eligible peers connected; sleeping until next sweep"
                );
            } else {
                tracing::info!(
                    unconnected = unconnected.len(),
                    connected = peer_links.len(),
                    "bootstrap_loop: starting connect sweep"
                );
                run_bootstrap_sweep(
                    &endpoint,
                    &unconnected,
                    Arc::clone(&peer_links),
                    mailbox_tx.clone(),
                    Arc::clone(&metrics),
                    data_plane.clone(),
                    #[cfg(feature = "admission-trust")]
                    admission.clone(),
                )
                .await;
            }
        }

        // Sleep with jitter, exit on shutdown, OR wake early when a neighbour
        // is discovered — whichever fires first. Waking on a fresh candidate
        // dials it without waiting a full retry interval; the static-peer
        // retry still happens on the timer.
        let sleep = jittered_retry_interval();
        tokio::select! {
            biased;
            _ = shutdown_rx.recv() => {
                tracing::info!("bootstrap_loop: shutdown signal received; exiting");
                return Ok(());
            }
            cand = next_candidate(&mut candidates_rx) => {
                match cand {
                    Some(cand) => {
                        if merge_candidate(&mut eligible, cand, self_thumb) {
                            metrics.inc_production_bootstrap_discovered();
                        }
                    }
                    // Channel closed (the bootstrap manager exited): stop
                    // selecting it so the arm doesn't busy-spin on `None`.
                    None => candidates_rx = None,
                }
            }
            _ = tokio::time::sleep(sleep) => {}
        }
    }
}

/// Merge a discovery candidate into `bootstrap_loop`'s eligible set. Returns
/// `true` when it added a new peer or a new address for an existing peer (so
/// the caller bumps `production_bootstrap_discovered`). Skips self, and
/// enforces the L7 caps (`MAX_BOOTSTRAP_PEERS` on the growing set,
/// `MAX_ADDRESSES_PER_PEER` per peer) so a hostile mDNS responder can't grow
/// the set unboundedly.
fn merge_candidate(
    eligible: &mut HashMap<PubkeyThumbprint, BootstrapPeer>,
    cand: BootstrapCandidate,
    self_thumb: PubkeyThumbprint,
) -> bool {
    if cand.thumbprint == self_thumb {
        return false;
    }
    match eligible.get_mut(&cand.thumbprint) {
        Some(peer) => {
            if peer.addresses.contains(&cand.address)
                || peer.addresses.len() >= crate::bootstrap::MAX_ADDRESSES_PER_PEER
            {
                return false;
            }
            peer.addresses.push(cand.address);
            true
        }
        None => {
            if eligible.len() >= crate::bootstrap::MAX_BOOTSTRAP_PEERS {
                return false;
            }
            eligible.insert(
                cand.thumbprint,
                BootstrapPeer {
                    thumbprint: cand.thumbprint,
                    addresses: vec![cand.address],
                    comment: None,
                },
            );
            true
        }
    }
}

/// Await the next discovery candidate, or park forever when discovery is
/// disabled / the channel closed. Lets `bootstrap_loop`'s `select!` treat
/// "no discovery" uniformly without a separate code path.
async fn next_candidate(
    rx: &mut Option<mpsc::Receiver<BootstrapCandidate>>,
) -> Option<BootstrapCandidate> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

/// One sweep over the unconnected bootstrap-peer set: spawn up to
/// [`BOOTSTRAP_CONCURRENCY_CAP`] connect attempts in parallel via a
/// [`Semaphore`], await all of them. Side effects (register / PeerReady
/// / counters) are written directly from each spawned task; the
/// outer loop only needs to wait for all attempts to settle before
/// sleeping.
///
/// Each attempt:
///   1. acquires a semaphore permit (bounds concurrent socket use);
///      semaphore-closed (in-principle unreachable) bumps the
///      bootstrap-failure counter so the silent-drop path is
///      operator-visible per L11,
///   2. iterates the peer's `addresses` in order; each address
///      bumps `production_bootstrap_connect_attempts_total`,
///   3. for each address: `tokio::time::timeout(
///      BOOTSTRAP_CONNECT_TIMEOUT, crate::quic::connect(...))`,
///   4. on success: extracts the peer thumbprint, verifies it
///      matches the bootstrap-list entry's expected thumbprint
///      (defends against an address-hijack where a different peer
///      answers on the listed `SocketAddr`), registers in
///      `peer_links`, emits `PeerReady`, spawns the per-peer inbound
///      task, bumps `production_peer_connected_total`. The peer is
///      considered "connected" for this sweep and remaining
///      addresses are not attempted,
///   5. on failure for an address: bumps
///      `production_bootstrap_connect_failures_total` + log, then
///      tries the next address. Empty-addresses (defense in depth;
///      `BootstrapPeer::validate` rejects this at load time)
///      bumps the same counter.
#[allow(clippy::too_many_arguments)]
async fn run_bootstrap_sweep<T: crate::tun::TunDevice + 'static>(
    endpoint: &PeerEndpoint,
    unconnected: &[&BootstrapPeer],
    peer_links: Arc<QuicPeerLinks>,
    mailbox_tx: mpsc::Sender<TransportEvent<RoutingFrame>>,
    metrics: Arc<MeshMetrics>,
    data_plane: InboundDataPlaneDeps<T>,
    #[cfg(feature = "admission-trust")] admission: Option<AdmissionContext>,
) {
    let semaphore = Arc::new(Semaphore::new(BOOTSTRAP_CONCURRENCY_CAP));
    let mut handles = Vec::with_capacity(unconnected.len());

    for peer in unconnected {
        // Clone the per-peer parameters before moving into the task.
        let endpoint = endpoint.clone();
        let expected_thumb = peer.thumbprint;
        let addresses = peer.addresses.clone();

        if addresses.is_empty() {
            // Defense in depth: `BootstrapPeer::validate` rejects
            // empty addresses at file-load time, but a directly-
            // constructed `BootstrapPeer` could still reach here.
            // Surface as a counter bump (L11) rather than only a
            // warn log, so the silent-drop is operator-visible.
            metrics.inc_production_bootstrap_connect_failures();
            tracing::warn!(
                peer = %hex::encode(expected_thumb.0),
                "bootstrap_loop: peer has no addresses; skipping (caught by BootstrapPeer::validate at file-load time)"
            );
            continue;
        }

        let semaphore = Arc::clone(&semaphore);
        let peer_links = Arc::clone(&peer_links);
        let mailbox_tx = mailbox_tx.clone();
        let metrics = Arc::clone(&metrics);
        let data_plane = data_plane.clone();
        #[cfg(feature = "admission-trust")]
        let admission = admission.clone();

        let handle = tokio::spawn(async move {
            // The semaphore is only dropped when the outer sweep
            // returns, so acquire cannot fail under normal
            // operation. Surface the rare semaphore-closed case as
            // a counter bump per L11 / `feedback_dedicated_failure_counters.md`
            // so the operator-visible silent-drop path doesn't go
            // unobserved.
            let _permit = match semaphore.acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    metrics.inc_production_bootstrap_connect_failures();
                    tracing::warn!(
                        peer = %hex::encode(expected_thumb.0),
                        "bootstrap_loop: semaphore closed; skipping (unreachable in normal operation)"
                    );
                    return;
                }
            };

            // Try each address in order until one succeeds; first
            // successful handshake wins. Per-address failures
            // increment the attempts + failures counters so a
            // multi-homed peer with one bad address shows up
            // correctly in the metrics.
            for addr in &addresses {
                metrics.inc_production_bootstrap_connect_attempts();

                let connect_result = tokio::time::timeout(
                    BOOTSTRAP_CONNECT_TIMEOUT,
                    connect(&endpoint, *addr, BOOTSTRAP_SERVER_NAME),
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
                                        addr = %addr,
                                        "bootstrap_loop: thumbprint mismatch — bootstrap entry's address may have been re-assigned"
                                    );
                                    continue;
                                }

                                // Hand off to the same wire-up path
                                // the accept loop uses so register +
                                // PeerReady + inbound-task spawn are
                                // identical for both directions.
                                if let Err(e) = handle_accepted_connection(
                                    conn,
                                    peer_links,
                                    mailbox_tx,
                                    metrics.clone(),
                                    data_plane,
                                    #[cfg(feature = "admission-trust")]
                                    admission,
                                    // outbound bootstrap — we initiated
                                    #[cfg(feature = "admission-trust")]
                                    true,
                                )
                                .await
                                {
                                    metrics.inc_production_bootstrap_connect_failures();
                                    tracing::warn!(
                                        peer = %hex::encode(expected_thumb.0),
                                        error = %e,
                                        "bootstrap_loop: post-connect setup failed"
                                    );
                                    // post-connect failure: the
                                    // permit + connection are gone;
                                    // we cannot keep trying more
                                    // addresses with consumed
                                    // captures, just bail.
                                }
                                // Either success or post-connect
                                // failure: this address-iteration
                                // sweep is done.
                                return;
                            }
                            Err(e) => {
                                metrics.inc_production_bootstrap_connect_failures();
                                tracing::warn!(
                                    peer = %hex::encode(expected_thumb.0),
                                    addr = %addr,
                                    error = %e,
                                    "bootstrap_loop: peer_thumbprint extraction failed"
                                );
                                continue;
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        metrics.inc_production_bootstrap_connect_failures();
                        tracing::warn!(
                            peer = %hex::encode(expected_thumb.0),
                            addr = %addr,
                            error = %e,
                            "bootstrap_loop: connect failed"
                        );
                        continue;
                    }
                    Err(_elapsed) => {
                        metrics.inc_production_bootstrap_connect_failures();
                        tracing::warn!(
                            peer = %hex::encode(expected_thumb.0),
                            addr = %addr,
                            timeout_secs = BOOTSTRAP_CONNECT_TIMEOUT.as_secs(),
                            "bootstrap_loop: connect timeout"
                        );
                        continue;
                    }
                }
            }
            // Exhausted all addresses without a successful
            // handshake. Each per-address failure already bumped
            // the failures counter; nothing further to log here.
        });
        handles.push(handle);
    }

    for h in handles {
        // Errors are JoinError (task panic or cancellation) — log
        // but don't propagate; the outer loop just goes back to
        // sleep and tries again next sweep.
        if let Err(e) = h.await {
            tracing::warn!(error = %e, "bootstrap_loop: per-peer task join failed");
        }
    }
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
    // [-JITTER_MS, +JITTER_MS]. The `r % span` reduction has a
    // ~span/2^64 ≈ 10⁻¹⁵ modulo bias against the largest residues —
    // utterly negligible for retry jitter (it shifts the expected
    // wait by < 1 ns) but noted so a future reuse of this helper in
    // a context that *does* care about uniformity (cryptographic
    // sampling, e.g.) doesn't inherit the bias silently.
    let jitter_ms = BOOTSTRAP_RETRY_JITTER.as_millis() as i64;
    let span = (2 * jitter_ms + 1) as u64;
    let offset_ms = (r % span) as i64 - jitter_ms;
    let base_ms = BOOTSTRAP_RETRY_INTERVAL.as_millis() as i64;
    let total_ms = (base_ms + offset_ms).max(0) as u64;
    Duration::from_millis(total_ms)
}

/// Mailbox capacity for the runner's inbound `TransportEvent`
/// queue. Matches the actor-sim default
/// (`prudent_sim::actor::AggregatorConfig.mailbox_capacity = 256`)
/// so per-peer fan-in behaves equivalently across sim + production.
pub const RUNNER_MAILBOX_CAPACITY: usize = 256;

/// Soft deadline for joining each runtime sub-task during graceful
/// shutdown. ADR-0069 §7: "Joining with a budget rather than
/// `await`-ing every task is deliberate: a wedged peer connection
/// shouldn't prevent daemon exit. After the budget elapses,
/// `tokio::task::JoinHandle::abort` cleans up."
pub const RUNTIME_SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);

/// Entry point for the production mesh runtime.
///
/// Consumes the prepared identity, `endpoint`, bootstrap peer list,
/// and metrics from [`super::run_daemon`] and drives the
/// [`crate::routing::runner::TreeRunner`] end-to-end:
///
/// 1. Builds [`QuicPeerLinks`] + [`QuicDelivery`] (the production
///    [`PeerDelivery<RoutingFrame>`] impl) — shared with the accept
///    loop, the bootstrap loop, and the per-peer inbound tasks.
/// 2. Constructs the inbound mailbox `(tx, rx)` and spawns the
///    `TreeRunner` against `delivery` + `mailbox_rx` +
///    `runtime_shutdown_rx`.
/// 3. Spawns the [`accept_loop`] on the same endpoint + `peers` +
///    `mailbox_tx`.
/// 4. Spawns the [`bootstrap_loop`] against the operator's bootstrap
///    list.
/// 5. Waits on the caller-supplied `external_shutdown_rx` (driven by
///    [`super::run_daemon`]'s signal loop). On firing: fires the
///    internal runtime broadcast, awaits each spawned task with a
///    [`RUNTIME_SHUTDOWN_BUDGET`] deadline before aborting it, and
///    returns `Ok(())`.
///
/// ADR-0069 §1 (D1) + §3 (D3) are superseded by ADR-0070: the
/// runner's outbound dispatch is sync via [`PeerDelivery`], not a
/// per-peer outbound task draining an mpsc. Only the accept loop +
/// per-peer inbound task + the runner's own three tasks
/// (event/tick/aem-tick) remain.
///
/// # Errors
///
/// Returns `DaemonError` for unrecoverable startup failures (the
/// runner's mailbox closing mid-runtime, `bootstrap_loop` rejecting
/// an over-cap peer list). Per-peer failures are logged + counted
/// but do not return.
#[allow(clippy::too_many_arguments)]
pub async fn run_runtime<T: crate::tun::TunDevice + 'static>(
    self_thumb: PubkeyThumbprint,
    self_keyset: prudent_core::identity::KeySetBytes,
    secrets: SecretKeyBundle,
    bootstrap_peers: Vec<BootstrapPeer>,
    // Topology 2 self-assembly (M1): mDNS-discovered candidates, forwarded to
    // `bootstrap_loop`. `None` when mDNS discovery is disabled.
    candidates_rx: Option<mpsc::Receiver<BootstrapCandidate>>,
    endpoint: PeerEndpoint,
    tun: Arc<T>,
    metrics: Arc<MeshMetrics>,
    // ADR-0077: whether this node advertises `is_gateway = true` and
    // egresses non-member destinations. Host-supplied via the daemon
    // config (`gateway`); the daemon never probes interfaces (L26). This
    // is the value at startup; subsequent host-driven changes arrive on
    // `gateway_rx` (SIGHUP hot-reload) without a process restart.
    gateway: bool,
    // ADR-0077 hot-reload: the host role-manager flips `gateway` in the
    // config and SIGHUPs the daemon; `run_daemon` re-reads the config and
    // pushes the new value here. We apply it to the live next-hop table +
    // the runner's advertised role with no QUIC teardown. The initial
    // watch value equals `gateway` above (so a startup-time read is a
    // no-op); only genuine changes are applied + counted.
    mut gateway_rx: watch::Receiver<bool>,
    // M5 (scoped federation adverts): the peer-network prefixes this node
    // can reach across a federation boundary — host-supplied, same
    // provenance + L26 posture as `gateway`. Applied to the runner (so
    // adverts carry the claim) and the next-hop table (so matching
    // destinations FederationEgress) before the first advertisement
    // tick. Startup value; subsequent host-driven changes arrive on
    // `federated_prefixes_rx` (SIGHUP hot-reload, M5.1c).
    federated_prefixes: Vec<prudent_core::address::Ipv6Prefix>,
    // M5.1c hot-reload: the federation mirror of `gateway_rx` — the host
    // role-manager edits `federated_prefixes` in the config and SIGHUPs
    // the daemon; `run_daemon` re-reads the config and pushes the new set
    // here. Applied to the live next-hop table + the runner's advertised
    // claim with no QUIC teardown. The initial watch value equals
    // `federated_prefixes` above (startup read is a no-op); only genuine
    // changes are applied + counted.
    mut federated_prefixes_rx: watch::Receiver<Vec<prudent_core::address::Ipv6Prefix>>,
    #[cfg(feature = "admission-trust")] admission: Option<AdmissionContext>,
    mut external_shutdown_rx: broadcast::Receiver<()>,
) -> Result<(), DaemonError> {
    use crate::routing::runner::{RunnerConfig, TreeRunner, TreeRunnerExtra};

    // Derive the local node's L15 IPv6 address from the network GID
    // + self keyset. Used by [`DirectPeersNextHopTable`] to identify
    // packets destined for this host (Local) vs. peers (Forward).
    // The same derivation runs at handshake time in the TLS
    // verifier; this is the post-bind, pre-spawn pre-compute.
    let self_address =
        prudent_core::address::derive_address_rfc4193(endpoint.network_gid(), &self_keyset)
            .map_err(DaemonError::SelfAddressDerive)?;

    tracing::info!(
        self_thumb = %hex::encode(self_thumb.0),
        self_address = %std::net::Ipv6Addr::from(self_address.0),
        bootstrap_peers = bootstrap_peers.len(),
        "run_runtime: starting"
    );

    // Internal shutdown channel — the runtime's own broadcast that
    // fires on shutdown to signal accept_loop / bootstrap_loop /
    // TreeRunner cleanly. Separate from `external_shutdown_rx` so
    // run_daemon can drive multiple runtime lifetimes (e.g. SIGHUP
    // hot-restart in a future sub-batch) without forcing callers to
    // own the inner shutdown discipline.
    let (runtime_shutdown_tx, _) = broadcast::channel::<()>(8);

    // Build production PeerDelivery against the shared peer registry.
    let peer_links = Arc::new(QuicPeerLinks::new(endpoint.network_gid()));
    let delivery: Arc<dyn PeerDelivery<RoutingFrame>> = Arc::new(QuicDelivery::new(
        Arc::clone(&peer_links),
        Arc::clone(&metrics),
    ));

    // Runner mailbox.
    let (mailbox_tx, mailbox_rx) =
        mpsc::channel::<TransportEvent<RoutingFrame>>(RUNNER_MAILBOX_CAPACITY);

    // Build the RunnerConfig with production defaults. L26: clock +
    // nonce factory are caller-supplied; production uses
    // SystemClock + getrandom (the L18 system-boundary where
    // non-determinism legitimately enters; the daemon runtime is
    // cfg(not(madsim)) throughout).
    let runner_config = RunnerConfig {
        tick_interval: Duration::from_millis(200),
        clock: Arc::new(prudent_core::clock::SystemClock),
        // Kernel-RNG-failure discipline: if `getrandom::fill` ever
        // returns `Err`, we MUST NOT continue with predictable
        // bytes — the resulting all-zero `epoch_id` would collide
        // across every affected daemon and defeat `NonceMaterial`'s
        // per-daemon distinctness across the mesh (the
        // `recent_epoch_ids` collision detector only catches
        // me-vs-me-recent, not me-vs-everyone-else). Bump the
        // dedicated counter so a scrape between failure and
        // systemd restart sees the increment, log at ERROR, then
        // `process::abort()` so systemd brings up a clean daemon.
        // `mint_nonce`'s closure signature is non-fallible (10+
        // test callers; converting to `Result` is a larger surface
        // change worth deferring to its own sub-batch) so we
        // propagate the failure via abort rather than `Result`.
        mint_nonce: Arc::new({
            let nonce_metrics = Arc::clone(&metrics);
            move |_now_ms: u64| {
                // This internal `getrandom::fill` is the one place the
                // daemon reads a non-deterministic input directly rather
                // than taking it caller-supplied (the `NonceMaterial`
                // pattern). It is permitted *only* because the entire
                // `runtime` module is `#[cfg(not(madsim))]`-gated (see the
                // rationale at `daemon::mod`), so it is invisible to the
                // L18 / ADR-0009 determinism lane. The madsim-exercised
                // TreeRunner tests feed `NonceMaterial` from a seeded
                // source instead. Do not lift this into a madsim-reachable
                // path.
                use crate::routing::election::NonceMaterial;
                let mut epoch_id = [0u8; 16];
                let mut jitter_buf = [0u8; 8];
                if let Err(e) =
                    getrandom::fill(&mut epoch_id).and_then(|()| getrandom::fill(&mut jitter_buf))
                {
                    nonce_metrics.inc_production_nonce_mint_rng_failures();
                    tracing::error!(
                        error = %e,
                        "kernel RNG failed inside production mint_nonce; aborting daemon — continuing with predictable nonces would defeat NonceMaterial distinctness across the mesh"
                    );
                    std::process::abort();
                }
                // Draw both jitters WITHIN their documented ranges
                // (the L26 contract: "caller picks within the spec
                // range"). The consumers clamp as belt-and-braces, but
                // the AEM tick task also `debug_assert!`s the range —
                // a raw u32 here only ever escaped that assert because
                // the 30 s AEM tick outlives short debug-mode e2e
                // runs. Modulo bias is irrelevant for herd-avoidance
                // jitter.
                let aem_raw = u32::from_le_bytes(jitter_buf[..4].try_into().expect("4 bytes"));
                let advert_raw = u32::from_le_bytes(jitter_buf[4..].try_into().expect("4 bytes"));
                NonceMaterial {
                    epoch_id,
                    aem_jitter_ms: aem_raw % (crate::aem::BASELINE_JITTER_MAX_MS + 1),
                    advert_jitter_ms: advert_raw
                        % (crate::routing::election::ADVERT_JITTER_MAX_MS as u32 + 1),
                }
            }
        }),
        policy: None,
        metrics: Some(Arc::clone(&metrics)),
        election_mode: crate::routing::election::ElectionMode::V1LowestThumbprint,
        initial_authorized_roots: Vec::new(),
        aem_tick_interval: Duration::from_secs(30),
        // ADR-0083 (issue #21): steady-state advert cadence per
        // MESH_ROUTING §3.3 (30 s + 0..=5 s jitter). Hot-reload /
        // topology changes still propagate in ~one 200 ms tick via
        // the expedited content-change path.
        advert_interval: Duration::from_secs(30),
        // ADR-0083: ROOT_TIMEOUT_MS / 3 — two consecutive refresh
        // losses still leave the 30 s freshness window intact.
        root_refresh_interval: Duration::from_secs(10),
    };

    // Spawn the TreeRunner. Holds the run-loop on its own internal
    // tokio tasks (event / tick / aem-tick); the returned handle
    // exposes `snapshot()` + `subscribe()` for stats / observability.
    //
    // Shutdown ordering (F4): `_tree_runner` is held in this binding
    // for the lifetime of `run_runtime`, including through the
    // `runtime_shutdown_tx.send(())` broadcast and the post-shutdown
    // join-with-budget below. The runner's event/tick/aem-tick tasks
    // each hold their own `runtime_shutdown_tx.subscribe()` and exit
    // cleanly on the broadcast; when `run_runtime` returns,
    // `_tree_runner`'s Drop aborts any of those three tasks that
    // didn't exit voluntarily within the budget. There is no public
    // "shutdown_and_join" API yet — adding one is a v1.1 follow-up
    // if/when an operator wants to observe the runner's drain
    // separately from the sub-task drains we DO join below.
    // ADR-0075: `Arc` so the revocation-sweep task can share the runner
    // (`disconnect_revoked` is `&self`, and a spawned task needs an owned
    // handle). The sweep task releases its clone on shutdown, so the
    // explicit `drop(tree_runner)` after the join below remains the last
    // ref — preserving the F4 Drop-aborts-runner-subtasks ordering.
    let tree_runner = Arc::new(TreeRunner::spawn_with(
        self_thumb,
        TreeRunnerExtra {
            self_keyset,
            secrets,
            config: runner_config,
        },
        delivery,
        mailbox_rx,
        runtime_shutdown_tx.subscribe(),
    ));

    // ADR-0077: set the host-supplied gateway role before the runner's
    // first advertisement tick, so the very first PeerAdvertisement
    // already carries the correct `is_gateway` claim.
    tree_runner.set_gateway(gateway).await;
    // M5: same before-first-tick contract for the federation claim. The
    // cap violation is a startup config error — fail loudly (L11).
    tree_runner
        .set_federated_prefixes(federated_prefixes.clone())
        .await
        .map_err(DaemonError::FederatedPrefixes)?;
    // Critical: give the runner the REAL network GID so its advertised
    // `node_address` matches the cert-derived address registered in
    // QuicPeerLinks. Otherwise gateway selection (which matches the
    // advertised address against peer_links) never resolves a gateway —
    // the runner otherwise advertises an all-zero-GID placeholder address.
    tree_runner.set_network_gid(endpoint.network_gid()).await;

    // Construct the per-peer inbound data-plane deps once and
    // clone into accept_loop + bootstrap_loop; each spawned
    // per-peer inbound task gets a fresh clone via
    // `handle_accepted_connection`. ADR-0077: the gateway-aware table
    // shares the runner's peer table so peer gateway flags are read
    // from the same advert ingest.
    // Concrete-typed Arc kept here so the SIGHUP hot-reload loop below can
    // call `set_gateway` on the live table; the same object is shared
    // (coerced to `dyn NextHopTable`) into every data-plane loop, so a
    // flip is visible to all forwarders on their next lookup.
    let next_hop_table = Arc::new(DirectPeersNextHopTable::with_gateway(
        self_address,
        Arc::clone(&peer_links),
        tree_runner.peer_table(),
        gateway,
        Arc::clone(&metrics),
    ));
    // M5: seed the table's own-federated-prefix set (already validated
    // against the cap by the runner setter above).
    next_hop_table.set_federated_prefixes(federated_prefixes);
    let next_hop_for_inbound: Arc<dyn crate::data_plane::next_hop::NextHopTable> =
        Arc::clone(&next_hop_table) as Arc<dyn crate::data_plane::next_hop::NextHopTable>;
    let inbound_data_plane = InboundDataPlaneDeps {
        tun: Arc::clone(&tun),
        next_hop: Arc::clone(&next_hop_for_inbound),
    };

    // ADR-0075: capture the revocation signal (if admission is active)
    // before `admission` is moved into the bootstrap loop below, so the
    // revocation-sweep task can subscribe to it.
    #[cfg(feature = "admission-trust")]
    let revoked_rx = admission.as_ref().map(|a| a.revoked_rx.clone());
    // M4.2b: capture the poll-loop inputs (source + sender + clock) before
    // `admission` is moved into the bootstrap loop below. `None` when no
    // revocation source is configured (stub verifier) — the sweep then stays
    // dormant, exactly as before M4.2.
    #[cfg(feature = "admission-trust")]
    let revocation_poll_inputs = admission.as_ref().and_then(|a| {
        a.revocation_source.clone().map(|src| {
            (
                a.revoked_tx.clone(),
                a.clock.clone(),
                src,
                Arc::clone(&a.admitted_members),
            )
        })
    });

    // Spawn the accept loop.
    let accept_handle = tokio::spawn(accept_loop(
        endpoint.clone(),
        Arc::clone(&peer_links),
        mailbox_tx.clone(),
        Arc::clone(&metrics),
        inbound_data_plane.clone(),
        #[cfg(feature = "admission-trust")]
        admission.clone(),
        runtime_shutdown_tx.subscribe(),
    ));

    // Spawn the bootstrap loop.
    let bootstrap_handle = tokio::spawn(bootstrap_loop(
        endpoint.clone(),
        bootstrap_peers,
        candidates_rx,
        self_thumb,
        Arc::clone(&peer_links),
        mailbox_tx,
        Arc::clone(&metrics),
        inbound_data_plane,
        #[cfg(feature = "admission-trust")]
        admission,
        runtime_shutdown_tx.subscribe(),
    ));

    // Spawn the data-plane outbound loop (3-D.3b.2). Reads packets
    // from the TUN device, consults `DirectPeersNextHopTable`
    // (live-reads `peer_links` per `get_by_ipv6`), and dispatches
    // each packet to the next-hop peer's `PeerConnection`.
    //
    // **Live view, not snapshot.** `peer_links.data_plane_view()`
    // hands the forwarder loop a clone of the SAME inner
    // `Arc<RwLock<HashMap<Ipv6, PeerConnection>>>` that
    // `register`/`unregister` mutate. Peers connected after spawn
    // (including via bootstrap, which runs concurrently) are
    // immediately visible on the next dispatch.
    //
    // `outbound_loop` does not currently subscribe to a shutdown
    // channel of its own — its blocking `tun.read_packet()` only
    // wakes when the task handle is `abort()`ed in the drain
    // below. Adding a `select!` against shutdown is the right v1.1
    // followup; for v1 we rely on abort, which is sufficient with
    // a NoOpTunDevice (never wakes) or a real TUN (always wakes
    // on real packets so the deadline + abort path fires reliably).
    let outbound_handle = tokio::spawn(crate::data_plane::forwarder::outbound_loop(
        Arc::clone(&tun),
        Arc::clone(&next_hop_for_inbound),
        peer_links.data_plane_view(),
        Arc::clone(&metrics),
    ));

    // ADR-0075 (issue #11): mid-session revocation eviction. Watches the
    // revocation signal and disconnects any connected peer that becomes
    // revoked. Dormant until a source drives the channel
    // (`AdmissionContext::revoked_rx`); this is the closed half of #11 —
    // the daemon now ACTS on revocation rather than only flooding it.
    #[cfg(feature = "admission-trust")]
    let revocation_sweep_handle = revoked_rx.map(|rx| {
        tokio::spawn(revocation_sweep_loop(
            Arc::clone(&tree_runner),
            rx,
            runtime_shutdown_tx.subscribe(),
        ))
    });

    // M4.2b: the revocation SOURCE. When a live status source is configured,
    // drive a RevocationPoller off it — the production replacement for the
    // dormant `revoked_tx.closed()` holder. It feeds the sweep above.
    #[cfg(feature = "admission-trust")]
    let revocation_poll_handle =
        revocation_poll_inputs.map(|(revoked_tx, clock, src, admitted_members)| {
            tokio::spawn(revocation_poll_loop(
                admitted_members,
                src.provider,
                revoked_tx,
                clock,
                src.poll_interval,
                Arc::clone(&metrics),
                runtime_shutdown_tx.subscribe(),
            ))
        });

    tracing::info!(
        "run_runtime: TreeRunner + accept_loop + bootstrap_loop + outbound_loop spawned"
    );

    // Wait for the external shutdown signal, applying any gateway-role
    // (ADR-0077) or federated-prefix (M5.1c) hot-reloads that arrive in
    // the meantime. `biased` so a pending shutdown always wins over a
    // role change. A dropped watch SENDER disables only that channel's
    // arm — the other channel (and the shutdown wait) keeps running;
    // callers legitimately drop one sender while keeping the other live
    // (a role that can never change at runtime).
    let mut gateway_watch_live = true;
    let mut federated_watch_live = true;
    loop {
        tokio::select! {
            biased;
            _ = external_shutdown_rx.recv() => break,
            changed = gateway_rx.changed(), if gateway_watch_live => {
                if changed.is_err() {
                    // Sender dropped — this role can no longer change.
                    // Stop polling the channel; keep serving the rest.
                    gateway_watch_live = false;
                    continue;
                }
                let want = *gateway_rx.borrow_and_update();
                // Guard on the live value so a no-op reload (same role)
                // neither re-advertises nor bumps the dedicated counter.
                if want != next_hop_table.is_gateway() {
                    next_hop_table.set_gateway(want);
                    tree_runner.set_gateway(want).await;
                    metrics.inc_gateway_reload_applied();
                    tracing::info!(
                        gateway = want,
                        "gateway role hot-reloaded via SIGHUP (ADR-0077); no restart, QUIC peerings intact"
                    );
                }
            }
            changed = federated_prefixes_rx.changed(), if federated_watch_live => {
                if changed.is_err() {
                    federated_watch_live = false;
                    continue;
                }
                let want = federated_prefixes_rx.borrow_and_update().clone();
                // Guard on the live table value: a no-op reload (same
                // SET — order-insensitive, matching the documented
                // `federation_reload_applied` semantics) neither
                // re-applies nor bumps the counter.
                if !federated_prefix_sets_eq(&want, &next_hop_table.federated_prefixes()) {
                    // Runner first: the config parse already enforced the
                    // cap, so this cannot fail; if it ever does
                    // (invariant broken), apply NOTHING — table + runner
                    // stay consistent on the old set — and say so loudly
                    // (L11).
                    match tree_runner.set_federated_prefixes(want.clone()).await {
                        Ok(()) => {
                            next_hop_table.set_federated_prefixes(want.clone());
                            metrics.inc_federation_reload_applied();
                            tracing::info!(
                                prefixes = want.len(),
                                "federated prefixes hot-reloaded via SIGHUP (M5); no restart, QUIC peerings intact"
                            );
                        }
                        Err(e) => tracing::error!(
                            error = %e,
                            "federated-prefix hot-reload rejected by runner — config-validation invariant broken; live set unchanged"
                        ),
                    }
                }
            }
        }
    }
    tracing::info!("run_runtime: external shutdown received; draining");

    // Fire internal shutdown to accept_loop + bootstrap_loop + the
    // runner's own tasks.
    let _ = runtime_shutdown_tx.send(());

    // Close the QUIC endpoint so in-flight connections wind down +
    // future accept()s return None.
    endpoint.close(0, b"prudent-meshd runtime shutdown");

    // Join sub-tasks with a budget (ADR-0069 §7) — a wedged peer
    // connection shouldn't prevent daemon exit. `outbound_loop` is
    // abort()ed explicitly here because it does not respond to the
    // runtime broadcast (see spawn-site comment); the timeout
    // protects against a wedged TUN-read.
    outbound_handle.abort();
    let _ = tokio::time::timeout(RUNTIME_SHUTDOWN_BUDGET, async {
        let _ = accept_handle.await;
        let _ = bootstrap_handle.await;
        let _ = outbound_handle.await;
    })
    .await;

    // ADR-0075: stop the revocation-sweep task and release its runner
    // Arc clone, then drop the local runner Arc so the runner's Drop
    // aborts its event/tick subtasks (F4 ordering).
    #[cfg(feature = "admission-trust")]
    if let Some(h) = revocation_sweep_handle {
        h.abort();
        let _ = h.await;
    }
    #[cfg(feature = "admission-trust")]
    if let Some(h) = revocation_poll_handle {
        h.abort();
        let _ = h.await;
    }
    drop(tree_runner);

    tracing::info!("run_runtime: drained; returning");
    Ok(())
}

/// Mid-session revocation-eviction sweep (ADR-0075, issue #11).
///
/// Watches the revocation signal; on each change, evicts every
/// currently-connected peer whose thumbprint is now revoked via
/// [`crate::routing::runner::TreeRunner::disconnect_revoked`]. Exits on
/// the runtime shutdown broadcast, or when the signal sender is dropped
/// (no revocation source wired — the dormant production state today).
#[cfg(feature = "admission-trust")]
async fn revocation_sweep_loop(
    runner: Arc<crate::routing::runner::TreeRunner>,
    mut revoked_rx: watch::Receiver<Arc<std::collections::HashSet<PubkeyThumbprint>>>,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.recv() => return,
            changed = revoked_rx.changed() => {
                if changed.is_err() {
                    // Sender dropped: no revocation source (dormant). Done.
                    return;
                }
                let revoked = revoked_rx.borrow_and_update().clone();
                if revoked.is_empty() {
                    continue;
                }
                let evicted = runner.disconnect_revoked(&revoked).await;
                if evicted > 0 {
                    tracing::info!(
                        evicted,
                        "revocation sweep: disconnected revoked peer(s) (ADR-0075)"
                    );
                }
            }
        }
    }
}

/// M4.2b: default RevocationPoller cadence — 30 s, matching the steady-state
/// anti-entropy interval. A revoked member is evicted within one poll period
/// of the operator updating the snapshot file (plus the sweep latency).
pub const REVOCATION_POLL_INTERVAL_MS: u64 = 30_000;

/// M4.2b (ADR-0080 / ADR-0024): the production revocation **source**. Replaces
/// the dormant `revoked_tx.closed()` holder with a real
/// [`RevocationPoller`](prudent_admission::agents::RevocationPoller) driven off
/// the live status source (a file-backed provider that re-reads the snapshot
/// each fetch — M4.2a). On each tick it:
///
/// 1. reconciles the poller registry with the [`AdmittedMemberRegistry`] the
///    admission chokepoint populates — register new, unregister gone;
/// 2. polls the status source ([`RevocationPoller::tick`]), which fetches each
///    referenced bucket, drops expired members, and computes the newly-revoked
///    **delta**;
/// 3. publishes any non-empty delta on `revoked_tx`, which feeds
///    `revocation_sweep_loop` → `disconnect_revoked` (the eviction sink).
///
/// Determinism (L18/L26): the tick cadence uses `tokio::time::interval` (the
/// madsim cfg-split virtual clock under the determinism lane — though this
/// module is `#[cfg(not(madsim))]` today) and `now_ms` comes from the
/// caller-supplied [`Clock`](prudent_core::clock::Clock), never
/// `SystemTime::now()`.
#[cfg(feature = "admission-trust")]
async fn revocation_poll_loop(
    admitted_members: AdmittedMemberRegistry,
    provider: Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
    revoked_tx: watch::Sender<Arc<std::collections::HashSet<PubkeyThumbprint>>>,
    clock: Arc<dyn prudent_core::clock::Clock>,
    poll_interval: Duration,
    metrics: Arc<MeshMetrics>,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    use prudent_admission::agents::{PollerConfig, RevocationPoller};

    let (poller, _initial) = RevocationPoller::new(
        provider,
        PollerConfig {
            interval: poll_interval,
            ..Default::default()
        },
        Arc::clone(&clock),
    );

    // Thumbprints currently registered with the poller — so we know which to
    // unregister when a peer leaves the live admitted set.
    let mut registered: std::collections::HashMap<
        PubkeyThumbprint,
        prudent_admission::agents::MemberView,
    > = std::collections::HashMap::new();
    // The last inactive (revoked-or-expired) set we published, so we only
    // wake the sweep when the set actually changes (see below).
    let mut last_published: std::collections::HashSet<PubkeyThumbprint> =
        std::collections::HashSet::new();

    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.recv() => return,
            _ = ticker.tick() => {
                let time = prudent_core::clock::DecisionTime::new(clock.clone());

                // Reconcile the poller registry with the admitted-member set.
                // A poisoned lock must NOT be read as "no members" — that
                // would unregister every tracked member below and silently
                // halt all revocation enforcement. Skip this tick's
                // reconciliation instead (bump the L28 counter) and retry on
                // the next tick, keeping the poller's prior registry intact.
                let views: Vec<prudent_admission::agents::MemberView> =
                    match admitted_members.lock() {
                        Ok(reg) => reg.values().cloned().collect(),
                        Err(_) => {
                            metrics.inc_revocation_poll_failed();
                            tracing::warn!(
                                "revocation poll: admitted_members lock poisoned; \
                                 skipping reconciliation this tick"
                            );
                            continue;
                        }
                    };
                let current: std::collections::HashSet<PubkeyThumbprint> =
                    views.iter().map(|v| v.subject_pubkey_thumbprint).collect();
                // A reconnect may replace its VC/status reference without an
                // intervening empty registry tick. Re-register changed views;
                // unchanged entries still avoid the poller's issuer rescan.
                for view in views {
                    let thumb = view.subject_pubkey_thumbprint;
                    if registered.get(&thumb) == Some(&view) {
                        continue;
                    }
                    match poller.register_member(view.clone()) {
                        Ok(()) => {
                            registered.insert(thumb, view);
                        }
                        Err(e) => {
                            // A rejected registration (poller cap) means this
                            // peer is untracked and cannot be evicted — a
                            // silent-drop path, so make it visible (L28).
                            metrics.inc_revocation_poll_failed();
                            tracing::warn!(?e, "revocation poll: register_member failed");
                        }
                    }
                }
                let gone: Vec<PubkeyThumbprint> =
                    registered.keys().filter(|thumb| !current.contains(thumb)).copied().collect();
                for thumb in gone {
                    poller.unregister_member(&thumb);
                    registered.remove(&thumb);
                }

                // Poll the live status source and publish the FULL set of
                // registered-but-inactive (revoked or expired) thumbprints —
                // not the poller's one-shot active->inactive delta.
                //
                // The delta drops a thumbprint after emitting it once, so a
                // peer revoked before it ever entered the active set (revoked
                // within one poll interval of admission) would never appear in
                // any delta and never be evicted. Publishing the cumulative
                // inactive set instead is idempotent (`disconnect_revoked`
                // filters against the live `direct_peers`) and self-healing:
                // a coalesced/lost watch update is recovered on the next tick
                // because an inactive member stays in the set until it leaves
                // `registered` (i.e. disconnects). We only send when the set
                // is non-empty AND changed, so a steady state doesn't wake the
                // sweep every tick.
                match poller.tick_async(time).await {
                    Ok(state) => {
                        let active: std::collections::HashSet<PubkeyThumbprint> = state
                            .members
                            .iter()
                            .map(|v| v.subject_pubkey_thumbprint)
                            .collect();
                        let inactive: std::collections::HashSet<PubkeyThumbprint> =
                            registered.keys().filter(|thumb| !active.contains(thumb)).copied().collect();
                        if inactive != last_published {
                            if !inactive.is_empty() {
                                tracing::info!(
                                    count = inactive.len(),
                                    "revocation poll: publishing revoked/expired set to the sweep"
                                );
                                // Feed the sweep. An `Err` means every receiver
                                // dropped (runtime shutting down) — stop.
                                if revoked_tx.send(Arc::new(inactive.clone())).is_err() {
                                    return;
                                }
                            }
                            last_published = inactive;
                        }
                    }
                    Err(e) => {
                        // A failed tick (e.g. an un-fetchable status bucket)
                        // means NO revocation is applied this cycle — a
                        // silent-drop path made visible per L28.
                        metrics.inc_revocation_poll_failed();
                        tracing::warn!(?e, "revocation poll: tick failed");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(thumb: u8, addr: &str) -> BootstrapCandidate {
        BootstrapCandidate {
            thumbprint: PubkeyThumbprint([thumb; 32]),
            address: addr.parse().unwrap(),
            source: crate::bootstrap::BootstrapSource::Mdns,
        }
    }

    /// `merge_candidate` (Topology 2 mDNS self-assembly): inserts new peers,
    /// dedups addresses, skips self, and caps addresses per peer (L7).
    #[test]
    fn merge_candidate_dedups_skips_self_and_caps_addresses() {
        let self_thumb = PubkeyThumbprint([0xaa; 32]);
        let one = PubkeyThumbprint([0x01; 32]);
        let mut eligible: HashMap<PubkeyThumbprint, BootstrapPeer> = HashMap::new();

        // New peer => inserted.
        assert!(merge_candidate(
            &mut eligible,
            cand(0x01, "[fd00::1]:16384"),
            self_thumb
        ));
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[&one].addresses.len(), 1);

        // Same peer + same address => no-op.
        assert!(!merge_candidate(
            &mut eligible,
            cand(0x01, "[fd00::1]:16384"),
            self_thumb
        ));
        assert_eq!(eligible[&one].addresses.len(), 1);

        // Same peer + new address => appended.
        assert!(merge_candidate(
            &mut eligible,
            cand(0x01, "[fd00::2]:16384"),
            self_thumb
        ));
        assert_eq!(eligible[&one].addresses.len(), 2);

        // Self => skipped.
        assert!(!merge_candidate(
            &mut eligible,
            cand(0xaa, "[fd00::9]:16384"),
            self_thumb
        ));
        assert_eq!(eligible.len(), 1);

        // Per-peer address cap (L7).
        for i in 0..(crate::bootstrap::MAX_ADDRESSES_PER_PEER as u16 + 5) {
            merge_candidate(
                &mut eligible,
                cand(0x01, &format!("[fd00::a{i:x}]:16384")),
                self_thumb,
            );
        }
        assert_eq!(
            eligible[&one].addresses.len(),
            crate::bootstrap::MAX_ADDRESSES_PER_PEER
        );
    }

    /// `merge_candidate` caps the total eligible-peer count (L7) so a hostile
    /// mDNS responder can't grow the set unboundedly.
    #[test]
    fn merge_candidate_caps_total_peers() {
        let self_thumb = PubkeyThumbprint([0xff; 32]);
        let mut eligible: HashMap<PubkeyThumbprint, BootstrapPeer> = HashMap::new();
        for i in 0..crate::bootstrap::MAX_BOOTSTRAP_PEERS {
            let mut t = [0u8; 32];
            t[0] = (i & 0xff) as u8;
            t[1] = (i >> 8) as u8;
            let c = BootstrapCandidate {
                thumbprint: PubkeyThumbprint(t),
                address: "[fd00::1]:1".parse().unwrap(),
                source: crate::bootstrap::BootstrapSource::Mdns,
            };
            merge_candidate(&mut eligible, c, self_thumb);
        }
        assert_eq!(eligible.len(), crate::bootstrap::MAX_BOOTSTRAP_PEERS);
        // A further distinct peer is rejected at the cap.
        assert!(!merge_candidate(
            &mut eligible,
            cand(0x7e, "[fd00::2]:1"),
            self_thumb
        ));
        assert_eq!(eligible.len(), crate::bootstrap::MAX_BOOTSTRAP_PEERS);
    }

    /// `QuicPeerLinks` register/get/unregister round-trip without
    /// needing a real QUIC connection. Uses an `UnknownPeer`-path
    /// fixture so the test is independent of `quinn` plumbing.
    #[test]
    fn quic_peer_links_register_get_unregister_round_trip() {
        let links = QuicPeerLinks::new(prudent_core::address::NetworkGid::new([0; 5]));
        assert!(links.is_empty());
        assert_eq!(links.len(), 0);

        let peer = PubkeyThumbprint([0x11; 32]);
        let ipv6 = prudent_core::address::Ipv6Address([0u8; 16]);
        assert!(links.get(peer).is_none());
        assert!(links.get_by_ipv6(ipv6).is_none());

        // `register`/`get`/`unregister` with real PeerConnection
        // values are exercised in `tests/runtime_quic_delivery.rs`
        // where two endpoints complete a real handshake. The
        // empty-side assertions above guard the registry's lock +
        // bookkeeping in isolation.
    }

    /// `QuicDelivery::send_frame` returns `UnknownPeer` when the
    /// target thumbprint is not registered. Exercises the cheap
    /// failure path without needing a real connection.
    #[test]
    fn quic_delivery_returns_unknown_peer_when_empty() {
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let metrics = Arc::new(MeshMetrics::new());
        let delivery = QuicDelivery::new(Arc::clone(&links), Arc::clone(&metrics));

        let peer = PubkeyThumbprint([0x42; 32]);
        let frame = RoutingFrame::AemPinSketch(bytes::Bytes::from_static(b"x"));
        let result = delivery.send_frame(peer, frame);
        match result {
            Err(DeliveryError::UnknownPeer { peer: p }) => assert_eq!(p, peer),
            other => panic!("expected UnknownPeer, got {other:?}"),
        }
    }

    /// `DirectPeersNextHopTable::lookup` returns `Local` for the
    /// self-address branch even when no peers are registered.
    /// Exercises the cheapest branch in isolation.
    #[test]
    fn direct_peers_table_returns_local_for_self_address() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let self_addr = prudent_core::address::Ipv6Address([0xfd; 16]);
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let table = DirectPeersNextHopTable::new(self_addr, links);
        assert_eq!(table.lookup(self_addr), NextHopDecision::Local);
        assert_eq!(table.self_address(), self_addr);
    }

    /// Unknown destination (not self, not in `peer_links`) → `Drop`
    /// from the lookup itself. The L11 visibility (the data-plane
    /// forwarder's `forwarding_drop_total` counter) is asserted in
    /// the integration tests where `dispatch` is exercised against
    /// this lookup (see `tests/runtime_outbound_loop.rs` and
    /// `tests/runtime_ping6.rs`); this unit test pins the pure-
    /// lookup contract only.
    #[test]
    fn direct_peers_table_returns_drop_for_unknown_destination() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let self_addr = prudent_core::address::Ipv6Address([0xfd; 16]);
        let other = prudent_core::address::Ipv6Address([0xfe; 16]);
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let table = DirectPeersNextHopTable::new(self_addr, links);
        assert_eq!(table.lookup(other), NextHopDecision::Drop);
    }

    /// ADR-0077: a gateway node egresses an unknown (non-member)
    /// destination locally — never forwarding it (loop guard 1).
    #[test]
    fn direct_peers_table_gateway_egresses_unknown_destination() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let self_addr = prudent_core::address::Ipv6Address([0xfd; 16]);
        let internet = prudent_core::address::Ipv6Address([0x20; 16]);
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let table = DirectPeersNextHopTable::with_gateway(
            self_addr,
            links,
            crate::peer::PeerTable::arc(),
            true, // this node IS a gateway
            MeshMetrics::arc(),
        );
        assert_eq!(table.lookup(internet), NextHopDecision::Egress);
        // Self still routes Local.
        assert_eq!(table.lookup(self_addr), NextHopDecision::Local);
    }

    /// ADR-0077: a non-gateway node with no known gateway drops an
    /// unknown destination and bumps the dedicated counter (L11).
    #[test]
    fn direct_peers_table_no_gateway_known_drops_with_counter() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let self_addr = prudent_core::address::Ipv6Address([0xfd; 16]);
        let internet = prudent_core::address::Ipv6Address([0x20; 16]);
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let metrics = MeshMetrics::arc();
        let table = DirectPeersNextHopTable::with_gateway(
            self_addr,
            links,
            crate::peer::PeerTable::arc(), // empty → no gateway known
            false,                         // not a gateway
            Arc::clone(&metrics),
        );
        assert_eq!(table.lookup(internet), NextHopDecision::Drop);
        assert_eq!(metrics.gateway_no_gateway_known_drop_total(), 1);
    }

    /// ADR-0077 regression: a destination inside this mesh's own
    /// `fd[GID]::/48` ULA that we hold no route to MUST be dropped with
    /// the dedicated `mesh_no_route_drop` counter — never egressed toward
    /// the uplink. Even a gateway node, which egresses genuine internet
    /// destinations, must NOT egress an in-mesh ULA (that would leak the
    /// ULA toward the internet AND fail to deliver).
    #[test]
    fn direct_peers_table_gateway_drops_unrouted_mesh_local_not_egress() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let gid = prudent_core::address::NetworkGid::new([0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        // self + an unrouted member both inside fd[GID]::/48.
        let self_addr = prudent_core::address::Ipv6Address([
            0xfd, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        let mesh_peer = prudent_core::address::Ipv6Address([
            0xfd, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ]);
        let links = Arc::new(QuicPeerLinks::new(gid));
        let metrics = MeshMetrics::arc();
        let table = DirectPeersNextHopTable::with_gateway(
            self_addr,
            links,
            crate::peer::PeerTable::arc(),
            true, // gateway — would Egress an *internet* dest
            Arc::clone(&metrics),
        );
        assert_eq!(table.lookup(mesh_peer), NextHopDecision::Drop);
        assert_eq!(metrics.mesh_no_route_drop_total(), 1);
        assert_eq!(metrics.gateway_egress_total(), 0);
        // A genuine internet dest (prefix ≠ fd[GID]) still egresses.
        let internet = prudent_core::address::Ipv6Address([0x20; 16]);
        assert_eq!(table.lookup(internet), NextHopDecision::Egress);
    }

    /// ADR-0077 regression: a non-gateway client must also drop an
    /// unrouted in-mesh ULA rather than forward it toward a gateway.
    #[test]
    fn direct_peers_table_client_drops_unrouted_mesh_local() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let gid = prudent_core::address::NetworkGid::new([0x01, 0x02, 0x03, 0x04, 0x05]);
        let self_addr = prudent_core::address::Ipv6Address([
            0xfd, 0x01, 0x02, 0x03, 0x04, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        let mesh_peer = prudent_core::address::Ipv6Address([
            0xfd, 0x01, 0x02, 0x03, 0x04, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
        ]);
        let links = Arc::new(QuicPeerLinks::new(gid));
        let metrics = MeshMetrics::arc();
        let table = DirectPeersNextHopTable::with_gateway(
            self_addr,
            links,
            crate::peer::PeerTable::arc(),
            false, // client
            Arc::clone(&metrics),
        );
        assert_eq!(table.lookup(mesh_peer), NextHopDecision::Drop);
        assert_eq!(metrics.mesh_no_route_drop_total(), 1);
        // Not counted as "no gateway known" — it never reached that path.
        assert_eq!(metrics.gateway_no_gateway_known_drop_total(), 0);
    }

    /// ADR-0077 hot-reload: `set_gateway` flips the live table's role in
    /// place — the same object the data-plane forwarder loops hold — so a
    /// non-member destination switches `Drop` (client, no gateway known)
    /// ↔ `Egress` (gateway) with no reconstruction. This is the in-process
    /// equivalent of the SIGHUP config-reload path; the daemon-level
    /// end-to-end is `tests/runtime_ping6.rs`.
    #[test]
    fn direct_peers_table_set_gateway_flips_egress_in_place() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let self_addr = prudent_core::address::Ipv6Address([0xfd; 16]);
        let internet = prudent_core::address::Ipv6Address([0x20; 16]);
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let metrics = MeshMetrics::arc();
        let table = DirectPeersNextHopTable::with_gateway(
            self_addr,
            links,
            crate::peer::PeerTable::arc(), // empty → no gateway known
            false,                         // start as a client
            Arc::clone(&metrics),
        );
        // Client, no gateway known → Drop.
        assert!(!table.is_gateway());
        assert_eq!(table.lookup(internet), NextHopDecision::Drop);

        // Hot-promote to gateway → the very next lookup egresses.
        table.set_gateway(true);
        assert!(table.is_gateway());
        assert_eq!(table.lookup(internet), NextHopDecision::Egress);

        // Hot-demote back to client → drops again (uplink went away).
        table.set_gateway(false);
        assert!(!table.is_gateway());
        assert_eq!(table.lookup(internet), NextHopDecision::Drop);
        // Self always routes Local regardless of role.
        assert_eq!(table.lookup(self_addr), NextHopDecision::Local);
    }

    /// M5: build a carrier `PeerAdvertisement` for the federation
    /// tests (mirrors the peer-table test helper; the daemon table
    /// reads carriers from the shared `PeerTable`).
    #[cfg(test)]
    fn carrier_advert(
        seed: u8,
        prefixes: Vec<prudent_core::address::Ipv6Prefix>,
    ) -> prudent_core::routing::PeerAdvertisement {
        let (ks, _) = prudent_core::identity::derive_keyset_from_seed([seed; 32]);
        let kb: prudent_core::identity::KeySetBytes = (&ks).into();
        let mut addr = [0u8; 16];
        addr[0] = 0xFD;
        addr[15] = seed;
        prudent_core::routing::PeerAdvertisement {
            node_pubkey_thumbprint: ks.thumbprint().0,
            node_keyset: kb,
            node_address: prudent_core::address::Ipv6Address::new(addr),
            tree_coord: prudent_core::routing::TreeCoordinate {
                root_pubkey_thumbprint: [0xAA; 32],
                root_sequence: 1,
                path: vec![1],
            },
            neighbor_count: 1,
            uptime_ms: 0,
            advertised_at: 1_000,
            is_gateway: false,
            federated_prefixes: prefixes,
        }
    }

    /// M5 / ADR-0082: federation owns ULA space. A ULA destination
    /// inside one of THIS node's own federated prefixes resolves to
    /// `FederationEgress`; a ULA with NO coverage anywhere DROPS with
    /// the dedicated `ula_no_route_drop` counter — it never reaches the
    /// internet-gateway `Egress`, even on a gateway node (a ULA is not
    /// internet-routable; egressing it would leak it toward the uplink
    /// and silently fail to deliver). `set_federated_prefixes`
    /// hot-swaps the live table in place, mirroring `set_gateway`.
    #[test]
    fn direct_peers_table_self_prefix_federation_egresses_and_unrouted_ula_drops() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let self_addr = prudent_core::address::Ipv6Address([0xfd; 16]);
        let fed_dest = prudent_core::address::Ipv6Address([
            0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ]);
        let fed_pfx = prudent_core::address::Ipv6Prefix::new(
            [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        )
        .expect("prefix");
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let metrics = MeshMetrics::arc();
        let table = DirectPeersNextHopTable::with_gateway(
            self_addr,
            links,
            crate::peer::PeerTable::arc(),
            true, // internet gateway too — ULA space is still off-limits
            Arc::clone(&metrics),
        );
        // No coverage anywhere → the foreign ULA DROPS (never Egress),
        // with the dedicated counter (ADR-0082).
        assert_eq!(table.lookup(fed_dest), NextHopDecision::Drop);
        assert_eq!(metrics.ula_no_route_drop_total(), 1);
        assert_eq!(metrics.gateway_egress_total(), 0);
        // Hot-supply the federation prefix → the very next lookup
        // federation-egresses instead.
        table.set_federated_prefixes(vec![fed_pfx]);
        assert_eq!(table.federated_prefixes(), vec![fed_pfx]);
        assert_eq!(table.lookup(fed_dest), NextHopDecision::FederationEgress);
        // Hot-remove → back to the unrouted-ULA drop (still never Egress).
        table.set_federated_prefixes(Vec::new());
        assert_eq!(table.lookup(fed_dest), NextHopDecision::Drop);
        assert_eq!(metrics.ula_no_route_drop_total(), 2);
        // A genuine (global-unicast) internet destination still egresses
        // throughout — the ULA bound is per-destination, not a mode.
        let internet = prudent_core::address::Ipv6Address([0x20; 16]);
        assert_eq!(table.lookup(internet), NextHopDecision::Egress);
    }

    /// M5 leak guard: a destination covered by a KNOWN carrier's
    /// federated prefix whose link is not live MUST drop with the
    /// dedicated counter — never fall back to the internet gateway
    /// (`Egress`), even on a gateway node. A peer-network ULA is not
    /// internet-routable; egressing it would leak it toward the uplink
    /// and silently fail to deliver.
    #[test]
    fn direct_peers_table_federated_dest_without_live_carrier_drops_never_egresses() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let self_addr = prudent_core::address::Ipv6Address([0xfd; 16]);
        let fed_dest = prudent_core::address::Ipv6Address([
            0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ]);
        let fed_pfx = prudent_core::address::Ipv6Prefix::new(
            [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        )
        .expect("prefix");
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let peer_table = crate::peer::PeerTable::arc();
        // The carrier advertised the covering prefix but holds no live
        // link (nothing registered in `links`).
        let _ = peer_table.update_from_advert(&carrier_advert(0x42, vec![fed_pfx]), 1_000);
        let metrics = MeshMetrics::arc();
        let table = DirectPeersNextHopTable::with_gateway(
            self_addr,
            links,
            peer_table,
            true, // gateway — would Egress a genuine internet dest
            Arc::clone(&metrics),
        );
        assert_eq!(table.lookup(fed_dest), NextHopDecision::Drop);
        assert_eq!(metrics.federation_no_carrier_drop_total(), 1);
        assert_eq!(metrics.gateway_egress_total(), 0);
        // A genuine internet dest still egresses (the federation match
        // is per-destination, not a global mode switch).
        let internet = prudent_core::address::Ipv6Address([0x20; 16]);
        assert_eq!(table.lookup(internet), NextHopDecision::Egress);
    }

    /// M5.1c: the hot-reload no-op guard is SET-semantic — a
    /// reorder-only edit of `federated_prefixes` is not a change (so it
    /// neither re-applies nor bumps `federation_reload_applied`, per the
    /// metric doc), while an added/removed prefix is.
    #[test]
    fn federated_prefix_sets_eq_is_order_insensitive() {
        let a = prudent_core::address::Ipv6Prefix::new(
            [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        )
        .expect("prefix");
        let b = prudent_core::address::Ipv6Prefix::new(
            [0xfd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        )
        .expect("prefix");
        // Same set, different order → equal (no-op reload).
        assert!(federated_prefix_sets_eq(&[a, b], &[b, a]));
        assert!(federated_prefix_sets_eq(&[], &[]));
        // Different membership / cardinality → not equal (real change).
        assert!(!federated_prefix_sets_eq(&[a], &[a, b]));
        assert!(!federated_prefix_sets_eq(&[a], &[b]));
    }

    /// M5 security guard: a broad federated advert (`::/0`) from a peer
    /// must NOT capture a globally-routable internet destination.
    /// Federation is bounded to ULA space (`fc00::/7`), so an internet
    /// dest bypasses `federation_lookup` entirely and a gateway still
    /// egresses it — a single advert cannot hijack (nor, once the
    /// carrier link drops, blackhole) the whole mesh's internet egress.
    #[test]
    fn direct_peers_table_broad_federated_advert_never_captures_internet_egress() {
        use crate::data_plane::next_hop::{NextHopDecision, NextHopTable};
        let self_addr = prudent_core::address::Ipv6Address([0xfd; 16]);
        // The whole address space, advertised as a federated prefix.
        let default_route =
            prudent_core::address::Ipv6Prefix::new([0u8; 16], 0).expect("::/0 is a valid prefix");
        let links = Arc::new(QuicPeerLinks::new(prudent_core::address::NetworkGid::new(
            [0; 5],
        )));
        let peer_table = crate::peer::PeerTable::arc();
        let _ = peer_table.update_from_advert(&carrier_advert(0x42, vec![default_route]), 1_000);
        let metrics = MeshMetrics::arc();
        let table = DirectPeersNextHopTable::with_gateway(
            self_addr,
            links,
            peer_table,
            true, // internet gateway
            Arc::clone(&metrics),
        );
        // A genuine (global-unicast) internet destination still egresses
        // locally — the broad advert did not capture it.
        let internet = prudent_core::address::Ipv6Address([0x20; 16]);
        assert_eq!(table.lookup(internet), NextHopDecision::Egress);
        // Federation neither routed toward the advertiser nor
        // no-carrier-dropped it: the internet dest never entered the
        // federation path at all.
        assert_eq!(metrics.federation_selected_total(), 0);
        assert_eq!(metrics.federation_no_carrier_drop_total(), 0);
    }

    // `Forward` branch — directly verifying the `get_by_ipv6` path
    // against a registered peer needs a real `PeerConnection`, which
    // lives in `tests/runtime_accept_loop.rs` post-3-D.3b.0 where the
    // dual-index assertions also live. This unit test just confirms
    // the lookup matches the construction parameters; the live
    // `Forward(dest)` semantic is exercised end-to-end by the ping6
    // test landing in 3-D.3b.4. The same posture applies to the M5
    // federation `Forward`-toward-a-live-carrier branch (the
    // no-live-carrier Drop above exercises the live-link filter).

    /// `translate_received_frame` routes each opaque-Bytes variant
    /// straight through without re-decoding, and drops `Data` for
    /// 3-D.3a.2 scope.
    #[test]
    fn translate_received_frame_routes_bytes_variants_and_drops_data() {
        let metrics = MeshMetrics::new();

        let body = bytes::Bytes::from_static(b"x");

        match translate_received_frame(ReceivedFrame::RevocationMutation(body.clone()), &metrics) {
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
        match translate_received_frame(ReceivedFrame::Group(body.clone()), &metrics) {
            Some(RoutingFrame::Group(b)) => assert_eq!(b, body),
            other => panic!("expected Group, got {other:?}"),
        }

        // Data is dropped in 3-D.3a.2 (forwarder lands in 3-D.3b).
        assert!(
            translate_received_frame(ReceivedFrame::Data(body), &metrics).is_none(),
            "Data dropped pending 3-D.3b data-plane wiring"
        );
    }

    /// Jittered retry interval is always within
    /// `[base - jitter, base + jitter]` and never negative. The
    /// internal bit-arithmetic would buggily over-shift if either
    /// constant changes; pinning the contract here catches that at
    /// PR-time.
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

    /// All production_* counters are accessible via the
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

        // 3-D.3c.3: per-variant VC-negotiation failure counters
        // (L28 / `feedback_dedicated_failure_counters.md`). One
        // counter per `TrustError` runtime-observable variant; no
        // bulk rollup — operators query per-reason and alerting
        // policy fires on the specific failure shape that matters
        // (e.g. timeout DoS vs. peer-rejected staleness vs.
        // peer-vc-invalid revocation-storm).
        assert_eq!(m.production_vc_negotiation_peer_rejected_total(), 0);
        m.inc_production_vc_negotiation_peer_rejected();
        assert_eq!(m.production_vc_negotiation_peer_rejected_total(), 1);

        assert_eq!(m.production_vc_negotiation_peer_vc_invalid_total(), 0);
        m.inc_production_vc_negotiation_peer_vc_invalid();
        assert_eq!(m.production_vc_negotiation_peer_vc_invalid_total(), 1);

        assert_eq!(m.production_vc_negotiation_stream_failed_total(), 0);
        m.inc_production_vc_negotiation_stream_failed();
        assert_eq!(m.production_vc_negotiation_stream_failed_total(), 1);

        assert_eq!(m.production_vc_negotiation_codec_failed_total(), 0);
        m.inc_production_vc_negotiation_codec_failed();
        assert_eq!(m.production_vc_negotiation_codec_failed_total(), 1);

        assert_eq!(m.production_vc_negotiation_timeout_total(), 0);
        m.inc_production_vc_negotiation_timeout();
        assert_eq!(m.production_vc_negotiation_timeout_total(), 1);

        assert_eq!(m.production_vc_negotiation_connection_closed_total(), 0);
        m.inc_production_vc_negotiation_connection_closed();
        assert_eq!(m.production_vc_negotiation_connection_closed_total(), 1);

        // Review followup: dedicated encode-failure counter (kept
        // distinct from per-FrameKind send-failed aggregates per
        // `feedback_dedicated_failure_counters.md`).
        assert_eq!(m.production_envelope_encode_failed_total(), 0);
        m.inc_production_envelope_encode_failed();
        assert_eq!(m.production_envelope_encode_failed_total(), 1);
    }

    /// 3-D.3c.3 — locks in the [`TrustError`] → counter mapping per
    /// L28 / `feedback_dedicated_failure_counters.md`. Every variant
    /// `vc_negotiate` can return at the gate site bumps a distinct
    /// counter; the test fails if a refactor collapses two variants
    /// onto the same counter (which would taint operator alerting
    /// on a specific failure shape). `NotApplicable` and
    /// `DirectPeerCapReached` MUST NOT bump any counter — they are
    /// dispatch logic bugs at the gate site, logged at error
    /// rather than counted (counting them would inflate the
    /// dispatch-bug case into the named-failure counters).
    #[cfg(feature = "admission-trust")]
    #[test]
    fn bump_vc_negotiation_counter_routes_each_trust_error_to_its_own_bucket() {
        use crate::trust::TrustError;

        // Build a fresh registry per arm so the assertion is
        // unambiguous: only the named counter is non-zero.
        fn assert_bump_increments_only<F: Fn(&MeshMetrics)>(err: TrustError, expect: F) {
            let m = MeshMetrics::new();
            bump_vc_negotiation_counter(&m, &err);
            expect(&m);
            // Negative invariant: NO other vc_negotiation_* counter
            // should fire on the same dispatch.
            let total = m.production_vc_negotiation_peer_rejected_total()
                + m.production_vc_negotiation_peer_vc_invalid_total()
                + m.production_vc_negotiation_stream_failed_total()
                + m.production_vc_negotiation_codec_failed_total()
                + m.production_vc_negotiation_timeout_total()
                + m.production_vc_negotiation_connection_closed_total();
            assert_eq!(
                total, 1,
                "exactly one vc_negotiation counter must fire per TrustError"
            );
        }

        assert_bump_increments_only(TrustError::PeerRejected { reason: "x".into() }, |m| {
            assert_eq!(m.production_vc_negotiation_peer_rejected_total(), 1)
        });
        assert_bump_increments_only(TrustError::PeerVcInvalid, |m| {
            assert_eq!(m.production_vc_negotiation_peer_vc_invalid_total(), 1)
        });
        assert_bump_increments_only(TrustError::Stream("io".into()), |m| {
            assert_eq!(m.production_vc_negotiation_stream_failed_total(), 1)
        });
        assert_bump_increments_only(TrustError::Codec("decode".into()), |m| {
            assert_eq!(m.production_vc_negotiation_codec_failed_total(), 1)
        });
        assert_bump_increments_only(TrustError::Timeout, |m| {
            assert_eq!(m.production_vc_negotiation_timeout_total(), 1)
        });
        assert_bump_increments_only(TrustError::ConnectionClosed, |m| {
            assert_eq!(m.production_vc_negotiation_connection_closed_total(), 1)
        });

        // Dispatch-bug variants: counters must STAY at zero. The
        // helper logs at error so operators see the dispatch
        // regression, but we deliberately do NOT count it under any
        // named failure bucket (would taint per-reason alerting).
        for dispatch_bug in [TrustError::NotApplicable, TrustError::DirectPeerCapReached] {
            let m = MeshMetrics::new();
            bump_vc_negotiation_counter(&m, &dispatch_bug);
            assert_eq!(m.production_vc_negotiation_peer_rejected_total(), 0);
            assert_eq!(m.production_vc_negotiation_peer_vc_invalid_total(), 0);
            assert_eq!(m.production_vc_negotiation_stream_failed_total(), 0);
            assert_eq!(m.production_vc_negotiation_codec_failed_total(), 0);
            assert_eq!(m.production_vc_negotiation_timeout_total(), 0);
            assert_eq!(m.production_vc_negotiation_connection_closed_total(), 0);
        }
    }
}

#[cfg(test)]
#[path = "test_support.rs"]
mod test_support;

#[cfg(test)]
#[path = "ownership_tests.rs"]
mod ownership_tests;

#[cfg(all(test, feature = "admission-trust"))]
#[path = "role_withdrawal_tests.rs"]
mod role_withdrawal_tests;
