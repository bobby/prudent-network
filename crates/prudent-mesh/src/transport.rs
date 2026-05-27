//! Transport-layer types + traits for the mesh routing surface.
//!
//! Relocated from `prudent-sim::peer` + `prudent-sim::transport` per
//! ADR-0070 Wave B.1. The previous arrangement had `prudent-mesh`
//! (production runtime) depending on `prudent-sim` (dev/test actor
//! framework) for these types, which inverted the intended layering.
//! After this commit:
//!
//! - These types live here as their canonical home.
//! - `prudent-sim::peer` + `prudent-sim::transport` re-export them
//!   so existing `use prudent_sim::peer::{TransportEvent, ...}`
//!   imports keep compiling unchanged.
//! - `prudent-mesh`'s Cargo.toml drops `prudent-sim` from
//!   `[dependencies]` and moves it to `[dev-dependencies]`; sim now
//!   depends on mesh (the correct direction).
//!
//! **Wave B.1 scope.** Pure relocation; no semantic change. Wave B.2
//! adds the new `PeerDelivery` trait + `RegistryDelivery` adapter
//! and migrates `TreeRunner` to use them.

use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use thiserror::Error;
use tokio::sync::mpsc;

use prudent_core::PubkeyThumbprint;

// ===== Inbound transport event (mailbox-bound) ==========================

/// Inbound transport event delivered to a runner via its mailbox.
/// Generic over the runner-chosen frame type so the framework stays
/// decoupled from any concrete protocol surface.
#[derive(Clone, Debug)]
pub enum TransportEvent<F> {
    /// A new peer has come up. Carries the peer's thumbprint so the
    /// runner can insert it into its peer map.
    ///
    /// SECURITY: in the in-process `VirtualTransport` the thumbprint is
    /// supplied by the test wiring (trusted). The production daemon's
    /// accept loop derives this from the peer's authenticated hybrid-TLS
    /// identity — never from frame-body metadata.
    PeerUp(PubkeyThumbprint),
    /// An existing peer has gone down. The runner should evict it.
    PeerDown(PubkeyThumbprint),
    /// An inbound frame from `from`.
    ///
    /// SECURITY: `from` is **sender-asserted** by the transport
    /// implementation. For the in-process `VirtualTransport` that's
    /// the owning actor's `self_thumb` — trustworthy because every
    /// actor owns one transport. For QUIC transports, `from` MUST be
    /// derived from the underlying connection's authenticated
    /// hybrid-TLS peer identity — NEVER read out of the frame body —
    /// or a hostile peer could spoof another node's thumbprint and
    /// poison the runner's root election.
    Frame { from: PubkeyThumbprint, frame: F },
}

// ===== Errors ============================================================

/// Errors returned by [`PeerTransport::send`] / [`PeerTransport::try_send`].
///
/// L11: every variant is a surfaced error, never a silent drop. The
/// caller decides whether to log, retry, or surface upward.
#[derive(Debug, Error)]
pub enum TransportError {
    /// The peer's mailbox is full (`try_send` non-blocking path). At
    /// scale this can cascade into storms if a single actor is slow;
    /// callers should treat repeated `PeerOverloaded` for the same
    /// peer as a backpressure signal.
    #[error("peer {peer:?} mailbox overloaded")]
    PeerOverloaded { peer: PubkeyThumbprint },
    /// No outbound link to this peer (peer was never wired, was
    /// unwired, or the mailbox channel is closed).
    #[error("peer {peer:?} is unreachable")]
    PeerUnreachable { peer: PubkeyThumbprint },
    /// Frame is larger than the link's advertised `wire_mtu`. Carries
    /// the offending size and the cap so the caller can surface it as
    /// a counter / metric (L11).
    #[error("encoded record size {size} exceeds peer mtu cap {max}")]
    OversizeRecord { size: usize, max: usize },
}

// ===== Async send-side trait =============================================

/// One transport-side handle. Sim's `VirtualTransport` implements
/// this; a future QUIC transport could too.
#[async_trait]
pub trait PeerTransport<F>: Send + Sync
where
    F: Clone + Send + Sync + 'static,
{
    /// Short label used in error messages / metrics.
    fn kind(&self) -> &'static str;

    /// Send `frame` to `peer`, blocking on the underlying transport's
    /// backpressure. Use for "must-deliver-or-error" paths.
    async fn send(&self, peer: PubkeyThumbprint, frame: &F) -> Result<(), TransportError>;

    /// Send `frame` to `peer` without blocking on backpressure.
    async fn try_send(&self, peer: PubkeyThumbprint, frame: &F) -> Result<(), TransportError>;

    /// Snapshot of currently-connected peers.
    fn connected_peers(&self) -> Vec<PubkeyThumbprint>;

    /// Tear down all peer connections. Implementations emit synthetic
    /// `TransportEvent::PeerDown` so the runner observes teardown
    /// like any other disconnect.
    async fn shutdown(&self);
}

// ===== In-process transport registry =====================================

/// Lookup table mapping `PubkeyThumbprint → mpsc::Sender<TransportEvent<F>>`
/// for the in-process transport. Every sim node owns one; `wire_link`
/// inserts the peer's mailbox sender so the local transport can
/// route inbound frames to the peer's mailbox.
///
/// Wrapped in `RwLock` so `wire_link` / `unwire_link` can mutate
/// concurrently with `send` / `try_send` lookups. The critical
/// sections are O(1) HashMap operations.
pub struct TransportRegistry<F>
where
    F: Clone + Send + Sync + 'static,
{
    entries: RwLock<HashMap<PubkeyThumbprint, mpsc::Sender<TransportEvent<F>>>>,
}

impl<F> TransportRegistry<F>
where
    F: Clone + Send + Sync + 'static,
{
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    /// Insert or replace the mailbox sender for `peer`.
    pub fn register(&self, peer: PubkeyThumbprint, tx: mpsc::Sender<TransportEvent<F>>) {
        self.entries
            .write()
            .expect("transport registry poisoned")
            .insert(peer, tx);
    }

    /// Look up the mailbox sender for `peer`.
    pub fn get(&self, peer: PubkeyThumbprint) -> Option<mpsc::Sender<TransportEvent<F>>> {
        self.entries
            .read()
            .expect("transport registry poisoned")
            .get(&peer)
            .cloned()
    }

    /// Remove `peer` from the registry.
    pub fn unregister(&self, peer: PubkeyThumbprint) {
        self.entries
            .write()
            .expect("transport registry poisoned")
            .remove(&peer);
    }
}

impl<F> Default for TransportRegistry<F>
where
    F: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

// ===== Wire-size hint (used by VirtualTransport MTU gate) ===============

/// MTU gate hint — implementors return the canonical wire-encoded
/// length for the frame so the in-process transport can enforce a
/// configurable `wire_mtu` cap.
pub trait FrameSize {
    /// Encoded byte length used by the MTU gate.
    fn encoded_len(&self) -> usize;
}
