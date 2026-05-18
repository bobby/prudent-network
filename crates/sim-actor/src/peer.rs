//! Peer-transport trait surface — the abstraction every transport
//! implementation (in-process [`super::transport::VirtualTransport`],
//! future QUIC + hybrid-TLS via `mesh-routing-quic`) must satisfy.
//!
//! Ported and reshaped from `sylvanfd::peer` (sylvan/sim-actor's
//! upstream). The key reshape: the trait is generic over the runner's
//! `Frame` type so sim-actor doesn't depend on `mesh-routing-core` for
//! a concrete frame type. The `should_carry()` hook from sylvan's trait
//! is dropped per ADR-0002 §3 (it existed for LoRa-specific bandwidth
//! gating that Prudent's single-tier mesh doesn't need).

use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use thiserror::Error;
use tokio::sync::mpsc;

use prudent_identity::PubkeyThumbprint;

/// Inbound transport event delivered to a [`super::runner::TreeRunnerLike`]
/// via its mailbox. Generic over the runner-chosen frame type so the
/// framework stays decoupled from any concrete protocol surface.
#[derive(Clone, Debug)]
pub enum TransportEvent<F> {
    /// A new peer has come up. Carries the peer's thumbprint so the
    /// runner can insert it into its peer map.
    ///
    /// SECURITY: in the in-process `VirtualTransport` the thumbprint is
    /// supplied by the test wiring (trusted). A future
    /// `QuicPeerTransport` MUST derive this from the peer's
    /// authenticated hybrid-TLS identity — never from frame-body
    /// metadata.
    PeerUp(PubkeyThumbprint),
    /// An existing peer has gone down. The runner should evict it.
    PeerDown(PubkeyThumbprint),
    /// An inbound frame from `from`.
    ///
    /// SECURITY: `from` is **sender-asserted** by the transport
    /// implementation. For the in-process `VirtualTransport` that's the
    /// owning actor's `self_thumb` — trustworthy because every actor
    /// owns one transport. For a future `QuicPeerTransport`, `from` MUST
    /// be derived from the underlying QUIC connection's authenticated
    /// hybrid-TLS peer identity — NEVER read out of the frame body —
    /// or a hostile peer could spoof another node's thumbprint and
    /// poison the runner's root election.
    Frame { from: PubkeyThumbprint, frame: F },
}

/// Errors returned by [`PeerTransport::send`] / [`PeerTransport::try_send`].
///
/// L11: every variant is a surfaced error, never a silent drop. The
/// caller decides whether to log, retry, or surface upward.
#[derive(Debug, Error)]
pub enum TransportError {
    /// The peer's mailbox is full (`try_send` non-blocking path). At
    /// scale this can cascade into storms if a single actor is slow;
    /// callers should treat repeated `PeerOverloaded` for the same peer
    /// as a backpressure signal.
    #[error("peer {peer:?} mailbox overloaded")]
    PeerOverloaded { peer: PubkeyThumbprint },
    /// No outbound link to this peer (peer was never wired, was
    /// unwired, or the mailbox channel is closed).
    #[error("peer {peer:?} is unreachable")]
    PeerUnreachable { peer: PubkeyThumbprint },
    /// Frame is larger than the link's advertised `wire_mtu`. Carries
    /// the offending size and the cap so the caller can surface it as
    /// a counter / metric (`feedback_make_unknown_visible`, L11).
    #[error("encoded record size {size} exceeds peer mtu cap {max}")]
    OversizeRecord { size: usize, max: usize },
}

/// One transport-side handle. Sim-actor's [`super::transport::VirtualTransport`]
/// implements this; a future `mesh-routing-quic` will implement the
/// same trait against real QUIC + hybrid TLS.
#[async_trait]
pub trait PeerTransport<F>: Send + Sync
where
    F: Clone + Send + Sync + 'static,
{
    /// Short label used in error messages / metrics. e.g. `"virtual"`,
    /// `"quic"`.
    fn kind(&self) -> &'static str;

    /// Send `frame` to `peer`, blocking on the underlying transport's
    /// backpressure. Use for "must-deliver-or-error" paths.
    async fn send(&self, peer: PubkeyThumbprint, frame: &F) -> Result<(), TransportError>;

    /// Send `frame` to `peer` without blocking on backpressure. Returns
    /// [`TransportError::PeerOverloaded`] if the peer's mailbox is
    /// full. Use for "best-effort" paths where the caller would rather
    /// drop than block.
    async fn try_send(&self, peer: PubkeyThumbprint, frame: &F) -> Result<(), TransportError>;

    /// Snapshot of currently-connected peers.
    fn connected_peers(&self) -> Vec<PubkeyThumbprint>;

    /// Tear down all peer connections. Implementations should emit
    /// synthetic [`TransportEvent::PeerDown`] events so the runner
    /// observes the teardown the same way it observes any other
    /// disconnect.
    async fn shutdown(&self);
}

/// Lookup table mapping `PubkeyThumbprint → mpsc::Sender<TransportEvent<F>>`
/// for the in-process transport. Every node owns one; `wire_link`
/// inserts the peer's mailbox sender so the local transport can route
/// inbound frames to the peer's mailbox.
///
/// Wrapped in `RwLock` so `wire_link` / `unwire_link` can mutate
/// concurrently with `send` / `try_send` lookups. The critical sections
/// are O(1) HashMap operations.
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
