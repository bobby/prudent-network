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
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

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
    /// A VC-admitted peer's internet-gateway authorization (ADR-0077).
    /// Carries whether the peer's Member-VC grants the `mesh.gateway`
    /// scope, so the runner can enforce the advert-downgrade gate: an
    /// unauthorized peer's self-signed `is_gateway = true` advert is
    /// forced to `false`.
    ///
    /// SECURITY: this closes the ADR-0077 authorization bypass. The
    /// gateway gate keys on `thumb` — the peer's **authenticated**
    /// hybrid-TLS identity from `vc_negotiate`, NOT the self-declared
    /// advert `node_pubkey_thumbprint` — so a peer cannot self-assert
    /// authorization for another identity (L15 / L8). The daemon's
    /// admission chokepoint emits this **before** the matching `PeerUp`,
    /// so `vc_gateway_authorization` is set before any advert from the
    /// peer can be ingested. Absent this event a peer is TOFU-admitted
    /// (no VC) and its signed flag is trusted as-is.
    ///
    /// Always present (the variant carries only `PubkeyThumbprint` + `bool`,
    /// no admission-trust types) so cross-crate matchers — `prudent-sim`'s
    /// runner — stay exhaustive without a passthrough feature; only the
    /// runner's *handling* of it (writing the `admission-trust`-gated
    /// `vc_gateway_authorization` map) is feature-gated. Only the daemon's
    /// admission path constructs it, and only under `admission-trust`.
    VcGatewayAuthorization {
        /// The peer's authenticated L15 thumbprint (from `vc_negotiate`).
        thumb: PubkeyThumbprint,
        /// Whether the VC's `effective_capabilities` include `mesh.gateway`.
        authorized: bool,
    },
    /// A VC-admitted peer's federation-carrier authorization (M5, scoped
    /// federation adverts). Carries whether the peer's Member-VC grants the
    /// `mesh.federation` scope, so the runner can enforce the advert-ingest
    /// gate: an unauthorized peer's self-signed `federated_prefixes` claim
    /// is cleared to empty.
    ///
    /// SECURITY: identical construction to [`Self::VcGatewayAuthorization`]
    /// (see its doc for the keying + ordering rationale) — keyed on the
    /// **authenticated** thumbprint from `vc_negotiate`, emitted before the
    /// matching `PeerUp`, absent for TOFU-admitted peers (whose signed claim
    /// is trusted as-is). Always present as a variant so cross-crate matchers
    /// stay exhaustive; only the runner's map write is `admission-trust`-gated.
    VcFederationAuthorization {
        /// The peer's authenticated L15 thumbprint (from `vc_negotiate`).
        thumb: PubkeyThumbprint,
        /// Whether the VC's `effective_capabilities` include `mesh.federation`.
        authorized: bool,
    },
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

// ===== Synchronous send-side trait (ADR-0070 D1) =========================

/// Errors returned by [`PeerDelivery::send_frame`]. Per L11, each
/// variant maps to a discriminated counter on the implementing
/// side — callers can drop on `Err` safely because the visibility
/// lives at the impl boundary.
#[derive(Debug, Error)]
pub enum DeliveryError {
    /// `peer` is not in the delivery's connected-peer table. In sim
    /// that means no `register` call; in production that means no
    /// matching `PeerConnection`.
    #[error("peer {peer:?} not connected")]
    UnknownPeer { peer: PubkeyThumbprint },
    /// The underlying transport refused the send due to capacity
    /// (mailbox full in sim, datagram buffer full in production).
    /// Callers treat as a drop; routing frames are best-effort.
    #[error("peer {peer:?} transport backpressure")]
    Backpressure { peer: PubkeyThumbprint },
    /// Transport-specific error (e.g., quinn's `SendDatagramError`).
    /// Boxed to keep `DeliveryError` non-generic.
    #[error("peer {peer:?} send: {source}")]
    TransportSpecific {
        peer: PubkeyThumbprint,
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Outbound frame failed canonical-encode before reaching the
    /// wire. This is runner-internal: the runner just handed the
    /// delivery a structurally invalid `HybridEnvelope44` (or
    /// equivalent) that `encode()` rejected. Surfaced as a separate
    /// variant from [`Self::TransportSpecific`] so operator-side
    /// counters can distinguish "the wire layer rejected us" from
    /// "we asked the wire layer to send a malformed thing"
    /// (`feedback_dedicated_failure_counters.md`).
    ///
    /// The impl side (e.g. `QuicDelivery`) bumps
    /// `production_envelope_encode_failed_total` at the failure
    /// site; the runner's `inter_peer_frame_*_send_failed_total`
    /// per-FrameKind counter still bumps at the caller as the
    /// generic send-failed aggregate.
    #[error("peer {peer:?} encode: {source}")]
    EncodeFailure {
        peer: PubkeyThumbprint,
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// Best-effort synchronous send-side abstraction for routing
/// frames. The runner's event loop calls [`Self::send_frame`]
/// directly; the impl handles wrapping into a `TransportEvent`,
/// `try_send` to an mpsc, or `quinn::Connection::send_datagram` —
/// whatever the underlying transport's natural send path is.
///
/// **This is the abstraction the runner sees.** Peer-lifecycle
/// (register / unregister) is impl-specific and lives outside the
/// trait — sim manages mpsc::Sender entries; production manages
/// `PeerConnection` handles.
///
/// Generic over the runner's chosen frame type. Concrete bounds
/// — `Clone + Send + Sync + 'static` — match what the existing
/// `TransportRegistry<F>` already requires; this constrains the
/// trait without losing any current impl flexibility.
pub trait PeerDelivery<F>: Send + Sync + 'static
where
    F: Clone + Send + Sync + 'static,
{
    /// Synchronous send. Returns immediately. Success implies the
    /// transport accepted the frame for delivery (not that the
    /// peer has received it — routing frames are best-effort).
    fn send_frame(&self, peer: PubkeyThumbprint, frame: F) -> Result<(), DeliveryError>;
}

/// Blanket impl so any `Arc<T>` where `T: PeerDelivery<F> + ?Sized`
/// itself implements the trait. Required (not merely convenient):
/// Rust's auto-deref `&Arc<T>` → `&T` only fires for `T: Sized`, so
/// `&Arc<dyn PeerDelivery<F>>` does NOT coerce to
/// `&dyn PeerDelivery<F>` on its own — this impl is what lets call
/// sites pass `&handle` where `&dyn PeerDelivery<F>` is expected.
impl<F, T> PeerDelivery<F> for Arc<T>
where
    F: Clone + Send + Sync + 'static,
    T: PeerDelivery<F> + ?Sized,
{
    fn send_frame(&self, peer: PubkeyThumbprint, frame: F) -> Result<(), DeliveryError> {
        (**self).send_frame(peer, frame)
    }
}

/// Adapter that exposes an `Arc<TransportRegistry<F>>` + the local
/// node's `self_thumb` as a [`PeerDelivery<F>`]. Used by the sim
/// actor framework + any test fixture that wants in-process
/// mpsc-backed delivery via the new trait surface.
///
/// `send_frame(peer, frame)` is mechanically equivalent to the
/// pre-ADR-0070 code path:
/// `registry.get(peer)?.try_send(TransportEvent::Frame { from:
/// self_thumb, frame })`. Behaviour identical; the wrapper only
/// changes the public abstraction.
pub struct RegistryDelivery<F>
where
    F: Clone + Send + Sync + 'static,
{
    self_thumb: PubkeyThumbprint,
    registry: Arc<TransportRegistry<F>>,
}

impl<F> RegistryDelivery<F>
where
    F: Clone + Send + Sync + 'static,
{
    pub fn new(self_thumb: PubkeyThumbprint, registry: Arc<TransportRegistry<F>>) -> Self {
        Self {
            self_thumb,
            registry,
        }
    }

    /// Borrow the wrapped registry — useful for sim test fixtures
    /// that need to drive register/unregister directly.
    pub fn registry(&self) -> &Arc<TransportRegistry<F>> {
        &self.registry
    }
}

impl<F> PeerDelivery<F> for RegistryDelivery<F>
where
    F: Clone + Send + Sync + 'static,
{
    fn send_frame(&self, peer: PubkeyThumbprint, frame: F) -> Result<(), DeliveryError> {
        match self.registry.get(peer) {
            Some(tx) => match tx.try_send(TransportEvent::Frame {
                from: self.self_thumb,
                frame,
            }) {
                Ok(()) => Ok(()),
                // `Closed` means the receiver dropped — semantically
                // the peer is no longer connected, so surface it as
                // `UnknownPeer` rather than collapsing it into the
                // capacity-shaped `Backpressure` bucket. Keeps the
                // discriminated counter on the call site honest.
                Err(TrySendError::Closed(_)) => Err(DeliveryError::UnknownPeer { peer }),
                Err(TrySendError::Full(_)) => Err(DeliveryError::Backpressure { peer }),
            },
            None => Err(DeliveryError::UnknownPeer { peer }),
        }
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
