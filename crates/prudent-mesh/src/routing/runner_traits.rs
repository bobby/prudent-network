//! Runner abstraction traits — relocated from `prudent-sim::runner`
//! per ADR-0070 Wave B.1.
//!
//! Previously `TreeRunnerLike` + `TreeSnapshotLike` lived in
//! `prudent-sim` so the actor framework could drive any runner
//! conforming to the trait. With production runtime work landing
//! the trait abstraction needs to live in the mesh crate too, and
//! putting it in sim inverts the intended layering. The traits move
//! here; sim re-exports for backward compatibility.
//!
//! **Wave B.1 scope.** Pure relocation. The trait signatures are
//! unchanged — `spawn` still takes `Arc<TransportRegistry<Self::Frame>>`.
//! Wave B.2 replaces that with `Arc<dyn PeerDelivery<Self::Frame>>`
//! when the `PeerDelivery` trait + adapter land.

use std::sync::Arc;

use tokio::sync::{broadcast, mpsc, watch};

use prudent_core::PubkeyThumbprint;

use crate::transport::{PeerDelivery, TransportEvent};

/// One simulated node's runtime. Sim-actor's `NodeActor` owns one of
/// these and pushes events into its mailbox; the runner pushes
/// snapshots into its `watch` channel for the tick emitter.
///
/// The runner is responsible for its own internal spawn() — it owns
/// a tokio task that drives the protocol state machine.
pub trait TreeRunnerLike: Send + Sync + 'static {
    /// Construction-time parameters specific to the runner
    /// implementation.
    type Config: Clone + Send + Sync + 'static;

    /// Snapshot type the actor's tick emitter reads. Must satisfy
    /// [`TreeSnapshotLike`].
    type Snapshot: Clone + Send + Sync + 'static + TreeSnapshotLike;

    /// Frame type carried over the outbound [`PeerDelivery`].
    type Frame: Clone + Send + Sync + 'static;

    /// Spawn the runner against its inputs. The runner takes
    /// ownership of the receiver halves + the delivery handle and
    /// spawns its own tokio task; the returned `Self` is a handle.
    ///
    /// - `delivery` — the outbound send-side abstraction
    ///   ([`PeerDelivery`]). In sim this is a
    ///   [`crate::transport::RegistryDelivery`] wrapping the actor
    ///   framework's in-process registry; in production it's a
    ///   daemon-owned `PeerConnection`-backed dispatcher.
    /// - `mailbox_rx` — inbound `TransportEvent` stream
    ///   (`PeerUp` / `PeerDown` / `Frame`).
    /// - `shutdown_rx` — fires when the actor is told to stop.
    fn spawn(
        self_thumb: PubkeyThumbprint,
        delivery: Arc<dyn PeerDelivery<Self::Frame>>,
        mailbox_rx: mpsc::Receiver<TransportEvent<Self::Frame>>,
        shutdown_rx: broadcast::Receiver<()>,
        config: Self::Config,
    ) -> Self;

    /// Latest snapshot — used by the actor's tick emitter and by
    /// tests that want a direct read without subscribing.
    fn snapshot(&self) -> Self::Snapshot;

    /// Subscribe to the runner's snapshot watch channel. Each
    /// subscription returns the runner's most recent snapshot on
    /// the next `borrow()` even if no further updates have been
    /// published.
    fn subscribe(&self) -> watch::Receiver<Self::Snapshot>;
}

/// Projection through which the aggregator + tick emitter read
/// runner state without coupling to the concrete `Snapshot` type.
pub trait TreeSnapshotLike {
    /// The thumbprint this node currently believes is the elected
    /// root. `None` if no root has been elected yet.
    fn elected_root(&self) -> Option<PubkeyThumbprint>;

    /// The thumbprint of this node's current parent in the spanning
    /// tree. For the root itself, this equals the node's own
    /// thumbprint.
    fn current_parent(&self) -> PubkeyThumbprint;

    /// Number of peers currently registered with the runner.
    fn registered_peer_count(&self) -> usize;

    /// Counters projection: enough for the aggregator +
    /// sample-node diagnostics.
    fn merge_accepted(&self) -> u64;
    fn unknown_issuer(&self) -> u64;
    fn crdt_record_count(&self) -> usize;
}
