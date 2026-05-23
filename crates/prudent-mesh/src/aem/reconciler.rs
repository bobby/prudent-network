//! `Reconciler` trait — the seam PinSketch (Phase 2D.1) and
//! Negentropy (Phase 2D.3) will implement (Phase 2D.0, ADR-0055).
//!
//! Each algorithm fills in:
//!
//! - `Frame` — the wire bytes the algorithm exchanges (raw sketch
//!   bytes for PinSketch, a `rbsr`-defined frame for Negentropy).
//! - `Failure` — the discriminated failure reason the algorithm
//!   surfaces when it gives up (capacity exceeded, decode error,
//!   etc.).
//!
//! The trait is intentionally minimal — three methods. The engine
//! (`crate::aem::engine`) calls them in sequence:
//!
//! 1. `initiate(peer_state) -> Frame` — build the initiator's first
//!    message.
//! 2. `step_inbound(frame) -> ReconcilerStep<Frame, Failure>` —
//!    process an inbound frame and return either `Continue(reply)`
//!    (keep going), `Done(diff)` (converged), or `Failed(reason)`
//!    (give up).
//!
//! L14 day-one: the trait shape lands in 2D.0 even though no
//! algorithm fills it yet. PinSketch (2D.1) and Negentropy (2D.3)
//! plug in without changing the engine's call site.

use super::schedule::PeerReconciliationState;

/// Outcome of one step of a [`Reconciler`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReconcilerStep<F, R> {
    /// Reconciliation continues — emit `reply` to the peer and
    /// stay in the same algorithm.
    Continue { reply: F },
    /// Reconciliation converged. The diff (what to add / remove
    /// locally) is opaque to the engine — caller-supplied callback
    /// in the runner integration (post-2D.0) handles materialising
    /// the changes against the membership state.
    Done,
    /// Algorithm gave up. The caller decides whether to fall back
    /// to the next algorithm (PinSketch → Negentropy) or to back
    /// off entirely.
    Failed { reason: R },
}

/// Pluggable reconciliation algorithm.
///
/// Implementers MUST be `Send + Sync + 'static` so the engine can
/// hold them across spawn points. The 2D.0 engine consumes
/// reconcilers via generics — no `dyn Reconciler` boxing required
/// (the consumer is always known at compile time).
pub trait Reconciler: Send + Sync + 'static {
    /// Wire frame type. PinSketch will use `Vec<u8>` (raw sketch
    /// bytes); Negentropy will use a `rbsr`-defined frame struct.
    type Frame;

    /// Discriminated failure reason — PinSketch will use
    /// [`super::transition::PinSketchFailureReason`]; Negentropy
    /// will define its own.
    type Failure;

    /// Build the initiator's first message for a fresh
    /// reconciliation cycle with this peer.
    fn initiate(&self, peer_state: &PeerReconciliationState) -> Self::Frame;

    /// Process one inbound frame. Returns either a reply frame
    /// (continue), `Done` (converged), or `Failed` (give up).
    fn step_inbound(
        &self,
        peer_state: &PeerReconciliationState,
        frame: &Self::Frame,
    ) -> ReconcilerStep<Self::Frame, Self::Failure>;
}
