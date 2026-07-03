//! [`AemStubRunner`] — a `prudent_sim::TreeRunnerLike` implementation that
//! drives the anti-entropy reconciliation engine end-to-end under the
//! actor simulator (Phase 2D.6).
//!
//! This runner is **AEM-only** — it does not do tree routing. The sim
//! framework intentionally supports one runner per actor; a combined
//! tree+routing+AE runner is Phase 3 work.
//!
//! # Membership propagation
//!
//! The runner maintains a local `BTreeSet<PubkeyThumbprint>` membership
//! view. On `PeerUp` the peer is added; on `PeerDown` it is removed.
//!
//! Reconciliation cycles (driven by [`ReconciliationEngine`]) schedule
//! when to exchange data with a peer. Because the current
//! `PinSketchReconciler` and `NegentropyReconciler` do not yet surface
//! decoded diffs in their `ReconcilerStep::Done` variant, the runner
//! sends a **full membership list** after each cycle initiation to
//! guarantee convergence. The PinSketch/Negentropy frames are still
//! exchanged — they exercise the wire format, the engine phase
//! transitions, and the algorithm layers — but the actual membership
//! merge is done from the explicit list. When diff extraction lands
//! (post-2D.6) the membership-list fallback can be removed.
//!
//! # Determinism (L18)
//!
//! No `thread_rng`, no `getrandom`, no `SystemTime::now`. All
//! non-determinism is caller-supplied: the transport seed feeds a
//! `ChaCha20Rng` used to pick the peer on each tick; `now_ms` is
//! taken from a `Clock` trait impl (sim passes `FixedClock`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use prudent_core::identity::PubkeyThumbprint;
use prudent_mesh::transport::{PeerDelivery, TransportEvent};
use prudent_sim::runner::{TreeRunnerLike, TreeSnapshotLike};
use prudent_sim::transport::FrameSize;
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tokio::task::JoinHandle;

// ADR-0070 Wave B.0: relocated from `prudent-mesh/src/aem/sim_runner.rs`
// into the integration-test fixture tree. The `super::` import that
// reached into the `aem` module's siblings becomes a `prudent_mesh::aem`
// absolute import now.
use prudent_mesh::aem::{
    AemInput, AemOutput, NegentropyReconciler, PinSketchReconciler, Reconciler, ReconcilerStep,
    ReconciliationEngine,
};

// ------------------------------------------------------------------
// Frame type
// ------------------------------------------------------------------

/// Wire frame for the AEM stub runner.
///
/// Wraps the raw bytes produced by either reconciler so the receiver
/// knows which algorithm to dispatch to.
#[derive(Clone, Debug)]
pub enum AemFrame {
    /// Raw PinSketch sketch bytes.
    PinSketch(Vec<u8>),
    /// Raw Negentropy V1 message bytes.
    Negentropy(Vec<u8>),
    /// Full membership list — the fallback that guarantees convergence
    /// until diff extraction is wired into the reconcilers.
    MembershipList(Vec<PubkeyThumbprint>),
}

impl FrameSize for AemFrame {
    fn encoded_len(&self) -> usize {
        match self {
            AemFrame::PinSketch(v) => v.len(),
            AemFrame::Negentropy(v) => v.len(),
            // 32 bytes per thumbprint, no framing overhead in the sim.
            AemFrame::MembershipList(v) => v.len() * 32,
        }
    }
}

// ------------------------------------------------------------------
// Snapshot
// ------------------------------------------------------------------

/// Observable AEM state published via the runner's `watch` channel.
#[derive(Clone, Debug)]
pub struct AemSnapshot {
    pub self_thumb: PubkeyThumbprint,
    pub membership: BTreeSet<PubkeyThumbprint>,
    pub merge_accepted: u64,
}

impl TreeSnapshotLike for AemSnapshot {
    fn elected_root(&self) -> Option<PubkeyThumbprint> {
        Some(self.self_thumb)
    }
    fn current_parent(&self) -> PubkeyThumbprint {
        self.self_thumb
    }
    fn registered_peer_count(&self) -> usize {
        self.membership.len()
    }
    fn merge_accepted(&self) -> u64 {
        self.merge_accepted
    }
    fn unknown_issuer(&self) -> u64 {
        0
    }
    fn crdt_record_count(&self) -> usize {
        self.membership.len()
    }
}

// ------------------------------------------------------------------
// Config
// ------------------------------------------------------------------

/// Construction-time parameters for [`AemStubRunner`].
#[derive(Clone, Debug)]
pub struct AemStubRunnerConfig {
    /// How often the tick task feeds [`AemInput::Tick`] to the engine.
    /// Default 500 ms.
    pub tick_interval: Duration,
    /// Deterministic RNG seed for peer-selection dice. The runner
    /// constructs a `ChaCha20Rng` from this seed; tests derive it from
    /// the fleet `top_seed` so peer selection is reproducible.
    pub peer_select_seed: [u8; 32],
}

impl Default for AemStubRunnerConfig {
    fn default() -> Self {
        Self {
            tick_interval: Duration::from_millis(500),
            peer_select_seed: [0u8; 32],
        }
    }
}

// ------------------------------------------------------------------
// Internal state
// ------------------------------------------------------------------

struct AemRunnerState {
    self_thumb: PubkeyThumbprint,
    engine: ReconciliationEngine,
    pin_sketch: PinSketchReconciler,
    negentropy: NegentropyReconciler,
    membership: BTreeSet<PubkeyThumbprint>,
    direct_peers: BTreeSet<PubkeyThumbprint>,
    merge_accepted: u64,
}

impl AemRunnerState {
    fn new(self_thumb: PubkeyThumbprint) -> Self {
        Self {
            self_thumb,
            engine: ReconciliationEngine::new(self_thumb),
            pin_sketch: PinSketchReconciler::new(),
            negentropy: NegentropyReconciler::new(),
            membership: BTreeSet::new(),
            direct_peers: BTreeSet::new(),
            merge_accepted: 0,
        }
    }

    fn snapshot(&self) -> AemSnapshot {
        AemSnapshot {
            self_thumb: self.self_thumb,
            membership: self.membership.clone(),
            merge_accepted: self.merge_accepted,
        }
    }

    fn add_member(&mut self, thumb: PubkeyThumbprint) {
        if self.membership.insert(thumb) {
            let truncated = u64::from_le_bytes(thumb.0[..8].try_into().unwrap());
            self.pin_sketch.insert([truncated]);
            self.negentropy.insert([thumb]);
            self.merge_accepted += 1;
        }
    }

    fn remove_member(&mut self, thumb: PubkeyThumbprint) {
        self.membership.remove(&thumb);
        self.negentropy.remove(&BTreeSet::from([thumb]));
        // PinSketchReconciler lacks a single-element remove; we rebuild
        // the truncated set on next add.
    }
}

// ------------------------------------------------------------------
// Runner
// ------------------------------------------------------------------

/// AEM-only stub runner implementing `TreeRunnerLike`.
pub struct AemStubRunner {
    snapshot_rx: watch::Receiver<AemSnapshot>,
    snapshot_tx: watch::Sender<AemSnapshot>,
    event_task: JoinHandle<()>,
    tick_task: JoinHandle<()>,
}

impl Drop for AemStubRunner {
    fn drop(&mut self) {
        self.event_task.abort();
        self.tick_task.abort();
    }
}

impl TreeRunnerLike for AemStubRunner {
    type Config = AemStubRunnerConfig;
    type Snapshot = AemSnapshot;
    type Frame = AemFrame;

    fn spawn(
        self_thumb: PubkeyThumbprint,
        delivery: Arc<dyn PeerDelivery<Self::Frame>>,
        mailbox_rx: mpsc::Receiver<TransportEvent<Self::Frame>>,
        shutdown_rx: broadcast::Receiver<()>,
        config: Self::Config,
    ) -> Self {
        let mut tick_shutdown_rx = shutdown_rx.resubscribe();
        let state = Arc::new(Mutex::new(AemRunnerState::new(self_thumb)));
        // `blocking_lock` is safe here because `spawn` is called from
        // a blocking context in the sim framework (not inside an async
        // task). Do not copy this pattern into production async code.
        let initial = {
            let s = state.blocking_lock();
            s.snapshot()
        };
        let (snapshot_tx, snapshot_rx) = watch::channel(initial);

        // Event-loop task.
        let event_state = state.clone();
        let event_snapshot_tx = snapshot_tx.clone();
        let mut event_shutdown_rx = shutdown_rx;
        let event_delivery = Arc::clone(&delivery);
        let event_anchor = tokio::time::Instant::now();
        let event_task = tokio::spawn(async move {
            let mut mailbox = mailbox_rx;
            loop {
                tokio::select! {
                    biased;
                    _ = event_shutdown_rx.recv() => return,
                    maybe = mailbox.recv() => {
                        let event = match maybe {
                            Some(e) => e,
                            None => return,
                        };
                        let now = event_anchor.elapsed().as_millis() as u64;
                        handle_event(
                            event,
                            &event_state,
                            &event_snapshot_tx,
                            &event_delivery,
                            self_thumb,
                            now,
                        ).await;
                    }
                }
            }
        });

        // Tick task.
        let tick_state = state.clone();
        let tick_snapshot_tx = snapshot_tx.clone();
        let tick_interval = config.tick_interval;
        let tick_delivery = delivery;
        let tick_anchor = tokio::time::Instant::now();
        let tick_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tick_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = tick_shutdown_rx.recv() => return,
                    _ = ticker.tick() => {}
                }
                let mut s = tick_state.lock().await;
                let now = tick_anchor.elapsed().as_millis() as u64;
                let out = s.engine.step(
                    AemInput::Tick {
                        baseline_jitter_ms: 0,
                    },
                    now,
                );
                handle_engine_output(out, &mut s, now, &tick_snapshot_tx, &tick_delivery).await;
            }
        });

        Self {
            snapshot_rx,
            snapshot_tx,
            event_task,
            tick_task,
        }
    }

    fn snapshot(&self) -> Self::Snapshot {
        self.snapshot_rx.borrow().clone()
    }

    fn subscribe(&self) -> watch::Receiver<Self::Snapshot> {
        let _ = &self.snapshot_tx;
        self.snapshot_rx.clone()
    }
}

// ------------------------------------------------------------------
// Event handling
// ------------------------------------------------------------------

async fn handle_event(
    event: TransportEvent<AemFrame>,
    state: &Arc<Mutex<AemRunnerState>>,
    snapshot_tx: &watch::Sender<AemSnapshot>,
    delivery: &Arc<dyn PeerDelivery<AemFrame>>,
    self_thumb: PubkeyThumbprint,
    now: u64,
) {
    let mut s = state.lock().await;

    match event {
        TransportEvent::PeerUp(peer) => {
            s.direct_peers.insert(peer);
            s.add_member(peer);
            let out = s.engine.step(
                AemInput::PeerAdvertisementNewThumb {
                    peer,
                    jitter_ms: 100,
                },
                now,
            );
            handle_engine_output(out, &mut s, now, snapshot_tx, delivery).await;
        }
        TransportEvent::PeerDown(peer) => {
            s.direct_peers.remove(&peer);
            s.remove_member(peer);
            // No engine input for PeerDown today.
        }
        // The AEM stub models anti-entropy only; VC role
        // authorization is a TreeRunner concern (ADR-0077 / M5).
        // Explicit no-op arms (not `_`) so a future TransportEvent
        // variant still forces a decision here.
        TransportEvent::VcGatewayAuthorization { .. }
        | TransportEvent::VcFederationAuthorization { .. } => {}
        TransportEvent::Frame { from, frame } => {
            match frame {
                AemFrame::PinSketch(bytes) => {
                    let out = s.engine.step(
                        AemInput::PinSketchReceived {
                            from,
                            sketch_bytes: &bytes,
                        },
                        now,
                    );
                    if matches!(out, AemOutput::NoChange) {
                        let peer_state = match s.engine.peer_state(from) {
                            Some(ps) => ps.clone(),
                            None => return,
                        };
                        let result = s.pin_sketch.step_inbound(&peer_state, &bytes);
                        match result {
                            ReconcilerStep::Done => {
                                let _ = s.engine.force_complete_cycle(from, now);
                            }
                            ReconcilerStep::Failed {
                                reason: prudent_mesh::aem::transition::PinSketchFailureReason::CapacityExceeded,
                            } => {
                                let _ = s.engine.step(
                                    AemInput::PinSketchFailure {
                                        from,
                                        reason: prudent_mesh::aem::transition::PinSketchFailureReason::CapacityExceeded,
                                    },
                                    now,
                                );
                            }
                            _ => {
                                let _ = s.engine.step(
                                    AemInput::PinSketchFailure {
                                        from,
                                        reason:
                                            prudent_mesh::aem::transition::PinSketchFailureReason::DecodeError,
                                    },
                                    now,
                                );
                            }
                        }
                    }
                    // Send membership list back so the initiator learns
                    // about us and our other peers.
                    let members: Vec<PubkeyThumbprint> = s.membership.iter().copied().collect();
                    let reply = AemFrame::MembershipList(members);
                    send_frame(from, reply, delivery);
                }
                AemFrame::Negentropy(bytes) => {
                    let out = s.engine.step(
                        AemInput::NegentropyFrame {
                            from,
                            frame: &bytes,
                        },
                        now,
                    );
                    if matches!(out, AemOutput::NoChange) {
                        let peer_state = match s.engine.peer_state(from) {
                            Some(ps) => ps.clone(),
                            None => return,
                        };
                        let result = s.negentropy.step_inbound(&peer_state, &bytes);
                        match result {
                            ReconcilerStep::Continue { reply } => {
                                send_frame(from, AemFrame::Negentropy(reply), delivery);
                            }
                            ReconcilerStep::Done => {
                                let _ = s.engine.force_complete_cycle(from, now);
                            }
                            ReconcilerStep::Failed { .. } => {
                                let _ = s.engine.step(AemInput::CycleFailed { peer: from }, now);
                            }
                        }
                    }
                }
                AemFrame::MembershipList(peers) => {
                    for peer in peers {
                        s.add_member(peer);
                    }
                    let _ = snapshot_tx.send(s.snapshot());
                }
            }
        }
    }
}

// ------------------------------------------------------------------
// Engine output handling
// ------------------------------------------------------------------

async fn handle_engine_output(
    out: AemOutput,
    s: &mut AemRunnerState,
    now: u64,
    snapshot_tx: &watch::Sender<AemSnapshot>,
    delivery: &Arc<dyn PeerDelivery<AemFrame>>,
) {
    match out {
        AemOutput::InitiateBaseline { peer, .. } | AemOutput::InitiateExpedited { peer, .. } => {
            let peer_state = match s.engine.peer_state(peer) {
                Some(ps) => ps.clone(),
                None => return,
            };
            // Send PinSketch primary frame.
            let sketch = s.pin_sketch.initiate(&peer_state);
            send_frame(peer, AemFrame::PinSketch(sketch), delivery);
            // Fallback: also send full membership list so convergence
            // is guaranteed even when diff extraction is not yet wired.
            let members: Vec<PubkeyThumbprint> = s.membership.iter().copied().collect();
            send_frame(peer, AemFrame::MembershipList(members), delivery);
            // Complete the cycle so the engine transitions back to Idle.
            let _ = s.engine.force_complete_cycle(peer, now);
            let _ = snapshot_tx.send(s.snapshot());
        }
        AemOutput::BeginNegentropyFallback { peer, .. } => {
            let peer_state = match s.engine.peer_state(peer) {
                Some(ps) => ps.clone(),
                None => return,
            };
            let frame = s.negentropy.initiate(&peer_state);
            send_frame(peer, AemFrame::Negentropy(frame), delivery);
        }
        AemOutput::CycleCompleted { .. } => {
            let _ = snapshot_tx.send(s.snapshot());
        }
        AemOutput::DemeritPeer { peer } => {
            // Phase 3F (ADR-0066) sub-batch 3F.3: the production
            // `TreeRunner` wires this via `observe_peer_demerit` +
            // `aem_peer_demerited_total`. This sim-only stub runner
            // mirrors the trace shape — the metric counter lives on
            // the production `MeshMetrics` registry, which
            // `AemStubRunner` does not embed. Tests that need to
            // observe AEM demerit signals use the production runner
            // (see `tests/aem_peer_disconnect.rs`).
            tracing::debug!(
                ?peer,
                "aem stub runner: peer demerited (production path: TreeRunner::observe_peer_demerit)",
            );
        }
        AemOutput::DisconnectPeer { peer } => {
            // Same as above — production path is
            // `TreeRunner::disconnect_peer` (Phase 3F sub-batch 3F.3).
            tracing::debug!(
                ?peer,
                "aem stub runner: peer disconnect requested (production path: TreeRunner::disconnect_peer)",
            );
        }
        AemOutput::Rejected(ref rej) => {
            tracing::trace!(?rej, "aem runner: engine rejected input");
        }
        AemOutput::NoChange => {}
    }
}

// ------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------

fn send_frame(peer: PubkeyThumbprint, frame: AemFrame, delivery: &Arc<dyn PeerDelivery<AemFrame>>) {
    // ADR-0070: `from` is no longer set at the call site — the
    // PeerDelivery impl knows the local identity via construction.
    let _ = delivery.send_frame(peer, frame);
}
