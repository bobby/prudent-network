//! [`TreeRunner`] — the production `prudent_sim::TreeRunnerLike`
//! implementation wrapping the [`super::election::ElectionState`]
//! state machine (Phase 2B.1, ADR-0042).
//!
//! The runner is the boundary between bytes-on-the-wire and the pure
//! state machine. It:
//!
//! 1. Decodes inbound [`RoutingFrame`]s into typed
//!    [`RootAnnouncement`] / [`PeerAdvertisement`] values.
//! 2. Verifies the hybrid envelope per L4 (single-signature
//!    acceptance rejected) and L25 (signature is over
//!    [`root_announcement_signing_input`] /
//!    [`peer_advertisement_signing_input`]).
//! 3. Mints witnesses via
//!    [`super::election::new_verified_root_announcement`] /
//!    [`super::election::new_verified_peer_advertisement`] and feeds
//!    them into [`ElectionState::step`].
//! 4. On periodic tick (driven by `Arc<dyn Clock>`) calls
//!    `step` with [`ElectionInput::Tick`]; if the state machine
//!    elects this node as root, mints + signs + floods a fresh
//!    [`RootAnnouncement`].
//! 5. On boot, immediately self-elects: every node starts as its own
//!    root view; lex-min election emerges as the fleet exchanges
//!    announcements.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::Clock;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::crypto::hybrid::{sign_hybrid_44, verify_hybrid_44_bytes};
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint, SecretKeyBundle};
use prudent_core::routing::{
    peer_advertisement_signing_input, root_announcement_signing_input, PeerAdvertisement,
    RootAnnouncement, TreeCoordinate,
};
use prudent_sim::peer::{TransportEvent, TransportRegistry};
use prudent_sim::runner::{TreeRunnerLike, TreeSnapshotLike};
use prudent_sim::transport::FrameSize;
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tokio::task::JoinHandle;

use super::election::{
    new_verified_peer_advertisement, new_verified_root_announcement, ElectedRoot, ElectionInput,
    ElectionOutput, ElectionState, NonceMaterial,
};
use super::forward::{pick_next_hop, ForwardingDecision, ForwardingInputs};
use crate::peer::table::PeerTable;

/// Wire-side frame routed by the actor sim. Discriminates between
/// hybrid-signed [`RootAnnouncement`] envelopes and
/// [`PeerAdvertisement`] envelopes so the runner can decode-then-
/// verify in one pass.
#[derive(Clone, Debug)]
pub enum RoutingFrame {
    RootAnn(HybridEnvelope44),
    PeerAd(HybridEnvelope44),
}

impl FrameSize for RoutingFrame {
    fn encoded_len(&self) -> usize {
        // Encoded length under the MTU gate: payload bytes + ML-DSA
        // sig + Ed25519 sig. Close enough for the gate's purpose;
        // the canonical envelope encoding adds a small constant
        // for framing which the test transport's MTU caps already
        // absorb. The exact COSE_Sign encoded length lands in
        // 2B.2's transport integration.
        let env = match self {
            RoutingFrame::RootAnn(e) | RoutingFrame::PeerAd(e) => e,
        };
        env.payload.len() + env.signature.ed25519.len() + env.signature.mldsa.len()
    }
}

/// Construction-time runner config.
///
/// Not `Debug` because the `mint_nonce` closure is opaque; the
/// fields are documented inline and the runtime emits its
/// per-tick state via `tracing` rather than a `Debug` impl.
#[derive(Clone)]
pub struct RunnerConfig {
    /// Periodic-tick cadence. Drives both the election state
    /// machine's `Tick` input and the runner's own RootAnnouncement
    /// refresh (when this node IS the elected root). Default 200ms —
    /// frequent enough that a 30s freshness window is checked >100
    /// times during the timeout, infrequent enough to keep CI tests
    /// cheap.
    pub tick_interval: Duration,
    /// Caller-supplied wall clock. Tests + the madsim lane pass
    /// `FixedClock`; production passes `SystemClock` (lesson L26).
    pub clock: Arc<dyn Clock>,
    /// Caller-supplied nonce factory. The runner calls
    /// `mint_nonce(now_ms)` each tick so the state machine never
    /// reads OS randomness. Tests pass a seeded ChaCha20Rng-backed
    /// closure; production passes one that draws from `OsRng`.
    pub mint_nonce: Arc<dyn Fn(u64) -> NonceMaterial + Send + Sync>,
}

/// Snapshot the runner publishes via `watch::Sender`. Implements
/// [`TreeSnapshotLike`] so the sim aggregator can read it through
/// the common projection.
#[derive(Clone, Debug)]
pub struct RunnerSnapshot {
    pub self_thumb: PubkeyThumbprint,
    pub elected_root: Option<ElectedRoot>,
    pub registered_peer_count: usize,
}

impl TreeSnapshotLike for RunnerSnapshot {
    fn elected_root(&self) -> Option<PubkeyThumbprint> {
        self.elected_root.as_ref().map(|r| r.root_pubkey_thumbprint)
    }
    fn current_parent(&self) -> PubkeyThumbprint {
        // 2B.1 stub: until forwarding lands (2B.2), parent ≡ self
        // when self is root, else the elected root. Returns
        // self_thumb if there's no current root view.
        self.elected_root
            .as_ref()
            .map(|r| r.root_pubkey_thumbprint)
            .unwrap_or(self.self_thumb)
    }
    fn registered_peer_count(&self) -> usize {
        self.registered_peer_count
    }
    fn merge_accepted(&self) -> u64 {
        0
    }
    fn unknown_issuer(&self) -> u64 {
        0
    }
    fn crdt_record_count(&self) -> usize {
        0
    }
}

/// Internal state shared between the event-loop task and the
/// periodic-tick task. Held under `Arc<Mutex<...>>` so both tasks
/// can read+write the election state machine + peer set.
///
/// The [`PeerTable`] is its own `Arc<RwLock<...>>` (Phase 2B.2) so
/// the future packet-forwarding path can read the table without
/// contending with the election state machine's mutex.
struct RunnerState {
    election: ElectionState,
    self_thumb: PubkeyThumbprint,
    self_keyset: KeySetBytes,
    /// This node's own current tree coordinate (kept fresh from
    /// accepted RootAnnouncements + tick-driven refreshes).
    self_tree_coord: TreeCoordinate,
    secrets: SecretKeyBundle,
    /// Set of *directly-connected* peers (populated by
    /// `TransportEvent::PeerUp`/`PeerDown`). Used by the runner
    /// to decide where to flood `RootAnnouncement`s. Distinct
    /// from [`PeerTable`] (which holds *every* peer this node has
    /// heard advertise itself, including multi-hop ones).
    direct_peers: std::collections::BTreeSet<PubkeyThumbprint>,
    /// Network-wide peer table populated by accepted
    /// `PeerAdvertisement`s. Shared with the forwarding API so
    /// `pick_next_hop` can read without contending with the
    /// election mutex.
    peer_table: Arc<PeerTable>,
}

/// Production root-election runner. Implements
/// `prudent_sim::TreeRunnerLike` so the actor framework drives
/// the state machine end-to-end under both tokio and madsim
/// (lesson L18).
pub struct TreeRunner {
    snapshot_rx: watch::Receiver<RunnerSnapshot>,
    snapshot_tx: watch::Sender<RunnerSnapshot>,
    event_task: JoinHandle<()>,
    tick_task: JoinHandle<()>,
    /// Shared peer table — Phase 2B.2 ADR-0043. Exposed via
    /// [`TreeRunner::pick_next_hop`] and
    /// [`TreeRunner::peer_table`] so the future packet-forwarding
    /// path can read it without taking the election mutex.
    peer_table: Arc<PeerTable>,
    /// Snapshot of the runner's identity (immutable post-spawn) so
    /// the public forwarding API can build [`ForwardingInputs`]
    /// without locking.
    self_thumb: PubkeyThumbprint,
    /// Cached `Arc<Mutex<...>>` of the runner state, exposed so the
    /// forwarding API can read `self_tree_coord` without copying it
    /// into a separate atomic. Reads are short — borrow, clone the
    /// coord, release.
    state: Arc<Mutex<RunnerState>>,
}

impl Drop for TreeRunner {
    fn drop(&mut self) {
        self.event_task.abort();
        self.tick_task.abort();
    }
}

/// Inputs the runner needs in addition to what [`TreeRunnerLike`]
/// supplies. Construction goes through [`TreeRunner::spawn_with`]
/// which folds these in; the bare [`TreeRunnerLike::spawn`] is
/// implemented on a wrapper type
/// (an `AdapterConfig`) that pre-binds the secrets +
/// config.
pub struct TreeRunnerExtra {
    pub self_keyset: KeySetBytes,
    pub secrets: SecretKeyBundle,
    pub config: RunnerConfig,
}

impl TreeRunner {
    /// Spawn the runner with explicit access to the node's signing
    /// secrets + the wall clock. The actor sim wires this through
    /// an `AdapterConfig` (which implements `TreeRunnerLike`)
    /// for the convergence + churn tests; production deployments
    /// call this directly (in 2D+ when the QUIC transport lands).
    pub fn spawn_with(
        self_thumb: PubkeyThumbprint,
        extra: TreeRunnerExtra,
        registry: Arc<TransportRegistry<RoutingFrame>>,
        mut mailbox_rx: mpsc::Receiver<TransportEvent<RoutingFrame>>,
        mut shutdown_rx: broadcast::Receiver<()>,
    ) -> Self {
        let mut tick_shutdown_rx = shutdown_rx.resubscribe();
        let TreeRunnerExtra {
            self_keyset,
            secrets,
            config,
        } = extra;

        let peer_table = PeerTable::arc();
        let state = Arc::new(Mutex::new(RunnerState {
            election: ElectionState::new(self_thumb, self_keyset.clone()),
            self_thumb,
            self_keyset: self_keyset.clone(),
            // Boot: self is its own root (path=[]). Refreshed
            // whenever a new root is accepted (see
            // `refresh_self_tree_coord`).
            self_tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: self_thumb.0,
                root_sequence: 0,
                path: Vec::new(),
            },
            direct_peers: std::collections::BTreeSet::new(),
            peer_table: peer_table.clone(),
            secrets,
        }));

        let (snapshot_tx, snapshot_rx) = watch::channel(RunnerSnapshot {
            self_thumb,
            elected_root: None,
            registered_peer_count: 0,
        });

        // Self-bootstrap: seed the election state machine with a
        // RootAnnouncement from ourselves so we have a non-empty
        // `current_root` view at t=0. Any peer with a smaller
        // thumbprint will displace this on its first inbound
        // announcement.
        let bootstrap_clock = config.clock.clone();
        let bootstrap_nonce = (config.mint_nonce)(bootstrap_clock.now_ms());
        {
            let state2 = state.clone();
            let snapshot_tx2 = snapshot_tx.clone();
            let registry2 = registry.clone();
            // Spawn the bootstrap step as a one-shot so the event
            // + tick loops don't race against it.
            tokio::spawn(async move {
                let mut s = state2.lock().await;
                let now = bootstrap_clock.now_ms();
                mint_and_flood_self_root(
                    &mut s,
                    bootstrap_nonce.epoch_id,
                    now,
                    &snapshot_tx2,
                    &registry2,
                )
                .await;
            });
        }

        // Event-loop task: drain mailbox, decode + verify, feed
        // into the election state machine.
        let event_state = state.clone();
        let event_snapshot_tx = snapshot_tx.clone();
        let event_clock = config.clock.clone();
        let event_registry = registry.clone();
        let event_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.recv() => {
                        tracing::trace!(
                            thumb = %self_thumb.short_hex(),
                            "tree runner: event-loop shutdown",
                        );
                        return;
                    }
                    maybe = mailbox_rx.recv() => {
                        let event = match maybe {
                            Some(e) => e,
                            None => return,
                        };
                        let now = event_clock.now_ms();
                        let mut s = event_state.lock().await;
                        match event {
                            TransportEvent::PeerUp(p) => {
                                s.direct_peers.insert(p);
                            }
                            TransportEvent::PeerDown(p) => {
                                s.direct_peers.remove(&p);
                            }
                            TransportEvent::Frame { from, frame } => {
                                let _ = handle_frame(
                                    &mut s,
                                    from,
                                    frame,
                                    now,
                                    &event_snapshot_tx,
                                    &event_registry,
                                ).await;
                            }
                        }
                        publish_snapshot(&s, &event_snapshot_tx);
                    }
                }
            }
        });

        // Tick task: every config.tick_interval, feed Tick into the
        // state machine; if self is the elected root, re-broadcast
        // an announcement to refresh peers' freshness windows.
        let tick_state = state.clone();
        let tick_clock = config.clock.clone();
        let tick_mint = config.mint_nonce.clone();
        let tick_snapshot_tx = snapshot_tx.clone();
        let tick_registry = registry.clone();
        let tick_interval = config.tick_interval;
        let tick_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tick_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = tick_shutdown_rx.recv() => {
                        tracing::trace!(
                            thumb = %self_thumb.short_hex(),
                            "tree runner: tick-loop shutdown",
                        );
                        return;
                    }
                    _ = ticker.tick() => {}
                }
                let now = tick_clock.now_ms();
                let nonce = (tick_mint)(now);
                let mut s = tick_state.lock().await;
                let out = s.election.step(ElectionInput::Tick { nonce }, now);
                match out {
                    ElectionOutput::InitiateReElection { epoch_id, .. } => {
                        // The state machine already installed `self`
                        // as current root; mint + sign + flood the
                        // announcement so peers learn about it.
                        emit_root_announcement_for_current_root(
                            &mut s,
                            epoch_id,
                            now,
                            &tick_registry,
                        )
                        .await;
                    }
                    ElectionOutput::NoChange => {
                        // If we ARE the current root, periodically
                        // re-broadcast so peers' freshness timers
                        // stay reset.
                        if s.election
                            .current_root()
                            .map(|r| r.root_pubkey_thumbprint == s.self_thumb)
                            .unwrap_or(false)
                        {
                            // Bump our sequence and re-emit.
                            let epoch_id = s
                                .election
                                .current_root()
                                .map(|r| r.epoch_id)
                                .unwrap_or([0u8; 16]);
                            mint_and_flood_self_root(
                                &mut s,
                                epoch_id,
                                now,
                                &tick_snapshot_tx,
                                &tick_registry,
                            )
                            .await;
                        }
                    }
                    _ => {}
                }

                // Phase 2B.2: every tick also emits a
                // PeerAdvertisement so direct peers' peer tables
                // (and indirectly, multi-hop peers via flood
                // gossip) stay populated. The advertisement
                // carries our current `self_tree_coord` snapshot
                // + signed via the L25 domain-tagged digest.
                emit_peer_advertisement(&mut s, now, &tick_registry).await;

                publish_snapshot(&s, &tick_snapshot_tx);
            }
        });

        Self {
            snapshot_rx,
            snapshot_tx,
            event_task,
            tick_task,
            peer_table,
            self_thumb,
            state,
        }
    }

    /// Decide where to forward a packet destined to `dest_thumb`
    /// per `MESH_ROUTING §3.5` (greedy + snake), reading the
    /// current peer table + `self_tree_coord`. Pure: no state
    /// mutation beyond a brief lock acquisition to snapshot the
    /// local coord.
    pub async fn pick_next_hop(&self, dest_thumb: PubkeyThumbprint) -> ForwardingDecision {
        let (self_coord, _) = {
            let s = self.state.lock().await;
            (s.self_tree_coord.clone(), ())
        };
        let candidates = self.peer_table.snapshot();
        let dest_coord = self.peer_table.get(dest_thumb).map(|e| e.tree_coord);
        let inputs = ForwardingInputs {
            self_thumb: self.self_thumb,
            self_coord: &self_coord,
            dest_thumb,
            dest_coord: dest_coord.as_ref(),
            candidates: &candidates,
        };
        pick_next_hop(&inputs)
    }

    /// Borrow the underlying [`PeerTable`] (Phase 2B.2). Useful for
    /// diagnostics, operator metrics, and integration tests.
    pub fn peer_table(&self) -> Arc<PeerTable> {
        self.peer_table.clone()
    }

    /// Current snapshot.
    pub fn snapshot(&self) -> RunnerSnapshot {
        self.snapshot_rx.borrow().clone()
    }

    /// Subscribe to snapshot updates.
    pub fn subscribe(&self) -> watch::Receiver<RunnerSnapshot> {
        let _ = &self.snapshot_tx;
        self.snapshot_rx.clone()
    }
}

// --- TreeRunnerLike adapter ----------------------------------------------

/// Adapter implementing [`TreeRunnerLike`] over [`TreeRunner`] so
/// the actor framework can spawn one runner per simulated node. The
/// `Config` carries the secrets + the [`RunnerConfig`] together
/// because [`TreeRunnerLike::spawn`]'s signature doesn't accept
/// per-node secrets out of the box.
#[derive(Clone)]
pub struct TreeRunnerLikeAdapter;

/// Per-node config the adapter consumes. Cloned across the actor
/// framework's `spawn` boundary (the
/// [`TreeRunnerLike::Config`] trait bound requires `Clone`).
///
/// [`SecretKeyBundle`] intentionally does not implement `Clone` —
/// it holds raw private-key material gated by `ZeroizeOnDrop` (L10).
/// The Arc-Mutex-Option cell pattern lets the adapter satisfy the
/// trait's `Clone` bound while preserving the single-use ownership
/// of the secret: the first `spawn` `.take()`s it; a second `spawn`
/// against the same config would panic. Tests construct one fresh
/// `AdapterConfig` per node so this is the natural shape.
#[derive(Clone)]
pub struct AdapterConfig {
    pub self_keyset: KeySetBytes,
    pub secrets: Arc<std::sync::Mutex<Option<SecretKeyBundle>>>,
    pub runner: RunnerConfig,
}

impl AdapterConfig {
    /// Helper: wrap a [`SecretKeyBundle`] in the take-once cell.
    pub fn with_secrets(
        self_keyset: KeySetBytes,
        secrets: SecretKeyBundle,
        runner: RunnerConfig,
    ) -> Self {
        Self {
            self_keyset,
            secrets: Arc::new(std::sync::Mutex::new(Some(secrets))),
            runner,
        }
    }
}

impl TreeRunnerLike for TreeRunner {
    type Config = AdapterConfig;
    type Snapshot = RunnerSnapshot;
    type Frame = RoutingFrame;

    fn spawn(
        self_thumb: PubkeyThumbprint,
        registry: Arc<TransportRegistry<RoutingFrame>>,
        mailbox_rx: mpsc::Receiver<TransportEvent<RoutingFrame>>,
        shutdown_rx: broadcast::Receiver<()>,
        cfg: Self::Config,
    ) -> Self {
        let AdapterConfig {
            self_keyset,
            secrets,
            runner,
        } = cfg;
        // Single-use take from the Arc-Mutex-Option cell. See
        // `AdapterConfig` docs for the rationale (`SecretKeyBundle`
        // is intentionally non-Clone per L10).
        let secrets = secrets
            .lock()
            .expect("AdapterConfig.secrets mutex poisoned")
            .take()
            .expect("AdapterConfig.secrets already consumed by a prior spawn");
        Self::spawn_with(
            self_thumb,
            TreeRunnerExtra {
                self_keyset,
                secrets,
                config: runner,
            },
            registry,
            mailbox_rx,
            shutdown_rx,
        )
    }

    fn snapshot(&self) -> Self::Snapshot {
        self.snapshot()
    }

    fn subscribe(&self) -> watch::Receiver<Self::Snapshot> {
        self.subscribe()
    }
}

// --- internal helpers ----------------------------------------------------

async fn handle_frame(
    s: &mut RunnerState,
    from: PubkeyThumbprint,
    frame: RoutingFrame,
    now_ms: u64,
    snapshot_tx: &watch::Sender<RunnerSnapshot>,
    registry: &TransportRegistry<RoutingFrame>,
) -> Result<(), ()> {
    match frame {
        RoutingFrame::RootAnn(env) => {
            let ann = match RootAnnouncement::decode_payload(&env.payload) {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(
                        thumb = %s.self_thumb.short_hex(),
                        from = %from.short_hex(),
                        error = %e,
                        "tree runner: rejected malformed RootAnnouncement",
                    );
                    return Err(());
                }
            };
            // L25: verify the hybrid envelope against the
            // domain-separated digest, not the bare payload.
            let digest = root_announcement_signing_input(&env.payload);
            if let Err(e) = verify_hybrid_44_bytes(
                &ann.root_keyset.ed25519,
                &ann.root_keyset.mldsa,
                &digest,
                &env.signature,
            ) {
                tracing::warn!(
                    thumb = %s.self_thumb.short_hex(),
                    from = %from.short_hex(),
                    error = ?e,
                    "tree runner: rejected RootAnnouncement with bad hybrid signature",
                );
                return Err(());
            }
            let witness = new_verified_root_announcement(&ann);
            let out = s
                .election
                .step(ElectionInput::RootAnnouncement(witness), now_ms);
            if matches!(out, ElectionOutput::Accepted { .. }) {
                // Phase 2B.2: refresh `self_tree_coord` so the
                // forwarding API has an up-to-date view of which
                // tree this node is positioned in. The path is
                // placeholder (`[]`) — actual position-in-tree
                // computation depends on spanning-tree building,
                // which lands fully in a later sub-phase. The
                // forwarding API tolerates this (greedy compares
                // tree distance against the *destination's*
                // coord, not against the local node's path
                // length).
                s.self_tree_coord = TreeCoordinate {
                    root_pubkey_thumbprint: ann.root_pubkey_thumbprint,
                    root_sequence: ann.root_sequence,
                    path: Vec::new(),
                };
                // ADR-0042 option 1 + §3.4 forwarding step: peers
                // forward RootAnnouncements through the tree.
                // 2B.2 will refine forwarding (greedy / snake);
                // 2B.1 floods on accept.
                let forwarded = RoutingFrame::RootAnn(env);
                let dests: Vec<PubkeyThumbprint> = s
                    .direct_peers
                    .iter()
                    .copied()
                    .filter(|p| *p != from)
                    .collect();
                for p in dests {
                    if let Some(tx) = registry.get(p) {
                        let _ = tx.try_send(TransportEvent::Frame {
                            from: s.self_thumb,
                            frame: forwarded.clone(),
                        });
                    }
                }
                publish_snapshot(s, snapshot_tx);
            }
            Ok(())
        }
        RoutingFrame::PeerAd(env) => {
            let adv = match PeerAdvertisement::decode_payload(&env.payload) {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(
                        thumb = %s.self_thumb.short_hex(),
                        from = %from.short_hex(),
                        error = %e,
                        "tree runner: rejected malformed PeerAdvertisement",
                    );
                    return Err(());
                }
            };
            let digest = peer_advertisement_signing_input(&env.payload);
            if let Err(e) = verify_hybrid_44_bytes(
                &adv.node_keyset.ed25519,
                &adv.node_keyset.mldsa,
                &digest,
                &env.signature,
            ) {
                tracing::warn!(
                    thumb = %s.self_thumb.short_hex(),
                    from = %from.short_hex(),
                    error = ?e,
                    "tree runner: rejected PeerAdvertisement with bad hybrid signature",
                );
                return Err(());
            }
            let witness = new_verified_peer_advertisement(&adv);
            // ADR-0042 option 1: state machine returns NoChange
            // for the freshness timer. The peer-table update is
            // the 2B.2 contribution (ADR-0043): every accepted
            // PeerAdvertisement refreshes the table entry for the
            // advertising peer.
            let _ = s
                .election
                .step(ElectionInput::PeerAdvertisement(witness), now_ms);
            s.peer_table.update_from_advert(&adv, now_ms);
            Ok(())
        }
    }
}

async fn mint_and_flood_self_root(
    s: &mut RunnerState,
    epoch_id: [u8; 16],
    now_ms: u64,
    snapshot_tx: &watch::Sender<RunnerSnapshot>,
    registry: &TransportRegistry<RoutingFrame>,
) {
    // If we already have a current_root view of someone else, the
    // initial self-bootstrap or a tick-driven refresh shouldn't
    // override it. Only emit when we are (or are about to be) root.
    let current_thumb = s.election.current_root().map(|r| r.root_pubkey_thumbprint);
    let want_self_root = match current_thumb {
        None => true, // boot
        Some(t) => t == s.self_thumb,
    };
    if !want_self_root {
        publish_snapshot(s, snapshot_tx);
        return;
    }

    let next_seq = s
        .election
        .current_root()
        .map(|r| r.root_sequence.saturating_add(1))
        .unwrap_or(1);
    let ann = RootAnnouncement {
        root_pubkey_thumbprint: s.self_thumb.0,
        root_keyset: s.self_keyset.clone(),
        root_sequence: next_seq,
        announced_at: now_ms,
        epoch_id,
    };

    // Feed the self-announcement through the state machine so
    // last_root_announcement_at_ms updates + the LRU touches.
    let witness = new_verified_root_announcement(&ann);
    let _ = s
        .election
        .step(ElectionInput::RootAnnouncement(witness), now_ms);

    let payload = ann.encode_payload();
    let digest = root_announcement_signing_input(&payload);
    let sig = sign_hybrid_44(&s.secrets.ed25519, &s.secrets.mldsa, &digest);
    let env = HybridEnvelope44 {
        payload,
        signature: sig,
    };
    let frame = RoutingFrame::RootAnn(env);
    let peers: Vec<PubkeyThumbprint> = s.direct_peers.iter().copied().collect();
    for p in peers {
        if let Some(tx) = registry.get(p) {
            let _ = tx.try_send(TransportEvent::Frame {
                from: s.self_thumb,
                frame: frame.clone(),
            });
        }
    }
    publish_snapshot(s, snapshot_tx);
}

async fn emit_root_announcement_for_current_root(
    s: &mut RunnerState,
    epoch_id: [u8; 16],
    now_ms: u64,
    registry: &TransportRegistry<RoutingFrame>,
) {
    let (thumb, seq) = match s.election.current_root() {
        Some(r) => (r.root_pubkey_thumbprint, r.root_sequence),
        None => return,
    };
    if thumb != s.self_thumb {
        return;
    }
    let ann = RootAnnouncement {
        root_pubkey_thumbprint: s.self_thumb.0,
        root_keyset: s.self_keyset.clone(),
        root_sequence: seq,
        announced_at: now_ms,
        epoch_id,
    };
    let payload = ann.encode_payload();
    let digest = root_announcement_signing_input(&payload);
    let sig = sign_hybrid_44(&s.secrets.ed25519, &s.secrets.mldsa, &digest);
    let env = HybridEnvelope44 {
        payload,
        signature: sig,
    };
    let frame = RoutingFrame::RootAnn(env);
    let peers: Vec<PubkeyThumbprint> = s.direct_peers.iter().copied().collect();
    for p in peers {
        if let Some(tx) = registry.get(p) {
            let _ = tx.try_send(TransportEvent::Frame {
                from: s.self_thumb,
                frame: frame.clone(),
            });
        }
    }
}

/// Phase 2B.2: emit a hybrid-signed [`PeerAdvertisement`] to every
/// direct peer. Carries this node's current [`TreeCoordinate`] +
/// the L25-domain-separated signature so receivers can populate
/// their [`PeerTable`] entries for this node.
async fn emit_peer_advertisement(
    s: &mut RunnerState,
    now_ms: u64,
    registry: &TransportRegistry<RoutingFrame>,
) {
    // Derive this node's mesh IPv6 address from its keyset (L15
    // mesh-side cross-binding via `prudent_core::address`). The
    // RFC-4193 form is the default v1 mode.
    let address = match prudent_core::address::derive_address_rfc4193(
        // Use a fixed all-zero network GID at the runner level;
        // future deploys will wire this from operator config (Phase
        // 2E bootstrap). The byte value is not load-bearing for
        // 2B.2 forwarding tests since `PeerAdvertisement` carries
        // the address as data.
        prudent_core::address::NetworkGid::new([0u8; 5]),
        &s.self_keyset,
    ) {
        Ok(a) => a,
        Err(_) => return, // malformed keyset — shouldn't happen post-derive
    };

    let adv = PeerAdvertisement {
        node_pubkey_thumbprint: s.self_thumb.0,
        node_keyset: s.self_keyset.clone(),
        node_address: address,
        tree_coord: s.self_tree_coord.clone(),
        neighbor_count: s.direct_peers.len() as u32,
        uptime_ms: 0,
        advertised_at: now_ms,
    };
    let payload = adv.encode_payload();
    let digest = peer_advertisement_signing_input(&payload);
    let sig = sign_hybrid_44(&s.secrets.ed25519, &s.secrets.mldsa, &digest);
    let env = HybridEnvelope44 {
        payload,
        signature: sig,
    };
    let frame = RoutingFrame::PeerAd(env);
    let peers: Vec<PubkeyThumbprint> = s.direct_peers.iter().copied().collect();
    for p in peers {
        if let Some(tx) = registry.get(p) {
            let _ = tx.try_send(TransportEvent::Frame {
                from: s.self_thumb,
                frame: frame.clone(),
            });
        }
    }
}

fn publish_snapshot(s: &RunnerState, tx: &watch::Sender<RunnerSnapshot>) {
    let _ = tx.send(RunnerSnapshot {
        self_thumb: s.self_thumb,
        elected_root: s.election.current_root().cloned(),
        registered_peer_count: s.direct_peers.len(),
    });
}
