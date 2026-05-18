//! `TreeRunnerLike` / `TreeSnapshotLike` traits + a converge-to-lex-min
//! [`StubTreeRunner`] implementation.
//!
//! These traits parameterise the actor framework over a concrete tree
//! runner. The production runner lives in `crates/mesh-routing-core/`
//! (Phase 1 deliverable); Phase 0.A/B ships [`StubTreeRunner`] so the
//! framework compiles and the actor-lifecycle plumbing can be
//! exercised end-to-end without the routing protocol existing yet.
//!
//! # Phase 0.B: trivial lex-min root election
//!
//! Phase 0.A's [`StubTreeRunner`] is a no-op runner whose snapshot is
//! fixed at construction time to `elected_root = Some(self_thumb)`.
//! Phase 0.B extends it just enough to converge a fleet to the
//! lex-min thumbprint over the connected component:
//!
//! * On [`TransportEvent::PeerUp`] the runner records the peer's thumb
//!   in its `peers_seen: BTreeSet<PubkeyThumbprint>` map, recomputes the
//!   lex-min, and republishes its snapshot.
//! * On [`TransportEvent::PeerDown`] it removes the peer, recomputes,
//!   republishes.
//! * On [`TransportEvent::Frame`] it decodes the inbound
//!   [`StubFrame`] as the sender's current view of the elected root
//!   thumbprint (32 raw bytes), stores it in `root_adverts: HashMap<peer,
//!   PubkeyThumbprint>`, recomputes, republishes.
//! * Every [`StubTreeRunnerConfig::advert_interval`] (default 100 ms),
//!   the runner ticks and broadcasts its current
//!   `elected_root` (32-byte thumbprint) to every connected peer via the
//!   transport registry.
//!
//! The math is:
//! ```text
//! elected_root = min(self_thumb, *peers_seen, *root_adverts.values())
//! ```
//! over the **full 32 bytes** (L9 — no truncation in security-relevant
//! comparisons; the elected-root identity is downstream of every
//! consumer's authorisation logic).
//!
//! `current_parent` is the runner's best guess at the neighbour closest
//! to the root — for Phase 0.B that's either `self_thumb` (when this
//! node is the root) or the lex-min connected peer the runner has seen.
//! Real tree routing lands in Phase 1 and replaces this without
//! touching the framework.
//!
//! See ADR-0002 §2 for the rationale (trait, not feature flag; trait,
//! not type alias).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tokio::task::JoinHandle;

use crate::peer::{TransportEvent, TransportRegistry};
use prudent_identity::PubkeyThumbprint;

/// One simulated node's runtime. Sim-actor's [`super::actor::NodeActor`]
/// owns one of these and pushes events into its mailbox; the runner
/// pushes snapshots into its `watch` channel for the tick emitter.
///
/// The runner is responsible for its own internal spawn() — it owns a
/// tokio task that drives the protocol state machine.
pub trait TreeRunnerLike: Send + Sync + 'static {
    /// Construction-time parameters specific to the runner
    /// implementation. The stub runner uses
    /// [`StubTreeRunnerConfig`]; Phase 1's production runner will
    /// carry timer cadences, peer-selection policy, etc. — but **not**
    /// the sylvan tier knobs (ADR-0002 §8 tripwire — single-tier in
    /// Prudent).
    type Config: Clone + Send + Sync + 'static;

    /// Snapshot type the actor's tick emitter reads. Must satisfy
    /// [`TreeSnapshotLike`] so the aggregator can project counters /
    /// elected_root / parent through one common interface.
    type Snapshot: Clone + Send + Sync + 'static + TreeSnapshotLike;

    /// Frame type carried over [`crate::peer::PeerTransport`]. The stub
    /// uses [`StubFrame`]; the production runner will use whatever
    /// CBOR-encoded record the tree protocol produces.
    type Frame: Clone + Send + Sync + 'static;

    /// Spawn the runner against its inputs. The runner takes ownership
    /// of the receiver halves and spawns its own tokio task; the
    /// returned `Self` is a handle.
    ///
    /// The `mailbox_rx` receives [`TransportEvent::PeerUp`] /
    /// `PeerDown` / `Frame` events from the local
    /// [`super::transport::VirtualTransport`].
    /// The `shutdown_rx` fires when the actor is told to stop.
    fn spawn(
        self_thumb: PubkeyThumbprint,
        registry: Arc<TransportRegistry<Self::Frame>>,
        mailbox_rx: mpsc::Receiver<TransportEvent<Self::Frame>>,
        shutdown_rx: broadcast::Receiver<()>,
        config: Self::Config,
    ) -> Self;

    /// Latest snapshot — used by the actor's tick emitter and by tests
    /// that want a direct read without subscribing.
    fn snapshot(&self) -> Self::Snapshot;

    /// Subscribe to the runner's snapshot watch channel. Each
    /// subscription returns the runner's most recent snapshot on the
    /// next `borrow()` even if no further updates have been published.
    fn subscribe(&self) -> watch::Receiver<Self::Snapshot>;
}

/// Projection through which the aggregator + tick emitter read runner
/// state without coupling to the concrete `Snapshot` type.
pub trait TreeSnapshotLike {
    /// The thumbprint this node currently believes is the elected root.
    /// `None` if no root has been elected yet.
    fn elected_root(&self) -> Option<PubkeyThumbprint>;

    /// The thumbprint of this node's current parent in the spanning
    /// tree. For the root itself, this should equal the node's own
    /// thumbprint.
    fn current_parent(&self) -> PubkeyThumbprint;

    /// Number of peers currently registered with the runner.
    fn registered_peer_count(&self) -> usize;

    /// Counters projection: enough for the aggregator + sample-node
    /// diagnostics. The stub runner returns zero for all three;
    /// Phase 1's production runner will populate them.
    fn merge_accepted(&self) -> u64;
    fn unknown_issuer(&self) -> u64;
    fn crdt_record_count(&self) -> usize;
}

/// Frame type for [`StubTreeRunner`]. Two variants encoded on the wire:
///
/// * Advert (1 + 32 = 33 bytes): tag `0x01`, then the sender's current
///   view of the elected-root thumbprint.
/// * Goodbye (1 + 32 = 33 bytes): tag `0x02`, then a thumbprint
///   the sender just learned is dead — used for explicit
///   dead-news propagation (see ADR-0002 §8 ghost-root invariant).
///
/// The inner `Vec<u8>` shape (rather than `[u8; 33]`) keeps the
/// [`crate::transport::FrameSize`] impl trivial (`self.0.len()`).
#[derive(Clone, Debug)]
pub struct StubFrame(pub Vec<u8>);

const FRAME_TAG_ADVERT: u8 = 0x01;
const FRAME_TAG_GOODBYE: u8 = 0x02;

/// Decoded payload of a [`StubFrame`].
#[derive(Clone, Copy, Debug)]
pub enum StubMsg {
    /// Sender's current view of the elected-root thumbprint.
    Advert(PubkeyThumbprint),
    /// Sender knows that this thumbprint is no longer alive in the
    /// mesh. Receivers prune their rumors of it and propagate the
    /// goodbye to their own peers (deduplicated via a per-runner
    /// `known_dead` set).
    Goodbye(PubkeyThumbprint),
}

impl StubFrame {
    /// Encode a root-advertisement frame: 0x01 tag + 32 thumbprint bytes.
    pub fn root_advert(root: PubkeyThumbprint) -> Self {
        let mut v = Vec::with_capacity(33);
        v.push(FRAME_TAG_ADVERT);
        v.extend_from_slice(&root.0);
        StubFrame(v)
    }

    /// Encode a goodbye frame: 0x02 tag + 32 thumbprint bytes.
    pub fn goodbye(thumb: PubkeyThumbprint) -> Self {
        let mut v = Vec::with_capacity(33);
        v.push(FRAME_TAG_GOODBYE);
        v.extend_from_slice(&thumb.0);
        StubFrame(v)
    }

    /// Decode a Phase-0.B frame. Returns `None` if the payload doesn't
    /// match either of the two valid shapes (33 bytes, tag in
    /// `{0x01, 0x02}`).
    pub fn decode(&self) -> Option<StubMsg> {
        if self.0.len() != 33 {
            return None;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&self.0[1..]);
        match self.0[0] {
            FRAME_TAG_ADVERT => Some(StubMsg::Advert(PubkeyThumbprint(arr))),
            FRAME_TAG_GOODBYE => Some(StubMsg::Goodbye(PubkeyThumbprint(arr))),
            _ => None,
        }
    }

    /// Legacy helper kept for clarity in the inline tests below. The
    /// production callers all use `decode()` and pattern-match on
    /// `StubMsg`.
    pub fn decode_root_advert(&self) -> Option<PubkeyThumbprint> {
        match self.decode() {
            Some(StubMsg::Advert(t)) => Some(t),
            _ => None,
        }
    }
}

/// Phase 0.B's snapshot: the runner's view of the connected component
/// plus the lex-min thumbprint it has elected as the root.
#[derive(Clone, Debug)]
pub struct StubTreeSnapshot {
    pub self_thumb: PubkeyThumbprint,
    pub elected_root: PubkeyThumbprint,
    pub current_parent: PubkeyThumbprint,
    pub registered_peer_count: usize,
}

impl TreeSnapshotLike for StubTreeSnapshot {
    fn elected_root(&self) -> Option<PubkeyThumbprint> {
        Some(self.elected_root)
    }

    fn current_parent(&self) -> PubkeyThumbprint {
        self.current_parent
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

/// Phase 0.B runner config. The advert interval controls how often the
/// runner broadcasts its current lex-min root view to every connected
/// peer.
#[derive(Clone, Debug)]
pub struct StubTreeRunnerConfig {
    /// Periodic broadcast cadence for the runner's current
    /// `elected_root` thumbprint. Default 100 ms.
    pub advert_interval: Duration,
}

impl Default for StubTreeRunnerConfig {
    fn default() -> Self {
        Self {
            advert_interval: Duration::from_millis(100),
        }
    }
}

/// Per-peer advert state: the most recent root the peer claimed plus a
/// freshness countdown so ghost-root rumors expire when the original
/// originator drops off the network. Each periodic advert from the
/// peer refreshes the TTL.
#[derive(Clone, Copy, Debug)]
struct AdvertEntry {
    root: PubkeyThumbprint,
    ttl_ticks: u32,
}

/// Phase-0.B "freshness window" for a per-peer advert. With the
/// default 100 ms advert interval that's 1 s of grace before a peer's
/// last claim is dropped — long enough to absorb a missed tick or
/// two, short enough that a killed node's rumor purges within ~1 s of
/// the kill (the operational property `churn_recovery.rs` asserts).
const ADVERT_TTL_TICKS: u32 = 10;

/// Per-runner mutable state shared between the event-loop task and the
/// periodic-broadcast task. Held under `Arc<Mutex>` because both tasks
/// need to read+write the peer-set / advert map, and tokio's `&mut
/// self` ownership pattern doesn't easily span two long-lived tasks.
struct StubState {
    self_thumb: PubkeyThumbprint,
    peers_seen: BTreeSet<PubkeyThumbprint>,
    root_adverts: HashMap<PubkeyThumbprint, AdvertEntry>,
    /// Thumbprints the runner has learned are dead (either via
    /// `PeerDown` on a direct neighbour or via a [`StubMsg::Goodbye`]
    /// from a peer). Used to dedupe Goodbye propagation and to scrub
    /// any incoming adverts that name a known-dead thumb.
    known_dead: BTreeSet<PubkeyThumbprint>,
    /// Outbound queue of Goodbye thumbs to flood on the next periodic
    /// tick. Populated by the event-loop task on `PeerDown` / inbound
    /// Goodbye; drained by the advert task.
    pending_goodbyes: Vec<PubkeyThumbprint>,
}

impl StubState {
    fn new(self_thumb: PubkeyThumbprint) -> Self {
        Self {
            self_thumb,
            peers_seen: BTreeSet::new(),
            root_adverts: HashMap::new(),
            known_dead: BTreeSet::new(),
            pending_goodbyes: Vec::new(),
        }
    }

    /// Mark `thumb` as known-dead. Returns `true` if this is the first
    /// time we've heard of the death (caller should propagate the
    /// Goodbye); `false` if we already knew (dedupe).
    ///
    /// Also scrubs any rumors that named the now-dead thumb:
    /// - `peers_seen` entry for the dead thumb, if any.
    /// - `root_adverts` entries keyed by the dead thumb, if any.
    /// - `root_adverts` entries *valued* by the dead thumb — this is
    ///   the load-bearing line that breaks the ghost-root gossip
    ///   cycle on which `churn_recovery.rs` depends.
    fn mark_dead(&mut self, thumb: PubkeyThumbprint) -> bool {
        if !self.known_dead.insert(thumb) {
            return false;
        }
        self.peers_seen.remove(&thumb);
        self.root_adverts.remove(&thumb);
        self.root_adverts.retain(|_, entry| entry.root != thumb);
        self.pending_goodbyes.push(thumb);
        true
    }

    /// Apply one freshness tick: decrement every advert's TTL and drop
    /// expired entries. Called from the periodic-broadcast task before
    /// computing the new root, so a killed originator's rumor
    /// converges out within `ADVERT_TTL_TICKS * advert_interval`.
    fn tick_advert_ttls(&mut self) {
        self.root_adverts.retain(|_, entry| {
            entry.ttl_ticks = entry.ttl_ticks.saturating_sub(1);
            entry.ttl_ticks > 0
        });
    }

    fn record_advert(&mut self, from: PubkeyThumbprint, root: PubkeyThumbprint) {
        // Ignore adverts that propagate a known-dead identity. The
        // Goodbye broadcast already revoked it; otherwise gossip would
        // cycle the ghost rumor forever (ADR-0002 §8 ghost-root
        // invariant; the property `churn_recovery.rs` asserts).
        if self.known_dead.contains(&root) || self.known_dead.contains(&from) {
            return;
        }
        self.root_adverts.insert(
            from,
            AdvertEntry {
                root,
                ttl_ticks: ADVERT_TTL_TICKS,
            },
        );
    }

    /// Compute the lex-min over `{self_thumb} ∪ peers_seen ∪
    /// root_adverts.values()`. The comparison is over the full 32 bytes
    /// (L9). The minimum is taken over the union — never just the
    /// peers, never just the adverts — so the runner cannot elect a
    /// root it has no path to.
    fn compute_root(&self) -> PubkeyThumbprint {
        let mut min = self.self_thumb;
        for peer in &self.peers_seen {
            if *peer < min {
                min = *peer;
            }
        }
        for entry in self.root_adverts.values() {
            if entry.root < min {
                min = entry.root;
            }
        }
        min
    }

    /// Compute the parent thumbprint given the current elected root.
    /// Phase 0.B parent rule:
    /// * If `elected_root == self_thumb`, parent = self (this node is
    ///   the root).
    /// * Else parent = the lex-min thumbprint among `peers_seen` —
    ///   that's the neighbour Phase 0.B treats as "closest to root".
    ///   When `peers_seen` is empty but a root advert points elsewhere
    ///   (shouldn't happen — advert origins are always peer-routed),
    ///   fall back to `self_thumb` to keep the value meaningful.
    fn compute_parent(&self, elected_root: PubkeyThumbprint) -> PubkeyThumbprint {
        if elected_root == self.self_thumb {
            return self.self_thumb;
        }
        match self.peers_seen.iter().next() {
            Some(min_peer) => *min_peer,
            None => self.self_thumb,
        }
    }

    fn snapshot(&self) -> StubTreeSnapshot {
        let elected_root = self.compute_root();
        let current_parent = self.compute_parent(elected_root);
        StubTreeSnapshot {
            self_thumb: self.self_thumb,
            elected_root,
            current_parent,
            registered_peer_count: self.peers_seen.len(),
        }
    }
}

/// Phase 0.B runner: trivial converge-to-lex-min election over the
/// connected component, driven by `PeerUp`/`PeerDown`/`Frame` events
/// plus a periodic broadcast of the runner's current root view.
///
/// Real tree routing lands in Phase 1 (`mesh-routing-core::TreeRunner`)
/// and replaces this without touching the framework.
pub struct StubTreeRunner {
    snapshot_tx: watch::Sender<StubTreeSnapshot>,
    snapshot_rx: watch::Receiver<StubTreeSnapshot>,
    /// JoinHandle for the event-loop task. Held so [`Drop`] can abort
    /// it; not awaited (the actor's `shutdown` path drives graceful
    /// termination via the broadcast shutdown signal).
    event_task: JoinHandle<()>,
    /// JoinHandle for the periodic-broadcast task. Same Drop / shutdown
    /// pattern as `event_task`.
    advert_task: JoinHandle<()>,
}

impl Drop for StubTreeRunner {
    /// Belt-and-suspenders abort: if the runner is dropped without the
    /// caller having first fired the broadcast shutdown signal, the two
    /// background tasks would otherwise be detached and continue
    /// running. Dropping a `JoinHandle` does NOT abort the underlying
    /// task — only `.abort()` does. After graceful shutdown both tasks
    /// have already exited; abort() on a finished task is a no-op.
    fn drop(&mut self) {
        self.event_task.abort();
        self.advert_task.abort();
    }
}

impl TreeRunnerLike for StubTreeRunner {
    type Config = StubTreeRunnerConfig;
    type Snapshot = StubTreeSnapshot;
    type Frame = StubFrame;

    fn spawn(
        self_thumb: PubkeyThumbprint,
        registry: Arc<TransportRegistry<Self::Frame>>,
        mut mailbox_rx: mpsc::Receiver<TransportEvent<Self::Frame>>,
        mut shutdown_rx: broadcast::Receiver<()>,
        config: Self::Config,
    ) -> Self {
        // Two background tasks share the single broadcast shutdown
        // sender — resubscribe so the advert task gets its own
        // Receiver. `resubscribe` only sees messages sent *after* the
        // resubscription point; for a one-shot shutdown signal that's
        // exactly what we want.
        let mut advert_shutdown_rx = shutdown_rx.resubscribe();
        let state = Arc::new(Mutex::new(StubState::new(self_thumb)));
        let initial_snapshot = StubTreeSnapshot {
            self_thumb,
            elected_root: self_thumb,
            current_parent: self_thumb,
            registered_peer_count: 0,
        };
        let (snapshot_tx, snapshot_rx) = watch::channel(initial_snapshot);

        // Event-loop task: drain mailbox, fold into StubState, publish
        // snapshot updates.
        let event_state = state.clone();
        let event_snapshot_tx = snapshot_tx.clone();
        let event_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.recv() => {
                        tracing::trace!(
                            thumb = %self_thumb.short_hex(),
                            "stub runner: shutdown",
                        );
                        return;
                    }
                    maybe = mailbox_rx.recv() => {
                        match maybe {
                            Some(event) => {
                                let mut s = event_state.lock().await;
                                match event {
                                    TransportEvent::PeerUp(peer) => {
                                        // L11: if a previously-known
                                        // dead identity comes back up
                                        // (kill_node + spawn_node in
                                        // a later test), clear it
                                        // from known_dead so adverts
                                        // are accepted again.
                                        s.known_dead.remove(&peer);
                                        s.peers_seen.insert(peer);
                                    }
                                    TransportEvent::PeerDown(peer) => {
                                        // Treat a direct PeerDown as
                                        // first-hand evidence the
                                        // thumb is dead; propagate the
                                        // Goodbye next tick.
                                        s.mark_dead(peer);
                                    }
                                    TransportEvent::Frame { from, frame } => {
                                        // L11: a malformed frame is a
                                        // visible no-op (we log + drop)
                                        // — operator error, not an
                                        // accepted no-op.
                                        match frame.decode() {
                                            Some(StubMsg::Advert(advert)) => {
                                                s.record_advert(from, advert);
                                            }
                                            Some(StubMsg::Goodbye(dead)) => {
                                                // Dedupe: if we
                                                // already know,
                                                // mark_dead returns
                                                // false and the queue
                                                // doesn't grow.
                                                s.mark_dead(dead);
                                            }
                                            None => {
                                                tracing::warn!(
                                                    thumb = %self_thumb.short_hex(),
                                                    from = %from.short_hex(),
                                                    size = frame.0.len(),
                                                    "stub runner: ignoring malformed frame"
                                                );
                                            }
                                        }
                                    }
                                }
                                let snap = s.snapshot();
                                // We don't care whether anyone is
                                // subscribed; `watch::Sender::send`
                                // returns Err only when every receiver
                                // has been dropped, which is fine here.
                                let _ = event_snapshot_tx.send(snap);
                            }
                            None => {
                                // Mailbox closed — actor was dropped.
                                return;
                            }
                        }
                    }
                }
            }
        });

        // Periodic-broadcast task: every `advert_interval`, push the
        // current `elected_root` as a 32-byte StubFrame to every
        // connected peer via the registry. This is what drives
        // convergence — without it, only the local PeerUp/PeerDown
        // observations propagate, and a node would never learn about a
        // smaller thumb on the far side of a multi-hop mesh.
        let advert_state = state.clone();
        let advert_registry = registry.clone();
        let advert_snapshot_tx = snapshot_tx.clone();
        let advert_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(config.advert_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the first immediate tick — no peers yet, nothing
            // worth broadcasting.
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = advert_shutdown_rx.recv() => {
                        tracing::trace!(
                            thumb = %self_thumb.short_hex(),
                            "stub runner: advert task shutdown",
                        );
                        return;
                    }
                    _ = ticker.tick() => {}
                }
                let (peers, root, snap, goodbyes) = {
                    let mut s = advert_state.lock().await;
                    // Age the per-peer advert TTLs *before* computing
                    // the broadcast root so a peer whose adverts
                    // stopped arriving (e.g. it was killed) cannot
                    // keep poisoning the local lex-min election.
                    s.tick_advert_ttls();
                    let root = s.compute_root();
                    let peers: Vec<PubkeyThumbprint> = s.peers_seen.iter().copied().collect();
                    let snap = s.snapshot();
                    // Drain pending Goodbye thumbs to flood this tick.
                    let goodbyes: Vec<PubkeyThumbprint> = std::mem::take(&mut s.pending_goodbyes);
                    (peers, root, snap, goodbyes)
                };
                // Republish the snapshot from the broadcast task too,
                // so subscribers see the post-TTL view promptly even
                // when no peer frame has arrived this tick.
                let _ = advert_snapshot_tx.send(snap);
                if peers.is_empty() {
                    continue;
                }
                let advert_frame = StubFrame::root_advert(root);
                let advert_event = TransportEvent::Frame {
                    from: self_thumb,
                    frame: advert_frame,
                };
                // Push directly into each peer's mailbox via the
                // shared registry. We bypass the local
                // VirtualTransport's drop/MTU pipeline here because
                // adverts are the runner's *protocol* heartbeats —
                // drops would prevent convergence. (Real tree routing
                // in Phase 1 will run adverts through the production
                // transport pipeline, which makes convergence
                // contingent on link quality.)
                for peer in &peers {
                    if let Some(tx) = advert_registry.get(*peer) {
                        // `try_send` is the non-blocking variant: drop
                        // the advert on overloaded peer mailboxes
                        // rather than backpressure the broadcaster.
                        // Lex-min convergence is monotone — a missed
                        // advert is recovered on the next tick.
                        let _ = tx.try_send(advert_event.clone());
                    }
                }
                // Flood pending Goodbyes to every peer. Receivers
                // dedupe via `mark_dead` returning false on subsequent
                // copies; the flood always saturates within a few
                // ticks even on a wide-diameter mesh.
                for dead in &goodbyes {
                    let frame = StubFrame::goodbye(*dead);
                    let event = TransportEvent::Frame {
                        from: self_thumb,
                        frame,
                    };
                    for peer in &peers {
                        if let Some(tx) = advert_registry.get(*peer) {
                            let _ = tx.try_send(event.clone());
                        }
                    }
                }
            }
        });

        Self {
            snapshot_tx,
            snapshot_rx,
            event_task,
            advert_task,
        }
    }

    fn snapshot(&self) -> Self::Snapshot {
        self.snapshot_rx.borrow().clone()
    }

    fn subscribe(&self) -> watch::Receiver<Self::Snapshot> {
        // Hand out a fresh receiver. We deliberately keep `snapshot_tx`
        // alive even when the runner is idle — it would otherwise drop
        // with the runner and close every subscriber's channel before
        // they can `borrow()` once.
        let _ = &self.snapshot_tx;
        self.snapshot_rx.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_snapshot_reports_self_as_root_and_parent_at_init() {
        let thumb = PubkeyThumbprint([42u8; 32]);
        let snap = StubTreeSnapshot {
            self_thumb: thumb,
            elected_root: thumb,
            current_parent: thumb,
            registered_peer_count: 0,
        };
        assert_eq!(snap.elected_root(), Some(thumb));
        assert_eq!(snap.current_parent(), thumb);
        assert_eq!(snap.registered_peer_count(), 0);
        assert_eq!(snap.merge_accepted(), 0);
        assert_eq!(snap.unknown_issuer(), 0);
        assert_eq!(snap.crdt_record_count(), 0);
    }

    #[test]
    fn stub_state_lex_min_picks_smallest_over_full_bytes() {
        let me = PubkeyThumbprint([0x80; 32]);
        let smaller_peer = PubkeyThumbprint([0x10; 32]);
        let larger_peer = PubkeyThumbprint([0xA0; 32]);
        let mut s = StubState::new(me);
        s.peers_seen.insert(smaller_peer);
        s.peers_seen.insert(larger_peer);
        assert_eq!(s.compute_root(), smaller_peer);
    }

    #[test]
    fn stub_state_lex_min_includes_root_adverts() {
        let me = PubkeyThumbprint([0x80; 32]);
        let peer = PubkeyThumbprint([0x40; 32]);
        // Advert claims an even smaller root behind `peer` — fold it in.
        let far_root = PubkeyThumbprint([0x05; 32]);
        let mut s = StubState::new(me);
        s.peers_seen.insert(peer);
        s.record_advert(peer, far_root);
        assert_eq!(s.compute_root(), far_root);
    }

    #[test]
    fn stub_state_advert_ttl_expires_ghost_root() {
        // The L24 ghost-root invariant: if a peer that advertised a
        // low thumbprint goes silent (e.g. is killed during churn),
        // the rumor must age out within `ADVERT_TTL_TICKS` so the
        // remaining fleet can re-elect over the surviving set.
        let me = PubkeyThumbprint([0x80; 32]);
        let peer = PubkeyThumbprint([0x40; 32]);
        let ghost_root = PubkeyThumbprint([0x01; 32]);
        let mut s = StubState::new(me);
        s.peers_seen.insert(peer);
        s.record_advert(peer, ghost_root);
        assert_eq!(s.compute_root(), ghost_root);

        // Simulate `ADVERT_TTL_TICKS` ticks elapsing without any
        // refresh — the advert should expire.
        for _ in 0..ADVERT_TTL_TICKS {
            s.tick_advert_ttls();
        }
        assert!(s.root_adverts.is_empty(), "advert should age out");
        // With the rumor expired, lex-min falls back to {self, peer}.
        assert_eq!(s.compute_root(), peer);
    }

    #[test]
    fn stub_state_isolated_node_elects_self() {
        let me = PubkeyThumbprint([0x80; 32]);
        let s = StubState::new(me);
        assert_eq!(s.compute_root(), me);
        assert_eq!(s.compute_parent(me), me);
    }

    #[test]
    fn stub_state_peer_down_removes_advert() {
        let me = PubkeyThumbprint([0x80; 32]);
        let peer = PubkeyThumbprint([0x40; 32]);
        let far_root = PubkeyThumbprint([0x05; 32]);
        let mut s = StubState::new(me);
        s.peers_seen.insert(peer);
        s.record_advert(peer, far_root);
        // PeerDown should clear both.
        s.peers_seen.remove(&peer);
        s.root_adverts.remove(&peer);
        assert_eq!(s.compute_root(), me);
    }

    #[test]
    fn stub_state_lex_min_is_over_full_32_bytes_not_truncated() {
        // L9 canary: two thumbprints whose first 8 bytes are identical
        // but whose tails differ. The lex-min must pick the one with
        // the smaller *tail*, not collapse to a single equivalence
        // class.
        let mut tail_small = [0xCC; 32];
        let mut tail_large = [0xCC; 32];
        tail_small[16] = 0x00;
        tail_large[16] = 0xFF;
        let a = PubkeyThumbprint(tail_small);
        let b = PubkeyThumbprint(tail_large);
        let mut s = StubState::new(a);
        s.peers_seen.insert(b);
        // a's tail starts with 0x00 at byte 16; b's tail has 0xFF.
        // Lex-min should pick `a`.
        assert_eq!(s.compute_root(), a);
    }

    #[test]
    fn stub_frame_root_advert_roundtrips() {
        let thumb = PubkeyThumbprint([0xDE; 32]);
        let frame = StubFrame::root_advert(thumb);
        // 33 bytes = 1-byte tag + 32-byte thumbprint payload.
        assert_eq!(frame.0.len(), 33);
        assert_eq!(frame.decode_root_advert(), Some(thumb));
        assert!(matches!(frame.decode(), Some(StubMsg::Advert(t)) if t == thumb));
    }

    #[test]
    fn stub_frame_goodbye_roundtrips() {
        let thumb = PubkeyThumbprint([0xCA; 32]);
        let frame = StubFrame::goodbye(thumb);
        assert_eq!(frame.0.len(), 33);
        assert!(matches!(frame.decode(), Some(StubMsg::Goodbye(t)) if t == thumb));
        // Goodbyes are not adverts — the legacy helper must say no.
        assert_eq!(frame.decode_root_advert(), None);
    }

    #[test]
    fn stub_frame_malformed_returns_none() {
        let frame = StubFrame(vec![0u8; 16]);
        assert!(frame.decode().is_none());
        let too_big = StubFrame(vec![0u8; 64]);
        assert!(too_big.decode().is_none());
        // Unknown tag with correct length.
        let mut bad_tag = vec![0xFFu8; 33];
        bad_tag[0] = 0xAB;
        let frame = StubFrame(bad_tag);
        assert!(frame.decode().is_none());
    }

    #[test]
    fn stub_state_goodbye_purges_ghost_root_rumor() {
        // Multi-hop scenario: we never directly saw `dead`, but
        // peer `gossip` keeps refreshing `dead` as the root. A
        // Goodbye(dead) arriving via `gossip` must purge the rumor
        // and prevent any further refresh.
        let me = PubkeyThumbprint([0x80; 32]);
        let gossip = PubkeyThumbprint([0x40; 32]);
        let dead = PubkeyThumbprint([0x01; 32]);
        let mut s = StubState::new(me);
        s.peers_seen.insert(gossip);
        s.record_advert(gossip, dead);
        assert_eq!(s.compute_root(), dead);

        let propagated = s.mark_dead(dead);
        assert!(propagated, "first Goodbye should propagate further");
        assert!(s.known_dead.contains(&dead));
        // Rumor pointing at dead is scrubbed.
        assert!(s.root_adverts.values().all(|e| e.root != dead));
        // Lex-min recomputes over surviving thumbs only.
        assert_eq!(s.compute_root(), gossip);

        // Subsequent advert that names `dead` is ignored.
        s.record_advert(gossip, dead);
        assert_eq!(s.compute_root(), gossip);

        // Duplicate Goodbye is deduped.
        assert!(!s.mark_dead(dead));
    }
}
