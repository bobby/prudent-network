//! [`NodeActor`] — one tokio task per simulated node, wrapping a
//! [`TreeRunnerLike`] runner against a private [`VirtualTransport`].
//!
//! PORT_ADAPT from sylvan/sim-actor with the runner generic-ised over
//! [`TreeRunnerLike`] and the identifier widened to [`PubkeyThumbprint`].
//!
//! Each actor owns:
//! - A mailbox `mpsc::Receiver<TransportEvent<F>>` consumed by the runner.
//! - A `VirtualTransport` registered in its own `TransportRegistry`.
//! - A `tick-emit` task that polls the runner's snapshot and ships
//!   [`TickReport`]s to the aggregator on the shared `aggregator_tx`.
//! - A `shutdown_tx` broadcast sender used both by [`NodeActor::shutdown`]
//!   and by the runner's own `shutdown` arm.
//!
//! Inter-actor wiring happens via [`crate::fleet::Fleet::wire_link`],
//! which clones each side's mailbox sender into the other's
//! `VirtualTransport`.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::aggregator::{TickReport, TickReportEvent};
use crate::peer::{TransportEvent, TransportRegistry};
use crate::runner::{TreeRunnerLike, TreeSnapshotLike};
use crate::transport::{FrameSize, VirtualTransport};
use prudent_core::PubkeyThumbprint;
use prudent_mesh::transport::{PeerDelivery, RegistryDelivery};

/// Construction-time parameters for one simulated node.
pub struct NodeActorConfig<R: TreeRunnerLike> {
    /// Stable identity. The fleet derives this deterministically from
    /// `mix_seed(top_seed, idx)` and the four-keygen pipeline in
    /// [`crate::fleet::Fleet::spawn_node`].
    pub self_thumb: PubkeyThumbprint,
    /// Runner-specific config. The stub runner uses
    /// [`crate::runner::StubTreeRunnerConfig`]; Phase 1's
    /// `mesh-routing-core::TreeRunner` will carry timer cadences and
    /// peer-selection policy.
    pub runner_cfg: R::Config,
    /// How often the tick-emit task publishes a [`TickReport`] to the
    /// aggregator. 200 ms by default.
    pub report_interval: Duration,
    /// Per-actor mailbox capacity (ADR-0002 §8). Test fixtures use 256;
    /// scale runs use 1024.
    pub mailbox_capacity: usize,
    /// Per-transport drop-dice / latency-sample RNG seed. Derived from
    /// the actor's `PubkeyThumbprint` so the same identity always
    /// seeds the same RNG stream — the 32-byte thumbprint is reused
    /// verbatim as the 32-byte seed (sylvan truncated to 32 bytes from
    /// the verifying key; here the thumbprint is already that width).
    pub transport_seed: [u8; 32],
}

impl<R: TreeRunnerLike> NodeActorConfig<R> {
    /// Sensible test defaults.
    pub fn for_test(self_thumb: PubkeyThumbprint, runner_cfg: R::Config) -> Self {
        Self {
            self_thumb,
            runner_cfg,
            report_interval: Duration::from_millis(200),
            mailbox_capacity: 256,
            transport_seed: self_thumb.0,
        }
    }
}

/// Handle to one running actor. Holds the runner, its transport, and a
/// tick-emitter join handle. `shutdown_tx` is broadcast-shaped so both
/// the tick task and the runner pick it up at the same boundary.
pub struct NodeActor<R: TreeRunnerLike>
where
    R::Frame: FrameSize,
{
    self_thumb: PubkeyThumbprint,
    transport: Arc<VirtualTransport<R::Frame>>,
    mailbox_tx: mpsc::Sender<TransportEvent<R::Frame>>,
    runner: R,
    tick_handle: JoinHandle<()>,
    shutdown_tx: broadcast::Sender<()>,
}

impl<R: TreeRunnerLike> NodeActor<R>
where
    R::Frame: FrameSize,
{
    /// Spawn a fresh actor. Constructs the mailbox, registers a
    /// `VirtualTransport`, spawns the runner against it, and spawns the
    /// tick-emit task. The actor is "live" but has no peers — wire it
    /// to peers via [`crate::fleet::Fleet::wire_link`].
    pub fn spawn(
        cfg: NodeActorConfig<R>,
        aggregator_tx: mpsc::Sender<TickReport<R::Snapshot>>,
    ) -> Self {
        let self_thumb = cfg.self_thumb;

        // `start_anchor` is wall-clock today (real tokio Instant). It
        // will become virtualised under `--cfg madsim` once the
        // per-crate target.cfg swap to `madsim-tokio` lands (Phase 0.X
        // — see workspace Cargo.toml DEFERRED note).
        let start_anchor = Instant::now();

        let (mailbox_tx, mailbox_rx) =
            mpsc::channel::<TransportEvent<R::Frame>>(cfg.mailbox_capacity);

        // Build the shared registry first so it can be handed both to
        // the transport (which mutates it from `wire_link`) and to the
        // runner (which reads it from its broadcast loop). The local
        // mailbox is registered under `self_thumb` so a runner that
        // attempts to send to itself self-routes correctly.
        let registry = Arc::new(TransportRegistry::<R::Frame>::new());
        registry.register(self_thumb, mailbox_tx.clone());

        let transport = Arc::new(VirtualTransport::<R::Frame>::new(
            self_thumb,
            mailbox_tx.clone(),
            registry.clone(),
            cfg.transport_seed,
        ));

        let (shutdown_tx, shutdown_rx_runner) = broadcast::channel::<()>(4);
        let shutdown_rx_tick = shutdown_tx.subscribe();

        // ADR-0070 Wave B.2: bridge the in-process registry to the
        // new `PeerDelivery` trait via `RegistryDelivery`. Semantics
        // are identical to the pre-B.2 code path that handed the
        // registry directly to `R::spawn`; the wrapper just hides
        // the mpsc indirection behind the trait.
        let delivery: Arc<dyn PeerDelivery<R::Frame>> =
            Arc::new(RegistryDelivery::new(self_thumb, Arc::clone(&registry)));
        let runner = R::spawn(
            self_thumb,
            delivery,
            mailbox_rx,
            shutdown_rx_runner,
            cfg.runner_cfg,
        );

        let snapshot_rx = runner.subscribe();
        let tick_handle = spawn_tick_emitter::<R>(
            self_thumb,
            snapshot_rx,
            aggregator_tx.clone(),
            cfg.report_interval,
            shutdown_rx_tick,
            start_anchor,
        );

        // Announce join to the aggregator so it knows to expect ticks.
        // Use the runner's snapshot at construction time as the initial
        // payload. `try_send` rather than `send().await` keeps actor
        // spawn synchronous; on overflow we surface a warning rather
        // than silently dropping (L11 — `feedback_make_unknown_visible`).
        let initial = runner.snapshot();
        let join_report = TickReport {
            self_thumb,
            wall_ms: 0,
            snapshot: initial,
            event: TickReportEvent::NodeJoined,
        };
        if let Err(err) = aggregator_tx.try_send(join_report) {
            tracing::warn!(
                thumb = %self_thumb.short_hex(),
                error = ?err,
                "node spawn: aggregator NodeJoined dropped — increase \
                 AggregatorConfig::aggregator_channel_capacity for the \
                 fleet size"
            );
        }

        Self {
            self_thumb,
            transport,
            mailbox_tx,
            runner,
            tick_handle,
            shutdown_tx,
        }
    }

    pub fn self_thumb(&self) -> PubkeyThumbprint {
        self.self_thumb
    }

    pub fn transport(&self) -> Arc<VirtualTransport<R::Frame>> {
        self.transport.clone()
    }

    /// Clone of the mailbox sender. The fleet clones this into peers'
    /// `VirtualTransport`s so a peer's `send(self_thumb, frame)` pushes
    /// the frame into this actor's mailbox.
    pub fn mailbox_tx(&self) -> mpsc::Sender<TransportEvent<R::Frame>> {
        self.mailbox_tx.clone()
    }

    /// Latest tree snapshot — mostly useful in tests as an alternative
    /// to subscribing to the aggregator's TickReport stream.
    pub fn snapshot(&self) -> R::Snapshot {
        self.runner.snapshot()
    }

    /// Borrow the underlying runner. Useful in tests + diagnostics
    /// to call runner-specific APIs (e.g.
    /// `prudent_mesh::routing::runner::TreeRunner::pick_next_hop`)
    /// without going through the actor's narrow [`Self::snapshot`]
    /// surface.
    pub fn runner(&self) -> &R {
        &self.runner
    }

    /// Broadcast shutdown to the runner + tick task, then await the
    /// tick task.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        let _ = self.tick_handle.await;
        // The runner's task is detached; it picks up the broadcast and
        // exits its loop. Dropping the runner releases its
        // snapshot_tx; once every subscriber sees the channel close,
        // they'll exit too.
        drop(self.runner);
    }
}

fn spawn_tick_emitter<R: TreeRunnerLike>(
    self_thumb: PubkeyThumbprint,
    snapshot_rx: tokio::sync::watch::Receiver<R::Snapshot>,
    aggregator_tx: mpsc::Sender<TickReport<R::Snapshot>>,
    interval: Duration,
    mut shutdown: broadcast::Receiver<()>,
    start_anchor: Instant,
) -> JoinHandle<()>
where
    R::Snapshot: TreeSnapshotLike + Clone,
{
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.recv() => {
                    // Best-effort NodeLeft notification.
                    let snap = snapshot_rx.borrow().clone();
                    let _ = aggregator_tx
                        .send(TickReport {
                            self_thumb,
                            wall_ms: elapsed_ms(start_anchor),
                            snapshot: snap,
                            event: TickReportEvent::NodeLeft,
                        })
                        .await;
                    return;
                }
                _ = ticker.tick() => {
                    let snap = snapshot_rx.borrow().clone();
                    let report = TickReport {
                        self_thumb,
                        wall_ms: elapsed_ms(start_anchor),
                        snapshot: snap,
                        event: TickReportEvent::Periodic,
                    };
                    if aggregator_tx.send(report).await.is_err() {
                        // Aggregator is gone; nothing left to do.
                        return;
                    }
                }
            }
        }
    })
}

fn elapsed_ms(start: Instant) -> u64 {
    Instant::now().saturating_duration_since(start).as_millis() as u64
}
