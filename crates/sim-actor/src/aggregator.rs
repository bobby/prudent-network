//! Per-tick fleet aggregator: collects [`TickReport`]s from every
//! [`crate::actor::NodeActor`] on a single `mpsc::Receiver`, maintains
//! the latest-per-node snapshot, and emits convergence checkpoints to
//! STDOUT / optional CSV with a stability window so single-instant
//! reads don't trigger false-positive "converged" signals.
//!
//! PORT_ADAPT from sylvan/sim-actor. The identifier widens from `NodeId`
//! to [`PubkeyThumbprint`]; the snapshot field is generic over
//! `S: TreeSnapshotLike` so the aggregator can route counters through
//! the trait's projection rather than coupling to a concrete struct.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::{broadcast, mpsc};
use tokio::time::Instant;

use crate::link::LinkKind;
use crate::runner::TreeSnapshotLike;
use prudent_identity::PubkeyThumbprint;

/// CSV header for the optional `csv_out` sink.
const CSV_HEADER: &str = "elapsed_ms,active_nodes,distinct_roots,reports_received\n";

/// One periodic report from a [`crate::actor::NodeActor`]. The
/// aggregator keeps the *most recent* report per node and computes
/// convergence from the union at each checkpoint.
#[derive(Clone, Debug)]
pub struct TickReport<S: TreeSnapshotLike + Clone> {
    pub self_thumb: PubkeyThumbprint,
    /// Millis since the per-actor `tokio::time::Instant` start anchor
    /// captured when [`crate::actor::NodeActor::spawn`] runs. **Today:
    /// always wall-clock.** Once the per-crate `[target.'cfg(madsim)'.
    /// dependencies]` swap to `madsim-tokio` lands (Phase 0.X — see
    /// workspace Cargo.toml DEFERRED note), `--cfg madsim` builds will
    /// flip to virtual-time-relative.
    pub wall_ms: u64,
    pub snapshot: S,
    pub event: TickReportEvent,
}

/// Why the actor emitted this report.
#[derive(Clone, Debug)]
pub enum TickReportEvent {
    Periodic,
    NodeJoined,
    NodeLeft,
    LinkAdded {
        peer: PubkeyThumbprint,
        kind: LinkKind,
    },
    LinkRemoved {
        peer: PubkeyThumbprint,
    },
}

/// Aggregator behaviour knobs.
#[derive(Clone, Debug)]
pub struct AggregatorConfig {
    /// How often the aggregator scans the latest-per-node map and
    /// computes convergence stats.
    pub checkpoint_interval: Duration,
    /// Number of consecutive checkpoints with `distinct_elected_roots == 1`
    /// required before declaring convergence. K=3 with a 1-second
    /// `checkpoint_interval` means convergence isn't reported until the
    /// fleet has held single-root for ≥3 s.
    pub stability_window: u32,
    /// Optional per-checkpoint CSV output path.
    pub csv_out: Option<PathBuf>,
    /// Capacity of the `mpsc` channel feeding the aggregator from every
    /// actor's tick-emitter task. Rough sizing rule: at N actors emitting
    /// every `report_interval`, the per-second report rate is `N /
    /// report_interval.as_secs_f64()`; capacity should comfortably
    /// exceed that across `checkpoint_interval` so the aggregator never
    /// backpressures the tick emitters. Defaults to 8192 — fine up to
    /// ~1-2k actors at the framework's default cadences; scale runs
    /// should size this explicitly.
    pub aggregator_channel_capacity: usize,
}

impl Default for AggregatorConfig {
    fn default() -> Self {
        Self {
            checkpoint_interval: Duration::from_secs(1),
            stability_window: 3,
            csv_out: None,
            aggregator_channel_capacity: 8192,
        }
    }
}

/// End-of-run aggregate produced when the aggregator task exits.
#[derive(Clone, Debug, Default)]
pub struct AggregatorSummary {
    pub reports_received: u64,
    pub first_converged_at_wall_ms: Option<u64>,
    pub final_distinct_roots: usize,
    pub final_active_nodes: usize,
}

/// Drive the aggregator. Exits cleanly when:
/// - the report sender side is dropped (all actors gone), OR
/// - `shutdown` fires.
pub async fn aggregator<S>(
    mut rx: mpsc::Receiver<TickReport<S>>,
    cfg: AggregatorConfig,
    mut shutdown: broadcast::Receiver<()>,
) -> AggregatorSummary
where
    S: TreeSnapshotLike + Clone,
{
    let mut latest: HashMap<PubkeyThumbprint, TickReport<S>> = HashMap::new();
    let mut stable_streak: u32 = 0;
    let mut first_converged_at: Option<u64> = None;
    let mut reports_received: u64 = 0;

    let mut csv_writer = match cfg.csv_out.as_ref() {
        Some(path) => match open_csv(path) {
            Ok(w) => Some(w),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "aggregator: failed to open csv_out — checkpoint stream not recorded"
                );
                None
            }
        },
        None => None,
    };

    let start = Instant::now();
    let mut ticker = tokio::time::interval(cfg.checkpoint_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick — the latest map is empty.
    ticker.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = shutdown.recv() => {
                tracing::info!("aggregator: shutdown received");
                break;
            }
            maybe = rx.recv() => match maybe {
                Some(report) => {
                    reports_received = reports_received.saturating_add(1);
                    latest.insert(report.self_thumb, report);
                }
                None => {
                    tracing::info!("aggregator: all senders dropped");
                    break;
                }
            },
            _ = ticker.tick() => {
                let (distinct, active) = compute_distinct_roots(&latest);
                let elapsed_ms = start.elapsed().as_millis() as u64;
                tracing::info!(
                    elapsed_ms,
                    active_nodes = active,
                    distinct_roots = distinct,
                    "aggregator checkpoint"
                );
                if let Some(w) = csv_writer.as_mut() {
                    if let Err(err) = write_csv_row(w, elapsed_ms, active, distinct, reports_received) {
                        // L11: drop the writer + warn so subsequent
                        // ticks don't keep failing the same way.
                        tracing::warn!(error = %err, "aggregator: csv write failed; closing csv_out");
                        csv_writer = None;
                    }
                }
                if distinct == 1 && active > 0 {
                    stable_streak = stable_streak.saturating_add(1);
                    if stable_streak >= cfg.stability_window && first_converged_at.is_none() {
                        first_converged_at = Some(elapsed_ms);
                        tracing::info!(
                            elapsed_ms,
                            stability_window = cfg.stability_window,
                            "aggregator: fleet has converged (stable)"
                        );
                    }
                } else {
                    stable_streak = 0;
                }
            }
        }
    }

    if let Some(mut w) = csv_writer {
        use std::io::Write as _;
        let _ = w.flush();
    }

    let (final_distinct_roots, final_active_nodes) = compute_distinct_roots(&latest);
    AggregatorSummary {
        reports_received,
        first_converged_at_wall_ms: first_converged_at,
        final_distinct_roots,
        final_active_nodes,
    }
}

fn open_csv(path: &std::path::Path) -> std::io::Result<std::io::BufWriter<std::fs::File>> {
    use std::io::Write as _;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let f = std::fs::File::create(path)?;
    let mut w = std::io::BufWriter::new(f);
    w.write_all(CSV_HEADER.as_bytes())?;
    Ok(w)
}

fn write_csv_row(
    w: &mut std::io::BufWriter<std::fs::File>,
    elapsed_ms: u64,
    active_nodes: usize,
    distinct_roots: usize,
    reports_received: u64,
) -> std::io::Result<()> {
    use std::io::Write as _;
    writeln!(
        w,
        "{elapsed_ms},{active_nodes},{distinct_roots},{reports_received}"
    )
}

fn compute_distinct_roots<S>(latest: &HashMap<PubkeyThumbprint, TickReport<S>>) -> (usize, usize)
where
    S: TreeSnapshotLike + Clone,
{
    let roots: BTreeSet<Option<PubkeyThumbprint>> =
        latest.values().map(|r| r.snapshot.elected_root()).collect();
    // A node that has not yet elected a root reports `None`; count
    // that as a distinct "root" so a fleet where half have not yet
    // elected anything cannot accidentally satisfy `distinct == 1`.
    (roots.len(), latest.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::StubTreeSnapshot;

    fn fixture_report(node: u8, root: Option<u8>) -> TickReport<TestSnapshot> {
        TickReport {
            self_thumb: PubkeyThumbprint([node; 32]),
            wall_ms: 0,
            snapshot: TestSnapshot {
                elected_root: root.map(|r| PubkeyThumbprint([r; 32])),
                parent: PubkeyThumbprint([node; 32]),
            },
            event: TickReportEvent::Periodic,
        }
    }

    #[derive(Clone)]
    struct TestSnapshot {
        elected_root: Option<PubkeyThumbprint>,
        parent: PubkeyThumbprint,
    }

    impl TreeSnapshotLike for TestSnapshot {
        fn elected_root(&self) -> Option<PubkeyThumbprint> {
            self.elected_root
        }
        fn current_parent(&self) -> PubkeyThumbprint {
            self.parent
        }
        fn registered_peer_count(&self) -> usize {
            0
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

    #[test]
    fn distinct_roots_counts_unelected_separately() {
        let mut latest: HashMap<PubkeyThumbprint, TickReport<TestSnapshot>> = HashMap::new();
        latest.insert(PubkeyThumbprint([1; 32]), fixture_report(1, Some(0)));
        latest.insert(PubkeyThumbprint([2; 32]), fixture_report(2, None));
        latest.insert(PubkeyThumbprint([3; 32]), fixture_report(3, Some(0)));
        let (distinct, active) = compute_distinct_roots(&latest);
        assert_eq!(distinct, 2);
        assert_eq!(active, 3);
    }

    #[test]
    fn distinct_roots_one_when_all_elect_same() {
        let mut latest: HashMap<PubkeyThumbprint, TickReport<TestSnapshot>> = HashMap::new();
        for i in 0..5u8 {
            latest.insert(PubkeyThumbprint([i; 32]), fixture_report(i, Some(0)));
        }
        let (distinct, _) = compute_distinct_roots(&latest);
        assert_eq!(distinct, 1);
    }

    // Make sure StubTreeSnapshot is usable in this generic surface — a
    // compile-time check that the type bound is satisfied.
    #[allow(dead_code)]
    fn assert_stub_works_as_aggregator_snapshot() {
        fn takes_snap<S: TreeSnapshotLike + Clone>(_: S) {}
        let thumb = PubkeyThumbprint([0; 32]);
        let s = StubTreeSnapshot {
            self_thumb: thumb,
            elected_root: thumb,
            current_parent: thumb,
            registered_peer_count: 0,
        };
        takes_snap(s);
    }
}
