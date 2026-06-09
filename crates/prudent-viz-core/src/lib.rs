//! UI-agnostic scenario engine for the Prudent simulation visualizer.
//!
//! Runs a Prudent mesh simulation in-process, taps the per-actor
//! `TickReport` stream into the canonical `JsonlSink` format, and hands
//! the resulting event timeline back to a renderer (the Bevy app or the
//! headless capture tool), which paces playback by `wall_ms`.
//!
//! Reusing the real `prudent_sim::jsonl_sink::tap_ticks` means a live run
//! and a saved `.jsonl` trace are byte-identical — one renderer plays
//! both. This crate carries no UI dependency.

pub mod harness;
mod election;
mod stub_election;

use std::time::Duration;

use prudent_sim::aggregator::TickReport;
use prudent_sim::jsonl_sink::{tap_ticks, JsonlSink};
use prudent_sim::runner::{StubTreeSnapshot, TreeSnapshotLike};
use prudent_mesh::routing::runner::RunnerSnapshot;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// Which simulation runner backs a scenario: the real production
/// `TreeRunner` (full PQ crypto + routing, fidelity-accurate but
/// fidelity-limited to small N) or the cheap crypto-free `StubTreeRunner`
/// (lex-min election; scales to 10k+ for the large-network view).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RunnerKind {
    #[default]
    Real,
    Stub,
}

/// Static catalog entry shown in the frontend scenario picker.
#[derive(Serialize, Clone)]
pub struct ScenarioMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// Which frontend view renders this scenario: "graph" (topology +
    /// node coloring) or "timeline" (state-machine / custom events).
    pub view: &'static str,
    pub implemented: bool,
}

/// The four "most essential" scenarios.
pub fn catalog() -> Vec<ScenarioMeta> {
    vec![
        ScenarioMeta {
            id: "election",
            title: "Root election convergence",
            description: "A connected mesh elects a single root (the lowest pubkey thumbprint). Watch every node's color converge.",
            view: "graph",
            implemented: true,
        },
        ScenarioMeta {
            id: "revocation",
            title: "Revocation propagation",
            description: "Inject a revocation at one node of a ring; watch first-arrival cascade hop-by-hop (green → orange source → red reached).",
            view: "graph",
            implemented: false,
        },
        ScenarioMeta {
            id: "partition",
            title: "Partition split & merge-heal",
            description: "The mesh splits into components that each re-elect a root, then heals and reconverges to one.",
            view: "graph",
            implemented: false,
        },
        ScenarioMeta {
            id: "disaster",
            title: "Disaster-mode admission",
            description: "72 h Rekor partition → Disaster Mode declaration → officer-quorum credential issuance.",
            view: "timeline",
            implemented: false,
        },
    ]
}

/// What a scenario driver reports back so the engine can build a complete
/// [`RunSummary`] (the JSONL event list comes from the tap; topology and
/// notes come from the driver).
pub struct DriverOutput {
    /// Node thumbprints in spawn order (hex), so edges can be rendered
    /// by id immediately rather than reconstructed from tick events.
    pub node_thumbs: Vec<String>,
    /// Undirected edges as spawn-order index pairs.
    pub edges: Vec<(usize, usize)>,
    pub notes: String,
    /// Each node's final elected root (hex), read from the live snapshot at
    /// shutdown. Appended as a synthetic final frame so the replay's end
    /// state is the verified converged state, not the lagging tick stream.
    pub final_roots: Vec<(String, Option<String>)>,
}

/// Result handed to a renderer (the Bevy app, or a captured `.json` trace
/// on disk). `Deserialize` lets the capture tool write it and the Bevy
/// app read it back into the same type.
#[derive(Serialize, Deserialize)]
pub struct RunSummary {
    pub id: String,
    pub view: String,
    /// Which runner produced this trace (fidelity label for the UI).
    #[serde(default)]
    pub runner: RunnerKind,
    pub node_count: usize,
    pub edge_count: usize,
    pub event_count: usize,
    pub max_ms: u64,
    pub notes: String,
    /// Topology edges by node-id (thumbprint hex) for graph scenarios.
    pub edges: Vec<[String; 2]>,
    /// The full event timeline (canonical JSONL objects).
    pub events: Vec<serde_json::Value>,
}

/// Run a scenario with the given runner. Spawns the sim, taps it into a
/// temp JSONL file via the production `tap_ticks`, then reads the file
/// back and returns the parsed (and thinned) events.
pub async fn run(
    scenario: &str,
    nodes: u32,
    top_seed: [u8; 32],
    runner: RunnerKind,
) -> Result<RunSummary, String> {
    let meta = catalog()
        .into_iter()
        .find(|m| m.id == scenario)
        .ok_or_else(|| format!("unknown scenario id: {scenario}"))?;
    if !meta.implemented {
        return Err(format!(
            "scenario '{}' is catalogued but not yet wired up",
            meta.id
        ));
    }
    let view = meta.view;
    match (scenario, runner) {
        ("election", RunnerKind::Real) => {
            drive::<RunnerSnapshot, _>(scenario, view, runner, nodes, |tx| {
                election::run(tx, nodes, top_seed)
            })
            .await
        }
        ("election", RunnerKind::Stub) => {
            drive::<StubTreeSnapshot, _>(scenario, view, runner, nodes, |tx| {
                stub_election::run(tx, nodes, top_seed)
            })
            .await
        }
        _ => Err(format!(
            "scenario '{scenario}' is not wired for runner {runner:?}"
        )),
    }
}

/// Generic engine core: set up the JSONL tap, run a driver future that
/// spawns/drives the sim, then read back, thin, and assemble a
/// `RunSummary`. Parameterised by the snapshot type `S` so it serves both
/// `RunnerSnapshot` (real) and `StubTreeSnapshot` (stub).
async fn drive<S, Fut>(
    id: &str,
    view: &str,
    runner: RunnerKind,
    nodes: u32,
    make_driver: impl FnOnce(mpsc::Sender<TickReport<S>>) -> Fut,
) -> Result<RunSummary, String>
where
    S: TreeSnapshotLike + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = DriverOutput>,
{
    let path = std::env::temp_dir().join(format!("prudent-viz-{id}-{runner:?}.jsonl"));
    let sink = JsonlSink::create(&path).map_err(|e| format!("create jsonl sink: {e}"))?;

    // actors -> tap_ticks -> drain. The drain is mandatory: tap_ticks
    // forwards each report downstream, and an unread receiver would
    // backpressure-stall the actors. Cap is bounded so a 50k-node run
    // doesn't preallocate a giant channel buffer.
    let cap = (nodes as usize).saturating_mul(16).clamp(1024, 65_536);
    let (agg_tx, agg_rx) = mpsc::channel::<TickReport<S>>(cap);
    let (drain_tx, mut drain_rx) = mpsc::channel::<TickReport<S>>(cap);
    let tap = tap_ticks(agg_rx, drain_tx, sink.clone());
    let drain = tokio::spawn(async move { while drain_rx.recv().await.is_some() {} });

    let out = make_driver(agg_tx).await;

    // Drivers shut down their actors before returning, so all aggregator
    // senders are dropped; the tap + drain then exit on channel close.
    let _ = tokio::time::timeout(Duration::from_secs(5), tap).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), drain).await;
    sink.flush().map_err(|e| format!("flush jsonl sink: {e}"))?;

    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read back jsonl artifact: {e}"))?;
    let mut events: Vec<serde_json::Value> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) => events.push(v),
            // L11: a malformed line is visible, not silently dropped.
            Err(e) => return Err(format!("malformed jsonl line in {}: {e}", path.display())),
        }
    }
    events.sort_by_key(|e| e.get("wall_ms").and_then(|v| v.as_u64()).unwrap_or(0));

    // Append a synthetic final frame from the verified-converged snapshots
    // (one tick_report per node at the end), so the replay's end state is
    // the true converged state even where the periodic stream dropped a
    // straggler's final root. Placed after the last real event; thinning
    // then keeps only the ones that actually changed (the stragglers).
    let synth_ms = events
        .last()
        .and_then(|e| e.get("wall_ms").and_then(|v| v.as_u64()))
        .unwrap_or(0)
        + 1;
    for (thumb, root) in &out.final_roots {
        if let Some(r) = root {
            events.push(serde_json::json!({
                "kind": "tick_report",
                "wall_ms": synth_ms,
                "self_thumb": thumb,
                "elected_root": r,
            }));
        }
    }

    // Thin redundant tick_reports: keep a node's first sighting and each
    // elected_root transition, dropping the identical "still root X"
    // frames in between. The viewer only animates color changes, so this
    // is lossless for the visualization while making event volume scale
    // with convergence churn rather than node-count × settle-window.
    // Non-tick events (revocation, custom) always pass through.
    {
        use std::collections::HashMap;
        let mut last_root: HashMap<String, Option<String>> = HashMap::new();
        let mut thinned: Vec<serde_json::Value> = Vec::with_capacity(events.len());
        for ev in events.drain(..) {
            if ev.get("kind").and_then(|v| v.as_str()) == Some("tick_report") {
                let id = ev
                    .get("self_thumb")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let root = ev
                    .get("elected_root")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if last_root.get(&id) == Some(&root) {
                    continue; // unchanged since last kept frame for this node
                }
                last_root.insert(id, root);
            }
            thinned.push(ev);
        }
        events = thinned;
    }

    let max_ms = events
        .last()
        .and_then(|e| e.get("wall_ms").and_then(|v| v.as_u64()))
        .unwrap_or(0);

    let edges: Vec<[String; 2]> = out
        .edges
        .iter()
        .filter_map(|&(a, b)| {
            match (out.node_thumbs.get(a), out.node_thumbs.get(b)) {
                (Some(ta), Some(tb)) => Some([ta.clone(), tb.clone()]),
                _ => None,
            }
        })
        .collect();

    Ok(RunSummary {
        id: id.to_string(),
        view: view.to_string(),
        runner,
        node_count: out.node_thumbs.len(),
        edge_count: edges.len(),
        event_count: events.len(),
        max_ms,
        notes: out.notes,
        edges,
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    /// (nodes_reported, distinct_final_roots) from a summary's tick stream.
    fn distinct_final_roots(summary: &RunSummary) -> (usize, usize) {
        let mut last_root: HashMap<String, Option<String>> = HashMap::new();
        for ev in &summary.events {
            if ev.get("kind").and_then(|v| v.as_str()) == Some("tick_report") {
                let id = ev.get("self_thumb").and_then(|v| v.as_str()).unwrap_or_default();
                let root = ev
                    .get("elected_root")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                last_root.insert(id.to_string(), root);
            }
        }
        let roots: HashSet<String> = last_root.values().flatten().cloned().collect();
        (last_root.len(), roots.len())
    }

    /// Full pipeline (spawn → tap → JSONL → parse) with the real
    /// `TreeRunner`, asserting single-root convergence.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn election_converges_to_single_root() {
        let summary = run("election", 12, [0u8; 32], RunnerKind::Real)
            .await
            .expect("election run");
        assert_eq!(summary.node_count, 12);
        assert_eq!(summary.runner, RunnerKind::Real);
        assert!(summary.event_count > 0, "expected events, got none");
        let (reported, roots) = distinct_final_roots(&summary);
        eprintln!("[smoke] {reported} nodes reported, {roots} distinct final root(s)");
        assert_eq!(reported, 12, "every node should report at least one tick");
        assert_eq!(roots, 1, "expected convergence to a single root");
    }

    /// The cheap `StubTreeRunner` tier converges too — and fast (no PQ
    /// crypto). 200 nodes here as a quick default-suite guard.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stub_election_converges_to_single_root() {
        let summary = run("election", 200, [3u8; 32], RunnerKind::Stub)
            .await
            .expect("stub election run");
        assert_eq!(summary.node_count, 200);
        assert_eq!(summary.runner, RunnerKind::Stub);
        let (reported, roots) = distinct_final_roots(&summary);
        eprintln!("[stub] {reported} nodes reported, {roots} distinct final root(s)");
        assert_eq!(reported, 200, "every stub node should report");
        assert_eq!(roots, 1, "stub election should converge to one root");
    }

    /// Scale check: 300 real-TreeRunner nodes converge (early-stop) and
    /// tick-thinning keeps event count far below node×frames. `#[ignore]`d
    /// — ~20 s of PQ-crypto sim, too heavy for a default run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "~20s scale test; run with --ignored"]
    async fn election_300_nodes_converges_and_thins() {
        let summary = run("election", 300, [7u8; 32], RunnerKind::Real)
            .await
            .expect("election run");
        assert_eq!(summary.node_count, 300);
        let tick_events = summary
            .events
            .iter()
            .filter(|e| e.get("kind").and_then(|v| v.as_str()) == Some("tick_report"))
            .count();
        let (reported, roots) = distinct_final_roots(&summary);
        eprintln!("[smoke-300] {reported} nodes, {tick_events} tick events, {roots} root(s)");
        assert_eq!(reported, 300, "all 300 nodes should report");
        assert_eq!(roots, 1, "expected single-root convergence");
        // Unthinned ≈ 300 × (12s / 100ms) ≈ 36k frames; thinning must cut it.
        assert!(tick_events < 10_000, "thinning ineffective: {tick_events}");
    }

    /// Scale check: 5k stub nodes converge. `#[ignore]`d (heavier, but no
    /// crypto so far faster than the 300-node real run).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "stub scale test; run with --ignored"]
    async fn stub_election_5k_converges() {
        let summary = run("election", 5000, [9u8; 32], RunnerKind::Stub)
            .await
            .expect("stub 5k run");
        assert_eq!(summary.node_count, 5000);
        let (reported, roots) = distinct_final_roots(&summary);
        eprintln!("[stub-5k] {reported} nodes, {} events, {roots} root(s)", summary.event_count);
        assert_eq!(reported, 5000, "all 5k stub nodes should report");
        assert_eq!(roots, 1, "5k stub election should converge to one root");
    }
}
