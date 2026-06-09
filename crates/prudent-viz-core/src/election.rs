//! Root-election convergence with the **real `TreeRunner`** (full
//! production routing + PQ crypto). Fidelity-accurate but expensive per
//! node, so N is clamped low — use the `Stub` runner for scale.

use std::sync::{Arc, Mutex};

use prudent_core::clock::FixedClock;
use prudent_mesh::routing::runner::RunnerSnapshot;
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

use crate::harness::{connected_mesh_edges, run_mesh_until_converged, spawn_node, NodeTuning};
use crate::DriverOutput;

pub async fn run(
    agg_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
    nodes: u32,
    top_seed: [u8; 32],
) -> DriverOutput {
    let n = nodes.clamp(3, 5_000) as usize;
    let tuning = NodeTuning::default();
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(Mutex::new(ChaCha20Rng::from_seed(top_seed)));

    let nodes_vec = (0..n as u32)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                Arc::clone(&nonce_rng),
                tuning,
                agg_tx.clone(),
            )
        })
        .collect::<Vec<_>>();
    // run() holds no other clone — drop ours so the tap exits once every
    // actor is gone.
    drop(agg_tx);

    let extra_degree = if n > 120 { 3 } else { 2 };
    let edges = connected_mesh_edges(top_seed, n, extra_degree);
    let notes = format!(
        "{n}-node real-TreeRunner mesh, {} links — root election converges to the lowest-thumbprint node",
        edges.len()
    );
    run_mesh_until_converged(nodes_vec, edges, LinkKind::Ethernet, notes).await
}
