//! Root-election convergence with the cheap **`StubTreeRunner`** — a
//! crypto-free lex-min election. This is the scale tier: no per-node PQ
//! keygen or signing, so it runs 10k+ nodes on a laptop. It exercises
//! topology, membership, and convergence dynamics — but NOT the
//! production routing/PQ code (that's the `TreeRunner` tier).

use std::time::Duration;

use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use prudent_sim::runner::StubTreeSnapshot;
use tokio::sync::mpsc;

use crate::harness::{connected_mesh_edges, run_mesh_until_converged, spawn_stub_node};
use crate::DriverOutput;

pub async fn run(
    agg_tx: mpsc::Sender<TickReport<StubTreeSnapshot>>,
    nodes: u32,
    top_seed: [u8; 32],
) -> DriverOutput {
    let n = nodes.clamp(3, 100_000) as usize;
    let advert = Duration::from_millis(100);
    let report = Duration::from_millis(150);

    let nodes_vec = (0..n as u32)
        .map(|i| spawn_stub_node(i, top_seed, advert, report, agg_tx.clone()))
        .collect::<Vec<_>>();
    drop(agg_tx);

    let extra_degree = if n > 1000 {
        4
    } else if n > 120 {
        3
    } else {
        2
    };
    let edges = connected_mesh_edges(top_seed, n, extra_degree);
    let notes = format!(
        "{n}-node StubTreeRunner mesh, {} links — crypto-free lex-min election (scale tier)",
        edges.len()
    );
    // Loopback links: cheapest delivery, matching the stub's no-crypto ethos.
    run_mesh_until_converged(nodes_vec, edges, LinkKind::Loopback, notes).await
}
