//! Phase 0.B Step 5 — 10-node convergence integration test
//! (PORT_ADAPT from sylvan's Phase C exit gate).
//!
//! Two scenarios:
//!   1. `ten_node_full_mesh_converges_to_lex_min_root` — full mesh,
//!      every actor wired to every other. Asserts the entire fleet
//!      elects the lex-min thumbprint.
//!   2. `ten_node_sparse_mesh_per_component_lex_min` — random
//!      degree-3 mesh. Asserts every node within each connected
//!      component elects that component's lex-min thumbprint.
//!
//! PORT_ADAPT differences from sylvan:
//! - Identity widens from `NodeId` (8 bytes) to [`PubkeyThumbprint`]
//!   (32 bytes). The lex-min comparison is over the full 32 bytes (L9
//!   — no truncation in security gates).
//! - The runner is Phase 0.B's [`StubTreeRunner`] (trivial converge-
//!   to-lex-min election). Real tree routing lands in Phase 1.
//! - No `vk_directory` injection — the stub runner does not verify
//!   signatures; the Phase 1 production runner will.
//! - The sparse scenario asserts *per-connected-component* lex-min
//!   rather than a single fleet-wide lex-min, since a random
//!   degree-3 mesh of 10 nodes may not be globally connected.

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig, TreeSnapshotLike};
use prudent_sim::topology::random_mesh;
use prudent_sim::PubkeyThumbprint;

fn base_config(top_seed: [u8; 32]) -> FleetConfig<StubTreeRunner> {
    FleetConfig {
        top_seed,
        runner_cfg: StubTreeRunnerConfig {
            advert_interval: Duration::from_millis(50),
        },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_millis(200),
            stability_window: 1,
            csv_out: None,
            ..AggregatorConfig::default()
        },
        mailbox_capacity: 256,
        default_link_kind: LinkKind::Ethernet,
        report_interval: Duration::from_millis(100),
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 4))]
async fn ten_node_full_mesh_converges_to_lex_min_root() {
    let top_seed = [0xACu8; 32];
    let mut fleet = Fleet::<StubTreeRunner>::spawn(base_config(top_seed));

    let n: u32 = 10;
    let mut ids: Vec<PubkeyThumbprint> = Vec::with_capacity(n as usize);
    for idx in 0..n {
        ids.push(fleet.spawn_node(idx));
    }

    // Full mesh — every pair.
    for a in 0..(n as usize) {
        for b in (a + 1)..(n as usize) {
            fleet
                .wire_link(ids[a], ids[b], LinkKind::Ethernet)
                .await
                .expect("wire_link");
        }
    }

    let elected_root = fleet
        .await_convergence(
            Duration::from_secs(10),
            Duration::from_millis(500),
            Duration::from_millis(100),
        )
        .await
        .expect("full-mesh fleet converges within 10s");

    // The expected winner is the lex-min over all 10 thumbprints
    // (computed over the full 32 bytes).
    let expected: PubkeyThumbprint = *ids.iter().min().expect("fleet non-empty");
    assert_eq!(
        elected_root, expected,
        "full-mesh convergence elected wrong root: {elected_root:?} vs expected {expected:?}"
    );

    // Per-node sanity: every actor reports the same elected root.
    for thumb in &ids {
        let snap = fleet.snapshot(*thumb).expect("snapshot");
        assert_eq!(snap.elected_root(), Some(expected));
    }

    // Give the aggregator a couple of checkpoints to log convergence
    // (its 200ms/stab-1 cadence trails await_convergence's instant
    // detection slightly).
    tokio::time::sleep(Duration::from_millis(700)).await;

    let summary = fleet.shutdown().await;
    assert!(
        summary.first_converged_at_wall_ms.is_some(),
        "aggregator should have logged convergence at least once \
         (reports_received = {})",
        summary.reports_received,
    );
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 4))]
async fn ten_node_sparse_mesh_per_component_lex_min() {
    // Seed chosen so the resulting degree-3 mesh is one connected
    // component (the assertion logic supports the multi-component
    // case, but we want at least one realised scenario in CI where
    // every node belongs to the same connected component).
    let top_seed = [0xACu8; 32];
    let n: u32 = 10;
    let neighbours = random_mesh(top_seed, n, 3);

    let mut fleet = Fleet::<StubTreeRunner>::spawn(base_config(top_seed));
    let mut ids: Vec<PubkeyThumbprint> = Vec::with_capacity(n as usize);
    for idx in 0..n {
        ids.push(fleet.spawn_node(idx));
    }

    // Wire only the sparse edges (each undirected edge once).
    for (a_idx, peers) in neighbours.iter().enumerate() {
        for &b_idx in peers {
            if b_idx as usize > a_idx {
                fleet
                    .wire_link(ids[a_idx], ids[b_idx as usize], LinkKind::Ethernet)
                    .await
                    .expect("wire_link");
            }
        }
    }

    // Wait for the per-component convergence predicate to hold.
    let components = connected_components(&neighbours);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut converged = false;
    while tokio::time::Instant::now() < deadline {
        if every_component_elects_lex_min(&fleet, &ids, &components) {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        converged,
        "sparse-mesh fleet did not reach per-component convergence within 15s; \
         components={components:?}"
    );

    // Final assertion (after the steady-state has been observed) over
    // each connected component independently.
    for comp in &components {
        let comp_thumbs: Vec<PubkeyThumbprint> = comp.iter().map(|&i| ids[i]).collect();
        let expected: PubkeyThumbprint = *comp_thumbs.iter().min().expect("non-empty component");
        for thumb in &comp_thumbs {
            let snap = fleet.snapshot(*thumb).expect("snapshot");
            assert_eq!(
                snap.elected_root(),
                Some(expected),
                "node {:?} in component (size={}) elected {:?}, expected {:?}",
                thumb,
                comp.len(),
                snap.elected_root(),
                expected,
            );
        }
    }

    let _ = fleet.shutdown().await;
}

fn every_component_elects_lex_min(
    fleet: &Fleet<StubTreeRunner>,
    ids: &[PubkeyThumbprint],
    components: &[Vec<usize>],
) -> bool {
    for comp in components {
        let comp_thumbs: Vec<PubkeyThumbprint> = comp.iter().map(|&i| ids[i]).collect();
        let expected: PubkeyThumbprint = match comp_thumbs.iter().min() {
            Some(t) => *t,
            None => continue,
        };
        let mut elected_set: BTreeSet<Option<PubkeyThumbprint>> = BTreeSet::new();
        for thumb in &comp_thumbs {
            match fleet.snapshot(*thumb) {
                Some(snap) => {
                    elected_set.insert(snap.elected_root());
                }
                None => return false,
            }
        }
        if elected_set.len() != 1 || elected_set.iter().next().copied().flatten() != Some(expected)
        {
            return false;
        }
    }
    true
}

fn connected_components(neighbours: &[Vec<u32>]) -> Vec<Vec<usize>> {
    let n = neighbours.len();
    let mut visited = vec![false; n];
    let mut comps: Vec<Vec<usize>> = Vec::new();
    for start in 0..n {
        if visited[start] {
            continue;
        }
        let mut comp: Vec<usize> = Vec::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        visited[start] = true;
        queue.push_back(start);
        while let Some(a) = queue.pop_front() {
            comp.push(a);
            for &b in &neighbours[a] {
                let bi = b as usize;
                if !visited[bi] {
                    visited[bi] = true;
                    queue.push_back(bi);
                }
            }
        }
        comp.sort_unstable();
        comps.push(comp);
    }
    comps
}
