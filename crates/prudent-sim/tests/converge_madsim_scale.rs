//! Phase 0.C Step 1 — madsim deterministic scale tests (PORT_ADAPT
//! from sylvan's `converge_madsim_scale.rs`).
//!
//! Two scale axes, both `#![cfg(madsim)]`-gated and both asserting
//! lex-min thumbprint root convergence over the full 32-byte
//! identifier (L9 — no truncation in security-relevant comparisons):
//!
//! 1. `two_hundred_node_degree_thirty_two_converges_to_lex_min_root`
//!    — **scale axis**, N=200 at degree-32. Sized as the CI-runnable
//!    midpoint between `converge_10` (10 nodes) and the 1k POL
//!    (~11 min real wall-clock, untestable in CI). Degree-32 keeps
//!    graph diameter short (~2 hops) so the wavefront completes
//!    inside a comfortable virtual-time budget.
//!
//! 2. `fifty_node_degree_eight_converges_to_lex_min_root` — **topology
//!    axis**, N=50 at degree-8. Smaller axis but with the higher-
//!    diameter regime that the degree-32 test elides.
//!
//! PORT_ADAPT differences from sylvan:
//! - Identity widens from `NodeId` (8 bytes) to [`PubkeyThumbprint`]
//!   (32 bytes). The lex-min comparison is over the full 32 bytes.
//! - The runner is Phase 0.B's [`StubTreeRunner`] (trivial converge-
//!   to-lex-min election). Real tree routing lands in Phase 1.
//! - No `vk_directory` field on [`FleetConfig`] — the stub runner
//!   does not verify signatures; the directory is one canonical
//!   `Arc<HashMap>` allocation owned by the [`Fleet`] itself (L19
//!   per-fixture-parallel-index defence).
//! - No `tier_profile` / `bloom_gossip` / `anti_entropy` /
//!   `heartbeat` / `prune` config knobs — Prudent is single-tier.
//!
//! Madsim virtual time is what makes the test cheap. Under
//! `RUSTFLAGS="--cfg madsim"` `tokio::time::sleep` advances virtual
//! time instantly; the test wall-time is dominated by the CPU spent
//! folding events. Under default tokio these tests would actually
//! sleep for the full virtual budget, so the `#![cfg(madsim)]` gate
//! is load-bearing.

#![cfg(madsim)]

use std::time::Duration;

use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig};
use prudent_sim::topology::random_mesh;
use prudent_sim::PubkeyThumbprint;

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn two_hundred_node_degree_thirty_two_converges_to_lex_min_root() {
    let top_seed = [0xACu8; 32];
    let n: u32 = 200;

    let cfg = FleetConfig::<StubTreeRunner> {
        top_seed,
        runner_cfg: StubTreeRunnerConfig {
            advert_interval: Duration::from_millis(100),
        },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_secs(5),
            stability_window: 3,
            csv_out: None,
            ..AggregatorConfig::default()
        },
        mailbox_capacity: 1024,
        default_link_kind: LinkKind::Ethernet,
        report_interval: Duration::from_millis(500),
    };

    let mut fleet = Fleet::<StubTreeRunner>::spawn(cfg);
    let mut ids: Vec<PubkeyThumbprint> = Vec::with_capacity(n as usize);
    for idx in 0..n {
        ids.push(fleet.spawn_node(idx));
    }

    // Degree 32 — short graph diameter (~2 hops) over N=200.
    let neighbours = random_mesh(top_seed, n, 32);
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

    // 5-minute virtual-time budget: comfortably exceeds the
    // empirical convergence time for the stub election at
    // degree-32. Under madsim this elapses in CPU time only —
    // `tokio::time::sleep` advances virtual time instantly.
    let elected_root = fleet
        .await_convergence(
            Duration::from_secs(5 * 60),
            Duration::from_secs(5),
            Duration::from_millis(500),
        )
        .await
        .unwrap_or_else(|err| {
            // L18: emit the failing seed on the failure path so a CI
            // capture script can pin it for regression replay.
            eprintln!(
                "FAIL seed=0x{} n={} degree=32 err={:?}",
                hex::encode(top_seed),
                n,
                err
            );
            panic!("200-node degree-32 mesh did not converge within 5min virtual time");
        });

    // L9 canary: the elected root is the lex-min over the full
    // 32 bytes of every node's PubkeyThumbprint, with no
    // truncation. `ids.iter().min()` uses `Ord` on
    // `PubkeyThumbprint`, which derives over the raw 32-byte tuple.
    let expected_root = *ids.iter().min().expect("non-empty fleet");
    assert_eq!(
        elected_root, expected_root,
        "converged root must be the global lex-min thumbprint (full 32 bytes)"
    );
    let _ = fleet.shutdown().await;
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn fifty_node_degree_eight_converges_to_lex_min_root() {
    // Distinct top_seed from the N=200 axis so neighbour RNG draws
    // and identity derivation are independent — a regression in
    // either axis can be diagnosed without the other masking it.
    let top_seed = [0xD8u8; 32];
    let n: u32 = 50;

    let cfg = FleetConfig::<StubTreeRunner> {
        top_seed,
        runner_cfg: StubTreeRunnerConfig {
            advert_interval: Duration::from_millis(100),
        },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_secs(5),
            stability_window: 3,
            csv_out: None,
            ..AggregatorConfig::default()
        },
        mailbox_capacity: 1024,
        default_link_kind: LinkKind::Ethernet,
        report_interval: Duration::from_millis(500),
    };

    let mut fleet = Fleet::<StubTreeRunner>::spawn(cfg);
    let mut ids: Vec<PubkeyThumbprint> = Vec::with_capacity(n as usize);
    for idx in 0..n {
        ids.push(fleet.spawn_node(idx));
    }

    // Degree 8 — larger diameter regime. At N=50 the long tail of
    // wavefront propagation is still tractable.
    let neighbours = random_mesh(top_seed, n, 8);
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

    // 5-minute virtual-time budget — generous headroom over the
    // empirical convergence time at this scale.
    let elected_root = fleet
        .await_convergence(
            Duration::from_secs(5 * 60),
            Duration::from_secs(5),
            Duration::from_millis(500),
        )
        .await
        .unwrap_or_else(|err| {
            eprintln!(
                "FAIL seed=0x{} n={} degree=8 err={:?}",
                hex::encode(top_seed),
                n,
                err
            );
            panic!("50-node degree-8 mesh did not converge within 5min virtual time");
        });

    let expected_root = *ids.iter().min().expect("non-empty fleet");
    assert_eq!(
        elected_root, expected_root,
        "converged root must be the global lex-min thumbprint (full 32 bytes)"
    );
    let _ = fleet.shutdown().await;
}
