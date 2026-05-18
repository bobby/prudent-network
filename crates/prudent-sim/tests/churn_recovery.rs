//! Phase 0.B Step 6 — churn recovery scenario (PORT_ADAPT from sylvan's
//! Phase D).
//!
//! 30 nodes wired as a sparse degree-4 mesh. Drive a Poisson kill
//! stream that takes out roughly 20% of the fleet over a bounded
//! window, then verify the surviving nodes reconverge on the lex-min
//! thumbprint over the surviving set.
//!
//! PORT_ADAPT differences from sylvan:
//! - Identity is [`PubkeyThumbprint`] (32 bytes), not `NodeId`. Lex-min
//!   comparison is over full bytes (L9 — no truncation in security
//!   gates).
//! - The runner is Phase 0.B's [`StubTreeRunner`]. There's no
//!   `vk_directory` to populate.
//! - Sylvan gated this test on `#![cfg(madsim)]` because production
//!   `TreeRunner` convergence is multi-minute and only fits the test
//!   budget under virtual time. The Phase-0.B stub converges in
//!   seconds even under wall-clock — so this test runs in **both**
//!   modes (no `cfg(madsim)` gate).
//! - `ChurnParams::seed` widens to `[u8; 32]` to match the rest of
//!   sim-actor's seed surface.

use std::sync::Arc;
use std::time::Duration;

use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::churn::{spawn_churn, ChurnParams};
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig, TreeSnapshotLike};
use prudent_sim::topology::random_mesh;
use prudent_sim::PubkeyThumbprint;
use tokio::sync::Mutex;

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 4))]
async fn thirty_node_mesh_recovers_after_twenty_percent_churn() {
    let top_seed = [0xC4u8; 32];
    let n: u32 = 30;
    let kill_count: usize = 6; // 20% of 30
    let survivors = n as usize - kill_count;

    let cfg = FleetConfig::<StubTreeRunner> {
        top_seed,
        runner_cfg: StubTreeRunnerConfig {
            advert_interval: Duration::from_millis(50),
        },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_millis(500),
            stability_window: 1,
            csv_out: None,
            ..AggregatorConfig::default()
        },
        mailbox_capacity: 256,
        default_link_kind: LinkKind::Ethernet,
        report_interval: Duration::from_millis(200),
    };

    let mut fleet = Fleet::<StubTreeRunner>::spawn(cfg);
    let mut ids: Vec<PubkeyThumbprint> = Vec::with_capacity(n as usize);
    for idx in 0..n {
        ids.push(fleet.spawn_node(idx));
    }
    let neighbours = random_mesh(top_seed, n, 4);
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

    // Phase 1 — initial convergence.
    let initial_root = fleet
        .await_convergence(
            Duration::from_secs(15),
            Duration::from_millis(500),
            Duration::from_millis(100),
        )
        .await
        .expect("initial convergence within 15s");
    tracing::info!(?initial_root, "initial convergence reached");

    // Phase 2 — drive churn. Move the fleet behind a Mutex so the
    // churn driver and the test body can share it.
    let fleet_arc = Arc::new(Mutex::new(fleet));
    // Churn seed distinct from the fleet seed so the kill schedule
    // doesn't coincide with anything else.
    let churn_params = ChurnParams::kill_only([0xCAu8; 32], 4.0, survivors);
    let churn_handle = spawn_churn(fleet_arc.clone(), churn_params, Duration::from_secs(4));
    let churn_summary = churn_handle.await.expect("churn task completes");
    tracing::info!(kills = churn_summary.kills, "churn driver finished");
    // The Poisson driver targets ~16 kills over 4 s at λ=4/s but is
    // clamped by the min_survivors=24 floor — i.e. it kills at most 6.
    // Allow a generous lower bound so the test isn't flaky on slow
    // schedulers.
    assert!(
        churn_summary.kills as usize >= 3,
        "expected at least 3 kills under λ=4/s for 4s with floor={survivors}; got {}",
        churn_summary.kills
    );

    // Reclaim sole ownership of the fleet immediately after the churn
    // task joins.
    let fleet = Arc::try_unwrap(fleet_arc)
        .map_err(|_| "churn task did not release the fleet Arc on completion")
        .unwrap()
        .into_inner();

    // Phase 3 — reconvergence. The new lex-min root may differ from
    // the initial one if the original root was killed.
    let recovered_root = fleet
        .await_convergence(
            Duration::from_secs(15),
            Duration::from_millis(500),
            Duration::from_millis(100),
        )
        .await
        .expect("reconvergence within 15s after churn");
    tracing::info!(?recovered_root, "reconvergence reached");

    // The surviving root MUST be the lex-min over the *currently
    // alive* node set. Compute that from the fleet's live nodes
    // iterator and assert byte-exact equality.
    let surviving: Vec<PubkeyThumbprint> = fleet.nodes().collect();
    let expected_root: PubkeyThumbprint = *surviving
        .iter()
        .min()
        .expect("fleet still has surviving nodes");
    assert_eq!(
        recovered_root, expected_root,
        "post-churn lex-min mismatch: recovered={recovered_root:?} expected={expected_root:?} \
         (surviving={surviving:?})"
    );

    // Per-surviving-node sanity.
    for thumb in &surviving {
        let snap = fleet.snapshot(*thumb).expect("snapshot");
        assert_eq!(snap.elected_root(), Some(expected_root));
    }

    let summary = fleet.shutdown().await;
    assert!(summary.first_converged_at_wall_ms.is_some());
}
