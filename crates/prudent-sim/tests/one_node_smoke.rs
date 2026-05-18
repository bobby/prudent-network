//! Phase 0.A smoke test — spawn one node, await one snapshot tick,
//! shutdown.
//!
//! Intentionally trivial. The test proves the framework compiles and
//! the actor lifecycle works (mailbox, transport registry, tick
//! emitter, shutdown). The runner is [`StubTreeRunner`], which always
//! reports `elected_root = Some(self_thumb)` — so the fleet
//! "converges" trivially after one tick.

use std::time::Duration;

use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig};

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn one_node_spawn_tick_shutdown() {
    let cfg = FleetConfig::<StubTreeRunner>::new([0x42u8; 32], StubTreeRunnerConfig::default());
    let mut fleet = Fleet::<StubTreeRunner>::spawn(cfg);

    let thumb = fleet.spawn_node(0);
    assert_eq!(fleet.node_count(), 1);

    // The stub reports `elected_root = Some(self_thumb)` from spawn,
    // so a single node should "converge" within a couple of poll
    // intervals.
    let root = fleet
        .await_convergence(
            Duration::from_secs(5),
            Duration::from_millis(50),
            Duration::from_millis(20),
        )
        .await
        .expect("single-node fleet should converge to self_thumb trivially");
    assert_eq!(root, thumb);

    // Tear down. Aggregator summary should reflect single-node
    // convergence (distinct_roots = 1, active = 1).
    let summary = fleet.shutdown().await;
    assert_eq!(summary.final_active_nodes, 1);
    assert_eq!(summary.final_distinct_roots, 1);
}
