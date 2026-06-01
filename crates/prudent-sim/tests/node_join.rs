//! Tier 2 — node join with live vk_directory propagation.
//!
//! Exercises the [`Fleet::spawn_node_live`] join primitive + the
//! `vk_directory` watch plumbing: start a converged fleet, join more
//! nodes mid-run, and assert (a) the fleet reconverges to the new
//! global lex-min over the grown membership and (b) the membership
//! directory broadcast tracks every joiner (L19 — single last-value
//! watch, no per-fixture index).
//!
//! All nodes are admitted via `spawn_node_live` so the directory
//! reflects full membership. Runs under both real-tokio and `--cfg
//! madsim`.

use std::time::Duration;

use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig};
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

/// Wire `joiner` to every currently-live node (full-mesh extension).
async fn wire_to_all(
    fleet: &mut Fleet<StubTreeRunner>,
    joiner: PubkeyThumbprint,
    existing: &[PubkeyThumbprint],
) {
    for &peer in existing {
        fleet
            .wire_link(joiner, peer, LinkKind::Ethernet)
            .await
            .expect("join wire");
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 4))]
async fn joiners_converge_and_propagate_to_directory() {
    let mut fleet = Fleet::<StubTreeRunner>::spawn(base_config([0x7A; 32]));
    let dir_rx = fleet.vk_directory_rx();

    // Initial fleet of 5, full mesh, all admitted live.
    let mut members: Vec<PubkeyThumbprint> = Vec::new();
    for i in 0..5 {
        let t = fleet.spawn_node_live(i);
        let prior = members.clone();
        wire_to_all(&mut fleet, t, &prior).await;
        members.push(t);
    }

    assert_eq!(
        dir_rx.borrow().len(),
        5,
        "directory tracks the 5 initial live members"
    );

    let root1 = fleet
        .await_convergence(
            Duration::from_secs(10),
            Duration::from_millis(300),
            Duration::from_millis(50),
        )
        .await
        .expect("initial fleet converges");
    assert_eq!(root1, *members.iter().min().unwrap());

    // Join 3 more nodes mid-run, each wired into the full mesh.
    for i in 5..8 {
        let t = fleet.spawn_node_live(i);
        let prior = members.clone();
        wire_to_all(&mut fleet, t, &prior).await;
        members.push(t);
    }

    assert_eq!(
        dir_rx.borrow().len(),
        8,
        "directory grew to 8 after joins (membership propagated)"
    );
    for m in &members {
        assert!(
            dir_rx.borrow().contains_key(m),
            "joiner {m:?} present in broadcast directory"
        );
    }

    // The grown fleet reconverges to the new global lex-min.
    let expected = *members.iter().min().unwrap();
    let root2 = fleet
        .await_convergence(
            Duration::from_secs(15),
            Duration::from_millis(300),
            Duration::from_millis(50),
        )
        .await
        .expect("grown fleet reconverges");
    assert_eq!(root2, expected, "reconverged root is lex-min over all 8");

    let _ = fleet.shutdown().await;
}
