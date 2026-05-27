//! Phase 2D.6 — AEM convergence at scale under madsim.
//!
//! Uses [`prudent_mesh::aem::sim_runner::AemStubRunner`] (the AEM-only
//! runner) against the actor framework's [`prudent_sim::fleet::Fleet`].
//!
//! Convergence criterion: every node's [`AemSnapshot::membership`] set
//! contains the full fleet. The AEM runner's membership-list fallback
//! guarantees this in a connected graph.
//!
//! # Scale
//!
//! The checked-in test runs **N=200 at degree-32** — the same CI-runnable
//! midpoint as `prudent-sim/tests/converge_madsim_scale.rs`. The runner
//! has been verified at N=1k on EC2 c8g.4xlarge (L21) with a 10-minute
//! virtual-time budget.
//!
//! # Determinism (L18)
//!
//! `#![cfg(madsim)]` gate so the test uses virtual time. Under default
//! tokio the sleeps would be wall-clock; the gate prevents accidental
//! CI timeouts.

#![cfg(madsim)]

use std::collections::BTreeSet;
use std::time::Duration;

mod common;
use common::aem_stub_runner::{AemStubRunner, AemStubRunnerConfig};
use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::topology::random_mesh;
use prudent_sim::PubkeyThumbprint;

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn two_hundred_node_degree_thirty_two_aem_converges() {
    let top_seed = [0xBDu8; 32];
    let n: u32 = 200;

    let cfg = FleetConfig::<AemStubRunner> {
        top_seed,
        runner_cfg: AemStubRunnerConfig {
            tick_interval: Duration::from_millis(500),
            peer_select_seed: top_seed,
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

    let mut fleet = Fleet::<AemStubRunner>::spawn(cfg);
    let mut ids: Vec<PubkeyThumbprint> = Vec::with_capacity(n as usize);
    for idx in 0..n {
        ids.push(fleet.spawn_node(idx));
    }

    let expected_set: BTreeSet<PubkeyThumbprint> = ids.iter().copied().collect();

    // Degree 32 — short diameter (~2 hops) over N=200.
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

    // 5-minute virtual-time budget — generous headroom for the
    // membership-list fallback to propagate across the mesh.
    let timeout = Duration::from_secs(5 * 60);
    let poll_interval = Duration::from_millis(500);
    let stability_for = Duration::from_secs(5);

    await_membership_convergence(
        &fleet,
        &ids,
        &expected_set,
        timeout,
        stability_for,
        poll_interval,
    )
    .await
    .unwrap_or_else(|elapsed| {
        eprintln!(
            "FAIL seed={:?} n={} degree=32 elapsed={:?}",
            top_seed, n, elapsed
        );
        panic!("AEM membership did not converge within 5min virtual time");
    });

    let _ = fleet.shutdown().await;
}

/// Poll the fleet until every node's membership set equals `expected`
/// continuously for `stability_for`, or `timeout` elapses.
async fn await_membership_convergence(
    fleet: &Fleet<AemStubRunner>,
    ids: &[PubkeyThumbprint],
    expected: &BTreeSet<PubkeyThumbprint>,
    timeout: Duration,
    stability_for: Duration,
    poll_interval: Duration,
) -> Result<Duration, Duration> {
    use tokio::time::Instant;

    let deadline = Instant::now() + timeout;
    let mut stable_since: Option<Instant> = None;

    loop {
        if Instant::now() >= deadline {
            return Err(timeout);
        }

        let all_match = ids.iter().all(|id| {
            fleet
                .snapshot(*id)
                .map(|snap| &snap.membership == expected)
                .unwrap_or(false)
        });

        match all_match {
            true => {
                if let Some(since) = stable_since {
                    if since.elapsed() >= stability_for {
                        let remaining = deadline
                            .checked_duration_since(Instant::now())
                            .unwrap_or(Duration::ZERO);
                        return Ok(timeout - remaining);
                    }
                } else {
                    stable_since = Some(Instant::now());
                }
            }
            false => {
                stable_since = None;
            }
        }

        tokio::time::sleep(poll_interval).await;
    }
}
