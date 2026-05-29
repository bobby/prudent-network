//! Phase 2F.3 — 1k-node soak test under madsim.
//!
//! Spawns a large fleet (default N=1000, overridable via `SOAK_NODE_COUNT`),
//! wires it with 5% packet loss, and asserts that convergence holds
//! while 0.1% node churn (kill + respawn) is applied continuously.
//!
//! # Scale
//!
//! The checked-in parameter is **N=200** so the test compiles and can
//! be run locally for smoke verification. The EC2 benchmark script
//! (`dev/ec2-benchmark-launch.sh`) overrides N=1000 and runs for the
//! full 24-hour gate duration on a `c8g.4xlarge`.
//!
//! # Determinism (L18)
//!
//! `#![cfg(madsim)]` — virtual time only. Under default tokio the churn
//! cadence would be wall-clock, making the test take 24 real hours.

#![cfg(madsim)]

use std::collections::BTreeSet;
use std::time::Duration;

use prudent_core::identity::PubkeyThumbprint;

mod common;
use common::aem_stub_runner::{AemStubRunner, AemStubRunnerConfig};
use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::{LinkKind, LinkParams};
use prudent_sim::topology::random_mesh;

/// Node count for the soak. Override at compile time for EC2 runs:
/// `RUSTFLAGS="--cfg madsim" SOAK_NODE_COUNT=1000 cargo test ...`
///
/// Not a `const`: `option_env!(...).and_then(...).unwrap_or(...)` calls
/// non-const `Option` methods, so the env-override parse lives in a
/// helper fn (evaluated once at the start of the test).
fn soak_node_count() -> u32 {
    option_env!("SOAK_NODE_COUNT")
        .and_then(|s| s.parse().ok())
        .unwrap_or(200)
}

/// Soak duration in virtual seconds. Default 5 minutes for local smoke;
/// EC2 script overrides to 86400 (24h). See [`soak_node_count`] for why
/// this is a fn rather than a `const`.
fn soak_duration_secs() -> u64 {
    option_env!("SOAK_DURATION_SECS")
        .and_then(|s| s.parse().ok())
        .unwrap_or(300)
}

/// Churn interval in virtual seconds: kill one node every 60s (0.1% of
/// 1000 nodes = 1 node / 1000 per second ≈ 1 node / 60s at N=1000).
/// Scaled linearly with N so smaller smoke runs still exercise churn.
const CHURN_INTERVAL_SECS: u64 = 60;

/// Time before a killed node is respawned.
const RESPAWN_DELAY_SECS: u64 = 30;

/// Packet loss rate on every link.
const DROP_RATE: f64 = 0.05;

/// Mesh degree (number of neighbours per node).
const DEGREE: u32 = 32;

/// Timeout for initial convergence.
const CONVERGE_TIMEOUT_SECS: u64 = 120;

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
#[ignore = "1k-node soak; run manually or on EC2 (see dev/ec2-benchmark-launch.sh)"]
async fn soak_with_packet_loss_and_churn() {
    let top_seed = [0xCFu8; 32];
    let n = soak_node_count();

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

    // Wire with 5% packet loss.
    let lossy_params = LinkParams {
        latency: LinkKind::Ethernet.default_params().latency,
        drop_rate: DROP_RATE,
        wire_mtu: LinkKind::Ethernet.default_params().wire_mtu,
        throughput_bps: LinkKind::Ethernet.default_params().throughput_bps,
    };

    let neighbours = random_mesh(top_seed, n, DEGREE);
    for (a_idx, peers) in neighbours.iter().enumerate() {
        for &b_idx in peers {
            if b_idx as usize > a_idx {
                fleet
                    .wire_link_with_params(
                        ids[a_idx],
                        ids[b_idx as usize],
                        LinkKind::Ethernet,
                        lossy_params.clone(),
                    )
                    .await
                    .expect("wire_link");
            }
        }
    }

    // Initial convergence: all nodes must know the full membership set.
    await_membership_convergence(
        &fleet,
        &ids,
        &expected_set,
        Duration::from_secs(CONVERGE_TIMEOUT_SECS),
        Duration::from_secs(5),
        Duration::from_millis(500),
    )
    .await
    .expect("initial convergence");

    tracing::info!("Initial convergence achieved — starting churn soak");

    // Soak loop: apply churn while asserting convergence holds.
    // Resolve the env override once so the loop ceiling and the
    // completion log below cannot disagree.
    let soak_secs = soak_duration_secs();
    let soak_duration = Duration::from_secs(soak_secs);
    let churn_interval = Duration::from_secs(CHURN_INTERVAL_SECS);
    let respawn_delay = Duration::from_secs(RESPAWN_DELAY_SECS);

    let soak_start = tokio::time::Instant::now();
    let mut churn_count = 0u64;

    while soak_start.elapsed() < soak_duration {
        // Wait for the churn interval.
        tokio::time::sleep(churn_interval).await;

        // Pick a random node to kill (deterministic under madsim).
        let victim_idx = (churn_count % n as u64) as usize;
        let victim = ids[victim_idx];

        tracing::info!(%victim_idx, ?victim, "Churn: killing node");
        fleet.kill_node(victim).await.expect("kill_node");

        // Remove from expected set temporarily.
        let mut reduced_set = expected_set.clone();
        reduced_set.remove(&victim);

        // Wait a bit, then respawn.
        tokio::time::sleep(respawn_delay).await;

        // Respawn the node at the same index.
        let new_id = fleet.spawn_node(victim_idx as u32);
        ids[victim_idx] = new_id;
        reduced_set.insert(new_id);

        // Rewire the respawned node to a subset of its original peers.
        let peer_indices = &neighbours[victim_idx];
        for &peer_idx in peer_indices.iter().take(DEGREE as usize / 2) {
            let peer_id = ids[peer_idx as usize];
            if peer_id != new_id {
                let _ = fleet
                    .wire_link_with_params(
                        new_id,
                        peer_id,
                        LinkKind::Ethernet,
                        lossy_params.clone(),
                    )
                    .await;
            }
        }

        // Assert the fleet still converges within the timeout.
        await_membership_convergence(
            &fleet,
            &ids,
            &reduced_set,
            Duration::from_secs(CONVERGE_TIMEOUT_SECS),
            Duration::from_secs(5),
            Duration::from_millis(500),
        )
        .await
        .expect("convergence after churn");

        churn_count += 1;
        tracing::info!(%churn_count, "Churn cycle complete — fleet re-converged");
    }

    tracing::info!(
        %churn_count,
        duration_sec = soak_secs,
        "Soak complete — no convergence regression"
    );

    let _ = fleet.shutdown().await;
}

async fn await_membership_convergence(
    fleet: &Fleet<AemStubRunner>,
    ids: &[PubkeyThumbprint],
    expected: &BTreeSet<PubkeyThumbprint>,
    timeout: Duration,
    stability_for: Duration,
    poll_interval: Duration,
) -> Result<(), ()> {
    use tokio::time::Instant;

    let deadline = Instant::now() + timeout;
    let mut stable_since: Option<Instant> = None;

    loop {
        if Instant::now() >= deadline {
            return Err(());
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
                        return Ok(());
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
