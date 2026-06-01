//! Tier 2 (follow-up) — AEM membership heals a merge that root election cannot.
//!
//! The instructive contrast to issue #7: two partitions whose *root
//! election* will not reconverge on merge (stable-root + epoch-replay)
//! DO reconverge at the *membership* layer, because anti-entropy is
//! additive set reconciliation, not leader election. This test makes that
//! concrete:
//!
//!   1. Two isolated full-mesh islands (NO bridge). Each converges to its
//!      own 6-member membership set — divergent by construction (neither
//!      island knows the other's members).
//!   2. Bridge the islands. AEM reconciliation (PinSketch → Negentropy →
//!      membership-list fallback) merges the two sets, and every node
//!      converges to the full 12-member union.
//!
//! Uses the AEM-only [`AemStubRunner`] against `prudent_sim::Fleet`.
//! `#![cfg(madsim)]` (like `aem_converge_1k.rs`) so reconciliation runs
//! on virtual time — deterministic and fast.

#![cfg(madsim)]

use std::collections::BTreeSet;
use std::time::Duration;

mod common;
use common::aem_stub_runner::{AemStubRunner, AemStubRunnerConfig};
use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::PubkeyThumbprint;

fn config(top_seed: [u8; 32]) -> FleetConfig<AemStubRunner> {
    FleetConfig {
        top_seed,
        runner_cfg: AemStubRunnerConfig {
            tick_interval: Duration::from_millis(200),
            peer_select_seed: top_seed,
        },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_secs(2),
            stability_window: 2,
            csv_out: None,
            ..AggregatorConfig::default()
        },
        mailbox_capacity: 512,
        default_link_kind: LinkKind::Ethernet,
        report_interval: Duration::from_millis(200),
    }
}

/// Poll until every node in `subset` has membership exactly `expected`,
/// held for `stability_for`, or `timeout` elapses.
async fn await_membership(
    fleet: &Fleet<AemStubRunner>,
    subset: &[PubkeyThumbprint],
    expected: &BTreeSet<PubkeyThumbprint>,
    timeout: Duration,
    stability_for: Duration,
) -> bool {
    use tokio::time::Instant;
    let deadline = Instant::now() + timeout;
    let mut stable_since: Option<Instant> = None;
    loop {
        if Instant::now() >= deadline {
            return false;
        }
        let all_match = subset.iter().all(|id| {
            fleet
                .snapshot(*id)
                .map(|s| &s.membership == expected)
                .unwrap_or(false)
        });
        if all_match {
            match stable_since {
                Some(since) if since.elapsed() >= stability_for => return true,
                Some(_) => {}
                None => stable_since = Some(Instant::now()),
            }
        } else {
            stable_since = None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wire_full_mesh(fleet: &mut Fleet<AemStubRunner>, ids: &[PubkeyThumbprint]) {
    for i in 0..ids.len() {
        for j in (i + 1)..ids.len() {
            fleet
                .wire_link(ids[i], ids[j], LinkKind::Ethernet)
                .await
                .expect("wire");
        }
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn isolated_islands_merge_their_membership_on_bridge() {
    let top_seed = [0x2Eu8; 32];
    let mut fleet = Fleet::<AemStubRunner>::spawn(config(top_seed));

    let group_a: Vec<PubkeyThumbprint> = (0..6).map(|i| fleet.spawn_node(i)).collect();
    let group_b: Vec<PubkeyThumbprint> = (6..12).map(|i| fleet.spawn_node(i)).collect();

    let set_a: BTreeSet<PubkeyThumbprint> = group_a.iter().copied().collect();
    let set_b: BTreeSet<PubkeyThumbprint> = group_b.iter().copied().collect();
    let set_all: BTreeSet<PubkeyThumbprint> = group_a.iter().chain(&group_b).copied().collect();

    // 1. Two isolated full-mesh islands — NO bridge between them.
    wire_full_mesh(&mut fleet, &group_a).await;
    wire_full_mesh(&mut fleet, &group_b).await;

    let timeout = Duration::from_secs(60);
    let stability = Duration::from_secs(2);
    assert!(
        await_membership(&fleet, &group_a, &set_a, timeout, stability).await,
        "island A did not converge to its own 6-member set"
    );
    assert!(
        await_membership(&fleet, &group_b, &set_b, timeout, stability).await,
        "island B did not converge to its own 6-member set"
    );
    // Divergent by construction: A's set and B's set are disjoint.
    assert!(
        set_a.is_disjoint(&set_b),
        "precondition: island sets disjoint"
    );

    // 2. Bridge the islands → AEM reconciles to the full union.
    fleet
        .wire_link(group_a[0], group_b[0], LinkKind::Ethernet)
        .await
        .expect("bridge");

    let all: Vec<PubkeyThumbprint> = group_a.iter().chain(&group_b).copied().collect();
    assert!(
        await_membership(&fleet, &all, &set_all, Duration::from_secs(120), stability).await,
        "fleet did not reconcile to the full 12-member union after bridging"
    );

    let _ = fleet.shutdown().await;
}
