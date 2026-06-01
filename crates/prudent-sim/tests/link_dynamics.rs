//! Tier 1 — link-dynamics primitives integration test.
//!
//! Exercises the new Fleet surface that the Tier 2 partition scenarios
//! build on:
//!   1. Directional wiring (`wire_link_directional` /
//!      `unwire_link_directional`) produces an asymmetric link — one
//!      directed half-link, not two.
//!   2. `wired_links()` reports the directed half-links accurately.
//!   3. `schedule::spawn_link_schedule` applies break / restore events
//!      at their scripted virtual times (deterministic under
//!      `--cfg madsim`).
//!
//! Topology-only: these tests assert on the wiring graph, not on
//! election convergence (the StubTreeRunner is just a vehicle for a live
//! Fleet). Runs under both real-tokio and `--cfg madsim`.

use std::sync::Arc;
use std::time::Duration;

use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig};
use prudent_sim::schedule::{spawn_link_schedule, LinkEvent, ScheduleError, MAX_LINK_EVENTS};
use prudent_sim::PubkeyThumbprint;
use tokio::sync::Mutex;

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

/// Count of directed half-links touching the unordered pair `{a, b}`:
/// 0 = fully unwired, 1 = asymmetric (one direction), 2 = bidirectional.
fn half_links_between(
    fleet: &Fleet<StubTreeRunner>,
    a: PubkeyThumbprint,
    b: PubkeyThumbprint,
) -> usize {
    fleet
        .wired_links()
        .into_iter()
        .filter(|&(from, to)| (from == a && to == b) || (from == b && to == a))
        .count()
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn directional_wiring_is_asymmetric() {
    let mut fleet = Fleet::<StubTreeRunner>::spawn(base_config([0x1A; 32]));
    let a = fleet.spawn_node(0);
    let b = fleet.spawn_node(1);

    // Wire only a → b.
    fleet
        .wire_link_directional(
            a,
            b,
            LinkKind::Ethernet,
            LinkKind::Ethernet.default_params(),
        )
        .await
        .expect("directional wire");

    let links = fleet.wired_links();
    assert_eq!(links, vec![(a, b)], "only the a→b half-link should exist");
    assert_eq!(half_links_between(&fleet, a, b), 1, "asymmetric: one half");

    // Tear down the one half — back to no links.
    fleet
        .unwire_link_directional(a, b)
        .await
        .expect("directional unwire");
    assert_eq!(half_links_between(&fleet, a, b), 0, "half-link removed");

    let _ = fleet.shutdown().await;
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn bidirectional_wire_produces_two_half_links() {
    let mut fleet = Fleet::<StubTreeRunner>::spawn(base_config([0x2B; 32]));
    let a = fleet.spawn_node(0);
    let b = fleet.spawn_node(1);
    fleet
        .wire_link(a, b, LinkKind::Ethernet)
        .await
        .expect("bidi wire");
    assert_eq!(
        half_links_between(&fleet, a, b),
        2,
        "bidirectional link is two directed half-links"
    );
    let _ = fleet.shutdown().await;
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn scheduled_break_removes_link_at_fire_time() {
    let mut fleet = Fleet::<StubTreeRunner>::spawn(base_config([0x3C; 32]));
    let a = fleet.spawn_node(0);
    let b = fleet.spawn_node(1);
    fleet
        .wire_link(a, b, LinkKind::Ethernet)
        .await
        .expect("bidi wire");
    assert_eq!(half_links_between(&fleet, a, b), 2);

    let fleet = Arc::new(Mutex::new(fleet));
    let handle = spawn_link_schedule(
        Arc::clone(&fleet),
        vec![LinkEvent::break_at(Duration::from_millis(50), a, b)],
    )
    .expect("schedule within MAX_LINK_EVENTS");
    let applied = handle.await.expect("schedule task joins");
    assert_eq!(applied, 1, "the single break event fired");

    let fleet = Arc::try_unwrap(fleet)
        .ok()
        .expect("schedule task released its Arc")
        .into_inner();
    assert_eq!(
        half_links_between(&fleet, a, b),
        0,
        "scheduled break removed both half-links"
    );
    let _ = fleet.shutdown().await;
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn scheduled_break_then_restore_heals_link() {
    let mut fleet = Fleet::<StubTreeRunner>::spawn(base_config([0x4D; 32]));
    let a = fleet.spawn_node(0);
    let b = fleet.spawn_node(1);
    fleet
        .wire_link(a, b, LinkKind::Ethernet)
        .await
        .expect("bidi wire");

    let fleet = Arc::new(Mutex::new(fleet));
    // Break at 50ms, heal at 150ms — out-of-order input to exercise the
    // driver's sort.
    let handle = spawn_link_schedule(
        Arc::clone(&fleet),
        vec![
            LinkEvent::restore_at(Duration::from_millis(150), a, b, LinkKind::Ethernet),
            LinkEvent::break_at(Duration::from_millis(50), a, b),
        ],
    )
    .expect("schedule within MAX_LINK_EVENTS");
    let applied = handle.await.expect("schedule task joins");
    assert_eq!(applied, 2, "both break + restore fired");

    let fleet = Arc::try_unwrap(fleet)
        .ok()
        .expect("schedule task released its Arc")
        .into_inner();
    assert_eq!(
        half_links_between(&fleet, a, b),
        2,
        "link healed back to bidirectional after restore"
    );
    let _ = fleet.shutdown().await;
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn link_schedule_rejects_oversize_event_vector() {
    // The cap (L7 / feedback_cap_caller_iteration) is checked before the
    // driver task is spawned, so this needs no real nodes — the dummy
    // endpoints are never touched.
    let fleet = Arc::new(Mutex::new(Fleet::<StubTreeRunner>::spawn(base_config(
        [0x5E; 32],
    ))));
    let a = PubkeyThumbprint([1u8; 32]);
    let b = PubkeyThumbprint([2u8; 32]);

    // One past the cap → rejected, no task spawned.
    let over = vec![LinkEvent::break_at(Duration::ZERO, a, b); MAX_LINK_EVENTS + 1];
    let err = spawn_link_schedule(Arc::clone(&fleet), over).expect_err("over-cap must error");
    assert!(
        matches!(err, ScheduleError::TooManyEvents { got } if got == MAX_LINK_EVENTS + 1),
        "expected TooManyEvents, got {err:?}"
    );

    // A single event is within the cap → accepted. With no matching
    // nodes, the break applies nothing (applied == 0).
    let handle = spawn_link_schedule(
        Arc::clone(&fleet),
        vec![LinkEvent::break_at(Duration::ZERO, a, b)],
    )
    .expect("within cap");
    let applied = handle.await.expect("schedule task joins");
    assert_eq!(applied, 0, "break on an unknown link applies nothing");

    let fleet = Arc::try_unwrap(fleet)
        .ok()
        .expect("sole owner after schedule joins")
        .into_inner();
    let _ = fleet.shutdown().await;
}
