//! Phase 0.C Step 2 — heterogeneous link kinds (REWRITE of sylvan's
//! `heterogeneous_links.rs`; LoRa zone dropped).
//!
//! 30 nodes split 10/10/10 into three zones: Loopback / Ethernet /
//! HaLow. Within-zone links use the zone's own [`LinkKind`]; bridges
//! between zones inherit the **more constrained** medium via
//! [`LinkKind::bridge_kind`], per the strength ordering
//! `Loopback > Ethernet > HaLow`:
//!
//! * `bridge_kind(Loopback, Ethernet) = Ethernet`
//! * `bridge_kind(Ethernet, HaLow)    = HaLow`
//! * `bridge_kind(Loopback, HaLow)    = HaLow`
//!
//! This matches sylvan's bridge-kind semantics — the bridge is the
//! rate-limiting hop, so its parameters come from the slower side. The
//! test genuinely stresses convergence across slow inter-zone paths.
//!
//! The test exercises the mixed-link plumbing: per-kind drop rates,
//! latency distributions, and MTU caps all differ; the fleet must
//! converge despite the heterogeneity.
//!
//! Runs under **both** real-tokio (`cargo test`) and madsim
//! (`RUSTFLAGS="--cfg madsim"`). The links are slow enough that the
//! test sets a 30-second wall-clock budget for tokio mode; under
//! madsim the same budget compresses to CPU time only.
//!
//! REWRITE differences from sylvan:
//! - No `LinkKind::LoRa`. Zones are recast as Loopback / Ethernet /
//!   HaLow per `MESH_ROUTING §1` (Prudent does not natively route over
//!   LoRa).
//! - `bridge_kind` is the library helper [`LinkKind::bridge_kind`] —
//!   not a local fn — so the lattice surface lives in the library.
//! - No `tier_profile` / `vk_directory` / production
//!   `TreeRunnerConfig` knobs. Runner is Phase 0.B's
//!   [`StubTreeRunner`].
//! - No `cfg(madsim)` gate — convergence under the stub is fast in
//!   both modes.

use std::time::Duration;

use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig};
use prudent_sim::PubkeyThumbprint;

fn zone_for(idx: u32) -> LinkKind {
    match idx {
        0..=9 => LinkKind::Loopback,
        10..=19 => LinkKind::Ethernet,
        _ => LinkKind::HaLow,
    }
}

fn kind_index(k: LinkKind) -> usize {
    match k {
        LinkKind::Loopback => 0,
        LinkKind::Ethernet => 1,
        LinkKind::HaLow => 2,
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 4))]
async fn thirty_node_mixed_zone_converges_across_link_kinds() {
    let top_seed = [0xE7u8; 32];
    let n: u32 = 30;

    let cfg = FleetConfig::<StubTreeRunner> {
        top_seed,
        runner_cfg: StubTreeRunnerConfig {
            advert_interval: Duration::from_millis(100),
        },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_millis(500),
            stability_window: 2,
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

    // Topology: chain-style backbone (i, i+1) for global connectivity,
    // plus every 3rd node wires (i, (i+10) % 30) for extra cross-zone
    // bridges so the elected root propagates with redundancy across
    // each zone boundary.
    let mut wired = 0usize;
    let mut kind_counts = [0usize; 3];
    for i in 0..(n as usize - 1) {
        let kind = LinkKind::bridge_kind(zone_for(i as u32), zone_for((i + 1) as u32));
        fleet
            .wire_link(ids[i], ids[i + 1], kind)
            .await
            .expect("wire_link backbone");
        wired += 1;
        kind_counts[kind_index(kind)] += 1;
    }
    for i in (0..(n as usize)).step_by(3) {
        let j = (i + 10) % (n as usize);
        if i == j {
            continue;
        }
        let kind = LinkKind::bridge_kind(zone_for(i as u32), zone_for(j as u32));
        fleet
            .wire_link(ids[i], ids[j], kind)
            .await
            .expect("wire_link bridge");
        wired += 1;
        kind_counts[kind_index(kind)] += 1;
    }
    tracing::info!(
        wired_links = wired,
        loopback_links = kind_counts[0],
        ethernet_links = kind_counts[1],
        halow_links = kind_counts[2],
        "topology wired"
    );
    // Sanity: the bridge-kind lattice must surface every kind at least
    // once given a 10/10/10 split with a backbone that walks through
    // every zone boundary. If this assertion regresses, either the
    // lattice or the zone assignment changed.
    assert!(
        kind_counts[0] > 0,
        "expected at least one Loopback link (within Loopback zone)"
    );
    assert!(
        kind_counts[1] > 0,
        "expected at least one Ethernet link (within-zone or bridge_kind)"
    );
    assert!(
        kind_counts[2] > 0,
        "expected at least one HaLow link (within-zone or bridge_kind)"
    );

    // 30-second wall-clock budget under default tokio. Under cfg(madsim)
    // this compresses to virtual time — the stub advert mechanism is
    // monotone so convergence is well within reach.
    let elected_root = fleet
        .await_convergence(
            Duration::from_secs(30),
            Duration::from_millis(500),
            Duration::from_millis(100),
        )
        .await
        .unwrap_or_else(|err| {
            // L18: surface the seed on failure for the regression-
            // vector capture script.
            eprintln!(
                "FAIL seed=0x{} n={} heterogeneous err={:?}",
                hex::encode(top_seed),
                n,
                err
            );
            panic!("30-node mixed-kind mesh did not converge within 30s");
        });

    let expected_root = *ids.iter().min().expect("non-empty fleet");
    assert_eq!(
        elected_root, expected_root,
        "mixed-kind mesh must elect the global lex-min thumbprint"
    );
    let _ = fleet.shutdown().await;
}

/// Lightweight sanity assertions on the `LinkKind::bridge_kind` lattice —
/// these are the load-bearing cases the test above relies on. Bridge
/// inherits the more-constrained side; matches sylvan's semantics.
#[test]
fn bridge_kind_lattice_matches_brief_examples() {
    assert_eq!(
        LinkKind::bridge_kind(LinkKind::Loopback, LinkKind::Ethernet),
        LinkKind::Ethernet
    );
    assert_eq!(
        LinkKind::bridge_kind(LinkKind::Ethernet, LinkKind::HaLow),
        LinkKind::HaLow
    );
    assert_eq!(
        LinkKind::bridge_kind(LinkKind::Loopback, LinkKind::HaLow),
        LinkKind::HaLow
    );
}
