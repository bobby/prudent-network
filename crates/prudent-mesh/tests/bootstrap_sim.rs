//! Bootstrap sim integration test.
//!
//! Spawns a two-node fleet using [`BootstrapStubRunner`] and asserts
//! that the static bootstrap list produces candidates in each node's
//! snapshot.

#![cfg(madsim)]

use std::time::Duration;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;
use prudent_mesh::bootstrap::{BootstrapConfig, BootstrapList, BootstrapPeer};

mod common;
use common::bootstrap_stub_runner::{BootstrapStubRunner, BootstrapStubRunnerConfig};
use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn two_node_static_list_bootstrap_produces_candidates() {
    let network_gid = NetworkGid::new([0x01, 0x02, 0x03, 0x04, 0x05]);

    // We don't know the node thumbprints until after spawn_node,
    // so use a placeholder and write the real list later.  Instead,
    // put both nodes at well-known addresses and let the manager
    // load the list.
    let thumb_a = PubkeyThumbprint([0xAA; 32]);
    let thumb_b = PubkeyThumbprint([0xBB; 32]);

    let list = BootstrapList {
        version: 1,
        network_gid,
        valid_from: 1_700_000_000_000,
        valid_until: 1_900_000_000_000,
        peers: vec![
            BootstrapPeer {
                thumbprint: thumb_a,
                addresses: vec!["192.0.2.1:4242".parse().unwrap()],
                comment: Some("peer-a".into()),
            },
            BootstrapPeer {
                thumbprint: thumb_b,
                addresses: vec!["192.0.2.2:4242".parse().unwrap()],
                comment: Some("peer-b".into()),
            },
        ],
    };

    let tmp = std::env::temp_dir().join("prudent-bootstrap-sim-test.cbor");
    std::fs::write(&tmp, list.encode()).expect("write tmp file");

    let cfg = FleetConfig::<BootstrapStubRunner> {
        top_seed: [0xBDu8; 32],
        runner_cfg: BootstrapStubRunnerConfig {
            bootstrap: BootstrapConfig {
                static_list_path: Some(tmp.clone()),
                mdns_enabled: false,
                admission_enabled: false,
            },
            network_gid,
            valid_from: 1_700_000_000_000,
            valid_until: 1_900_000_000_000,
            port: 4242,
        },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_secs(1),
            stability_window: 1,
            csv_out: None,
            ..AggregatorConfig::default()
        },
        mailbox_capacity: 1024,
        default_link_kind: LinkKind::Ethernet,
        report_interval: Duration::from_millis(100),
    };

    let mut fleet = Fleet::<BootstrapStubRunner>::spawn(cfg);
    let id_a = fleet.spawn_node(0);
    let id_b = fleet.spawn_node(1);

    // Wire the two nodes so the sim framework considers them connected.
    fleet
        .wire_link(id_a, id_b, LinkKind::Ethernet)
        .await
        .expect("wire_link");

    // Wait for the bootstrap manager to load the static list.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // Both nodes should have discovered both peers from the static list.
    let snap_a = fleet.snapshot(id_a).expect("snapshot a");
    let snap_b = fleet.snapshot(id_b).expect("snapshot b");

    assert_eq!(
        snap_a.candidates.len(),
        2,
        "node A should have 2 bootstrap candidates"
    );
    assert_eq!(
        snap_b.candidates.len(),
        2,
        "node B should have 2 bootstrap candidates"
    );

    // Clean up.
    let _ = fleet.shutdown().await;
    let _ = std::fs::remove_file(&tmp);
}
