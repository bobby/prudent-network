//! mDNS bootstrap discovery integration test.
//!
//! Requires a local network that supports mDNS multicast.  Marked
//! `#[ignore]` so CI doesn't fail on networks that block multicast.

use std::time::Duration;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;
use prudent_mesh::bootstrap::mdns::MdnsBootstrap;
use prudent_mesh::bootstrap::types::BootstrapSource;

#[tokio::test]
#[ignore = "requires local network mDNS"]
async fn advertise_and_browse_localhost() {
    let network_gid = NetworkGid::new([0x01, 0x02, 0x03, 0x04, 0x05]);
    let thumb = PubkeyThumbprint([0xAB; 32]);
    let port = 4242;

    let mdns = MdnsBootstrap::new().expect("daemon must create");
    mdns.advertise(thumb, network_gid, port)
        .expect("advertise must succeed");

    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let _browse = mdns
        .start_browse(network_gid, tx)
        .expect("browse must start");

    // Wait up to 5 seconds for a candidate.
    let candidate = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for mDNS candidate")
        .expect("channel closed");

    assert_eq!(candidate.thumbprint, thumb);
    assert_eq!(candidate.source, BootstrapSource::Mdns);
    assert_eq!(candidate.address.port(), port);
}
