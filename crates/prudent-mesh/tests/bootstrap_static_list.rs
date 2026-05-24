//! Static bootstrap list integration test.
//!
//! Writes a temporary CBOR file, spawns a `BootstrapManager`, and
//! asserts the expected candidates are received.

use std::time::Duration;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;
use prudent_mesh::bootstrap::{
    BootstrapConfig, BootstrapList, BootstrapManager, BootstrapPeer, BootstrapSource,
};

#[tokio::test]
async fn manager_emits_static_list_candidates() {
    let network_gid = NetworkGid::new([0x01, 0x02, 0x03, 0x04, 0x05]);
    let thumb = PubkeyThumbprint([0xAB; 32]);

    // Build a bootstrap list with two peers.
    let list = BootstrapList {
        version: 1,
        network_gid,
        peers: vec![
            BootstrapPeer {
                thumbprint: thumb,
                addresses: vec!["192.0.2.1:4242".parse().unwrap()],
                comment: Some("peer-a".into()),
            },
            BootstrapPeer {
                thumbprint: PubkeyThumbprint([0xCD; 32]),
                addresses: vec![
                    "192.0.2.2:4242".parse().unwrap(),
                    "[2001:db8::2]:4242".parse().unwrap(),
                ],
                comment: None,
            },
        ],
    };

    // Write to a temp file.
    let tmp = std::env::temp_dir().join("prudent-bootstrap-static-test.cbor");
    std::fs::write(&tmp, list.encode()).expect("write tmp file");

    let config = BootstrapConfig {
        static_list_path: Some(tmp.clone()),
        mdns_enabled: false,
        admission_enabled: false,
    };

    let (handle, mut rx) = BootstrapManager::spawn(config, network_gid, thumb, 4242);

    // Collect all candidates.
    let mut candidates = Vec::new();
    while let Ok(Some(candidate)) =
        tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
    {
        candidates.push(candidate);
    }

    assert_eq!(
        candidates.len(),
        3,
        "expected 3 candidates (1 + 2 addresses)"
    );

    // First candidate comes from peer-a (1 address).
    assert_eq!(candidates[0].thumbprint, thumb);
    assert_eq!(candidates[0].address, "192.0.2.1:4242".parse().unwrap());
    assert_eq!(candidates[0].source, BootstrapSource::StaticList);

    // Next two from peer-b.
    assert_eq!(candidates[1].thumbprint, PubkeyThumbprint([0xCD; 32]));
    assert_eq!(candidates[2].thumbprint, PubkeyThumbprint([0xCD; 32]));

    // Clean up.
    drop(rx);
    let _ = handle.await;
    let _ = std::fs::remove_file(&tmp);
}
