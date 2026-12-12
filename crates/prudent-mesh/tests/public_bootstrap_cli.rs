//! The stock CLI publishes only a discovery payload authenticated by an explicit Site pin.
#![cfg(all(feature = "daemon", unix, not(madsim)))]

use std::{fs, os::unix::fs::PermissionsExt, process::Command};

use prudent_core::{
    address::NetworkGid,
    clock::FixedClock,
    codec::{cose::HybridEnvelope44, CosePurpose},
    credentials::DidUri,
    identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint},
};
use prudent_mesh::{
    bootstrap::{
        public_directory::{verify_public_directory, PublicDirectoryError},
        BootstrapList, BootstrapPeer,
    },
    daemon::write_keyset,
    trust::SiteRootPubkey,
};

#[test]
fn cli_signs_only_discovery_data_and_requires_the_expected_site_network_and_time() {
    let directory = tempfile::tempdir().unwrap();
    let keys_dir = directory.path().join("keys");
    let site_path = directory.path().join("site.cbor");
    let list_path = directory.path().join("list.cbor");
    let out = directory.path().join("public.cbor");
    let (keys, secrets) = derive_keyset_from_seed([0x51; 32]);
    let site = SiteRootPubkey::new(
        DidUri::new("did:web:publisher.example").unwrap(),
        KeySetBytes::from(&keys),
    );
    fs::write(&site_path, site.encode()).unwrap();
    write_keyset(&keys_dir, &secrets).unwrap();

    let network = NetworkGid::new([1, 2, 3, 4, 5]);
    let list = BootstrapList {
        version: 1,
        network_gid: network,
        valid_from: 1_000,
        valid_until: 2_000,
        peers: vec![BootstrapPeer {
            thumbprint: PubkeyThumbprint([0x61; 32]),
            addresses: vec!["192.0.2.9:16384".parse().unwrap()],
            comment: None,
        }],
    };
    fs::write(&list_path, list.encode()).unwrap();
    let sign = |output: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
            .arg("sign-bootstrap-directory")
            .arg("--list")
            .arg(&list_path)
            .arg("--site-root")
            .arg(&site_path)
            .arg("--keys-dir")
            .arg(&keys_dir)
            .arg("--out")
            .arg(output)
            .output()
            .unwrap()
    };
    let first = sign(&out);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(first.stdout.is_empty());
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let bytes = fs::read(&out).unwrap();
    let envelope = HybridEnvelope44::decode(&bytes).unwrap();
    assert_eq!(envelope.payload, list.encode());
    let time = FixedClock::new(1_500).decision();
    assert_eq!(
        verify_public_directory(&bytes, &site, network, &time).unwrap(),
        list
    );

    let other_site = SiteRootPubkey::new(
        DidUri::new("did:web:other.example").unwrap(),
        site.root_keyset.clone(),
    );
    assert!(matches!(
        verify_public_directory(&bytes, &other_site, network, &time),
        Err(PublicDirectoryError::Envelope(_))
    ));
    assert!(matches!(
        verify_public_directory(&bytes, &site, NetworkGid::new([0; 5]), &time),
        Err(PublicDirectoryError::WrongNetwork)
    ));
    assert!(matches!(
        verify_public_directory(&bytes, &site, network, &FixedClock::new(999).decision()),
        Err(PublicDirectoryError::Future)
    ));
    assert!(matches!(
        verify_public_directory(&bytes, &site, network, &FixedClock::new(2_000).decision()),
        Err(PublicDirectoryError::Time(_))
    ));
    let unbound = HybridEnvelope44::sign(
        list.encode(),
        CosePurpose::BootstrapList,
        &secrets.ed25519,
        &secrets.mldsa,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert!(matches!(
        verify_public_directory(&unbound, &site, network, &time),
        Err(PublicDirectoryError::Envelope(_))
    ));

    assert!(!sign(&out).status.success());
    assert_eq!(fs::read(&out).unwrap(), bytes);
    let mut private_list = list;
    private_list.peers[0].comment = Some("private notes".into());
    fs::write(&list_path, private_list.encode()).unwrap();
    let refused = directory.path().join("refused.cbor");
    assert!(!sign(&refused).status.success());
    assert!(!refused.exists());
}
