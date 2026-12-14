//! Real initialization CLI and parse-time configuration requirements.
#![cfg(all(feature = "daemon", feature = "admission-trust", unix, not(madsim)))]
use prudent_admission::verifier::{
    InMemoryRawStatusProvider, SignedStatusProvider, StatusBucketProvider, StatusHistory,
    StatusHistoryId,
};
use prudent_core::{
    codec::cose_sign1::Ed25519Envelope,
    credentials::{DidUri, StatusListRef},
    identity::derive_keyset_from_seed,
    status_list::StatusListBucket,
};
use prudent_mesh::trust::SiteRootPubkey;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs, process::Command};
#[test]
fn explicit_cli_initialization_produces_a_readable_store_and_refuses_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("status.sqlite");
    let output = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
        .args(["init-status-history", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let id: StatusHistoryId = stdout
        .lines()
        .find_map(|s| s.strip_prefix("store_id="))
        .unwrap()
        .parse()
        .unwrap();
    drop(StatusHistory::open_existing(&path, id, HashMap::new()).unwrap());
    let again = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
        .args(["init-status-history", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!again.status.success());
    drop(StatusHistory::open_existing(&path, id, HashMap::new()).unwrap());
}
#[test]
fn cli_checks_restored_status_against_the_independent_go_fingerprint() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let history_path = root.join("status.sqlite");
    let older = root.join("older.sqlite");
    let site_pin = root.join("site-root.cbor");
    let config = root.join("mesh.toml");
    let id = StatusHistoryId::new([0xc2; 32]).unwrap();
    let (keys, _) = derive_keyset_from_seed([0x50; 32]);
    let site = DidUri::new("did:web:site-a.example").unwrap();
    let reference = StatusListRef::new("https://site-a.example/opaque-status", 7, 0).unwrap();
    let pins = HashMap::from([(site.clone(), keys.ed25519)]);
    StatusHistory::initialize(&history_path, id).unwrap();
    fs::copy(&history_path, &older).unwrap();
    fs::write(
        &site_pin,
        SiteRootPubkey::new(site.clone(), (&keys).into()).encode(),
    )
    .unwrap();
    fs::write(
        &config,
        format!(
        "site_root_pubkey_path='{}'\nbootstrap_list_path='bootstrap.cbor'\nmember_vc_paths=[]\n\
         [status_history]\npath='{}'\nid='{}'\n",
        site_pin.display(), history_path.display(), id,
    ),
    )
    .unwrap();

    let envelope = Ed25519Envelope::decode(include_bytes!(
        "../../../spec/vectors/status-list/positive/bucket-valid.cbor"
    ))
    .unwrap();
    let bucket = StatusListBucket::decode_payload(&envelope.payload).unwrap();
    let raw = InMemoryRawStatusProvider::new();
    raw.insert(&reference.bucket_url, envelope);
    let history = StatusHistory::open_existing(&history_path, id, pins.clone()).unwrap();
    let provider = SignedStatusProvider::new(raw, history);
    provider
        .fetch(&site, &reference, 1_700_000_000_000)
        .unwrap();
    drop(provider);
    let expected = hex::encode(Sha256::digest(include_bytes!(
        "../../../spec/vectors/status-history/positive/snapshot.cbor"
    )));
    let run = |expected: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"));
        command
            .args(["status-history-fingerprint", "--config"])
            .arg(&config);
        if let Some(expected) = expected {
            command.args(["--expected", expected]);
        }
        command.output().unwrap()
    };
    for approval in [None, Some(expected.as_str())] {
        let response = run(approval);
        assert!(
            response.status.success(),
            "{}",
            String::from_utf8_lossy(&response.stderr)
        );
        assert_eq!(String::from_utf8(response.stdout).unwrap().trim(), expected);
    }
    let inspect = |number: &str| {
        let result = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
            .args(["status-history-inspect", "--config"])
            .arg(&config)
            .args([
                "--issuer",
                site.as_str(),
                "--bucket-url",
                &reference.bucket_url,
                "--bucket",
                number,
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(result.stderr.is_empty());
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()
    };
    assert_eq!(
        inspect("7"),
        serde_json::json!({
            "generation": bucket.generation,
            "issued_at_ms": bucket.issued_at,
            "valid_until_ms": bucket.valid_until,
            "observed_at_ms": 1_700_000_000_000u64,
            "frozen": bucket.frozen
        })
    );
    assert_eq!(inspect("8"), serde_json::Value::Null);
    assert!(
        run(Some(&expected)).status.success(),
        "inspection changed the history"
    );

    fs::rename(older, &history_path).unwrap();
    // The older copy authenticates normally under the same pins and namespace.
    drop(StatusHistory::open_existing(&history_path, id, pins).unwrap());
    let rejected = run(Some(&expected));
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("independently retained fingerprint")
    );
}

#[test]
fn config_rejects_missing_unknown_or_overlong_history_settings() {
    let base="site_root_pubkey_path='root.cbor'\nbootstrap_list_path='bootstrap.cbor'\nmember_vc_paths=[]\nadmission_snapshot_path='/snapshot.cbor'\n";
    assert!(matches!(
        prudent_mesh::daemon::config::parse_config_str(base),
        Err(prudent_mesh::daemon::config::ConfigError::MissingStatusHistory)
    ));
    for id in [
        "0".repeat(64),
        "a".repeat(65),
        "A".repeat(64),
        "z".repeat(64),
    ] {
        let text = format!("{base}[status_history]\npath='/private/status.sqlite'\nid='{id}'\n");
        assert!(prudent_mesh::daemon::config::parse_config_str(&text).is_err());
    }
    let valid = format!(
        "{base}[status_history]\npath='/private/status.sqlite'\nid='{}'\n",
        "a".repeat(64)
    );
    let name = signed_note::KeyName::new("log.example/mesh".into()).unwrap();
    let (_, key) = prudent_core::identity::derive_keyset_from_seed([0x13; 32]);
    let verifier =
        signed_note::new_encoded_ed25519_verifier_key(&name, &key.ed25519.verifying_key());
    let checkpoint = format!(
        "[checkpoint_history]\npath='/private/checkpoint.sqlite'\norigin='log.example/mesh'\nverifier_key='{verifier}'\n"
    );
    prudent_mesh::daemon::config::parse_config_str(&format!("{valid}{checkpoint}")).unwrap();
    prudent_mesh::daemon::config::parse_config_str(&format!(
        "{valid}{checkpoint}refresh_url='https://log.example/snapshot/'\n"
    ))
    .unwrap();
    let schedule = format!("{valid}{checkpoint}refresh_url='https://log.example/snapshot/'\n");
    for seconds in [60, 3600] {
        prudent_mesh::daemon::config::parse_config_str(&format!(
            "{schedule}refresh_interval_seconds={seconds}\n"
        ))
        .unwrap();
    }
    for invalid in [
        format!("{valid}{checkpoint}refresh_interval_seconds=60\n"),
        format!("{schedule}refresh_interval_seconds=59\n"),
        format!("{schedule}refresh_interval_seconds=3601\n"),
    ] {
        assert!(matches!(
            prudent_mesh::daemon::config::parse_config_str(&invalid),
            Err(prudent_mesh::daemon::config::ConfigError::CheckpointRefreshInterval)
        ));
    }
    for url in [
        "http://log.example/snapshot/",
        "https://log.example/snapshot/?q=member",
    ] {
        assert!(matches!(
            prudent_mesh::daemon::config::parse_config_str(&format!(
                "{valid}{checkpoint}refresh_url='{url}'\n"
            )),
            Err(prudent_mesh::daemon::config::ConfigError::CheckpointRefreshUrl(_))
        ));
    }
    assert!(prudent_mesh::daemon::config::parse_config_str(&format!(
        "{valid}unknown=true\n{checkpoint}"
    ))
    .is_err());
}
