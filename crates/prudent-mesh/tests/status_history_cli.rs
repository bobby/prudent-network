//! Real initialization CLI and parse-time configuration requirements.
#![cfg(all(feature = "daemon", feature = "admission-trust", unix, not(madsim)))]
use prudent_admission::verifier::{StatusHistory, StatusHistoryId};
use std::{collections::HashMap, process::Command};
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
