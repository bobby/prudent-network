//! Operator provisioning through the stock daemon's CLI.
#![cfg(all(feature = "daemon", feature = "admission-trust", unix, not(madsim)))]

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use prudent_admission::{
    transparency::{CheckpointHistory, PinnedContentLog},
    verifier::{AdmissionSnapshot, StatusHistory, StatusHistoryId, ADMISSION_SNAPSHOT_VERSION},
};
use prudent_core::clock::{Clock, SystemClock};
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
#[path = "../../prudent-admission/tests/support/roughtime.rs"]
mod roughtime;

const ORIGIN: &str = "log.example/mesh";

fn note(signer: &signed_note::Ed25519NoteSigner, size: u64, root: [u8; 32]) -> Vec<u8> {
    let body = format!("{ORIGIN}\n{size}\n{}\n", STANDARD.encode(root));
    let mut signed = signed_note::Note::new(body.as_bytes(), &[]).unwrap();
    signed.add_sigs(&[signer]).unwrap();
    signed.to_bytes()
}

fn run(command: &str, config: &Path, note: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
        .arg(command)
        .arg("--config")
        .arg(config)
        .arg("--note")
        .arg(note)
        .args(extra)
        .output()
        .unwrap()
}

fn fingerprint(config: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
        .args(["checkpoint-history-fingerprint", "--config"])
        .arg(config)
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn cli_pins_the_seed_and_commits_only_proven_growth() {
    exercise_checkpoint_history("", |_| {});
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_commands_require_configured_authority_time() {
    let servers = roughtime::TimeServers::start().await;
    tokio::task::spawn_blocking(move || {
        exercise_checkpoint_history(&servers.config(), |available| {
            servers.set_available(available)
        });
    })
    .await
    .unwrap();
}

fn exercise_checkpoint_history(time_config: &str, time_available: impl Fn(bool)) {
    let dir = tempfile::tempdir().unwrap();
    let snapshot_path = dir.path().join("snapshot.cbor");
    let store = dir.path().join("checkpoint.sqlite");
    let config = dir.path().join("mesh.toml");
    let note_path = dir.path().join("checkpoint");
    let proof_path = dir.path().join("proof");
    let (keys, key) = prudent_core::identity::derive_keyset_from_seed([0x9c; 32]);
    let site_root = dir.path().join("root.cbor");
    let site = prudent_core::credentials::DidUri::new("did:web:site.example").unwrap();
    fs::write(
        &site_root,
        prudent_mesh::trust::SiteRootPubkey::new(site, (&keys).into()).encode(),
    )
    .unwrap();
    let status_id = StatusHistoryId::new([0xaa; 32]).unwrap();
    StatusHistory::initialize(&dir.path().join("status.sqlite"), status_id).unwrap();
    let name = signed_note::KeyName::new(ORIGIN.into()).unwrap();
    let verifier_key =
        signed_note::new_encoded_ed25519_verifier_key(&name, &key.ed25519.verifying_key());
    let signer = signed_note::Ed25519NoteSigner::new(name, key.ed25519.clone());
    let pin = PinnedContentLog::new(ORIGIN.into(), verifier_key.clone()).unwrap();
    let observed_at = SystemClock.now_ms() / 1_000 - 60;
    let observed_arg = observed_at.to_string();
    let seed = [0xa1; 32];
    let sibling = [0xb2; 32];
    let mut hash = Sha256::new();
    hash.update([0x01]);
    hash.update(seed);
    hash.update(sibling);
    let grown: [u8; 32] = hash.finalize().into();

    let mut snapshot = AdmissionSnapshot {
        version: ADMISSION_SNAPSHOT_VERSION,
        log_id: [0x01; 32],
        captured_at_ms: observed_at * 1_000,
        buckets: Vec::new(),
    };
    fs::write(&snapshot_path, snapshot.encode()).unwrap();
    fs::write(
        &config,
        format!(
            "site_root_pubkey_path='{}'\nbootstrap_list_path='bootstrap.cbor'\n\
             member_vc_paths=[]\nadmission_snapshot_path='{}'\n\
             [status_history]\npath='{}/status.sqlite'\nid='{}'\n\
             [checkpoint_history]\npath='{}'\norigin='{ORIGIN}'\nverifier_key='{verifier_key}'\n{time_config}",
            site_root.display(),
            snapshot_path.display(),
            dir.path().display(),
            status_id,
            store.display(),
        ),
    )
    .unwrap();
    fs::write(&note_path, note(&signer, 1, seed)).unwrap();
    let init = || {
        run(
            "init-checkpoint-history",
            &config,
            &note_path,
            &["--observed-at-seconds", &observed_arg],
        )
    };

    let result = init();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("snapshot log ID"));
    assert!(!store.exists());

    snapshot.log_id = pin.id().0;
    fs::write(&snapshot_path, snapshot.encode()).unwrap();
    if !time_config.is_empty() {
        time_available(false);
        let rejected = init();
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("authenticated time"));
        assert!(!store.exists());
        time_available(true);
    }
    let result = init();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!init().status.success());
    let saved = dir.path().join("saved.sqlite");
    fs::copy(&store, &saved).unwrap();
    let backup_config = dir.path().join("backup.toml");
    fs::write(
        &backup_config,
        fs::read_to_string(&config)
            .unwrap()
            .replace(store.to_str().unwrap(), saved.to_str().unwrap()),
    )
    .unwrap();
    let seed_digest = fingerprint(&config, &[]);
    assert!(seed_digest.status.success());
    assert_eq!(seed_digest.stdout, fingerprint(&backup_config, &[]).stdout);
    let history = CheckpointHistory::open_existing(&store, pin.clone()).unwrap();
    assert_eq!(history.current().unwrap().observed_at, observed_at);
    let wrong_scheme = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
        .args(["refresh-checkpoint-history", "--config"])
        .arg(&config)
        .args(["--log-url", "http://127.0.0.1/log"])
        .output()
        .unwrap();
    assert!(!wrong_scheme.status.success());
    assert!(String::from_utf8_lossy(&wrong_scheme.stderr).contains("invalid checkpoint endpoint"));
    assert_eq!(history.current().unwrap().root_hash, seed);

    fs::write(&note_path, note(&signer, 2, grown)).unwrap();
    let advance = || {
        run(
            "advance-checkpoint-history",
            &config,
            &note_path,
            &["--proof", proof_path.to_str().unwrap()],
        )
    };
    fs::write(&proof_path, [0; 31]).unwrap();
    assert!(!advance().status.success());
    fs::write(&proof_path, [0; 32]).unwrap();
    assert!(!advance().status.success());
    assert_eq!(history.current().unwrap().root_hash, seed);
    fs::write(&proof_path, sibling).unwrap();
    if !time_config.is_empty() {
        let original = history.current().unwrap();
        time_available(false);
        let rejected = advance();
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("authenticated time"));
        assert_eq!(history.current().unwrap(), original);
        let readable = fingerprint(&config, &[]);
        assert!(readable.status.success());
        assert_eq!(readable.stdout, seed_digest.stdout);
        let readable_status = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
            .args(["status-history-fingerprint", "--config"])
            .arg(&config)
            .output()
            .unwrap();
        assert!(
            readable_status.status.success(),
            "{}",
            String::from_utf8_lossy(&readable_status.stderr)
        );
        time_available(true);
    }
    let result = advance();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let checkpoint = history.current().unwrap();
    assert_eq!(checkpoint.root_hash, grown);
    assert!(checkpoint.observed_at > observed_at);

    fs::write(&proof_path, []).unwrap();
    assert!(advance().status.success());
    assert_eq!(history.current().unwrap(), checkpoint);

    let head_only = dir.path().join("head-only.sqlite");
    CheckpointHistory::initialize(
        &head_only,
        &pin,
        &checkpoint.note_bytes,
        checkpoint.observed_at,
    )
    .unwrap();
    let head_only_config = dir.path().join("head-only.toml");
    fs::write(
        &head_only_config,
        fs::read_to_string(&config)
            .unwrap()
            .replace(store.to_str().unwrap(), head_only.to_str().unwrap()),
    )
    .unwrap();

    let mut preimage = b"prudent-checkpoint-history-fingerprint-v1\0".to_vec();
    preimage.extend(snapshot.log_id);
    preimage.extend(checkpoint.observed_at.to_be_bytes());
    preimage.extend((checkpoint.note_bytes.len() as u32).to_be_bytes());
    preimage.extend(checkpoint.note_bytes);
    preimage.extend(1u64.to_be_bytes());
    preimage.extend(seed);
    preimage.extend(32u32.to_be_bytes());
    preimage.extend(sibling);
    let expected = hex::encode(Sha256::digest(preimage));

    let current = fingerprint(&config, &["--expected", &expected]);
    assert!(
        current.status.success(),
        "{}",
        String::from_utf8_lossy(&current.stderr)
    );
    assert_eq!(String::from_utf8(current.stdout).unwrap().trim(), expected);
    let restored = fingerprint(&backup_config, &["--expected", &expected]);
    assert!(!restored.status.success());
    assert!(restored.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&restored.stderr).contains("independently retained fingerprint")
    );
}
