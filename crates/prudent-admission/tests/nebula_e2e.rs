//! End-to-end coverage for the Nebula agent (Phase 1C.1 / ADR-0025).
//!
//! Two layers:
//! - Pure-Rust tests exercise the poller → Nebula agent loop with
//!   in-memory inputs.
//! - The `#[ignore]`-gated `upstream_nebula_cert_accepts_manifest`
//!   test shells out to `nebula-cert` v1.12.0 on `$PATH`. Skipped by
//!   default; run with `cargo test --features
//!   agent-nebula --test nebula_e2e -- --ignored`.

#![cfg(feature = "agent-nebula")]

mod common;

use std::collections::HashSet;
use std::sync::Arc;

use prudent_admission::agents::nebula::{NebulaAgent, NebulaAgentConfig, NebulaAgentOutput};
use prudent_admission::agents::{Agent, FixedClock, PollerConfig, RevocationPoller};
use prudent_admission::verifier::status::InMemoryStatusProvider;

use common::{bucket, view};

#[test]
fn poller_state_drives_nebula_manifests() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket("https://site.example/status/0.cbor", &[]);
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_500_000)),
    );
    poller
        .register_member(view(0xAA, &["mesh.peer"], 0))
        .unwrap();
    poller
        .register_member(view(0xBB, &["mesh.gateway", "mesh.peer"], 1))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let agent = NebulaAgent::new(NebulaAgentConfig::new(dir.path()));
    let state = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    let out: NebulaAgentOutput = agent.apply_state(&state).unwrap();
    assert_eq!(out.manifests.len(), 2);
    let groups_set: HashSet<_> = out
        .manifests
        .iter()
        .flat_map(|m| m.groups.clone())
        .collect();
    assert!(groups_set.contains("peers"));
    assert!(groups_set.contains("gateways"));
}

#[test]
fn revoked_member_yields_removal_marker() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket("https://site.example/status/0.cbor", &[]);
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider.clone()),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_500_000)),
    );
    poller
        .register_member(view(0xCC, &["mesh.peer"], 0))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let agent = NebulaAgent::new(NebulaAgentConfig::new(dir.path()));
    let s1 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    let _ = agent.apply_state(&s1).unwrap();

    // Revoke bit 0.
    let (_, b2) = bucket("https://site.example/status/0.cbor", &[0]);
    provider.insert("https://site.example/status/0.cbor", b2);
    let s2 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_600_000).decision())
        .unwrap();
    let out = agent.apply_state(&s2).unwrap();
    assert!(out.manifests.is_empty());
    assert_eq!(out.removals.len(), 1);
    let written: HashSet<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(written.iter().any(|n| n.ends_with(".revoked.yaml")));
}

#[test]
fn re_apply_is_idempotent_on_static_state() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket("https://site.example/status/0.cbor", &[]);
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_500_000)),
    );
    poller
        .register_member(view(0xDD, &["mesh.peer"], 0))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let agent = NebulaAgent::new(NebulaAgentConfig::new(dir.path()));

    let s = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    let first = agent.apply_state(&s).unwrap();
    let second = agent.apply_state(&s).unwrap();
    assert_eq!(first, second);
    // Same manifest written twice — operator's deploy script
    // de-dupes by content; nothing breaks at the agent layer.
    let written = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(written, 1);
}

/// Upstream integration: shell out to a real `nebula-cert` binary,
/// feed it the agent's manifest fields, and assert the produced
/// cert parses + carries the expected fields.
///
/// `#[ignore]`-gated. Run with:
///
///     cargo test --features agent-nebula --test nebula_e2e -- --ignored
///
/// Requires `nebula-cert` v1.12.0 on `$PATH`. Operator-managed CA keys are
/// generated inline (one ephemeral CA per test run).
#[test]
#[ignore]
fn upstream_nebula_cert_accepts_manifest() {
    use base64::Engine as _;
    use std::process::Command;

    let version = Command::new("nebula-cert")
        .arg("-version")
        .output()
        .expect("upstream test requires nebula-cert on PATH");
    assert!(version.status.success());
    let workdir = tempfile::tempdir().unwrap();
    // 1. Generate an ephemeral CA inside the workdir.
    let ca_status = Command::new("nebula-cert")
        .args([
            "ca",
            "-name",
            "prudent-test-ca",
            "-out-crt",
            workdir.path().join("ca.crt").to_str().unwrap(),
            "-out-key",
            workdir.path().join("ca.key").to_str().unwrap(),
        ])
        .status()
        .expect("ca");
    assert!(ca_status.success());

    // 2. Project a manifest via the agent.
    let agent = NebulaAgent::new(NebulaAgentConfig::new(workdir.path()));
    let m = view(0xEE, &["mesh.peer", "mesh.gateway"], 0);
    let manifest = agent.manifest_for(&m, 1_700_000_000_000).expect("manifest");

    // 3. Encode the manifest key in Nebula's public-key PEM format.
    let pubkey_bytes = (0..manifest.host_pubkey_x25519_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&manifest.host_pubkey_x25519_hex[i..i + 2], 16).unwrap())
        .collect::<Vec<u8>>();
    let pubkey_path = workdir.path().join("host.pub");
    let pem = format!(
        "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n{}\n-----END NEBULA X25519 PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(pubkey_bytes),
    );
    std::fs::write(&pubkey_path, pem).unwrap();

    // 4. Call nebula-cert sign.
    let out_crt = workdir.path().join("host.crt");
    let sign_status = Command::new("nebula-cert")
        .args([
            "sign",
            "-ca-crt",
            workdir.path().join("ca.crt").to_str().unwrap(),
            "-ca-key",
            workdir.path().join("ca.key").to_str().unwrap(),
            "-name",
            &manifest.name,
            "-networks",
            "10.252.0.5/24",
            "-groups",
            &manifest.groups.join(","),
            "-in-pub",
            pubkey_path.to_str().unwrap(),
            "-out-crt",
            out_crt.to_str().unwrap(),
            "-duration",
            &format!("{}s", manifest.duration_secs),
        ])
        .status()
        .expect("sign");
    assert!(sign_status.success());

    // 5. Print the produced cert and confirm the subject + groups
    // round-tripped.
    let print_output = Command::new("nebula-cert")
        .args(["print", "-json", "-path", out_crt.to_str().unwrap()])
        .output()
        .expect("print");
    assert!(print_output.status.success());
    let certificates: Vec<serde_json::Value> =
        serde_json::from_slice(&print_output.stdout).unwrap();
    let [certificate] = certificates.as_slice() else {
        panic!("expected one signed host certificate");
    };
    assert_eq!(certificate["details"]["name"], manifest.name);
    assert_eq!(
        certificate["details"]["groups"],
        serde_json::json!(manifest.groups)
    );
    assert_eq!(certificate["publicKey"], manifest.host_pubkey_x25519_hex);
}
