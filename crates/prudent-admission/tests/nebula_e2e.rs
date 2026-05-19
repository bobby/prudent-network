//! End-to-end coverage for the Nebula agent (Phase 1C.1 / ADR-0025).
//!
//! Two layers:
//! - Pure-Rust tests exercise the poller → Nebula agent loop with
//!   in-memory inputs.
//! - The `#[ignore]`-gated `upstream_nebula_cert_accepts_manifest`
//!   test shells out to a real `nebula-cert` binary if one is on
//!   `$PATH`. Skipped by default; run with `cargo test --features
//!   agent-nebula --test nebula_e2e -- --ignored`.

#![cfg(feature = "agent-nebula")]

use std::collections::HashSet;
use std::io::Write;
use std::sync::Arc;

use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::agents::nebula::{NebulaAgent, NebulaAgentConfig, NebulaAgentOutput};
use prudent_admission::agents::{Agent, MemberView, PollerConfig, RevocationPoller, SystemClock};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};
use prudent_core::status_list::StatusListBucket;

fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked {
        let byte = (*idx / 8) as usize;
        let bit_in_byte = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit_in_byte;
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

fn bucket(url: &str, revoked: &[u32]) -> (String, StatusListBucket) {
    (
        url.to_string(),
        StatusListBucket {
            bucket: 0,
            issuer_did: DidUri::new("did:web:site.example").unwrap(),
            size: 1024,
            frozen: false,
            issued_at: 1_700_000_000_000,
            bitstring: gzip_bitstring(1024, revoked),
        },
    )
}

fn view(thumb: u8, caps: &[&str], idx: u32) -> MemberView {
    MemberView {
        vc_id: [thumb; 16],
        issuer: DidUri::new("did:web:site.example").unwrap(),
        subject_pubkey_thumbprint: PubkeyThumbprint([thumb; 32]),
        subject_keys: KeySetBytes {
            ed25519: [thumb; 32],
            mldsa: vec![thumb; 1312],
            x25519: [thumb ^ 0xFF; 32],
            mlkem: vec![thumb; 1184],
        },
        capabilities: ScopeSet::from_strings(caps.iter().map(|s| (*s).to_string())).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new("https://site.example/status/0.cbor", idx).unwrap(),
    }
}

#[test]
fn poller_state_drives_nebula_manifests() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket("https://site.example/status/0.cbor", &[]);
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(SystemClock),
    );
    poller
        .register_member(view(0xAA, &["mesh.peer"], 0))
        .unwrap();
    poller
        .register_member(view(0xBB, &["mesh.gateway", "mesh.peer"], 1))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let agent = NebulaAgent::new(NebulaAgentConfig::new(dir.path()));
    let state = poller.tick(1_700_000_500_000).unwrap();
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
        Arc::new(SystemClock),
    );
    poller
        .register_member(view(0xCC, &["mesh.peer"], 0))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let agent = NebulaAgent::new(NebulaAgentConfig::new(dir.path()));
    let s1 = poller.tick(1_700_000_500_000).unwrap();
    let _ = agent.apply_state(&s1).unwrap();

    // Revoke bit 0.
    let (_, b2) = bucket("https://site.example/status/0.cbor", &[0]);
    provider.insert("https://site.example/status/0.cbor", b2);
    let s2 = poller.tick(1_700_000_600_000).unwrap();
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
        Arc::new(SystemClock),
    );
    poller
        .register_member(view(0xDD, &["mesh.peer"], 0))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let agent = NebulaAgent::new(NebulaAgentConfig::new(dir.path()));

    let s = poller.tick(1_700_000_500_000).unwrap();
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
/// Requires `nebula-cert` on `$PATH`. Operator-managed CA keys are
/// generated inline (one ephemeral CA per test run).
#[test]
#[ignore]
fn upstream_nebula_cert_accepts_manifest() {
    use std::process::Command;
    if Command::new("nebula-cert")
        .arg("-version")
        .output()
        .is_err()
    {
        eprintln!("nebula-cert not found on PATH; skipping upstream test");
        return;
    }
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
    let manifest = agent.manifest_for(&m, 1_700_000_000_000);

    // 3. Write the manifest's host_pubkey_x25519_hex to a .pub file
    // (raw 32-byte X25519 pubkey).
    let pubkey_bytes = (0..manifest.host_pubkey_x25519_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&manifest.host_pubkey_x25519_hex[i..i + 2], 16).unwrap())
        .collect::<Vec<u8>>();
    let pubkey_path = workdir.path().join("host.pub");
    std::fs::write(&pubkey_path, &pubkey_bytes).unwrap();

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
        .args(["print", "-path", out_crt.to_str().unwrap()])
        .output()
        .expect("print");
    let stdout = String::from_utf8_lossy(&print_output.stdout);
    assert!(stdout.contains(&manifest.name));
    assert!(stdout.contains("peers"));
    assert!(stdout.contains("gateways"));
}
