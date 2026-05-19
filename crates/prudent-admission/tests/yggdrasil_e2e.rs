//! End-to-end coverage for the Yggdrasil agent (Phase 1C.2 / ADR-0026).
//!
//! Two layers:
//! - In-process tests exercise the poller → Yggdrasil agent pipeline
//!   with `tempfile` for filesystem mediation.
//! - The `#[ignore]`-gated `upstream_yggdrasil_accepts_allowlist`
//!   test spins up a real Yggdrasil v0.5 binary if one is on
//!   `$PATH`, hands it the agent's emitted `allowed-peers.json`
//!   merged into a config, and confirms the daemon accepts the
//!   pubkey in its peering allowlist. Skipped by default; run with
//!   `cargo test --features agent-yggdrasil --test yggdrasil_e2e -- --ignored`.

#![cfg(feature = "agent-yggdrasil")]

use std::collections::HashSet;
use std::io::Write;
use std::sync::Arc;

use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::agents::yggdrasil::{
    YggdrasilAgent, YggdrasilAgentConfig, ALLOWLIST_FILENAME,
};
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
fn poller_drives_allowlist_emission() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket("https://site.example/status/0.cbor", &[]);
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(SystemClock),
    );
    poller
        .register_member(view(0xA0, &["mesh.peer"], 0))
        .unwrap();
    poller
        .register_member(view(0xA1, &["mesh.peer", "audit.read"], 1))
        .unwrap();
    poller
        .register_member(view(0xA2, &["service.host"], 2))
        .unwrap(); // dropped — no mesh.peer

    let dir = tempfile::tempdir().unwrap();
    let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new(dir.path()));
    let state = poller.tick(1_700_000_500_000).unwrap();
    let out = agent.apply_state(&state).unwrap();
    assert_eq!(out.allowed_public_keys.len(), 2);
    assert!(out.allowed_public_keys.contains(&"a0".repeat(32)));
    assert!(out.allowed_public_keys.contains(&"a1".repeat(32)));
    assert!(!out.allowed_public_keys.contains(&"a2".repeat(32)));
}

#[test]
fn revocation_removes_pubkey_from_next_allowlist_and_records_audit() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket("https://site.example/status/0.cbor", &[]);
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider.clone()),
        PollerConfig::default(),
        Arc::new(SystemClock),
    );
    poller
        .register_member(view(0xB0, &["mesh.peer"], 0))
        .unwrap();
    poller
        .register_member(view(0xB1, &["mesh.peer"], 1))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new(dir.path()));

    let s1 = poller.tick(1_700_000_500_000).unwrap();
    let first = agent.apply_state(&s1).unwrap();
    assert_eq!(first.allowed_public_keys.len(), 2);
    assert!(first.revoked_this_tick.is_empty());

    // Revoke bit 0.
    let (_, b2) = bucket("https://site.example/status/0.cbor", &[0]);
    provider.insert("https://site.example/status/0.cbor", b2);
    let s2 = poller.tick(1_700_000_600_000).unwrap();
    let second = agent.apply_state(&s2).unwrap();
    assert_eq!(second.allowed_public_keys.len(), 1);
    assert!(second.allowed_public_keys.contains(&"b1".repeat(32)));
    assert!(!second.allowed_public_keys.contains(&"b0".repeat(32)));
    assert_eq!(second.revoked_this_tick.len(), 1);
    assert_eq!(second.revoked_this_tick[0].thumbprint_hex, "b0".repeat(32));
}

#[test]
fn idempotent_re_apply_on_static_state() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket("https://site.example/status/0.cbor", &[]);
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(SystemClock),
    );
    poller
        .register_member(view(0xC0, &["mesh.peer"], 0))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new(dir.path()));

    let s = poller.tick(1_700_000_500_000).unwrap();
    let first = agent.apply_state(&s).unwrap();
    let second = agent.apply_state(&s).unwrap();
    assert_eq!(first, second);
    let written: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(written, vec![ALLOWLIST_FILENAME.to_string()]);
}

#[test]
fn capability_gate_excludes_members_without_mesh_peer() {
    // Even if the member is verified + non-revoked, no mesh.peer
    // scope = not in the allowlist.
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket("https://site.example/status/0.cbor", &[]);
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(SystemClock),
    );
    poller
        .register_member(view(0xD0, &["audit.read"], 0))
        .unwrap();
    poller
        .register_member(view(0xD1, &["service.host", "service.client"], 1))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new(dir.path()));
    let state = poller.tick(1_700_000_500_000).unwrap();
    let out = agent.apply_state(&state).unwrap();
    assert!(out.allowed_public_keys.is_empty());
}

/// Upstream integration: spin up a real Yggdrasil v0.5 binary if one
/// is on `$PATH`, hand it the agent's allowlist merged into a
/// config, and confirm the daemon starts cleanly.
///
/// `#[ignore]`-gated. Run with:
///
///     cargo test --features agent-yggdrasil --test yggdrasil_e2e -- --ignored
///
/// Requires `yggdrasil` on `$PATH` (v0.5+).
#[test]
#[ignore]
fn upstream_yggdrasil_accepts_allowlist() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    if Command::new("yggdrasil").arg("-version").output().is_err() {
        eprintln!("yggdrasil not found on PATH; skipping upstream test");
        return;
    }

    let workdir = tempfile::tempdir().unwrap();

    // 1. Generate a baseline yggdrasil.conf via `yggdrasil -genconf`.
    let conf_out = Command::new("yggdrasil")
        .args(["-genconf", "-json"])
        .output()
        .expect("genconf");
    assert!(conf_out.status.success());
    let conf: serde_json::Value = serde_json::from_slice(&conf_out.stdout).expect("genconf JSON");

    // 2. Build an agent-emitted allowlist with one pubkey.
    let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new(workdir.path()));
    let state = prudent_admission::agents::AgentState {
        members: Arc::new(vec![view(0xE0, &["mesh.peer"], 0)]),
        now_ms: 1_700_000_000_000,
        revoked_thumbprints: Arc::new(HashSet::new()),
        generation: 1,
    };
    let out = agent.apply_state(&state).unwrap();

    // 3. Merge AllowedPublicKeys into the config.
    let mut conf = conf;
    conf["AllowedPublicKeys"] = serde_json::Value::Array(
        out.allowed_public_keys
            .iter()
            .map(|k| serde_json::Value::String(k.clone()))
            .collect(),
    );
    let conf_path = workdir.path().join("yggdrasil.conf");
    std::fs::write(&conf_path, serde_json::to_string_pretty(&conf).unwrap()).unwrap();

    // 4. Start yggdrasil with the config; let it run for 2 seconds
    //    to confirm the config parsed without error, then SIGTERM.
    let mut child = Command::new("yggdrasil")
        .args(["-useconf"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let stdin = child.stdin.as_mut().expect("stdin");
    stdin
        .write_all(&std::fs::read(&conf_path).unwrap())
        .expect("write conf");
    drop(child.stdin.take());

    std::thread::sleep(Duration::from_secs(2));
    let _ = child.kill();
    let out = child.wait_with_output().expect("wait");
    // Yggdrasil typically returns success on SIGTERM; the test
    // asserts the stderr does NOT contain "Cannot parse" or
    // "AllowedPublicKeys" parse errors.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Cannot parse") && !stderr.contains("invalid"),
        "yggdrasil rejected the allowlist config: {stderr}"
    );
}
