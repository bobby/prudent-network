//! End-to-end coverage for the Tor v3 client-auth agent
//! (Phase 1C.4 / ADR-0028).
//!
//! Two layers:
//! - In-process tests exercise the poller → Tor agent pipeline with
//!   `tempfile`-backed output directories.
//! - The `#[ignore]`-gated `upstream_tor_accepts_auth_file` test
//!   shells out to a real `tor` binary if one is on `$PATH`, points
//!   it at a configured `HiddenServiceDir` carrying the agent's
//!   emitted `*.auth` file, and asserts the daemon starts cleanly.

#![cfg(feature = "agent-tor")]

use std::sync::Arc;

use prudent_admission::agents::tor::{
    render_auth_line, TorAgent, TorAgentConfig, TOR_AUTH_EXT, TOR_AUTH_PREFIX,
};
use prudent_admission::agents::{Agent, FixedClock, MemberView, PollerConfig, RevocationPoller};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};

mod common;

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
        status_list_ref: StatusListRef::new("https://site.example/status/0.cbor", 0, idx).unwrap(),
    }
}

#[test]
fn poller_drives_per_client_auth_files() {
    let provider = InMemoryStatusProvider::new();
    provider.insert(
        "https://site.example/status/0.cbor",
        common::bucket("https://site.example/status/0.cbor", &[]).1,
    );
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_500_000)),
    );
    poller
        .register_member(view(0xA0, &["service.client"], 0))
        .unwrap();
    poller
        .register_member(view(0xA1, &["service.client", "audit.read"], 1))
        .unwrap();
    poller
        .register_member(view(0xA2, &["mesh.peer"], 2))
        .unwrap(); // no service.client — skipped

    let dir = tempfile::tempdir().unwrap();
    let agent = TorAgent::new(TorAgentConfig::new(dir.path()));
    let state = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    let out = agent.apply_state(&state).unwrap();
    assert_eq!(out.emitted_clients.len(), 2);
    assert_eq!(out.skipped.no_service_client_scope, 1);

    let auth_dir = dir.path().join("authorized_clients");
    let mut written: Vec<_> = std::fs::read_dir(&auth_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    written.sort();
    assert_eq!(written.len(), 2);
    assert!(written.iter().all(|n| n.ends_with(".auth")));
}

#[test]
fn revocation_unlinks_auth_file_after_status_flip() {
    let provider = InMemoryStatusProvider::new();
    provider.insert(
        "https://site.example/status/0.cbor",
        common::bucket("https://site.example/status/0.cbor", &[]).1,
    );
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider.clone()),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_500_000)),
    );
    poller
        .register_member(view(0xB0, &["service.client"], 0))
        .unwrap();
    poller
        .register_member(view(0xB1, &["service.client"], 1))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let agent = TorAgent::new(TorAgentConfig::new(dir.path()));

    let s1 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    let _ = agent.apply_state(&s1).unwrap();

    // Revoke bit 0 (member B0).
    provider.insert(
        "https://site.example/status/0.cbor",
        common::bucket("https://site.example/status/0.cbor", &[0u32]).1,
    );
    let s2 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_600_000).decision())
        .unwrap();
    let out = agent.apply_state(&s2).unwrap();
    assert_eq!(out.emitted_clients, vec!["b1".repeat(32)]);
    assert_eq!(out.removed_clients, vec!["b0".repeat(32)]);

    let auth_dir = dir.path().join("authorized_clients");
    let written: Vec<_> = std::fs::read_dir(&auth_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(written, vec![format!("{}.{TOR_AUTH_EXT}", "b1".repeat(32))]);
}

#[test]
fn emitted_auth_line_round_trips_to_x25519_pubkey() {
    let dir = tempfile::tempdir().unwrap();
    let agent = TorAgent::new(TorAgentConfig::new(dir.path()));
    let m = view(0xC0, &["service.client"], 0);
    let expected_x25519 = m.subject_keys.x25519;
    let state = prudent_admission::agents::AgentState {
        members: Arc::new(vec![m]),
        now_ms: 1_700_000_000_000,
        revoked_thumbprints: Arc::new(std::collections::HashSet::new()),
        generation: 1,
    };
    agent.apply_state(&state).unwrap();

    let auth_path = dir
        .path()
        .join("authorized_clients")
        .join(format!("{}.auth", "c0".repeat(32)));
    let bytes = std::fs::read(&auth_path).unwrap();
    let line = std::str::from_utf8(&bytes[..bytes.len() - 1]).unwrap();
    assert!(line.starts_with(TOR_AUTH_PREFIX));
    let suffix = &line[TOR_AUTH_PREFIX.len()..];
    let decoded = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, suffix).unwrap();
    assert_eq!(decoded, expected_x25519.to_vec());
}

#[test]
fn render_auth_line_helper_is_pub_and_works_standalone() {
    let key = [0x42u8; 32];
    let line = render_auth_line(&key);
    assert_eq!(line.len(), 70);
    assert!(line.starts_with(TOR_AUTH_PREFIX));
}

/// Upstream integration: spin up a real `tor` binary if one is on
/// `$PATH`, hand it a hidden-service directory carrying the agent's
/// emitted `*.auth` file, and confirm `tor` starts without rejecting
/// the auth file.
///
/// `#[ignore]`-gated. Run with:
///
///     cargo test --features agent-tor --test tor_e2e -- --ignored
#[test]
#[ignore]
fn upstream_tor_accepts_auth_file() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    if Command::new("tor").arg("--version").output().is_err() {
        eprintln!("tor not found on PATH; skipping upstream test");
        return;
    }

    let workdir = tempfile::tempdir().unwrap();
    let hs_dir = workdir.path().join("hs");
    let auth_dir = hs_dir.join("authorized_clients");
    std::fs::create_dir_all(&auth_dir).unwrap();

    // Tor requires HiddenServiceDir to be mode 0700 + owned by the
    // running user. Set permissions (best-effort on macOS).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hs_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Project a single service.client member through the agent into
    // hs_dir/authorized_clients/.
    let agent = TorAgent::new(TorAgentConfig::new(&hs_dir));
    let m = view(0xEE, &["service.client"], 0);
    let state = prudent_admission::agents::AgentState {
        members: Arc::new(vec![m]),
        now_ms: 1_700_000_000_000,
        revoked_thumbprints: Arc::new(std::collections::HashSet::new()),
        generation: 1,
    };
    agent.apply_state(&state).unwrap();

    // Minimal torrc declaring a hidden service pointing at hs_dir.
    let torrc_path = workdir.path().join("torrc");
    let torrc = format!(
        "DataDirectory {}\nSocksPort 0\nHiddenServiceDir {}\nHiddenServicePort 80 127.0.0.1:80\nHiddenServiceVersion 3\n",
        workdir.path().join("data").display(),
        hs_dir.display()
    );
    std::fs::write(&torrc_path, &torrc).unwrap();

    let mut child = Command::new("tor")
        .args(["-f", torrc_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tor");

    // Give tor 4 seconds to parse the config + start. Then SIGTERM.
    std::thread::sleep(Duration::from_secs(4));
    let _ = child.kill();
    let out = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let combined = format!("{stdout}{stderr}");
    // Tor's auth-client parser logs errors on malformed files. We
    // assert it didn't log a parse error for our file.
    assert!(
        !combined.contains("malformed") && !combined.contains("Invalid"),
        "tor rejected the auth file: {combined}"
    );
}
