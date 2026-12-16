//! Integration test for Wave D — `SIGHUP` triggers a sanity-check
//! reload, NOT a shutdown. The daemon must stay up after receiving
//! `SIGHUP` and must exit cleanly when a subsequent `SIGTERM` arrives.
//!
//! Spawns the `prudent-meshd` binary as a subprocess against a
//! minimal on-disk fixture (genkey'd PEM keyset + a small
//! `BootstrapList` CBOR + empty trust-anchor placeholder files), then
//! verifies:
//!   - the daemon is still alive ~250 ms after `SIGHUP`;
//!   - the daemon exits cleanly within ~2 s after `SIGTERM`;
//!   - the daemon's stderr contains the reload log line emitted by
//!     `handle_sighup_reload` so a SIGHUP swallowed silently would
//!     fail the assertion (L11).
//!
//! Linux + macOS only — the daemon code is `cfg(not(madsim))` and
//! pulls in `tokio::signal::unix`; this test follows the same gate.

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use dcbor::{ByteString, Map, CBOR};
use prudent_core::credentials::DidUri;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};
use prudent_mesh::daemon::generate_keys;
use prudent_mesh::trust::SiteRootPubkey;
use tempfile::TempDir;

#[cfg(all(target_os = "linux", feature = "admission-trust"))]
#[path = "../../prudent-admission/tests/support/roughtime.rs"]
mod roughtime;

/// Build a valid (unsigned) `BootstrapList` CBOR file at `path`. The
/// daemon doesn't care about the peers list contents for Wave D — it
/// only needs the file to decode + carry a valid `network_gid`.
fn write_bootstrap_list_cbor(path: &Path, network_gid: [u8; 5]) {
    // Mirror `bootstrap::static_list::list_to_map` directly rather
    // than reach into a non-public helper. dCBOR canonicalises the
    // map order at encode time, so insertion order is immaterial.
    let mut m = Map::new();
    m.insert("v", 1u64);
    m.insert("network_gid", ByteString::from(network_gid.as_slice()));
    m.insert("valid_from", 0u64);
    m.insert("valid_until", u64::MAX);
    let peers: Vec<Map> = Vec::new();
    m.insert("peers", peers);
    let cbor: CBOR = m.into();
    std::fs::write(path, cbor.to_cbor_data()).expect("write bootstrap.cbor");
}

/// Build a valid `SiteRootPubkey` CBOR file at `path`. The Site
/// root keyset is derived from a fixed deterministic seed; the
/// `did:web` URI is a placeholder. The daemon at this sub-batch
/// (3-D.3c.0b) decodes + holds the value but does not yet wire
/// it into a `Verifier` (3-D.3c.1+).
fn write_valid_site_root_cbor(path: &Path) {
    let (typed, _) = derive_keyset_from_seed([0xCD; 32]);
    let sr = SiteRootPubkey::new(
        DidUri::new("did:web:test-site.example.com").expect("valid did:web"),
        KeySetBytes::from(&typed),
    );
    std::fs::write(path, sr.encode()).expect("write site-root.cbor");
}

/// Load a canonical logged envelope for the structural file and reload check.
fn write_valid_member_vc_cbor(path: &Path) {
    let bytes = include_bytes!("../../../spec/vectors/transparency/positive/rust-logged44.cbor");
    std::fs::write(path, bytes).expect("write vc.cbor");
}

/// Resolve the path to the `prudent-meshd` binary built by cargo for
/// this integration test run.
fn meshd_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_prudent-meshd"))
}

/// Send a signal by name (`HUP`, `TERM`, `KILL`, ...) to `pid`.
/// Uses `/bin/kill` — already exists on Linux + macOS, no new dep.
fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .args(["-s", signal, &pid.to_string()])
        .status()
        .expect("invoke kill");
    assert!(status.success(), "kill -{signal} {pid} failed");
}

/// Poll for the daemon's stats UDS to appear (proxy for "daemon
/// finished startup"). Returns once the socket file exists or after
/// `deadline` elapses.
fn wait_for_socket(path: &Path, deadline: Duration) {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!(
        "stats UDS at {} did not appear within {deadline:?}",
        path.display()
    );
}

fn write_daemon_fixture(extra_config: &str) -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let dir = tmp.path();

    let keys_dir = dir.join("keys");
    std::fs::create_dir_all(&keys_dir).expect("mkdir keys");
    generate_keys(&keys_dir).expect("genkey");

    let bootstrap_path = dir.join("bootstrap.cbor");
    write_bootstrap_list_cbor(&bootstrap_path, [0x42; 5]);

    // The reload probes both the Site root and the logged member credential.
    let site_root = dir.join("site-root.cbor");
    write_valid_site_root_cbor(&site_root);
    let vc_path = dir.join("vc.cbor");
    write_valid_member_vc_cbor(&vc_path);

    let stats_socket = dir.join("prudent-meshd.sock");
    let config_path = dir.join("config.toml");
    // Pick an ephemeral port the OS won't fight us over; `[::1]:0`
    // would have been even better but the config field requires a
    // concrete address. Using `0` lets the kernel pick.
    // 3-D.3b.4: `data_plane = "disabled"` selects the
    // `NoOpTunDevice` so the daemon doesn't try to open a kernel
    // TUN (which would fail in CI without CAP_NET_ADMIN). The
    // SIGHUP path being tested here is data-plane-agnostic.
    let config_body = format!(
        r#"
            listen                = "[::1]:0"
            keys_dir              = "{}"
            site_root_pubkey_path = "{}"
            bootstrap_list_path   = "{}"
            member_vc_paths       = ["{}"]
            stats_socket          = "{}"
            data_plane            = "disabled"
        "#,
        keys_dir.display(),
        site_root.display(),
        bootstrap_path.display(),
        vc_path.display(),
        stats_socket.display(),
    );
    std::fs::write(&config_path, config_body + extra_config).expect("write config.toml");
    (tmp, config_path, stats_socket)
}

#[test]
fn sighup_triggers_reload_without_shutdown() {
    let (_tmp, config_path, stats_socket) = write_daemon_fixture("");
    check_daemon_reload(&config_path, &stats_socket);
}

#[cfg(all(target_os = "linux", feature = "admission-trust"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stock_daemon_requires_configured_time_on_restart() {
    let time_servers = roughtime::TimeServers::start().await;
    let (_tmp, config, socket) = write_daemon_fixture(&time_servers.config());
    let config_for_reload = config.clone();
    let socket_for_reload = socket.clone();
    tokio::task::spawn_blocking(move || {
        check_daemon_reload(&config_for_reload, &socket_for_reload);
    })
    .await
    .unwrap();

    time_servers.set_available(false);
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(meshd_binary())
            .args(["run", "--config"])
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("daemon did not refuse startup with configured time unavailable");
            }
            thread::sleep(Duration::from_millis(25));
        };
        assert!(!status.success());
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(
            stderr.contains("native admission authenticated time"),
            "{stderr}"
        );
    })
    .await
    .unwrap();
    assert!(!socket.exists());
}

fn check_daemon_reload(config_path: &Path, stats_socket: &Path) {
    // Spawn the daemon. stderr captured so we can assert on the
    // reload log line.
    let mut child = Command::new(meshd_binary())
        .args(["run", "--config"])
        .arg(config_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn prudent-meshd");

    // Wait until the daemon is fully up — proxied by the stats UDS
    // appearing on disk.
    wait_for_socket(stats_socket, Duration::from_secs(5));

    let pid = child.id();

    // Send SIGHUP. Daemon should NOT exit.
    send_signal(pid, "HUP");

    // Give the daemon time to handle the signal + run the reload
    // path. 250 ms is comfortably above the reload's tracing latency
    // on a CI runner; if the daemon were going to die, it would die
    // immediately on signal receipt.
    thread::sleep(Duration::from_millis(250));

    let still_alive = child.try_wait().expect("try_wait after SIGHUP").is_none();
    assert!(
        still_alive,
        "daemon exited after SIGHUP — should have stayed up and reloaded"
    );

    // Send SIGTERM. Daemon should exit cleanly within a couple of
    // seconds.
    send_signal(pid, "TERM");
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait after SIGTERM") {
            break s;
        }
        if Instant::now() > deadline {
            // Force-kill so we don't leak a process if the assertion
            // is about to fail.
            let _ = send_signal_safe(pid, "KILL");
            panic!("daemon did not exit within 2s after SIGTERM");
        }
        thread::sleep(Duration::from_millis(25));
    };
    assert!(
        status.success(),
        "daemon exited non-zero after SIGTERM: {status:?}"
    );

    // Read captured stderr and assert the reload happened. The
    // tracing-subscriber writes structured events; the exact format
    // depends on the subscriber config in `bin/prudent-meshd.rs`,
    // but the message body ("sanity-check reload") is stable.
    let mut stderr = String::new();
    if let Some(mut handle) = child.stderr.take() {
        let _ = handle.read_to_string(&mut stderr);
    }
    assert!(
        stderr.contains("sanity-check reload"),
        "daemon stderr missing reload log line; got:\n{stderr}"
    );
    // Config-reload step (added in the Wave-D review follow-up): a
    // silently-swallowed config re-parse would fail this. The "OK"
    // path log shape is `reload: config OK`; the failure path is
    // `reload: config FAILED`. Either is acceptable proof the step
    // ran, but for this fixture (validly-written config.toml) we
    // expect the OK path.
    assert!(
        stderr.contains("reload: config OK"),
        "daemon stderr missing config-reload log line; got:\n{stderr}"
    );
    // 3-D.3c.0b: site_root_pubkey now decoded at startup. If the
    // file were corrupted the daemon wouldn't have reached the
    // wait_for_socket assertion above; this log-line check is the
    // L11 visibility tripwire so a silently-swallowed load-success
    // would still fail the test.
    assert!(
        stderr.contains("site root pubkey loaded"),
        "daemon stderr missing site-root-pubkey load log line; got:\n{stderr}"
    );
    // Sighup reload also re-validates the site root pubkey. The
    // "OK" path log shape is `reload: site_root_pubkey OK`.
    assert!(
        stderr.contains("reload: site_root_pubkey OK"),
        "daemon stderr missing site-root-pubkey reload log line; got:\n{stderr}"
    );
    // 3-D.3c.0c: Member VC structurally decoded at startup +
    // re-validated on SIGHUP. Same L11 visibility discipline as
    // above — silently-swallowed load successes would fail.
    assert!(
        stderr.contains("member VC envelope"),
        "daemon stderr missing member-vc load log line; got:\n{stderr}"
    );
    assert!(
        stderr.contains("reload: member_vc OK"),
        "daemon stderr missing member-vc reload log line; got:\n{stderr}"
    );
}

/// Best-effort SIGKILL used only on the panic-cleanup path of the
/// test above. Wraps `send_signal` so a kill failure here doesn't
/// shadow the underlying assertion failure.
fn send_signal_safe(pid: u32, signal: &str) -> std::io::Result<()> {
    Command::new("kill")
        .args(["-s", signal, &pid.to_string()])
        .status()?;
    Ok(())
}
