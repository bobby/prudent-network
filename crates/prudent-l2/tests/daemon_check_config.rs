//! `prudent-l2d check-config` smoke test — validates the config +
//! keys_dir existence path without root or a kernel device. Unix-only
//! (the daemon module is `cfg(all(unix, not(madsim)))`).

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::io::Write;

use prudent_l2::daemon::{check_config, config::ConfigError, DaemonError};

fn write_config(dir: &std::path::Path, keys_dir: &str) -> std::path::PathBuf {
    let cfg_path = dir.join("l2.toml");
    let mut f = std::fs::File::create(&cfg_path).unwrap();
    write!(
        f,
        r#"
        keys_dir = "{keys_dir}"
        group_id_hex = "0123456789abcdef0123456789abcdef"
        distributor = true
        substrate = "disabled"
        stats_socket = "{}/l2.sock"
    "#,
        dir.display()
    )
    .unwrap();
    cfg_path
}

#[test]
fn check_config_accepts_valid() {
    let dir = tempdir();
    let keys = dir.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let cfg_path = write_config(dir.path(), keys.to_str().unwrap());
    let cfg = check_config(&cfg_path).expect("valid config");
    assert!(cfg.distributor);
    assert_eq!(cfg.group_id().unwrap()[0], 0x01);
}

#[test]
fn check_config_rejects_missing_keys_dir() {
    let dir = tempdir();
    let cfg_path = write_config(dir.path(), "/nonexistent/keys/dir");
    let err = check_config(&cfg_path).unwrap_err();
    assert!(matches!(err, DaemonError::KeysDirMissing(_)));
}

#[test]
fn check_config_rejects_bad_group_id() {
    let dir = tempdir();
    let keys = dir.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let cfg_path = dir.path().join("bad.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "keys_dir = \"{}\"\ngroup_id_hex = \"nothex\"\nsubstrate = \"disabled\"\n",
            keys.display()
        ),
    )
    .unwrap();
    let err = check_config(&cfg_path).unwrap_err();
    assert!(matches!(
        err,
        DaemonError::Config(ConfigError::BadGroupId(_))
    ));
}

/// Minimal tempdir without pulling `tempfile` into this crate's
/// dev-deps — the daemon test just needs a scratch directory.
fn tempdir() -> TempDir {
    let base = std::env::temp_dir().join(format!("prudent-l2-test-{}", std::process::id()));
    // Unique-ish per invocation via a monotonic counter.
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0);
    let p = base.join(CTR.fetch_add(1, Ordering::Relaxed).to_string());
    std::fs::create_dir_all(&p).unwrap();
    TempDir { path: p }
}

struct TempDir {
    path: std::path::PathBuf,
}
impl TempDir {
    fn path(&self) -> &std::path::Path {
        &self.path
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
