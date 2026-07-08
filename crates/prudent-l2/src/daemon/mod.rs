//! `prudent-l2d` host-I/O half (ADR-0084 §1 — plane-tier daemon).
//!
//! Skeleton: config load + validation, the stats UDS, and the
//! signal-driven run loop with a SIGHUP dry-run reload — mirroring the
//! meshd daemon shape. The kernel data-plane bridging (TAP / TC-redirect
//! between the client bridge and `bat0`, the batman-adv genl TT
//! resolver) is **Gate V2 / V4** hardware work and is intentionally not
//! wired here; `run_daemon` sets up the control-plane scaffolding and
//! logs that the substrate bridge is pending.

#![cfg(all(unix, not(madsim)))]

pub mod config;
pub mod datapath;
pub mod signals;
pub mod stats;

use std::path::Path;
use std::sync::Arc;

use self::config::{DaemonConfig, SubstrateKind};
use self::signals::{ShutdownReason, SignalEvent, SignalHandles};
use crate::counters::L2Counters;

/// Errors from the daemon runtime.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("read config {path}: {source}")]
    ReadConfig {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid config: {0}")]
    Config(#[from] config::ConfigError),
    #[error("keys_dir does not exist or is unreadable: {0}")]
    KeysDirMissing(String),
    #[error("stats UDS: {0}")]
    Stats(#[from] stats::StatsError),
    #[error("signal install: {0}")]
    Signal(#[source] std::io::Error),
}

/// Load + validate a config file from disk.
pub fn load_config(path: &Path) -> Result<DaemonConfig, DaemonError> {
    let text = std::fs::read_to_string(path).map_err(|source| DaemonError::ReadConfig {
        path: path.display().to_string(),
        source,
    })?;
    Ok(config::parse_config_str(&text)?)
}

/// `check-config` subcommand: validate the config file and the on-disk
/// artifacts it references, without starting the daemon. Returns the
/// parsed config on success.
pub fn check_config(path: &Path) -> Result<DaemonConfig, DaemonError> {
    let cfg = load_config(path)?;
    // The four L15 key files live under keys_dir (as emitted by
    // `prudent-meshd generate-keys`). Validate the directory is present
    // and readable; the full PKCS#8 parse into a SecretKeyBundle is the
    // run path's job.
    let md = std::fs::metadata(&cfg.keys_dir)
        .map_err(|_| DaemonError::KeysDirMissing(cfg.keys_dir.display().to_string()))?;
    if !md.is_dir() {
        return Err(DaemonError::KeysDirMissing(
            cfg.keys_dir.display().to_string(),
        ));
    }
    Ok(cfg)
}

/// Run the daemon. Sets up the counter registry + stats UDS + signal
/// handling and blocks until a shutdown signal. The substrate data
/// bridge is Gate V2 (logged, not wired).
pub async fn run_daemon(config_path: &Path) -> Result<(), DaemonError> {
    let cfg = check_config(config_path)?;
    tracing::info!(
        substrate = ?cfg.substrate,
        distributor = cfg.distributor,
        "prudent-l2d starting"
    );

    let counters = Arc::new(L2Counters::new());
    let stats_handle = stats::spawn_stats_listener(&cfg.stats_socket, Arc::clone(&counters))?;

    match cfg.substrate {
        SubstrateKind::Disabled => {
            tracing::info!("substrate = disabled — control plane only (no kernel bridge)");
        }
        other => {
            tracing::warn!(
                substrate = ?other,
                "kernel L2 bridge (TAP/TC + batman-adv TT resolver) is Gate V2/V4 — not yet wired; \
                 running control-plane scaffolding only"
            );
        }
    }

    let mut signals = SignalHandles::install().map_err(DaemonError::Signal)?;
    loop {
        match signals.next().await {
            SignalEvent::Reload => {
                // SIGHUP dry-run: re-validate the config + artifacts,
                // log the outcome, keep running (the meshd pattern).
                match check_config(config_path) {
                    Ok(_) => tracing::info!("SIGHUP: config re-validated OK"),
                    Err(e) => tracing::error!(error = %e, "SIGHUP: config re-validation FAILED"),
                }
            }
            SignalEvent::Shutdown(reason) => {
                let r = match reason {
                    ShutdownReason::Sigterm => "SIGTERM",
                    ShutdownReason::Sigint => "SIGINT",
                };
                tracing::info!(signal = r, "prudent-l2d shutting down");
                break;
            }
        }
    }

    stats_handle.abort();
    let _ = std::fs::remove_file(&cfg.stats_socket);
    Ok(())
}
