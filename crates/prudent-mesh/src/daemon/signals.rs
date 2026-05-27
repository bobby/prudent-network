//! Shutdown signal handling for `prudent-meshd` (ADR-0068 decision 3).
//!
//! v1 supports only graceful shutdown via `SIGTERM` or `SIGINT`. No
//! `SIGHUP` reload, no `SIGUSR*` — those are explicitly deferred to
//! v1.1 (see ADR-0068's "What this ruled out (v1)" table).
//!
//! The `shutdown_signal` future completes when *either* signal fires,
//! returning the variant so callers can log which one. The
//! `tokio::signal::unix` machinery is `cfg(not(madsim))` — the daemon
//! is a production runtime concern and the determinism lane (L18)
//! does not exercise it.

#![cfg(not(madsim))]

use tokio::signal::unix::{signal, SignalKind};

/// Which OS signal triggered shutdown. Logged by `run_daemon` so the
/// operator can correlate "why did the daemon exit" against systemd /
/// procd journal entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    Sigterm,
    Sigint,
}

/// Wait for `SIGTERM` or `SIGINT`. Resolves to the variant that fired
/// first. Both signals run the same graceful-shutdown path; the
/// distinction exists only for logging.
///
/// # Errors
///
/// Returns `io::Error` if the OS refuses to install the handlers
/// (e.g., a sandbox without signal-handler permissions). Callers
/// should treat this as fatal at daemon start.
pub async fn shutdown_signal() -> std::io::Result<ShutdownReason> {
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = sigterm.recv() => Ok(ShutdownReason::Sigterm),
        _ = sigint.recv()  => Ok(ShutdownReason::Sigint),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Smoke test: handler installation succeeds + the future doesn't
    /// resolve spuriously when no signal arrives. The
    /// signal-actually-fires path is exercised in the
    /// `daemon_signal_shutdown` integration test (3-D.3) where a
    /// subprocess receives the real signal.
    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_signal_does_not_resolve_without_signal() {
        let timeout = tokio::time::timeout(Duration::from_millis(100), shutdown_signal());
        let result = timeout.await;
        assert!(
            result.is_err(),
            "shutdown_signal must NOT resolve in 100ms without a signal arriving (got {result:?})"
        );
    }
}
