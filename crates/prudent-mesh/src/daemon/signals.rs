//! Shutdown + reload signal handling for `prudent-meshd`.
//!
//! `SIGTERM` and `SIGINT` trigger graceful shutdown (ADR-0068 decision
//! 3). `SIGHUP` triggers a sanity-check reload (Wave D): the daemon
//! re-reads its config + keys + bootstrap list and logs the outcome
//! without restarting. The deeper "swap trust anchors into a running
//! `TreeRunner`" semantics arrive with 3-D.3c.
//!
//! The three signal streams are installed once at daemon start
//! ([`install_signal_handlers`]) and reused across loop iterations via
//! [`SignalHandles::next`], so a SIGHUP that fires between iterations
//! is not lost.
//!
//! The full reload semantics described in ADR-0068's "What this ruled
//! out (v1)" section (SIGUSR1 partial reload, SIGUSR2 stats dump) are
//! still out of scope — the only change Wave D makes to that v1
//! posture is the SIGHUP dry-run path.
//!
//! `tokio::signal::unix` is `cfg(not(madsim))` — the daemon is a
//! production-runtime concern and the determinism lane (L18) does not
//! exercise it.

#![cfg(not(madsim))]

use tokio::signal::unix::{signal, Signal, SignalKind};

/// Which OS signal triggered shutdown. Logged by `run_daemon` so the
/// operator can correlate "why did the daemon exit" against systemd /
/// procd journal entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    Sigterm,
    Sigint,
}

/// Outcome of [`SignalHandles::next`]. `run_daemon` loops on this:
/// `Reload` keeps the daemon up + triggers a dry-run reload;
/// `Shutdown` exits the loop and runs the graceful-shutdown path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalEvent {
    /// `SIGTERM` or `SIGINT`. Daemon should exit gracefully.
    Shutdown(ShutdownReason),
    /// `SIGHUP`. Daemon should re-read on-disk artifacts as a sanity
    /// check; the running endpoint is unaffected (Wave D scope).
    Reload,
}

/// Installed `SIGTERM` / `SIGINT` / `SIGHUP` streams.
///
/// Constructed once at daemon start ([`install_signal_handlers`]) and
/// reused across loop iterations. Re-creating `Signal` streams per
/// iteration is wasteful and can in principle drop a signal that
/// arrives between iterations; holding the streams open across the
/// daemon's lifetime closes that window.
pub struct SignalHandles {
    sigterm: Signal,
    sigint: Signal,
    sighup: Signal,
}

impl SignalHandles {
    /// Wait for one of: `SIGTERM`, `SIGINT`, `SIGHUP`. Resolves to the
    /// first variant that fires.
    pub async fn next(&mut self) -> SignalEvent {
        tokio::select! {
            _ = self.sigterm.recv() => SignalEvent::Shutdown(ShutdownReason::Sigterm),
            _ = self.sigint.recv()  => SignalEvent::Shutdown(ShutdownReason::Sigint),
            _ = self.sighup.recv()  => SignalEvent::Reload,
        }
    }
}

/// Install the three signal handlers used by `prudent-meshd`.
///
/// # Errors
///
/// Returns `io::Error` if the OS refuses to install the handlers
/// (e.g., a sandbox without signal-handler permissions). Callers
/// should treat this as fatal at daemon start.
pub fn install_signal_handlers() -> std::io::Result<SignalHandles> {
    Ok(SignalHandles {
        sigterm: signal(SignalKind::terminate())?,
        sigint: signal(SignalKind::interrupt())?,
        sighup: signal(SignalKind::hangup())?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Smoke test: handler installation succeeds + the future doesn't
    /// resolve spuriously when no signal arrives. The
    /// signal-actually-fires paths are exercised by the
    /// `daemon_sighup_reload` and (planned) `daemon_signal_shutdown`
    /// integration tests where a subprocess receives the real signal.
    #[tokio::test(flavor = "current_thread")]
    async fn handles_do_not_resolve_without_signal() {
        let mut handles = install_signal_handlers().expect("install");
        let timeout = tokio::time::timeout(Duration::from_millis(100), handles.next());
        let result = timeout.await;
        assert!(
            result.is_err(),
            "SignalHandles::next must NOT resolve in 100ms without a signal arriving (got {result:?})"
        );
    }
}
