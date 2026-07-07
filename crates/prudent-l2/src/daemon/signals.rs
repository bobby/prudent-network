//! Shutdown + reload signal handling for `prudent-l2d`. Mirrors the
//! meshd pattern: SIGTERM/SIGINT → graceful shutdown, SIGHUP → dry-run
//! reload (re-read config + key files, log the outcome, keep running).
//! Installed once and reused so a signal between loop iterations is not
//! lost.

#![cfg(not(madsim))]

use tokio::signal::unix::{signal, Signal, SignalKind};

/// Which signal triggered shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    Sigterm,
    Sigint,
}

/// Outcome of [`SignalHandles::next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalEvent {
    Shutdown(ShutdownReason),
    Reload,
}

/// Installed SIGTERM / SIGINT / SIGHUP streams.
pub struct SignalHandles {
    sigterm: Signal,
    sigint: Signal,
    sighup: Signal,
}

impl SignalHandles {
    /// Install the three streams once.
    pub fn install() -> std::io::Result<Self> {
        Ok(Self {
            sigterm: signal(SignalKind::terminate())?,
            sigint: signal(SignalKind::interrupt())?,
            sighup: signal(SignalKind::hangup())?,
        })
    }

    /// Await the next signal event.
    pub async fn next(&mut self) -> SignalEvent {
        tokio::select! {
            _ = self.sigterm.recv() => SignalEvent::Shutdown(ShutdownReason::Sigterm),
            _ = self.sigint.recv() => SignalEvent::Shutdown(ShutdownReason::Sigint),
            _ = self.sighup.recv() => SignalEvent::Reload,
        }
    }
}
