//! Clock abstraction for the [`super::RevocationPoller`] — caller-supplied
//! so the L18 madsim lane drives deterministic `now_ms`.
//!
//! Internal `std::time::SystemTime::now()` would silently break the
//! determinism check (ADR-0009): madsim virtualizes `tokio::time` but
//! NOT `std::time::SystemTime`, so a poll loop calling `SystemTime::now`
//! reads the host's real wall clock across seeded runs. The poller
//! therefore takes `Arc<dyn Clock>` at construction; production deploys
//! pass [`SystemClock`], tests + the madsim lane pass [`FixedClock`].
//!
//! This is the same shape as the `NonceMaterial` discipline
//! (`feedback_no_internal_random`): non-deterministic inputs to library
//! code are always caller-supplied so the determinism check stays sound.

use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Source of wall-clock epoch milliseconds for [`super::RevocationPoller`].
/// Held behind `Arc<dyn Clock>` so swapping implementations doesn't
/// force generics through the poller.
pub trait Clock: Debug + Send + Sync {
    /// Current epoch milliseconds.
    fn now_ms(&self) -> u64;
}

/// Production clock: reads `std::time::SystemTime`. Not deterministic
/// under madsim — tests use [`FixedClock`] instead.
#[derive(Debug, Default, Clone)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        use std::time::SystemTime;
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Test / madsim clock backed by an `AtomicU64`. Cloning shares the
/// same underlying counter, so test code can keep a handle to drive
/// `advance` / `set` while the poller (holding `Arc<dyn Clock>`)
/// observes the new value on its next `tick()`.
#[derive(Debug, Clone)]
pub struct FixedClock(Arc<AtomicU64>);

impl FixedClock {
    /// Construct a clock at the given epoch-ms value.
    pub fn new(initial_ms: u64) -> Self {
        Self(Arc::new(AtomicU64::new(initial_ms)))
    }

    /// Overwrite the current time.
    pub fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }

    /// Add `delta_ms` to the current time.
    pub fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
