//! Wall-clock abstraction shared by every runtime crate (Phase 2B.1,
//! ADR-0042 §"Implementation notes").
//!
//! Originally lived at `prudent_admission::agents::common::clock`
//! (Phase 1C.0). Promoted to `prudent-core` in Phase 2B.1 so the
//! mesh-side runtime ([`prudent-mesh`]) can consume the trait without
//! creating an admission → mesh layering inversion. Admission is the
//! control plane, mesh is the data plane; data-plane crates must not
//! depend on control-plane crates.
//!
//! # Design
//!
//! Internal `std::time::SystemTime::now()` would silently break the
//! determinism check (ADR-0009): madsim virtualizes `tokio::time` but
//! NOT `std::time::SystemTime`, so any loop that reads
//! `SystemTime::now()` reads the host's real wall clock across
//! seeded runs. Library code therefore takes `Arc<dyn Clock>` at
//! construction; production deploys pass [`SystemClock`], tests + the
//! madsim lane pass [`FixedClock`].
//!
//! This is the same shape as the `NonceMaterial` discipline
//! (`feedback_no_internal_random`): non-deterministic inputs to library
//! code are always caller-supplied so the determinism check stays sound
//! (lesson L26).
//!
//! # `no_std` posture
//!
//! [`Clock`] + [`FixedClock`] compile under `no_std + alloc` (the
//! atomic counter is in `core::sync::atomic`, and `Arc` lives in
//! `alloc`). [`SystemClock`] is gated behind the `std` feature because
//! it reads `std::time::SystemTime`.

use alloc::sync::Arc;
use core::fmt::Debug;
use core::sync::atomic::{AtomicU64, Ordering};

/// Source of wall-clock epoch milliseconds. Held behind
/// `Arc<dyn Clock>` so swapping implementations doesn't force generics
/// through the consumer.
pub trait Clock: Debug + Send + Sync {
    /// Current epoch milliseconds.
    fn now_ms(&self) -> u64;
}

/// Test / madsim clock backed by an `AtomicU64`. Cloning shares the
/// same underlying counter, so test code can keep a handle to drive
/// `advance` / `set` while the consumer (holding `Arc<dyn Clock>`)
/// observes the new value on its next read.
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

/// Production clock: reads `std::time::SystemTime`. Not deterministic
/// under madsim — tests use [`FixedClock`] instead. Gated behind the
/// `std` feature because it depends on `std::time`.
#[cfg(feature = "std")]
#[derive(Debug, Default, Clone)]
pub struct SystemClock;

#[cfg(feature = "std")]
impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        use std::time::SystemTime;
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_round_trips() {
        let c = FixedClock::new(1_000);
        assert_eq!(c.now_ms(), 1_000);
        c.set(2_000);
        assert_eq!(c.now_ms(), 2_000);
        c.advance(500);
        assert_eq!(c.now_ms(), 2_500);
    }

    #[test]
    fn fixed_clock_clone_shares_state() {
        let c1 = FixedClock::new(0);
        let c2 = c1.clone();
        c1.advance(42);
        assert_eq!(c2.now_ms(), 42);
    }

    #[cfg(feature = "std")]
    #[test]
    fn system_clock_returns_nonzero() {
        let c = SystemClock;
        assert!(c.now_ms() > 0);
    }
}
