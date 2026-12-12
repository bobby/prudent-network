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

/// Per-operation time samples shared across blocking workers and result leases.
/// This detects observed regression, not time authenticity or uncertainty.
#[derive(Debug, Clone)]
pub struct DecisionTime(Arc<DecisionClock>);

#[derive(Debug)]
struct DecisionClock {
    clock: Arc<dyn Clock>,
    started_at: u64,
    last: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecisionTimeError {
    #[error("decision clock regressed: now={now} < last={last}")]
    Regression { now: u64, last: u64 },
    #[error("decision authority expired: now={now} >= valid_until={valid_until}")]
    Expired { now: u64, valid_until: u64 },
}

impl DecisionTime {
    /// Sample before any work or worker dispatch. Callers supply the live clock.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let now = clock.now_ms();
        Self(Arc::new(DecisionClock {
            clock,
            started_at: now,
            last: AtomicU64::new(now),
        }))
    }

    pub fn started_at(&self) -> u64 {
        self.0.started_at
    }

    /// A later sample cannot lower the floor observed by any operation clone.
    pub fn now_ms(&self) -> Result<u64, DecisionTimeError> {
        let floor = self.0.last.load(Ordering::SeqCst);
        let now = self.0.clock.now_ms();
        if now < floor {
            return Err(DecisionTimeError::Regression { now, last: floor });
        }
        // A concurrent observation may advance the floor while this sample
        // is in flight. Use the newer observation instead of mistaking the
        // completion order for a clock regression.
        Ok(self.0.last.fetch_max(now, Ordering::SeqCst).max(now))
    }

    /// Recheck at the last blocking/publication boundary; expiry is exclusive.
    pub fn check_until(&self, valid_until: u64) -> Result<u64, DecisionTimeError> {
        let now = self.now_ms()?;
        if now >= valid_until {
            return Err(DecisionTimeError::Expired { now, valid_until });
        }
        Ok(now)
    }
}

/// Private-field authority deadline bound to the original decision clock.
/// A newly refreshed source cannot extend this already-verified result.
#[derive(Debug, Clone)]
pub struct DecisionValidity {
    time: DecisionTime,
    valid_until: u64,
}
impl DecisionValidity {
    pub fn new(time: DecisionTime, valid_until: u64) -> Result<Self, DecisionTimeError> {
        time.check_until(valid_until)?;
        Ok(Self { time, valid_until })
    }
    pub fn check(&self) -> Result<u64, DecisionTimeError> {
        self.time.check_until(self.valid_until)
    }
    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }
    /// Tighten the original deadline; no refresh or replacement clock is used.
    pub fn restrict(&self, deadline: u64) -> Result<Self, DecisionTimeError> {
        Self::new(self.time.clone(), self.valid_until.min(deadline))
    }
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

    /// Explicit fixture decision context sharing this clock's live counter.
    pub fn decision(&self) -> DecisionTime {
        DecisionTime::new(Arc::new(self.clone()))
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
    fn decision_leases_share_regression_floor_and_do_not_resurrect_after_expiry() {
        let clock = FixedClock::new(100);
        let time = clock.decision();
        let lease = DecisionValidity::new(time.clone(), 200).unwrap();
        let clone = lease.clone();
        clock.advance(50);
        assert_eq!(lease.check().unwrap(), 150);
        clock.set(149);
        assert_eq!(
            clone.check(),
            Err(DecisionTimeError::Regression {
                now: 149,
                last: 150
            })
        );
        clock.set(200);
        assert_eq!(
            clone.check(),
            Err(DecisionTimeError::Expired {
                now: 200,
                valid_until: 200
            })
        );
        clock.set(150);
        assert_eq!(
            time.now_ms(),
            Err(DecisionTimeError::Regression {
                now: 150,
                last: 200
            })
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn concurrent_late_sample_uses_newer_observed_deadline() {
        use std::sync::{mpsc, Mutex};

        #[derive(Debug)]
        struct SequencedClock {
            calls: AtomicU64,
            sampled: mpsc::Sender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }

        impl Clock for SequencedClock {
            fn now_ms(&self) -> u64 {
                match self.calls.fetch_add(1, Ordering::SeqCst) {
                    0 | 1 => 100,
                    2 => {
                        self.sampled.send(()).unwrap();
                        self.release.lock().unwrap().recv().unwrap();
                        150
                    }
                    _ => 200,
                }
            }
        }

        let (sampled, observed) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let lease = DecisionValidity::new(
            DecisionTime::new(Arc::new(SequencedClock {
                calls: AtomicU64::new(0),
                sampled,
                release: Mutex::new(resume),
            })),
            200,
        )
        .unwrap();
        std::thread::scope(|scope| {
            let slow = scope.spawn(|| lease.check());
            observed.recv().unwrap();
            let expiry = lease.check();
            release.send(()).unwrap();
            let expected = Err(DecisionTimeError::Expired {
                now: 200,
                valid_until: 200,
            });
            assert_eq!(expiry, expected);
            assert_eq!(slow.join().unwrap(), expected);
        });
    }

    #[test]
    fn one_expired_authority_does_not_extend_or_destroy_other_deadlines() {
        let clock = FixedClock::new(100);
        let time = clock.decision();
        let short = DecisionValidity::new(time.clone(), 200).unwrap();
        let long = DecisionValidity::new(time, 300).unwrap();
        clock.set(200);
        assert!(matches!(
            short.check(),
            Err(DecisionTimeError::Expired { .. })
        ));
        assert_eq!(long.check().unwrap(), 200);
        clock.set(u64::MAX);
        assert!(matches!(
            long.check(),
            Err(DecisionTimeError::Expired { .. })
        ));
    }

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
