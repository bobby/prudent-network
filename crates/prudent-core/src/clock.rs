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
use core::sync::atomic::{AtomicU64, Ordering};
use core::{fmt::Debug, num::NonZeroU64};

/// Source of wall-clock epoch milliseconds. Held behind
/// `Arc<dyn Clock>` so swapping implementations doesn't force generics
/// through the consumer.
pub trait Clock: Debug + Send + Sync {
    /// Current epoch milliseconds.
    fn now_ms(&self) -> u64;

    /// Sample for an authority decision. Sources with continuity checks can reject a sample.
    fn checked_now_ms(&self) -> Result<u64, DecisionTimeError> {
        Ok(self.now_ms())
    }
}

/// Inclusive UTC bounds supplied by the decision's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeInterval {
    earliest_ms: u64,
    latest_ms: u64,
}

impl TimeInterval {
    pub const fn new(earliest_ms: u64, latest_ms: u64) -> Result<Self, DecisionTimeError> {
        if earliest_ms > latest_ms {
            return Err(DecisionTimeError::InvalidInterval);
        }
        Ok(Self {
            earliest_ms,
            latest_ms,
        })
    }

    pub const fn at(now_ms: u64) -> Self {
        Self {
            earliest_ms: now_ms,
            latest_ms: now_ms,
        }
    }

    pub const fn earliest_ms(self) -> u64 {
        self.earliest_ms
    }

    pub const fn latest_ms(self) -> u64 {
        self.latest_ms
    }

    fn check_until(self, valid_until: u64) -> Result<Self, DecisionTimeError> {
        if self.latest_ms >= valid_until {
            return Err(DecisionTimeError::Expired {
                now: self.latest_ms,
                valid_until,
            });
        }
        Ok(self)
    }
}

/// Supplies bounded evidence for a decision that explicitly handles uncertainty.
pub trait IntervalClock: Debug + Send + Sync {
    fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError>;
}

/// Per-operation time samples shared across blocking workers and result leases.
/// The source supplies time evidence and the operation checks its validity.
#[derive(Debug, Clone)]
pub struct DecisionTime(Arc<DecisionClock>);

#[derive(Debug)]
struct DecisionClock {
    clock: DecisionTimeSource,
    started_at: Result<TimeInterval, DecisionTimeError>,
    last_earliest: AtomicU64,
    last: AtomicU64,
}

/// Clock selection shared by all entry points for an authority.
#[derive(Debug, Clone)]
pub enum DecisionTimeSource {
    Point(Arc<dyn Clock>),
    Interval(Arc<dyn IntervalClock>),
}

impl DecisionTimeSource {
    pub fn decision(&self) -> DecisionTime {
        DecisionTime::from_source(self.clone())
    }

    pub fn sample(&self) -> Result<TimeInterval, DecisionTimeError> {
        match self {
            Self::Point(clock) => clock.checked_now_ms().map(TimeInterval::at),
            Self::Interval(clock) => clock.checked_interval(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecisionTimeError {
    #[error("decision clock regressed: now={now} < last={last}")]
    Regression { now: u64, last: u64 },
    #[error("decision authority expired: now={now} >= valid_until={valid_until}")]
    Expired { now: u64, valid_until: u64 },
    #[error("wall clock disagrees with the process elapsed-time bound")]
    ClockDiscontinuity,
    #[error("decision time interval is inverted")]
    InvalidInterval,
    #[error("this authority check requires a point clock")]
    IntervalUnsupported,
    #[error("holdover time evidence has expired or exceeded the allowed uncertainty")]
    HoldoverUnavailable,
}

/// Share an observed wall-clock floor across authority decisions in one process.
/// This detects sampled regression. It does not establish time authenticity,
/// elapsed time, or continuity across process restart.
#[derive(Debug)]
pub struct RegressionCheckedClock {
    source: Arc<dyn Clock>,
    last: AtomicU64,
}

impl RegressionCheckedClock {
    pub fn new(source: Arc<dyn Clock>) -> Self {
        Self {
            source,
            last: AtomicU64::new(0),
        }
    }
}

impl Clock for RegressionCheckedClock {
    fn now_ms(&self) -> u64 {
        self.source.now_ms()
    }

    fn checked_now_ms(&self) -> Result<u64, DecisionTimeError> {
        observe_sample(&self.last, || self.source.checked_now_ms())
    }
}

/// Monotonic milliseconds from a process-local origin, supplied by the runtime.
/// A source that cannot establish elapsed time returns `None`.
pub trait ElapsedClock: Debug + Send + Sync {
    fn elapsed_ms(&self) -> Option<u64>;
}

/// Checks wall-clock continuity against an elapsed-time source and the original
/// process anchor. The caller is responsible for the startup clock's provenance.
#[derive(Debug)]
pub struct ContinuityCheckedClock {
    wall: Arc<dyn Clock>,
    elapsed: Arc<dyn ElapsedClock>,
    anchor: ClockObservation,
    max_deviation_ms: NonZeroU64,
}

#[derive(Debug)]
struct ClockObservation {
    wall_ms: u64,
    before_ms: u64,
    after_ms: u64,
}

impl ClockObservation {
    fn sample(wall: &dyn Clock, elapsed: &dyn ElapsedClock) -> Result<Self, DecisionTimeError> {
        let before_ms = elapsed
            .elapsed_ms()
            .ok_or(DecisionTimeError::ClockDiscontinuity)?;
        let wall_ms = wall.checked_now_ms()?;
        let after_ms = elapsed
            .elapsed_ms()
            .ok_or(DecisionTimeError::ClockDiscontinuity)?;
        if after_ms < before_ms {
            return Err(DecisionTimeError::ClockDiscontinuity);
        }
        Ok(Self {
            wall_ms,
            before_ms,
            after_ms,
        })
    }
}

impl ContinuityCheckedClock {
    pub fn new(
        wall: Arc<dyn Clock>,
        elapsed: Arc<dyn ElapsedClock>,
        max_deviation_ms: NonZeroU64,
    ) -> Result<Self, DecisionTimeError> {
        let anchor = ClockObservation::sample(wall.as_ref(), elapsed.as_ref())?;
        if anchor.after_ms - anchor.before_ms > max_deviation_ms.get() {
            return Err(DecisionTimeError::ClockDiscontinuity);
        }
        Ok(Self {
            wall,
            elapsed,
            anchor,
            max_deviation_ms,
        })
    }
}

impl Clock for ContinuityCheckedClock {
    fn now_ms(&self) -> u64 {
        self.wall.now_ms()
    }

    fn checked_now_ms(&self) -> Result<u64, DecisionTimeError> {
        let sample = ClockObservation::sample(self.wall.as_ref(), self.elapsed.as_ref())?;
        let earliest = sample
            .before_ms
            .checked_sub(self.anchor.after_ms)
            .and_then(|elapsed| self.anchor.wall_ms.checked_add(elapsed))
            .ok_or(DecisionTimeError::ClockDiscontinuity)?;
        let latest = sample
            .after_ms
            .checked_sub(self.anchor.before_ms)
            .and_then(|elapsed| self.anchor.wall_ms.checked_add(elapsed))
            .ok_or(DecisionTimeError::ClockDiscontinuity)?;
        let tolerance = self.max_deviation_ms.get();
        if sample.wall_ms.abs_diff(earliest) > tolerance
            || sample.wall_ms.abs_diff(latest) > tolerance
        {
            return Err(DecisionTimeError::ClockDiscontinuity);
        }
        Ok(sample.wall_ms)
    }
}

fn observe_sample(
    last: &AtomicU64,
    sample: impl FnOnce() -> Result<u64, DecisionTimeError>,
) -> Result<u64, DecisionTimeError> {
    let floor = last.load(Ordering::SeqCst);
    let now = sample()?;
    if now < floor {
        return Err(DecisionTimeError::Regression { now, last: floor });
    }
    // A concurrent observation may advance the floor while this sample is in flight.
    Ok(last.fetch_max(now, Ordering::SeqCst).max(now))
}

impl DecisionTime {
    /// Sample before any work or worker dispatch. Callers supply the live clock.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::from_source(DecisionTimeSource::Point(clock))
    }

    pub fn from_interval_clock(clock: Arc<dyn IntervalClock>) -> Self {
        Self::from_source(DecisionTimeSource::Interval(clock))
    }

    fn from_source(clock: DecisionTimeSource) -> Self {
        let started_at = clock.sample();
        Self(Arc::new(DecisionClock {
            clock,
            started_at,
            last_earliest: AtomicU64::new(started_at.map_or(0, TimeInterval::earliest_ms)),
            last: AtomicU64::new(started_at.map_or(0, TimeInterval::latest_ms)),
        }))
    }

    pub fn started_at(&self) -> Result<u64, DecisionTimeError> {
        self.require_point()?;
        self.started_interval().map(TimeInterval::latest_ms)
    }

    pub fn started_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        self.0.started_at
    }

    fn require_point(&self) -> Result<(), DecisionTimeError> {
        match self.0.clock {
            DecisionTimeSource::Point(_) => Ok(()),
            DecisionTimeSource::Interval(_) => Err(DecisionTimeError::IntervalUnsupported),
        }
    }

    /// An operation that started under rejected time stays rejected.
    /// An interval reader can never discard uncertainty through a point API.
    pub fn now_ms(&self) -> Result<u64, DecisionTimeError> {
        self.require_point()?;
        self.interval().map(TimeInterval::latest_ms)
    }

    pub fn interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        self.started_interval()?;
        match &self.0.clock {
            DecisionTimeSource::Point(clock) => {
                observe_sample(&self.0.last, || clock.checked_now_ms()).map(TimeInterval::at)
            }
            DecisionTimeSource::Interval(clock) => {
                let floor = self.0.last.load(Ordering::SeqCst);
                let mut sample = clock.checked_interval()?;
                if sample.latest_ms < floor {
                    return Err(DecisionTimeError::Regression {
                        now: sample.latest_ms,
                        last: floor,
                    });
                }
                // Regressing the lower bound could invalidate an earlier not-before check.
                let earliest = self
                    .0
                    .last_earliest
                    .fetch_max(sample.earliest_ms, Ordering::SeqCst);
                if sample.earliest_ms < earliest {
                    return Err(DecisionTimeError::Regression {
                        now: sample.earliest_ms,
                        last: earliest,
                    });
                }
                // A concurrent upper bound can only widen the interval.
                sample.latest_ms = self
                    .0
                    .last
                    .fetch_max(sample.latest_ms, Ordering::SeqCst)
                    .max(sample.latest_ms);
                Ok(sample)
            }
        }
    }

    /// Recheck at the last blocking/publication boundary; expiry is exclusive.
    pub fn check_until(&self, valid_until: u64) -> Result<u64, DecisionTimeError> {
        self.require_point()?;
        self.check_interval_until(valid_until)
            .map(TimeInterval::latest_ms)
    }

    pub fn check_interval_until(
        &self,
        valid_until: u64,
    ) -> Result<TimeInterval, DecisionTimeError> {
        self.interval()?.check_until(valid_until)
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
    /// Bind a deadline after checking the entire supplied interval.
    pub fn new_interval(time: DecisionTime, valid_until: u64) -> Result<Self, DecisionTimeError> {
        time.check_interval_until(valid_until)?;
        Ok(Self { time, valid_until })
    }
    pub fn check(&self) -> Result<u64, DecisionTimeError> {
        self.time.check_until(self.valid_until)
    }
    pub fn check_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        self.time.check_interval_until(self.valid_until)
    }
    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }
    /// Tighten the original deadline; no refresh or replacement clock is used.
    pub fn restrict(&self, deadline: u64) -> Result<Self, DecisionTimeError> {
        Self::new_interval(self.time.clone(), self.valid_until.min(deadline))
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

    #[derive(Debug)]
    struct FixedElapsed(FixedClock);

    impl ElapsedClock for FixedElapsed {
        fn elapsed_ms(&self) -> Option<u64> {
            Some(self.0.now_ms())
        }
    }

    #[test]
    fn continuity_requires_agreement_with_elapsed_time() {
        let wall = FixedClock::new(1_000);
        let elapsed = FixedClock::new(10);
        let guarded = RegressionCheckedClock::new(Arc::new(
            ContinuityCheckedClock::new(
                Arc::new(wall.clone()),
                Arc::new(FixedElapsed(elapsed.clone())),
                NonZeroU64::new(5).unwrap(),
            )
            .unwrap(),
        ));

        elapsed.set(110);
        wall.set(1_105);
        assert_eq!(guarded.checked_now_ms(), Ok(1_105));
        wall.set(1_106);
        assert_eq!(
            guarded.checked_now_ms(),
            Err(DecisionTimeError::ClockDiscontinuity)
        );
        wall.set(1_500);
        assert_eq!(
            guarded.checked_now_ms(),
            Err(DecisionTimeError::ClockDiscontinuity)
        );
        elapsed.set(120);
        wall.set(1_100);
        assert_eq!(
            guarded.checked_now_ms(),
            Err(DecisionTimeError::ClockDiscontinuity)
        );
        wall.set(1_110);
        assert_eq!(guarded.checked_now_ms(), Ok(1_110));
        elapsed.set(9);
        assert_eq!(
            guarded.checked_now_ms(),
            Err(DecisionTimeError::ClockDiscontinuity)
        );
    }

    #[test]
    fn continuity_checks_both_ends_of_the_elapsed_observation() {
        #[derive(Debug)]
        struct ScriptedElapsed {
            samples: [u64; 4],
            index: AtomicU64,
        }
        impl ElapsedClock for ScriptedElapsed {
            fn elapsed_ms(&self) -> Option<u64> {
                self.samples
                    .get(self.index.fetch_add(1, Ordering::SeqCst) as usize)
                    .copied()
            }
        }
        for (actual, expected) in [
            (1_100, Err(DecisionTimeError::ClockDiscontinuity)),
            (1_101, Ok(1_101)),
        ] {
            let wall = FixedClock::new(1_000);
            let clock = ContinuityCheckedClock::new(
                Arc::new(wall.clone()),
                Arc::new(ScriptedElapsed {
                    samples: [10, 14, 110, 116],
                    index: AtomicU64::new(0),
                }),
                NonZeroU64::new(5).unwrap(),
            )
            .unwrap();
            wall.set(actual);
            assert_eq!(clock.checked_now_ms(), expected);
            assert_eq!(
                clock.checked_now_ms(),
                Err(DecisionTimeError::ClockDiscontinuity)
            );
        }
    }

    #[test]
    fn an_interval_cannot_undo_a_prior_not_before_check() {
        #[derive(Debug)]
        struct WideningClock(AtomicU64);
        impl IntervalClock for WideningClock {
            fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
                let sample = self.0.fetch_add(1, Ordering::SeqCst);
                TimeInterval::new(100 - sample, 200 + sample)
            }
        }

        let decision =
            DecisionTime::from_interval_clock(Arc::new(WideningClock(AtomicU64::new(0))));
        assert_eq!(
            decision.check_interval_until(300),
            Err(DecisionTimeError::Regression { now: 99, last: 100 }),
        );
    }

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

    #[test]
    fn shared_clock_rejects_a_new_decision_below_another_decisions_floor() {
        let wall_clock = FixedClock::new(100);
        let clock: Arc<dyn Clock> =
            Arc::new(RegressionCheckedClock::new(Arc::new(wall_clock.clone())));
        let first = DecisionTime::new(clock.clone());
        let lease = DecisionValidity::new(first, 250).unwrap();

        wall_clock.set(300);
        let later = DecisionTime::new(clock.clone());
        assert_eq!(later.started_at(), Ok(300));

        wall_clock.set(200);
        let rejected = DecisionTime::new(clock.clone());
        let failure = Err(DecisionTimeError::Regression {
            now: 200,
            last: 300,
        });
        assert_eq!(rejected.started_at(), failure);
        assert_eq!(rejected.check_until(250), failure);
        assert_eq!(lease.check(), failure);

        wall_clock.set(301);
        assert_eq!(rejected.check_until(400), failure);
        assert_eq!(DecisionTime::new(clock).check_until(400), Ok(301));
        assert_eq!(
            lease.check(),
            Err(DecisionTimeError::Expired {
                now: 301,
                valid_until: 250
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
