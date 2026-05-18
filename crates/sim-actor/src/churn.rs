//! Poisson-driven churn driver for the [`crate::fleet::Fleet`].
//!
//! Background tokio task that randomly kills nodes per the configured
//! rate. Dynamic join is deferred to a later phase — each new joiner
//! would need a fresh `vk_directory` snapshot delivered to existing
//! actors, which the current `Arc<HashMap>` plumbing doesn't support
//! live updates for.
//!
//! PORT_CLEAN from sylvan/sim-actor with the identifier widened from
//! `NodeId` to [`PubkeyThumbprint`] and the [`Fleet`] type generic
//! over a `TreeRunnerLike`.

use std::sync::Arc;
use std::time::Duration;

use rand::Rng as _;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::fleet::Fleet;
use crate::runner::TreeRunnerLike;
use crate::transport::FrameSize;
use prudent_identity::PubkeyThumbprint;

/// Per-second event rates for the churn driver. Each rate is a Poisson
/// λ — at λ=0.1 a kill event happens on average once every 10 seconds.
///
/// The seed widens to `[u8; 32]` from sylvan's `u64` to match the rest
/// of the Prudent sim-actor seed surface (the workspace top seed is
/// also 32 bytes — see `FleetConfig::top_seed`). Pass a fixed seed for
/// deterministic kill schedules.
#[derive(Clone, Copy, Debug)]
pub struct ChurnParams {
    /// 32-byte seed for the churn RNG. Determines which nodes are
    /// selected for kill events and when.
    pub seed: [u8; 32],
    /// Average node-kill rate (events per second).
    pub kill_rate_hz: f64,
    /// Minimum number of nodes to keep alive — the driver refuses to
    /// kill below this floor.
    pub min_survivors: usize,
}

impl ChurnParams {
    pub fn kill_only(seed: [u8; 32], kill_rate_hz: f64, min_survivors: usize) -> Self {
        Self {
            seed,
            kill_rate_hz,
            min_survivors,
        }
    }
}

/// Outcome of a churn run.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChurnSummary {
    pub kills: u64,
    pub link_flaps: u64,
}

/// Spawn the churn driver. `fleet` is wrapped in a `Mutex` so the
/// driver and the test body can both call into it.
pub fn spawn_churn<R>(
    fleet: Arc<Mutex<Fleet<R>>>,
    params: ChurnParams,
    duration: Duration,
) -> JoinHandle<ChurnSummary>
where
    R: TreeRunnerLike,
    R::Frame: FrameSize,
{
    tokio::spawn(async move {
        let mut rng = ChaCha20Rng::from_seed(params.seed);
        let mut summary = ChurnSummary::default();
        let deadline = tokio::time::Instant::now() + duration;
        while tokio::time::Instant::now() < deadline {
            // Poisson next-event delay: -ln(U)/λ seconds.
            let u: f64 = rng.gen_range(f64::EPSILON..1.0);
            let delay = if params.kill_rate_hz > 0.0 {
                Duration::from_secs_f64(-u.ln() / params.kill_rate_hz)
            } else {
                duration // effectively never
            };
            let sleep_until = tokio::time::Instant::now() + delay;
            if sleep_until >= deadline {
                tokio::time::sleep_until(deadline).await;
                break;
            }
            tokio::time::sleep_until(sleep_until).await;

            // Kill one random alive node, respecting the min_survivors
            // floor.
            let target: Option<PubkeyThumbprint> = {
                let f = fleet.lock().await;
                if f.node_count() <= params.min_survivors {
                    None
                } else {
                    let alive: Vec<PubkeyThumbprint> = f.nodes().collect();
                    if alive.is_empty() {
                        None
                    } else {
                        let i = rng.gen_range(0..alive.len());
                        Some(alive[i])
                    }
                }
            };
            if let Some(target) = target {
                let mut f = fleet.lock().await;
                if f.kill_node(target).await.is_ok() {
                    summary.kills += 1;
                }
            }
        }
        summary
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unit test: the Poisson sampling driver is deterministic given a
    /// fixed seed. We don't run the full `spawn_churn` task here (that
    /// needs a live fleet); we exercise the same RNG sequence the task
    /// would consume.
    ///
    /// The key property: two replays at the same seed must produce the
    /// same sequence of `(delay, victim_index)` draws.
    #[test]
    fn poisson_sampling_is_deterministic_at_fixed_seed() {
        fn replay(seed: [u8; 32]) -> Vec<(f64, usize)> {
            let mut rng = ChaCha20Rng::from_seed(seed);
            let kill_rate_hz: f64 = 2.0;
            let alive_count: usize = 30;
            let mut samples = Vec::with_capacity(20);
            for _ in 0..20 {
                let u: f64 = rng.gen_range(f64::EPSILON..1.0);
                let delay_secs = -u.ln() / kill_rate_hz;
                let victim_idx = rng.gen_range(0..alive_count);
                samples.push((delay_secs, victim_idx));
            }
            samples
        }
        let seed = [0xC4u8; 32];
        let run1 = replay(seed);
        let run2 = replay(seed);
        assert_eq!(
            run1, run2,
            "Poisson sampling must be deterministic at fixed seed"
        );

        // Different seed → different schedule (sanity guard against a
        // hardcoded RNG accident).
        let run3 = replay([0x77u8; 32]);
        assert_ne!(run1, run3);
    }

    #[test]
    fn churn_params_kill_only_constructor_round_trip() {
        let seed = [0xABu8; 32];
        let p = ChurnParams::kill_only(seed, 0.5, 4);
        assert_eq!(p.seed, seed);
        assert_eq!(p.kill_rate_hz, 0.5);
        assert_eq!(p.min_survivors, 4);
    }
}
