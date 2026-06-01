//! Poisson-driven churn driver for the [`crate::fleet::Fleet`].
//!
//! Background tokio task that randomly kills nodes and/or flaps links
//! per the configured rates. Kill and flap are modelled as two
//! independent Poisson processes superposed into one event stream
//! (total rate λ = `kill_rate_hz` + `flap_rate_hz`; each event is
//! classified by a uniform draw against the rate split).
//!
//! Dynamic *join* is a Tier 2 capability built on the live
//! `vk_directory` watch channel ([`Fleet::spawn_node_live`]); the kill
//! path here predates it and is unchanged.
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
use crate::link::LinkKind;
use crate::runner::TreeRunnerLike;
use crate::transport::FrameSize;
use prudent_core::PubkeyThumbprint;

/// Per-second event rates for the churn driver. Each rate is a Poisson
/// λ — at λ=0.1 a kill event happens on average once every 10 seconds.
///
/// The seed widens to `[u8; 32]` from sylvan's `u64` to match the rest
/// of the Prudent sim-actor seed surface (the workspace top seed is
/// also 32 bytes — see `FleetConfig::top_seed`). Pass a fixed seed for
/// deterministic kill schedules.
///
/// Fields are public so callers can tweak the flap parameters past the
/// constructor defaults without a builder.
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
    /// Average link-flap rate (events per second). A flap breaks a
    /// random bidirectional link, holds it down for `flap_down_secs`,
    /// then restores it. `0.0` disables flapping.
    pub flap_rate_hz: f64,
    /// How long a flapped link stays down before the driver restores it.
    pub flap_down_secs: f64,
    /// Link kind used to restore a flapped link. (The original kind is
    /// not tracked through `wired_links`; for flap/hysteresis scenarios
    /// the up/down churn matters, not the medium.)
    pub flap_kind: LinkKind,
    /// The driver refuses to flap when the number of distinct
    /// (unordered) wired links is at or below this floor — a
    /// best-effort guard against trivially isolating a tiny fleet.
    /// **Limitation:** this is a link *count* floor, not cut-vertex
    /// detection, so flapping a bridge link can still cause a transient
    /// partition (which heals on restore — usually the desired stress).
    pub min_links: usize,
    /// Average node-join rate (events per second). A join spawns a new
    /// node via [`Fleet::spawn_node_live`] and wires it to up to
    /// `join_degree` random existing nodes. `0.0` disables joins.
    pub join_rate_hz: f64,
    /// First `idx` to use for joined nodes. MUST be `>=` the number of
    /// statically-spawned nodes so joiner identities don't collide with
    /// the initial fleet (joiner `n` uses `join_base_idx + n`).
    pub join_base_idx: u32,
    /// Number of existing peers a joining node is wired to.
    pub join_degree: usize,
}

impl ChurnParams {
    /// Kill-only churn (no flapping, no joins) — the original Phase 0
    /// behaviour.
    pub fn kill_only(seed: [u8; 32], kill_rate_hz: f64, min_survivors: usize) -> Self {
        Self {
            seed,
            kill_rate_hz,
            min_survivors,
            flap_rate_hz: 0.0,
            flap_down_secs: 2.0,
            flap_kind: LinkKind::Ethernet,
            min_links: 0,
            join_rate_hz: 0.0,
            join_base_idx: 0,
            join_degree: 3,
        }
    }

    /// Kill + link-flap churn. Uses a 2 s down-hold, Ethernet restore,
    /// and a `min_links` floor of 2 by default; override the struct
    /// fields directly for other values.
    pub fn kill_and_flap(
        seed: [u8; 32],
        kill_rate_hz: f64,
        flap_rate_hz: f64,
        min_survivors: usize,
    ) -> Self {
        Self {
            flap_rate_hz,
            min_links: 2,
            ..Self::kill_only(seed, kill_rate_hz, min_survivors)
        }
    }

    /// Kill + join churn. `join_base_idx` MUST be `>=` the number of
    /// statically-spawned nodes so joiner identities don't collide.
    pub fn kill_and_join(
        seed: [u8; 32],
        kill_rate_hz: f64,
        join_rate_hz: f64,
        min_survivors: usize,
        join_base_idx: u32,
    ) -> Self {
        Self {
            join_rate_hz,
            join_base_idx,
            ..Self::kill_only(seed, kill_rate_hz, min_survivors)
        }
    }
}

/// Outcome of a churn run.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChurnSummary {
    pub kills: u64,
    pub link_flaps: u64,
    pub joins: u64,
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
    R::Config: Clone,
{
    tokio::spawn(async move {
        let mut rng = ChaCha20Rng::from_seed(params.seed);
        let mut summary = ChurnSummary::default();
        let deadline = tokio::time::Instant::now() + duration;
        // Superposition of the kill + flap + join Poisson processes: the
        // merged stream has rate `total_rate`, and each event is
        // classified by a uniform draw against the per-process rates.
        let total_rate = params.kill_rate_hz + params.flap_rate_hz + params.join_rate_hz;
        while tokio::time::Instant::now() < deadline {
            if total_rate <= 0.0 {
                // No events configured — idle to the deadline.
                tokio::time::sleep_until(deadline).await;
                break;
            }
            // Poisson next-event delay: -ln(U)/λ seconds.
            let u: f64 = rng.gen_range(f64::EPSILON..1.0);
            let delay = Duration::from_secs_f64(-u.ln() / total_rate);
            let sleep_until = tokio::time::Instant::now() + delay;
            if sleep_until >= deadline {
                tokio::time::sleep_until(deadline).await;
                break;
            }
            tokio::time::sleep_until(sleep_until).await;

            // Classify the event. The draw is consumed unconditionally so
            // the RNG stream stays aligned regardless of which branch
            // fires. Order of the cumulative thresholds is kill → flap →
            // join.
            let pick = rng.gen_range(0.0..total_rate);
            if pick < params.kill_rate_hz {
                kill_one(&fleet, &params, &mut rng, &mut summary).await;
            } else if pick < params.kill_rate_hz + params.flap_rate_hz {
                flap_one(&fleet, &params, &mut rng, &mut summary).await;
            } else {
                join_one(&fleet, &params, &mut rng, &mut summary).await;
            }
        }
        summary
    })
}

/// Kill one random alive node, respecting the `min_survivors` floor.
async fn kill_one<R>(
    fleet: &Arc<Mutex<Fleet<R>>>,
    params: &ChurnParams,
    rng: &mut ChaCha20Rng,
    summary: &mut ChurnSummary,
) where
    R: TreeRunnerLike,
    R::Frame: FrameSize,
{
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

/// Flap one random bidirectional link: break it now, then spawn a
/// detached task that restores it after `flap_down_secs`. Restoring on a
/// detached task keeps the main churn loop sampling events during the
/// down-hold. Respects the `min_links` floor.
async fn flap_one<R>(
    fleet: &Arc<Mutex<Fleet<R>>>,
    params: &ChurnParams,
    rng: &mut ChaCha20Rng,
    summary: &mut ChurnSummary,
) where
    R: TreeRunnerLike,
    R::Frame: FrameSize,
{
    // Collect distinct unordered links, applying the floor.
    let pick: Option<(PubkeyThumbprint, PubkeyThumbprint)> = {
        let f = fleet.lock().await;
        let mut pairs: Vec<(PubkeyThumbprint, PubkeyThumbprint)> = f
            .wired_links()
            .into_iter()
            .map(|(x, y)| if x <= y { (x, y) } else { (y, x) })
            .collect();
        pairs.sort();
        pairs.dedup();
        if pairs.len() <= params.min_links {
            None
        } else {
            let i = rng.gen_range(0..pairs.len());
            Some(pairs[i])
        }
    };
    if let Some((a, b)) = pick {
        let broke = {
            let mut f = fleet.lock().await;
            f.unwire_link(a, b).await.is_ok()
        };
        if broke {
            summary.link_flaps += 1;
            let fleet_restore = Arc::clone(fleet);
            let kind = params.flap_kind;
            let down = Duration::from_secs_f64(params.flap_down_secs);
            tokio::spawn(async move {
                tokio::time::sleep(down).await;
                let mut f = fleet_restore.lock().await;
                // Best-effort: if an endpoint was killed during the
                // down-hold the restore fails harmlessly (UnknownNode).
                let _ = f.wire_link(a, b, kind).await;
            });
        }
    }
}

/// Spawn one new node via [`Fleet::spawn_node_live`] and wire it to up
/// to `join_degree` random existing peers. Joiner `n` uses index
/// `join_base_idx + n` so its identity never collides with the static
/// fleet.
async fn join_one<R>(
    fleet: &Arc<Mutex<Fleet<R>>>,
    params: &ChurnParams,
    rng: &mut ChaCha20Rng,
    summary: &mut ChurnSummary,
) where
    R: TreeRunnerLike,
    R::Frame: FrameSize,
    R::Config: Clone,
{
    let idx = params.join_base_idx + summary.joins as u32;
    let mut f = fleet.lock().await;
    let joiner = f.spawn_node_live(idx);
    summary.joins += 1;

    // Pick up to `join_degree` distinct existing peers (excluding the
    // joiner) to wire into the mesh.
    let mut existing: Vec<PubkeyThumbprint> = f.nodes().filter(|&t| t != joiner).collect();
    let degree = params.join_degree.min(existing.len());
    for _ in 0..degree {
        let i = rng.gen_range(0..existing.len());
        let peer = existing.swap_remove(i);
        // Use the driver's link kind; a failed wire (e.g. peer killed
        // between selection and wiring) is harmless.
        let _ = f.wire_link(joiner, peer, params.flap_kind).await;
    }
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
        // kill_only disables flapping.
        assert_eq!(p.flap_rate_hz, 0.0);
    }

    #[test]
    fn churn_params_kill_and_flap_sets_flap_rate_and_floor() {
        let seed = [0x5Au8; 32];
        let p = ChurnParams::kill_and_flap(seed, 1.0, 4.0, 8);
        assert_eq!(p.kill_rate_hz, 1.0);
        assert_eq!(p.flap_rate_hz, 4.0);
        assert_eq!(p.min_survivors, 8);
        // Default flap floor + down-hold come from the constructor.
        assert_eq!(p.min_links, 2);
        assert_eq!(p.flap_down_secs, 2.0);
    }
}
