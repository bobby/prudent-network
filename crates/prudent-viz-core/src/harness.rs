//! Shared actor-spawning + topology-wiring helpers, generic over the
//! runner so a scenario can use either the real `TreeRunner` (full
//! production routing + PQ crypto, fidelity-limited to small N) or the
//! cheap crypto-free `StubTreeRunner` (lex-min election, scales to 10k+).
//!
//! Both runners' snapshots implement `TreeSnapshotLike`, so the same
//! `tap_ticks` → JSONL pipeline, convergence poll, and concurrent
//! shutdown work for either via `run_mesh_until_converged`.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::jsonl_sink::thumb_hex;
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{
    StubTreeRunner, StubTreeRunnerConfig, StubTreeSnapshot, TreeRunnerLike, TreeSnapshotLike,
};
use prudent_sim::transport::FrameSize;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::DriverOutput;

/// One simulated node: the actor handle plus its identity thumbprint.
/// Generic over the runner `R`.
pub struct Node<R: TreeRunnerLike>
where
    R::Frame: FrameSize,
{
    pub actor: NodeActor<R>,
    pub thumb: PubkeyThumbprint,
}

/// Tunables for the real `TreeRunner` (short ticks so the root election
/// actually runs; the per-node crypto cost is what bounds its scale).
#[derive(Clone, Copy)]
pub struct NodeTuning {
    pub tick_interval: Duration,
    pub aem_tick_interval: Duration,
    pub report_interval: Duration,
    pub seed_tag: u8,
}

impl Default for NodeTuning {
    fn default() -> Self {
        Self {
            tick_interval: Duration::from_millis(400),
            aem_tick_interval: Duration::from_millis(200),
            report_interval: Duration::from_millis(100),
            seed_tag: 0xE1,
        }
    }
}

fn nonce_factory(
    rng: Arc<Mutex<ChaCha20Rng>>,
) -> Arc<dyn Fn(u64) -> NonceMaterial + Send + Sync> {
    use rand_chacha::rand_core::RngCore as _;
    Arc::new(move |_now_ms| {
        let mut epoch_id = [0u8; 16];
        rng.lock()
            .expect("nonce rng mutex poisoned")
            .fill_bytes(&mut epoch_id);
        NonceMaterial {
            epoch_id,
            aem_jitter_ms: 0,
        }
    })
}

/// Spawn one real-`TreeRunner` node (full keyset + PQ crypto). Expensive
/// per node — keep N small (≤ a few hundred).
pub fn spawn_node(
    idx: u32,
    top_seed: [u8; 32],
    clock: &FixedClock,
    nonce_rng: Arc<Mutex<ChaCha20Rng>>,
    tuning: NodeTuning,
    aggregator_tx: mpsc::Sender<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>,
) -> Node<TreeRunner> {
    let mut seed = top_seed;
    seed[0] ^= (idx & 0xFF) as u8;
    seed[1] ^= ((idx >> 8) & 0xFF) as u8;
    seed[2] = tuning.seed_tag;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        tick_interval: tuning.tick_interval,
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: None,
        election_mode: Default::default(),
        initial_authorized_roots: Vec::new(),
        aem_tick_interval: tuning.aem_tick_interval,
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 4096;
    actor_cfg.report_interval = tuning.report_interval;
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);
    Node { actor, thumb }
}

/// Derive a stub node's thumbprint from `(top_seed, idx)`. Uses the FULL
/// 32-bit index (four seed bytes) so identities stay distinct up to 2^32
/// nodes — folding only the low 16 bits collided past 65_536.
fn stub_thumb(top_seed: [u8; 32], idx: u32) -> PubkeyThumbprint {
    use rand_chacha::rand_core::RngCore as _;
    let mut seed = top_seed;
    let ib = idx.to_le_bytes();
    seed[0] ^= ib[0];
    seed[1] ^= ib[1];
    seed[2] ^= ib[2];
    seed[3] ^= ib[3];
    seed[4] ^= 0x5B; // distinguish stub keyspace (separate from the index bytes)
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut tb = [0u8; 32];
    rng.fill_bytes(&mut tb);
    PubkeyThumbprint(tb)
}

/// Spawn one cheap `StubTreeRunner` node. No PQ keygen — the thumbprint
/// is derived deterministically from `(top_seed, idx)` via ChaCha, so
/// 10k+ nodes spawn in well under a second.
pub fn spawn_stub_node(
    idx: u32,
    top_seed: [u8; 32],
    advert_interval: Duration,
    report_interval: Duration,
    aggregator_tx: mpsc::Sender<TickReport<StubTreeSnapshot>>,
) -> Node<StubTreeRunner> {
    let thumb = stub_thumb(top_seed, idx);
    let cfg = StubTreeRunnerConfig { advert_interval };
    let mut actor_cfg = NodeActorConfig::<StubTreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 4096;
    actor_cfg.report_interval = report_interval;
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);
    Node { actor, thumb }
}

/// Wire a bidirectional link between two nodes (generic over runner).
pub async fn wire_undirected<R: TreeRunnerLike>(a: &Node<R>, b: &Node<R>, link_kind: LinkKind)
where
    R::Frame: FrameSize,
{
    let params = link_kind.default_params();
    a.actor
        .transport()
        .wire_link(b.thumb, b.actor.mailbox_tx(), link_kind, params.clone())
        .await;
    b.actor
        .transport()
        .wire_link(a.thumb, a.actor.mailbox_tx(), link_kind, params)
        .await;
}

/// A connected pseudo-random mesh: a ring backbone (single connected
/// component → can converge to one root) plus `extra_degree` seeded
/// chords per node. Returns undirected edges as `(a, b)` index pairs,
/// `a < b`, de-duplicated. Runner-agnostic.
pub fn connected_mesh_edges(
    top_seed: [u8; 32],
    n: usize,
    extra_degree: usize,
) -> Vec<(usize, usize)> {
    use rand_chacha::rand_core::RngCore as _;
    let mut edges: std::collections::BTreeSet<(usize, usize)> = std::collections::BTreeSet::new();
    if n < 2 {
        return Vec::new();
    }
    for i in 0..n {
        let j = (i + 1) % n;
        edges.insert((i.min(j), i.max(j)));
    }
    let mut chord_seed = top_seed;
    chord_seed[3] = 0xC0;
    let mut rng = ChaCha20Rng::from_seed(chord_seed);
    for i in 0..n {
        for _ in 0..extra_degree {
            let mut b = [0u8; 4];
            rng.fill_bytes(&mut b);
            let j = (u32::from_le_bytes(b) as usize) % n;
            if j != i {
                edges.insert((i.min(j), i.max(j)));
            }
        }
    }
    edges.into_iter().collect()
}

/// Wire the topology, run until the election converges (early-stop poll on
/// live snapshots, N-scaled cap), then shut every actor down concurrently.
/// Generic over the runner — the scale story for both `TreeRunner` and
/// `StubTreeRunner` lives here.
pub async fn run_mesh_until_converged<R>(
    nodes_vec: Vec<Node<R>>,
    edges: Vec<(usize, usize)>,
    link_kind: LinkKind,
    notes: String,
) -> DriverOutput
where
    R: TreeRunnerLike,
    R::Snapshot: TreeSnapshotLike,
    R::Frame: FrameSize,
{
    let n = nodes_vec.len();
    let node_thumbs: Vec<String> = nodes_vec.iter().map(|node| thumb_hex(node.thumb)).collect();

    for &(a, b) in &edges {
        wire_undirected(&nodes_vec[a], &nodes_vec[b], link_kind).await;
    }

    // Early-stop: poll live snapshots; stop once every node shares one
    // non-empty root, held for two polls. N-scaled cap bounds runaway.
    let poll = Duration::from_millis(300);
    let min_settle = Duration::from_secs(2);
    let max_settle = Duration::from_millis(8_000 + (n as u64) * 90);
    let start = tokio::time::Instant::now();
    let mut stable = 0u32;
    let mut converged = false;
    loop {
        tokio::time::sleep(poll).await;
        let mut roots: HashSet<PubkeyThumbprint> = HashSet::new();
        let mut all_elected = true;
        for node in &nodes_vec {
            match node.actor.snapshot().elected_root() {
                Some(r) => {
                    roots.insert(r);
                }
                None => all_elected = false,
            }
        }
        if all_elected && roots.len() == 1 {
            stable += 1;
        } else {
            stable = 0;
        }
        let elapsed = start.elapsed();
        if elapsed >= min_settle && stable >= 2 {
            converged = true;
            break;
        }
        if elapsed >= max_settle {
            eprintln!("[converge] n={n} hit settle cap {max_settle:?} without full convergence");
            break;
        }
    }

    // The convergence poll reads each node's LIVE snapshot, but the captured
    // trace comes from the periodic tick_report stream, which lags the
    // snapshot by up to one `report_interval` — and under heavy load some
    // emitters are starved entirely in the final window. A short grace lets
    // most nodes flush a post-convergence report (smoother animation)…
    if converged {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // …but the trace's FINAL state is taken deterministically from the live
    // snapshots the poll already verified converged, so the replay can never
    // end on stale straggler roots regardless of emitter timing. The engine
    // appends these as a synthetic final frame.
    let final_roots: Vec<(String, Option<String>)> = nodes_vec
        .iter()
        .map(|node| {
            (
                thumb_hex(node.thumb),
                node.actor.snapshot().elected_root().map(thumb_hex),
            )
        })
        .collect();

    // Concurrent shutdown — sequential summed to ~110 s at N=300.
    let mut shutdowns = JoinSet::new();
    for node in nodes_vec {
        shutdowns.spawn(async move { node.actor.shutdown().await });
    }
    while shutdowns.join_next().await.is_some() {}

    DriverOutput {
        node_thumbs,
        edges,
        notes,
        final_roots,
    }
}

#[cfg(test)]
mod tests {
    use super::stub_thumb;
    use std::collections::HashSet;

    /// Regression: stub identities must stay distinct past 65_536 — the
    /// 16-bit-index derivation collided there, corrupting 100k runs.
    #[test]
    fn stub_thumbs_distinct_to_100k() {
        let seed = [0u8; 32];
        let set: HashSet<_> = (0..100_000u32).map(|i| stub_thumb(seed, i)).collect();
        assert_eq!(set.len(), 100_000, "stub thumbprints collided");
    }
}
