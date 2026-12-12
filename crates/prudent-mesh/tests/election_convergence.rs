//! Convergence + churn integration tests for the Phase 2B.1 root
//! election state machine driven through the actor framework.
//!
//! Two scenarios:
//!
//! 1. **Convergence (5-node ring).** Spawn 5 [`TreeRunner`]s in a
//!    ring topology, wait, assert every node converges to the same
//!    elected root (and that root is the lex-min thumbprint across
//!    the fleet).
//! 2. **Churn (re-election after root death).** Spawn 5 nodes, wait
//!    for convergence, kill the elected root, advance the fixed
//!    clock past [`ROOT_TIMEOUT_MS`], assert the survivors re-elect
//!    over the surviving set.
//!
//! The churn test (#2) is **madsim-only** (`#[madsim::test]`, issue
//! #23). Its re-election tail is real-time-scheduling bound — one
//! survivor must time out the dead root and *then* accept a
//! larger-thumbprint replacement, both gated on its event/tick tasks
//! being scheduled — so under a loaded wall-clock runtime it starves
//! and flakes (#24). Per L18 / ADR-0009 convergence-under-churn is a
//! determinism concern, so it runs under the deterministic madsim lane
//! (multi-seed, `MADSIM_TEST_NUM`) rather than the wall-clock tokio /
//! no-default-features lanes — matching `soak_1k_node.rs` and the
//! `aem_*_converge` suites. The pure-convergence test (#1) has no such
//! tail and stays dual-lane like `scale_100_node_ring.rs`.
//!
//! Both tests use [`prudent_core::clock::FixedClock`] (L26) and a
//! seeded [`rand_chacha::ChaCha20Rng`] (L26) so the runs are
//! reproducible. The full 100-node madsim convergence test lands in
//! Phase 2B.5 per the ROADMAP gate.
//!
//! Sequence in the convergence test: nodes self-elect on boot,
//! exchange announcements on subsequent ticks, gradually settle on
//! lex-min. The runner's tick interval is 20ms in tests; the
//! FixedClock advances in step with the wall clock so the freshness
//! timer behaves naturally. The full 30-second timeout window is
//! tested via FixedClock::advance in the churn test.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

/// Per-node spawn parameters. The shared FixedClock lives on the
/// test stack; this struct only holds what the test must drop in
/// order.
struct Node {
    actor: NodeActor<TreeRunner>,
    thumb: PubkeyThumbprint,
}

/// Seeded nonce factory shared across the test. Wrapped in a `Mutex`
/// because the trait object the runner takes is `Send + Sync`; tests
/// keep a handle so they can verify reproducibility.
fn nonce_factory(
    rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
) -> Arc<dyn Fn(u64) -> NonceMaterial + Send + Sync> {
    use rand_chacha::rand_core::TryRng as _;
    Arc::new(move |_now_ms| {
        let mut epoch_id = [0u8; 16];
        rng.lock()
            .expect("nonce_factory rng mutex poisoned")
            .try_fill_bytes(&mut epoch_id)
            .expect("ChaCha20Rng never fails");
        NonceMaterial {
            epoch_id,
            aem_jitter_ms: 0,
            advert_jitter_ms: 0,
        }
    })
}

fn spawn_node(
    idx: u32,
    top_seed: [u8; 32],
    clock: &FixedClock,
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    aggregator_tx: mpsc::Sender<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>,
) -> Node {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&top_seed);
    seed[0] ^= (idx & 0xFF) as u8;
    seed[1] ^= ((idx >> 8) & 0xFF) as u8;
    seed[2] ^= ((idx >> 16) & 0xFF) as u8;
    seed[3] ^= ((idx >> 24) & 0xFF) as u8;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();

    let runner_cfg = RunnerConfig {
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        tick_interval: Duration::from_millis(20),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(20),
        root_refresh_interval: Duration::from_millis(20),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: None,
        election_mode: Default::default(),
        initial_authorized_roots: Vec::new(),
        aem_tick_interval: Duration::from_millis(50),
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);

    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 256;
    actor_cfg.report_interval = Duration::from_millis(50);
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);

    Node { actor, thumb }
}

async fn wire_ring(nodes: &[Node]) {
    // Wire each node to its two neighbours.
    let params = LinkKind::Loopback.default_params();
    for i in 0..nodes.len() {
        let next = (i + 1) % nodes.len();
        if i == next {
            continue;
        }
        let mailbox_next = nodes[next].actor.mailbox_tx();
        nodes[i]
            .actor
            .transport()
            .wire_link(
                nodes[next].thumb,
                mailbox_next,
                LinkKind::Loopback,
                params.clone(),
            )
            .await;
        let mailbox_self = nodes[i].actor.mailbox_tx();
        nodes[next]
            .actor
            .transport()
            .wire_link(
                nodes[i].thumb,
                mailbox_self,
                LinkKind::Loopback,
                params.clone(),
            )
            .await;
    }
}

fn lex_min(thumbs: &[PubkeyThumbprint]) -> PubkeyThumbprint {
    *thumbs.iter().min().expect("non-empty")
}

/// Poll `nodes` for convergence to a specific `target` root.
/// Returns `true` when every node's `elected_root` matches `target`
/// within `timeout`.
async fn await_convergence(
    nodes: &[Node],
    target: PubkeyThumbprint,
    clock: &FixedClock,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        // Advance the fixed clock to track wall-clock progress so
        // the freshness-window logic inside the runner doesn't
        // expire faster than the test's polling loop.
        clock.advance(20);
        let all_match = nodes.iter().all(|n| {
            let snap = n.actor.snapshot();
            snap.elected_root
                .as_ref()
                .map(|r| r.root_pubkey_thumbprint == target)
                .unwrap_or(false)
        });
        if all_match {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// Poll `nodes` for convergence to *any* single root that isn't
/// `excluded`. Used by the churn test: per `MESH_ROUTING §3.4`
/// lowest-thumbprint-wins applies during *initial* convergence
/// (multiple candidates announcing concurrently). Once a survivor
/// times out and self-claims, the other survivors accept that
/// claim (they're no longer timed out, so they don't probe for a
/// smaller-thumb candidate). The test's invariant after root
/// death is therefore "all survivors agree on ONE root that isn't
/// the dead one", not "all survivors agree on the lex-min over
/// survivors".
///
/// Churn-only helper — compiled solely for the madsim-gated
/// [`root_death_triggers_reelection`] test (#23).
#[cfg(madsim)]
async fn await_any_non_excluded(
    nodes: &[Node],
    excluded: PubkeyThumbprint,
    clock: &FixedClock,
    timeout: Duration,
) -> Option<PubkeyThumbprint> {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        clock.advance(20);
        let snapshots: Vec<_> = nodes
            .iter()
            .map(|n| {
                n.actor
                    .snapshot()
                    .elected_root
                    .map(|r| r.root_pubkey_thumbprint)
            })
            .collect();
        if let Some(first) = snapshots[0] {
            if first != excluded && snapshots.iter().all(|s| *s == Some(first)) {
                return Some(first);
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_node_ring_converges_to_lex_min() {
    let top_seed = [0x42; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xC0FFEE)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);

    // Drain aggregator reports so the channel doesn't backpressure
    // the actors. We don't assert on them in this test.
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let nodes: Vec<Node> = (0..5)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                nonce_rng.clone(),
                aggregator_tx.clone(),
            )
        })
        .collect();
    wire_ring(&nodes).await;

    let thumbs: Vec<_> = nodes.iter().map(|n| n.thumb).collect();
    let target = lex_min(&thumbs);

    let converged = await_convergence(&nodes, target, &clock, Duration::from_secs(15)).await;
    assert!(
        converged,
        "5-node ring failed to converge to lex-min root \
         (target {target:?}, snapshots: {:?})",
        nodes
            .iter()
            .map(|n| n
                .actor
                .snapshot()
                .elected_root
                .map(|r| r.root_pubkey_thumbprint))
            .collect::<Vec<_>>()
    );

    // Cleanup.
    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
    let _ = clock; // keep clock alive until the end
}

// madsim-only (#23): the re-election tail is real-time-scheduling bound
// and flakes under wall-clock oversubscription (#24). Runs under the
// deterministic madsim lane (multi-seed via `MADSIM_TEST_NUM`,
// ADR-0009), which is the authoritative gate for convergence-under-churn
// per L18. Compiled out of the tokio / no-default-features lanes.
#[cfg(madsim)]
#[madsim::test]
async fn root_death_triggers_reelection() {
    let top_seed = [0x99; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xBEEF)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let mut nodes: Vec<Node> = (0..5)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                nonce_rng.clone(),
                aggregator_tx.clone(),
            )
        })
        .collect();
    wire_ring(&nodes).await;

    let thumbs_initial: Vec<_> = nodes.iter().map(|n| n.thumb).collect();
    let initial_root = lex_min(&thumbs_initial);
    let converged = await_convergence(&nodes, initial_root, &clock, Duration::from_secs(15)).await;
    assert!(converged, "initial convergence failed");

    // Kill the elected root. Find which node IS the root, locate
    // its two ring neighbours, unwire it from both, then bridge
    // those neighbours directly so the surviving 4 nodes form a
    // connected ring of length 4.
    let root_idx = nodes
        .iter()
        .position(|n| n.thumb == initial_root)
        .expect("elected root must be in the fleet");
    let n = nodes.len();
    let left_idx = (root_idx + n - 1) % n;
    let right_idx = (root_idx + 1) % n;
    let left_thumb = nodes[left_idx].thumb;
    let right_thumb = nodes[right_idx].thumb;

    // Unwire dead root from both neighbours (in both directions —
    // the wire is bidirectional but each side carries its own
    // OutboundLink entry).
    nodes[left_idx]
        .actor
        .transport()
        .unwire_link(initial_root)
        .await;
    nodes[right_idx]
        .actor
        .transport()
        .unwire_link(initial_root)
        .await;
    let dead_node = nodes.remove(root_idx);
    dead_node.actor.shutdown().await;

    // Re-derive surviving indices after the remove.
    let new_left_idx = nodes
        .iter()
        .position(|n| n.thumb == left_thumb)
        .expect("left neighbour survived");
    let new_right_idx = nodes
        .iter()
        .position(|n| n.thumb == right_thumb)
        .expect("right neighbour survived");

    // Wire left ↔ right to close the ring around the gap. The
    // other 2 nodes still have their original ring links to
    // each other + to left / right, so the post-kill topology is
    // a connected 4-node ring.
    let params = LinkKind::Loopback.default_params();
    let mailbox_right = nodes[new_right_idx].actor.mailbox_tx();
    nodes[new_left_idx]
        .actor
        .transport()
        .wire_link(
            right_thumb,
            mailbox_right,
            LinkKind::Loopback,
            params.clone(),
        )
        .await;
    let mailbox_left = nodes[new_left_idx].actor.mailbox_tx();
    nodes[new_right_idx]
        .actor
        .transport()
        .wire_link(left_thumb, mailbox_left, LinkKind::Loopback, params)
        .await;

    // Brief settle: let the event-loop tasks drain the
    // PeerDown(dead)/PeerUp(other) events that the unwire +
    // wire_link calls above just queued. Without this pause the
    // tick task can take the state mutex before the event loop
    // has updated `s.peers`, so the first post-kill flood goes
    // to a stale peer set.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Advance the fixed clock past ROOT_TIMEOUT_MS so survivors'
    // freshness window expires for the dead root.
    clock.advance(prudent_mesh::routing::election::ROOT_TIMEOUT_MS + 1_000);

    // `MESH_ROUTING §3.4`'s "lowest-thumbprint-wins" applies to
    // *initial* convergence (multiple candidates announcing
    // concurrently). After root death, whichever survivor's
    // freshness window fires `Tick` first claims itself as root
    // and the rest accept it (they're no longer timed out). The
    // test invariant is therefore "all survivors converge to ONE
    // root that isn't the dead one + IS one of the survivors".
    //
    // Under madsim this budget is *virtual* time: the poll loop advances
    // the deterministic scheduler, so the re-election tail completes in a
    // handful of simulated ticks and the run is fast + reproducible across
    // seeds. 30s of virtual headroom is far more than the behaviour needs;
    // it exists only so a genuine regression (never re-electing) fails
    // rather than hangs.
    let new_root =
        await_any_non_excluded(&nodes, initial_root, &clock, Duration::from_secs(30)).await;
    assert!(
        new_root.is_some(),
        "re-election to a surviving root failed \
         (dead root was {initial_root:?}, snapshots: {:?})",
        nodes
            .iter()
            .map(|n| n
                .actor
                .snapshot()
                .elected_root
                .map(|r| r.root_pubkey_thumbprint))
            .collect::<Vec<_>>()
    );
    let new_root = new_root.unwrap();
    assert_ne!(new_root, initial_root);
    let thumbs_after: Vec<_> = nodes.iter().map(|n| n.thumb).collect();
    assert!(
        thumbs_after.contains(&new_root),
        "new root must be one of the survivors"
    );

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
    let _ = clock;
}
