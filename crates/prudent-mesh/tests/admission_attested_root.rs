//! Admission-attested root election integration test (Phase 3C, ADR-0061).
//!
//! Gate: a Sybil adversary controlling low-thumbprint nodes is defeated
//! by `ElectionMode::V2AdmissionAttested`. In V2 mode, only thumbprints
//! in `authorized_roots` may claim root — the lex-min victory condition
//! of V1 no longer applies.
//!
//! Topology: 5-node ring. The "admin" node is explicitly authorized;
//! the remaining 4 are "Sybil" nodes (not authorized).
//!
//! Two scenarios tested:
//!
//! 1. **`v1_sybil_wins_lex_min`** — V1 mode: all 5 nodes form a ring,
//!    converge under lex-min-wins. The lex-min node (attacker or admin)
//!    wins. This baseline confirms V1 behavior is unaffected.
//!
//! 2. **`v2_admin_wins_over_sybil`** — V2 mode: after V1 convergence,
//!    switch all nodes to V2 and authorize only the admin (the node with
//!    the LEX-MAX thumbprint — guaranteed to lose in V1 unless the admin
//!    also happens to be lex-min, which is tested separately). Advance
//!    the clock past `ROOT_TIMEOUT_MS = 30s` so the Sybil root times
//!    out. Assert the admin converges as the new root on all nodes.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::{ElectionMode, NonceMaterial, ROOT_TIMEOUT_MS};
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

const N: usize = 5;

struct Node {
    actor: NodeActor<TreeRunner>,
    thumb: PubkeyThumbprint,
}

fn nonce_factory(
    rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
) -> Arc<dyn Fn(u64) -> NonceMaterial + Send + Sync> {
    use rand_chacha::rand_core::TryRng as _;
    Arc::new(move |_now_ms| {
        let mut epoch_id = [0u8; 16];
        rng.lock()
            .expect("nonce rng mutex poisoned")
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
    seed[2] = 0xAD; // distinguish from other test suites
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
    actor_cfg.mailbox_capacity = 512;
    actor_cfg.report_interval = Duration::from_millis(50);
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);
    Node { actor, thumb }
}

async fn wire_ring(nodes: &[Node]) {
    let params = LinkKind::Loopback.default_params();
    let n = nodes.len();
    for i in 0..n {
        let next = (i + 1) % n;
        let next_thumb = nodes[next].thumb;
        let self_thumb = nodes[i].thumb;
        let mailbox_next = nodes[next].actor.mailbox_tx();
        nodes[i]
            .actor
            .transport()
            .wire_link(next_thumb, mailbox_next, LinkKind::Loopback, params.clone())
            .await;
        let mailbox_self = nodes[i].actor.mailbox_tx();
        nodes[next]
            .actor
            .transport()
            .wire_link(self_thumb, mailbox_self, LinkKind::Loopback, params.clone())
            .await;
    }
}

/// Poll until all nodes agree on `target` root, advancing the fixed
/// clock 20ms per iteration to keep freshness timers in sync.
///
/// The 20ms per-iteration delay (both the `clock.advance(20)` and the
/// real `tokio::time::sleep(20ms)`) is coupled to the runners'
/// `tick_interval = Duration::from_millis(20)` set in `spawn_node`.
/// If you change the tick interval in the runner config, change this
/// loop too — they have to stay in lockstep, otherwise the FixedClock
/// can race ahead of the real-time tick task and either fire stale
/// timeouts or starve them.
async fn await_convergence(
    nodes: &[Node],
    target: PubkeyThumbprint,
    clock: &FixedClock,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        clock.advance(20);
        let all_match = nodes.iter().all(|n| {
            n.actor
                .snapshot()
                .elected_root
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

/// In V1 mode a 5-node ring converges to the lex-min thumbprint.
///
/// This is the baseline — it confirms Phase 3C did not break V1 behavior.
/// The lex-min winner is recorded; the test for V2 uses a DIFFERENT node
/// as the admin so that the V2 scenario is always non-trivial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v1_sybil_wins_lex_min() {
    let top_seed = [0xAD; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        0xAD_AD_AD_AD,
    )));
    let (aggregator_tx, mut aggregator_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(N * 16);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let nodes: Vec<Node> = (0..N as u32)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                Arc::clone(&nonce_rng),
                aggregator_tx.clone(),
            )
        })
        .collect();

    wire_ring(&nodes).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let thumbs: Vec<PubkeyThumbprint> = nodes.iter().map(|n| n.thumb).collect();
    let lex_min = *thumbs.iter().min().expect("non-empty");

    let converged = await_convergence(&nodes, lex_min, &clock, Duration::from_secs(15)).await;
    assert!(
        converged,
        "V1: 5-node ring did not converge to lex-min root {lex_min:?}",
    );

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
}

/// In V2 mode only the authorized admin may be root — even if every other
/// node has a smaller (more "Sybil-favorable") thumbprint.
///
/// Scenario:
///   - 5 nodes wire up in V1 mode and converge to lex-min (Sybil wins).
///   - The node with the LEX-MAX thumbprint is designated "admin."
///   - All nodes switch to V2; only the admin is added to `authorized_roots`.
///   - The clock is advanced past `ROOT_TIMEOUT_MS` so the Sybil root
///     times out on all nodes.
///   - Within the propagation window the admin self-announces and all
///     nodes converge to admin as root.
///
/// If the lex-min and lex-max happen to be the same node (impossible
/// with N=5 distinct thumbprints), the test falls back to the second-
/// largest thumbprint as admin so the "non-trivial override" invariant
/// is always exercised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v2_admin_wins_over_sybil() {
    let top_seed = [0xAD; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        0xC3_C3_C3_C3,
    )));
    let (aggregator_tx, mut aggregator_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(N * 16);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let nodes: Vec<Node> = (0..N as u32)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                Arc::clone(&nonce_rng),
                aggregator_tx.clone(),
            )
        })
        .collect();

    wire_ring(&nodes).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // --- Phase 1: V1 convergence (baseline) ---
    let thumbs: Vec<PubkeyThumbprint> = nodes.iter().map(|n| n.thumb).collect();
    let lex_min = *thumbs.iter().min().expect("non-empty");

    let v1_converged = await_convergence(&nodes, lex_min, &clock, Duration::from_secs(15)).await;
    assert!(v1_converged, "V2 test: V1 baseline convergence failed");

    // Designate the LEX-MAX node as admin — guaranteed to lose in V1.
    let lex_max = *thumbs.iter().max().expect("non-empty");
    // Safety check: with N=5 distinct thumbprints, lex_min != lex_max.
    assert_ne!(
        lex_min, lex_max,
        "lex-min and lex-max are the same — seeds produced colliding thumbprints",
    );
    let admin_thumb = lex_max;

    // --- Phase 2: switch to V2 + authorize only admin ---
    for node in &nodes {
        node.actor
            .runner()
            .set_election_mode(ElectionMode::V2AdmissionAttested)
            .await;
        node.actor.runner().add_authorized_root(admin_thumb).await;
    }

    // Advance the fixed clock past ROOT_TIMEOUT_MS so the Sybil root
    // (lex-min, now unauthorized) times out on every node. The next
    // tick on each node will trigger re-election; the admin (the only
    // authorized node) will win.
    clock.advance(ROOT_TIMEOUT_MS + 1_000);

    // Wait for V2 convergence to admin. Allow generous time: clock-
    // advance triggers the timeout but real tokio ticks take 20ms each;
    // 100 hops at 20ms = 2s + headroom.
    let v2_converged =
        await_convergence(&nodes, admin_thumb, &clock, Duration::from_secs(15)).await;
    assert!(
        v2_converged,
        "V2: did not converge to authorized admin root {admin_thumb:?} \
         (lex_min was {lex_min:?}); snapshots: {:?}",
        nodes
            .iter()
            .map(|n| n
                .actor
                .snapshot()
                .elected_root
                .map(|r| r.root_pubkey_thumbprint))
            .collect::<Vec<_>>()
    );

    // Assert V2 structural invariant: the lex-min (Sybil's optimal
    // candidate) must NOT be the root on any node after V2 convergence.
    // This directly proves that V2 overrode the lex-min-wins rule.
    for (i, node) in nodes.iter().enumerate() {
        let elected = node
            .actor
            .snapshot()
            .elected_root
            .map(|r| r.root_pubkey_thumbprint);
        assert_ne!(
            elected,
            Some(lex_min),
            "node {i}: lex-min Sybil {lex_min:?} is still root after V2 switch — Sybil not defeated",
        );
    }

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
}
