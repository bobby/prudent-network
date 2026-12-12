//! Mid-session revocation eviction (ADR-0075, closes issue #11).
//!
//! Before this, a peer admitted to the routing table was never evicted if
//! its credential was revoked *after* the connection was established — the
//! admission gate runs only at connect time. `TreeRunner::disconnect_revoked`
//! is the mechanism that closes that gap: given the set of revoked
//! thumbprints (sourced from a `RevocationPoller` in production), it
//! disconnects every currently-connected direct peer in that set.
//!
//! This test exercises the mechanism directly over the actor-sim transport
//! (per `revocation_propagation.rs`): node A is connected to B and C; a
//! revocation naming **B only** evicts B from A's peer set, leaves C, and
//! bumps the dedicated `peer_revocation_evicted` counter (L11). The
//! production poller→watch→sweep wiring is the thin integration layer atop
//! this mechanism (ADR-0075 §2).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, RunnerSnapshot, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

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
            .expect("nonce rng poisoned")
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
    aggregator_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
) -> Node {
    let mut seed = top_seed;
    seed[0] ^= (idx & 0xFF) as u8;
    seed[1] ^= ((idx >> 8) & 0xFF) as u8;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        // Long tick so background election traffic does not race the test.
        tick_interval: Duration::from_millis(30_000),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(30_000),
        root_refresh_interval: Duration::from_millis(30_000),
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

async fn wire(nodes: &[Node], i: usize, j: usize) {
    let params = LinkKind::Loopback.default_params();
    let mailbox_j = nodes[j].actor.mailbox_tx();
    nodes[i]
        .actor
        .transport()
        .wire_link(
            nodes[j].thumb,
            mailbox_j,
            LinkKind::Loopback,
            params.clone(),
        )
        .await;
    let mailbox_i = nodes[i].actor.mailbox_tx();
    nodes[j]
        .actor
        .transport()
        .wire_link(nodes[i].thumb, mailbox_i, LinkKind::Loopback, params)
        .await;
}

/// Poll an async predicate until it holds or `timeout` elapses.
async fn await_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return pred().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_evicts_named_peer_only() {
    let top_seed = [0x4Bu8; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x4B4B)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(256);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    // Star: A (0) connected to B (1) and C (2).
    let nodes: Vec<Node> = (0..3)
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
    let (a, b, c) = (0usize, 1usize, 2usize);
    wire(&nodes, a, b).await;
    wire(&nodes, a, c).await;

    let b_thumb = nodes[b].thumb;
    let c_thumb = nodes[c].thumb;
    let runner_a = nodes[a].actor.runner();

    // Both peers admitted to A's direct-peer set (PeerUp processed).
    assert!(
        await_until(Duration::from_secs(5), || async {
            runner_a.has_direct_peer(b_thumb).await && runner_a.has_direct_peer(c_thumb).await
        })
        .await,
        "A did not admit both B and C as direct peers"
    );

    // An empty revoked set is a no-op.
    assert_eq!(runner_a.disconnect_revoked(&HashSet::new()).await, 0);

    // Revoke B only.
    let revoked: HashSet<PubkeyThumbprint> = HashSet::from([b_thumb]);
    let evicted = runner_a.disconnect_revoked(&revoked).await;
    assert_eq!(evicted, 1, "exactly B should be evicted");

    // B is gone from A's peer set; C remains.
    assert!(
        await_until(Duration::from_secs(5), || async {
            !runner_a.has_direct_peer(b_thumb).await
        })
        .await,
        "revoked peer B was not evicted from A's peer set"
    );
    assert!(
        runner_a.has_direct_peer(c_thumb).await,
        "non-revoked peer C must NOT be evicted"
    );

    // The dedicated counter recorded exactly one eviction (L11).
    assert_eq!(
        runner_a.metrics().peer_revocation_evicted_total(),
        1,
        "peer_revocation_evicted counter must record the single eviction"
    );

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
    let _ = clock;
}
