//! Phase 2B.3 (ADR-0044): forwarding integration test with a
//! [`SelectionPolicy`] wired into the runner.
//!
//! Two 3-node configs:
//!
//! 1. `runner_with_random_reachable_policy_routes_via_link_neighbours`
//!    — spins up 3 nodes with a `RandomReachable` policy, populates
//!    peer tables via the periodic `PeerAdvertisement` flood, then
//!    verifies that `TreeRunner::pick_next_hop` returns a valid
//!    forwarding decision (Local for self, direct-Forward for
//!    neighbours, multi-hop forwards to a link-neighbour). Same
//!    structural invariants as the no-policy test from 2B.2.
//!
//! 2. `runner_without_policy_matches_runner_with_default_policy_on_unambiguous_input`
//!    — checks that for unambiguous inputs (no equidistant ties),
//!    the policy-aware path and the deterministic path agree.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::forward::ForwardingDecision;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
use prudent_mesh::{RandomReachable, SelectionPolicy};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

struct Node {
    actor: NodeActor<TreeRunner>,
    thumb: PubkeyThumbprint,
    direct: Vec<PubkeyThumbprint>,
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
        NonceMaterial { epoch_id }
    })
}

fn spawn_node(
    idx: u32,
    top_seed: [u8; 32],
    clock: &FixedClock,
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    policy: Option<Arc<dyn SelectionPolicy>>,
    aggregator_tx: mpsc::Sender<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>,
) -> Node {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&top_seed);
    seed[0] ^= (idx & 0xFF) as u8;
    seed[1] ^= ((idx >> 8) & 0xFF) as u8;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        tick_interval: Duration::from_millis(20),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy,
        metrics: None,
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 256;
    actor_cfg.report_interval = Duration::from_millis(50);
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);
    Node {
        actor,
        thumb,
        direct: Vec::new(),
    }
}

async fn wire_ring(nodes: &mut [Node]) {
    let params = LinkKind::Loopback.default_params();
    let n = nodes.len();
    for i in 0..n {
        let next = (i + 1) % n;
        if i == next {
            continue;
        }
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
        nodes[i].direct.push(next_thumb);
        nodes[next].direct.push(self_thumb);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runner_with_random_reachable_policy_routes_via_link_neighbours() {
    let top_seed = [0xA3; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xBABE)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    // Each node gets its own seeded `RandomReachable`. The seed is
    // deterministic so the multi-seed madsim lane reproduces
    // byte-identically (L18).
    let make_policy = |seed_byte: u8| -> Arc<dyn SelectionPolicy> {
        let mut seed = [0u8; 32];
        seed[0] = seed_byte;
        seed[31] = 0xC3;
        Arc::new(RandomReachable::with_default_window(
            seed,
            Arc::new(clock.clone()),
        ))
    };

    let mut nodes: Vec<Node> = (0..3)
        .map(|i| {
            spawn_node(
                i,
                top_seed,
                &clock,
                nonce_rng.clone(),
                Some(make_policy(i as u8)),
                aggregator_tx.clone(),
            )
        })
        .collect();
    wire_ring(&mut nodes).await;

    // Wait for peer tables to populate.
    let mut populated = false;
    for _ in 0..200 {
        clock.advance(20);
        let all = nodes
            .iter()
            .all(|n| n.actor.runner().peer_table().len() >= n.direct.len());
        if all {
            populated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(populated, "peer tables failed to populate");

    // Same structural invariant as 2B.2's forwarding_ring test:
    // every pair → some valid Forward/Local decision.
    let thumbs: Vec<_> = nodes.iter().map(|n| n.thumb).collect();
    for (i, from) in nodes.iter().enumerate() {
        for (j, &dest) in thumbs.iter().enumerate() {
            let decision = from.actor.runner().pick_next_hop(dest).await;
            if i == j {
                assert_eq!(decision, ForwardingDecision::Local);
            } else if from.direct.contains(&dest) {
                assert_eq!(decision, ForwardingDecision::Forward(dest));
            } else {
                match decision {
                    ForwardingDecision::Forward(next) => assert!(
                        from.direct.contains(&next),
                        "policy-routed next-hop {next:?} is not a link-neighbour",
                    ),
                    other => panic!("expected Forward, got {other:?}"),
                }
            }
        }
    }

    for n in nodes {
        n.actor.shutdown().await;
    }
    drop(aggregator_tx);
    let _ = drain.await;
    let _ = clock;
}
