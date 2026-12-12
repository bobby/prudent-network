//! Phase 2B.3 (ADR-0044): forwarding integration test with a
//! [`SelectionPolicy`] wired into the runner.
//!
//! Two scenarios:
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
//!    — verifies the invariant directly against the pure forwarding
//!    functions: for inputs with a single best candidate (no
//!    equidistant tie), `pick_next_hop` and `pick_next_hop_with_policy`
//!    must agree. The policy only intervenes on tie sets; a tie set of
//!    size one cannot produce a different result regardless of the
//!    policy implementation.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_core::routing::TreeCoordinate;
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::forward::{
    pick_next_hop, pick_next_hop_with_policy, ForwardingDecision, ForwardingInputs,
};
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
use prudent_mesh::{PeerCandidate, PeerTier, RandomReachable, SelectionPolicy};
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
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        tick_interval: Duration::from_millis(20),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(20),
        root_refresh_interval: Duration::from_millis(20),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy,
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

/// Verifies that `pick_next_hop` (no policy) and
/// `pick_next_hop_with_policy` (RandomReachable) agree on inputs
/// with a single greedy-eligible candidate — no equidistant tie
/// means the policy cannot change the outcome.
#[test]
fn runner_without_policy_matches_runner_with_default_policy_on_unambiguous_input() {
    // Self is root (path=[]), single candidate at path=[1] is strictly
    // closer to dest (path=[1,2,3]). Distances:
    //   self_d = tree_distance([], [1,2,3]) = 0 + 3 = 3
    //   cand_d = tree_distance([1], [1,2,3]) = 0 + 2 = 2  (<  self_d)
    // The greedy tie set has exactly one element; the policy receives
    // it and must return it regardless of its internal logic.
    let root = [0xAA; 32];
    let self_thumb = PubkeyThumbprint(root);
    let dest_thumb = PubkeyThumbprint([0x99; 32]);
    let self_coord = TreeCoordinate {
        root_pubkey_thumbprint: root,
        root_sequence: 1,
        path: vec![],
    };
    let dest_coord = TreeCoordinate {
        root_pubkey_thumbprint: root,
        root_sequence: 1,
        path: vec![1, 2, 3],
    };
    let only_hop = PeerCandidate {
        thumb: PubkeyThumbprint([0x50; 32]),
        tree_coord: TreeCoordinate {
            root_pubkey_thumbprint: root,
            root_sequence: 1,
            path: vec![1],
        },
        tier: PeerTier::Single,
        signal_strength: None,
        last_seen_ms: 1_000_000,
        is_gateway: false,
        federated_prefixes: Vec::new(),
    };
    let candidates = [only_hop.clone()];
    let inputs = ForwardingInputs {
        self_thumb,
        self_coord: &self_coord,
        dest_thumb,
        dest_coord: Some(&dest_coord),
        candidates: &candidates,
        dest_is_member: true,
        self_is_gateway: false,
        dest_address: None,
        self_federated_prefixes: &[],
        self_mesh_prefix: None,
    };

    let no_policy_decision = pick_next_hop(&inputs);

    let clock = std::sync::Arc::new(FixedClock::new(1_000_000));
    let policy = RandomReachable::with_default_window([0u8; 32], clock);
    let with_policy_decision = pick_next_hop_with_policy(&inputs, &policy);

    assert_eq!(
        no_policy_decision, with_policy_decision,
        "policy-aware and deterministic paths must agree on a single-candidate (no-tie) input",
    );
    assert_eq!(
        no_policy_decision,
        ForwardingDecision::Forward(only_hop.thumb),
        "single greedy-eligible candidate must always be selected",
    );
}
