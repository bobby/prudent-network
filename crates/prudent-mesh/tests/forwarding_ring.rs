//! Forwarding integration test (Phase 2B.2, ADR-0043).
//!
//! Spin up a 5-node ring, wait for the peer table to populate via
//! the periodic `PeerAdvertisement` flood, then query
//! [`TreeRunner::pick_next_hop`] from every node toward every
//! other node. Assert:
//!
//! 1. The decision for a self-destination is `Local`.
//! 2. The decision for a direct neighbour is
//!    `Forward(direct_neighbour)`.
//! 3. The decision for a non-neighbour produces *some*
//!    `Forward(...)` next-hop that is one of the direct
//!    neighbours.
//!
//! Property 3 is the load-bearing 2B.2 assertion: the snake
//! fallback always returns a usable next-hop when greedy fails.
//! Full path-correctness (multi-hop convergence) lands in 2B.3 +
//! 2B.5 with the spanning-tree-build work.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::forward::ForwardingDecision;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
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
async fn forwarding_decisions_after_table_populates() {
    let top_seed = [0x73; 32];
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xF00D)));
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
    wire_ring(&mut nodes).await;

    // Wait for the periodic PeerAdvertisement flood to populate
    // each node's peer table. Each node should see at least its
    // two direct neighbours; the rest arrive via flood-on-accept
    // (RootAnnouncement re-broadcast), but for the PeerAdvert path
    // 2B.2 doesn't yet forward — peer adverts only reach direct
    // peers. So every node's table should contain its direct
    // neighbours within a few tick intervals.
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
    assert!(
        populated,
        "peer tables failed to populate within 4s wall (peer_table.len: {:?}, direct.len: {:?})",
        nodes
            .iter()
            .map(|n| n.actor.runner().peer_table().len())
            .collect::<Vec<_>>(),
        nodes.iter().map(|n| n.direct.len()).collect::<Vec<_>>(),
    );

    // Now exercise pick_next_hop from every node toward every
    // other node.
    let thumbs: Vec<_> = nodes.iter().map(|n| n.thumb).collect();
    for (i, from) in nodes.iter().enumerate() {
        for (j, &dest) in thumbs.iter().enumerate() {
            let decision = from.actor.runner().pick_next_hop(dest).await;
            if i == j {
                assert_eq!(decision, ForwardingDecision::Local, "self should be Local");
            } else if from.direct.contains(&dest) {
                assert_eq!(
                    decision,
                    ForwardingDecision::Forward(dest),
                    "direct neighbour should short-circuit",
                );
            } else {
                // Multi-hop: should produce some Forward(...) to a
                // direct neighbour, NOT Drop.
                match decision {
                    ForwardingDecision::Forward(next) => {
                        assert!(
                            from.direct.contains(&next),
                            "next-hop {next:?} is not a direct peer of {:?}",
                            from.thumb,
                        );
                    }
                    _ => panic!(
                        "expected Forward(...) for multi-hop dest, got {:?}",
                        decision
                    ),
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
