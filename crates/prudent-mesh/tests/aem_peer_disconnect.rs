//! AEM demerit + disconnect dispatch (Phase 3F, ADR-0066 sub-batch 3F.3).
//!
//! Two scopes:
//!
//! 1. **`observe_peer_demerit`** bumps `aem_peer_demerited_total` per
//!    call; no routing-state change.
//! 2. **`disconnect_peer`** — the security-sensitive primitive.
//!    Validates the critical ordering invariant per ADR-0066 §3 + L27:
//!    the cleanup MUST clear `direct_peers` AND `authorized_roots`
//!    (not just one). Otherwise an attacker re-connecting with the
//!    same `pubkey_thumbprint` would skip the VC re-verification that
//!    ADR-0061's `PeerDown` cleanup at `runner.rs` is in place to
//!    enforce.
//!
//! The sim path (used here) does not register a `quinn::Connection`
//! in `peer_connections`, so `aem_disconnect_close_failed_total`
//! bumps — that's the expected sim outcome per the doc-comment on
//! `aem_disconnect_close_failed_total`. The actual `Connection::close`
//! path is exercised by the QUIC integration when 3F lands on a real
//! endpoint; the L27 assertion here covers the routing-state side
//! that all `disconnect_peer` callers must rely on.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::{ElectionMode, NonceMaterial};
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, RunnerSnapshot, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::peer::TransportEvent;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

struct Node {
    actor: NodeActor<TreeRunner>,
    #[allow(
        dead_code,
        reason = "kept for symmetry with other test fixtures; this file's tests address the peer by an externally-chosen thumbprint, not the node's own"
    )]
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

/// Spawn a node with the peer thumbprint pre-seeded into
/// `initial_authorized_roots` so the L27 assertion has a non-empty
/// starting state to clear.
fn spawn_node(
    idx: u32,
    pre_authorized: Vec<PubkeyThumbprint>,
    clock: &FixedClock,
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    aggregator_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
) -> Node {
    let mut seed = [0u8; 32];
    seed[0] = (idx & 0xFF) as u8;
    seed[2] = 0x3D; // 3F sub-batch 3F.3 — D for "Disconnect"
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        // Long tick interval — no background traffic should muddy the
        // counter assertions.
        tick_interval: Duration::from_millis(30_000),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(30_000),
        root_refresh_interval: Duration::from_millis(30_000),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: None,
        // V2 mode is the only mode that ENFORCES `authorized_roots` for
        // election decisions, so `initial_authorized_roots` actually
        // gets used. Without V2 the seed is recorded but never queried
        // — fine for our L27 assertion but worth doing the realistic
        // configuration.
        election_mode: ElectionMode::V2AdmissionAttested,
        initial_authorized_roots: pre_authorized,
        aem_tick_interval: Duration::from_millis(30_000),
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 64;
    actor_cfg.report_interval = Duration::from_millis(100);
    actor_cfg.transport_seed = thumb.0;
    let actor = NodeActor::spawn(actor_cfg, aggregator_tx);
    Node { actor, thumb }
}

/// `observe_peer_demerit` bumps the dedicated counter and leaves
/// routing state alone. Sanity check that demerit observation does
/// NOT escalate into a disconnect by itself (forwarding-priority
/// integration is a separate follow-up per ADR-0066 §"Open follow-ups").
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn observe_peer_demerit_bumps_counter_only() {
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3D_01)));
    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let peer_thumb = PubkeyThumbprint([0xCC; 32]);
    let node = spawn_node(1, vec![peer_thumb], &clock, nonce_rng, agg_tx.clone());

    // Add the peer as a direct peer so we can verify it stays put.
    node.actor
        .mailbox_tx()
        .send(TransportEvent::PeerUp(peer_thumb))
        .await
        .expect("peer up");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let metrics_before = node.actor.runner().metrics();
    assert_eq!(metrics_before.aem_peer_demerited_total(), 0);

    // Observe a demerit.
    node.actor.runner().observe_peer_demerit(peer_thumb);

    assert_eq!(node.actor.runner().metrics().aem_peer_demerited_total(), 1);
    // Routing state untouched: direct_peers + authorized_roots unchanged.
    assert!(
        node.actor.runner().has_direct_peer(peer_thumb).await,
        "demerit must NOT remove the peer from direct_peers",
    );
    assert!(
        node.actor.runner().is_authorized_root(peer_thumb).await,
        "demerit must NOT remove the peer from authorized_roots",
    );
    // L27 negative: demerit must NOT escalate to disconnect — the
    // disconnect counter stays zero.
    assert_eq!(
        node.actor.runner().metrics().aem_peer_disconnected_total(),
        0,
        "observe_peer_demerit must not escalate into a disconnect",
    );

    node.actor.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// `disconnect_peer` clears BOTH `direct_peers` AND `authorized_roots`.
/// The L27 load-bearing assertion is that `authorized_roots` is
/// cleared — not just `direct_peers`. ADR-0066 §3 names this as the
/// critical security invariant: without `authorized_roots` cleanup,
/// an attacker re-connecting with the same `pubkey_thumbprint` after
/// the disconnect would skip the VC re-verification that ADR-0061's
/// `PeerDown` cleanup is in place to enforce.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn disconnect_peer_clears_both_direct_peers_and_authorized_roots() {
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3D_02)));
    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let peer_thumb = PubkeyThumbprint([0xDD; 32]);
    let node = spawn_node(2, vec![peer_thumb], &clock, nonce_rng, agg_tx.clone());

    // Wire the peer as a direct peer.
    node.actor
        .mailbox_tx()
        .send(TransportEvent::PeerUp(peer_thumb))
        .await
        .expect("peer up");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Pre-condition: both direct_peers and authorized_roots contain
    // the peer (the seed via `initial_authorized_roots` + the explicit
    // PeerUp).
    assert!(
        node.actor.runner().has_direct_peer(peer_thumb).await,
        "pre-condition: peer in direct_peers",
    );
    assert!(
        node.actor.runner().is_authorized_root(peer_thumb).await,
        "pre-condition: peer in authorized_roots",
    );

    // Disconnect.
    node.actor.runner().disconnect_peer(peer_thumb).await;

    // L27 load-bearing: BOTH cleared.
    assert!(
        !node.actor.runner().has_direct_peer(peer_thumb).await,
        "disconnect_peer must clear peer from direct_peers",
    );
    assert!(
        !node.actor.runner().is_authorized_root(peer_thumb).await,
        "L27/ADR-0066 §3 critical: disconnect_peer MUST clear peer from \
         authorized_roots (preserves ADR-0061 re-connect-must-re-verify-VC invariant)",
    );

    let m = node.actor.runner().metrics();
    assert_eq!(m.aem_peer_disconnected_total(), 1, "one disconnect intent");
    // Sim path: no QUIC connection registered, so close_failed bumps
    // per ADR-0066's "L11 visible-not-silent" — documented expected
    // behaviour on the sim path.
    assert_eq!(
        m.aem_disconnect_close_failed_total(),
        1,
        "sim path: no quinn::Connection registered, so close_failed bumps (expected)",
    );

    // L27 negative: demerit counter MUST stay zero — disconnect does
    // not double-count as a demerit observation.
    assert_eq!(
        m.aem_peer_demerited_total(),
        0,
        "disconnect is not a demerit observation — counters stay independent",
    );

    node.actor.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// Idempotent disconnect — a second call for the same peer is safe
/// and bumps the counter again (recording operator intent) but
/// produces no additional routing-state change.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn disconnect_peer_is_idempotent() {
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3D_03)));
    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let peer_thumb = PubkeyThumbprint([0xEE; 32]);
    let node = spawn_node(3, vec![peer_thumb], &clock, nonce_rng, agg_tx.clone());

    node.actor
        .mailbox_tx()
        .send(TransportEvent::PeerUp(peer_thumb))
        .await
        .expect("peer up");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // First disconnect.
    node.actor.runner().disconnect_peer(peer_thumb).await;
    assert_eq!(
        node.actor.runner().metrics().aem_peer_disconnected_total(),
        1
    );

    // Second disconnect — no panic, counter bumps to 2, no further
    // state change (peer already gone).
    node.actor.runner().disconnect_peer(peer_thumb).await;
    assert_eq!(
        node.actor.runner().metrics().aem_peer_disconnected_total(),
        2
    );
    assert!(!node.actor.runner().has_direct_peer(peer_thumb).await);
    assert!(!node.actor.runner().is_authorized_root(peer_thumb).await);

    node.actor.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// Disconnecting a peer that was never connected is safe and bumps
/// the disconnect + close-failed counters. Catches a regression where
/// `disconnect_peer` would assume the peer exists in `direct_peers`
/// before removing.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn disconnect_unknown_peer_is_safe() {
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3D_04)));
    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node = spawn_node(4, vec![], &clock, nonce_rng, agg_tx.clone());
    let unknown_peer = PubkeyThumbprint([0xFF; 32]);

    node.actor.runner().disconnect_peer(unknown_peer).await;

    let m = node.actor.runner().metrics();
    assert_eq!(m.aem_peer_disconnected_total(), 1);
    assert_eq!(m.aem_disconnect_close_failed_total(), 1);
    // L27 negative: removing an unknown peer must not poison the
    // authorized_roots view (no spurious removal).
    assert!(!node.actor.runner().is_authorized_root(unknown_peer).await);

    node.actor.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}
