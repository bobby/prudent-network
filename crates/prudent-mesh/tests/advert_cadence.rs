//! ADR-0083 (issue #21): the control-frame cadences are decoupled
//! from the election tick.
//!
//! Four behaviours under test, all driven through the actor sim
//! against the production `TreeRunner`:
//!
//! 1. Steady-state `PeerAdvertisement` emission follows
//!    `advert_interval`, NOT the (much faster) election tick.
//! 2. A content change (`set_gateway` / `set_federated_prefixes`)
//!    emits an **expedited** advert on the next tick instead of
//!    waiting out the interval — the property SIGHUP hot-reload
//!    propagation rides on.
//! 3. The self-root `RootAnnouncement` refresh follows
//!    `root_refresh_interval`, not the tick — and the periodic
//!    refresh (root_sequence bump) does NOT trigger expedited
//!    adverts on the nodes that ingest it.
//! 4. A newly-joining peer receives a targeted replay of the cached
//!    root announcement (join sync), so it converges on the real
//!    root without waiting out `root_refresh_interval`.
//! 5. (issue #22) Symmetrically, a newly-joining peer receives a
//!    targeted replay of the cached `PeerAdvertisement`, so its
//!    peer-table / greedy-routing entry for this node is populated
//!    immediately instead of waiting out `advert_interval` — the fix
//!    for the same-tick-reconnect gap.
//!
//! Counts are asserted as ranges, not exact values: the sim clock is
//! advanced manually but tokio's tick timers run on wall time, so
//! per-run tick totals wobble by a few.

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

const TICK_MS: u64 = 20;

struct Node {
    actor: NodeActor<TreeRunner>,
    thumb: PubkeyThumbprint,
    metrics: Arc<MeshMetrics>,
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
            // Jitter 0 keeps the cadence assertions deterministic
            // (L18); the jitter arithmetic itself is pure
            // (`now + interval + min(jitter, MAX)`).
            advert_jitter_ms: 0,
        }
    })
}

fn spawn_node(
    idx: u32,
    clock: &FixedClock,
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    advert_interval: Duration,
    root_refresh_interval: Duration,
    aggregator_tx: mpsc::Sender<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>,
) -> Node {
    let mut seed = [0x5B; 32];
    seed[0] ^= idx as u8;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let metrics = MeshMetrics::arc();
    let runner_cfg = RunnerConfig {
        tick_interval: Duration::from_millis(TICK_MS),
        advert_interval,
        root_refresh_interval,
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: Some(metrics.clone()),
        election_mode: Default::default(),
        initial_authorized_roots: Vec::new(),
        aem_tick_interval: Duration::from_secs(300),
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
        metrics,
    }
}

async fn wire_pair(a: &Node, b: &Node) {
    let params = LinkKind::Loopback.default_params();
    a.actor
        .transport()
        .wire_link(
            b.thumb,
            b.actor.mailbox_tx(),
            LinkKind::Loopback,
            params.clone(),
        )
        .await;
    b.actor
        .transport()
        .wire_link(a.thumb, a.actor.mailbox_tx(), LinkKind::Loopback, params)
        .await;
}

/// Advance the sim clock + wall time by `n` ticks of `TICK_MS`.
async fn run_ticks(clock: &FixedClock, n: u64) {
    for _ in 0..n {
        clock.advance(TICK_MS);
        tokio::time::sleep(Duration::from_millis(TICK_MS)).await;
    }
}

/// ADR-0083 behaviours 1–3 in one 2-node run (they share warm-up).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advert_and_root_refresh_follow_their_intervals_and_changes_expedite() {
    // Advert every 20 ticks; root refresh every 10 ticks; tick 20 ms.
    let advert_interval = Duration::from_millis(20 * TICK_MS);
    let root_refresh = Duration::from_millis(10 * TICK_MS);
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xADCE)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let a = spawn_node(
        0,
        &clock,
        nonce_rng.clone(),
        advert_interval,
        root_refresh,
        aggregator_tx.clone(),
    );
    let b = spawn_node(
        1,
        &clock,
        nonce_rng.clone(),
        advert_interval,
        root_refresh,
        aggregator_tx.clone(),
    );
    wire_pair(&a, &b).await;

    // Warm-up: both bootstrap, converge on the lex-min root, and emit
    // their first adverts + the join-driven expedited ones
    // (neighbor_count 0→1 on both; coord root change on the loser).
    run_ticks(&clock, 15).await;

    let (root_node, other) = if a.thumb < b.thumb {
        (&a, &b)
    } else {
        (&b, &a)
    };

    // --- steady-state window: no content changes ---
    let base_emitted: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.peer_advertisements_emitted_total())
        .sum();
    let base_expedited: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.peer_advertisements_expedited_total())
        .sum();
    let base_root_accepted = other.metrics.root_announcements_accepted_total();
    let base_ticks: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.ticks_elapsed_total())
        .sum();

    const WINDOW_TICKS: u64 = 60; // = 3 advert intervals = 6 refresh intervals
    run_ticks(&clock, WINDOW_TICKS).await;

    let window_emitted: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.peer_advertisements_emitted_total())
        .sum::<u64>()
        - base_emitted;
    let window_expedited: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.peer_advertisements_expedited_total())
        .sum::<u64>()
        - base_expedited;
    let window_root_accepted =
        other.metrics.root_announcements_accepted_total() - base_root_accepted;
    let window_ticks: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.ticks_elapsed_total())
        .sum::<u64>()
        - base_ticks;

    // Sanity: the election tick kept running at full rate.
    assert!(
        window_ticks >= WINDOW_TICKS,
        "election ticks should be unaffected by the cadence gating (got {window_ticks})",
    );
    // Behaviour 1: ~3 periodic adverts per node over 3 intervals —
    // NOT one per tick. Allow generous slack for timer wobble.
    assert!(
        (2..=10).contains(&window_emitted),
        "steady-state adverts must follow advert_interval (expected ~6 across \
         both nodes over 3 intervals, got {window_emitted}; per-tick emission \
         would be ~{window_ticks})",
    );
    // Behaviour 3b: the root's periodic refresh bumps root_sequence
    // on the ingesting node, but sequence is excluded from the
    // expedited-content comparison — no expedited adverts in a
    // change-free window.
    assert_eq!(
        window_expedited, 0,
        "root-refresh sequence bumps must not trigger expedited adverts",
    );
    // Behaviour 3a: ~6 root refreshes accepted by the non-root node
    // over 6 refresh intervals — NOT one per tick.
    assert!(
        (3..=15).contains(&window_root_accepted),
        "self-root refresh must follow root_refresh_interval (expected ~6 \
         accepted over the window, got {window_root_accepted}; per-tick \
         refresh would be ~{})",
        WINDOW_TICKS,
    );

    // --- behaviour 2: the first content change after a quiet period
    // expedites within a tick or two. The steady-state window above was
    // change-free and (60 ticks = 1200 ms) longer than the 1 s
    // MIN_EXPEDITED_ADVERT_INTERVAL_MS floor, so this first change is
    // never floored. ---
    let pre_expedited = root_node.metrics.peer_advertisements_expedited_total();
    root_node.actor.runner().set_gateway(true).await;
    run_ticks(&clock, 3).await;
    assert!(
        root_node.metrics.peer_advertisements_expedited_total() > pre_expedited,
        "set_gateway(true) must emit an expedited advert within a tick or two",
    );

    // --- behaviour 2b (ADR-0083 review finding [0]): a SECOND content
    // change inside the 1 s expedited floor is rate-limited, not
    // emitted — a flapping input cannot drive a signed-advert flood.
    // The set_gateway expedite above was ~3 ticks (60 ms) ago, well
    // inside the 1 s floor. ---
    let pre_expedited = root_node.metrics.peer_advertisements_expedited_total();
    let pre_ratelimited = root_node
        .metrics
        .peer_advertisement_expedited_rate_limited_total();
    let mut fed_bytes = [0u8; 16];
    fed_bytes[0] = 0xfd;
    fed_bytes[1] = 0x99;
    fed_bytes[2] = 0xaa;
    fed_bytes[3] = 0xbb;
    let fed_prefix =
        prudent_core::address::Ipv6Prefix::new(fed_bytes, 32).expect("valid ULA prefix");
    root_node
        .actor
        .runner()
        .set_federated_prefixes(vec![fed_prefix])
        .await
        .expect("under MAX_FEDERATED_PREFIXES");
    run_ticks(&clock, 3).await;
    assert_eq!(
        root_node.metrics.peer_advertisements_expedited_total(),
        pre_expedited,
        "a content change within the 1s floor must NOT expedite (finding [0])",
    );
    assert!(
        root_node
            .metrics
            .peer_advertisement_expedited_rate_limited_total()
            > pre_ratelimited,
        "the floored change must be counted as rate-limited, not silently dropped (L11)",
    );

    // --- behaviour 2c: the pending (still-differing) change is not
    // lost. In this config the steady-state advert_interval (400 ms) is
    // shorter than the 1 s floor, so the change is carried by the next
    // *periodic* emit rather than a later expedited one — either way it
    // reaches the wire and the content diff clears. Proof: after a
    // window spanning both the deadline and the floor, the rate-limited
    // counter stops growing (the diff is gone, so no tick re-suppresses
    // it) and the advert count advanced. ---
    let pre_emitted = root_node.metrics.peer_advertisements_emitted_total();
    run_ticks(&clock, 55).await; // 55 * 20ms = 1100ms > both 400ms deadline and 1s floor
    let ratelimited_after_carry = root_node
        .metrics
        .peer_advertisement_expedited_rate_limited_total();
    assert!(
        root_node.metrics.peer_advertisements_emitted_total() > pre_emitted,
        "the pending change must reach the wire (periodic or expedited)",
    );
    run_ticks(&clock, 10).await;
    assert_eq!(
        root_node
            .metrics
            .peer_advertisement_expedited_rate_limited_total(),
        ratelimited_after_carry,
        "once carried, the diff clears — no further rate-limited suppression",
    );

    // --- behaviour 2d: an unchanged follow-up window emits no further
    // expedited adverts. ---
    let settled_expedited: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.peer_advertisements_expedited_total())
        .sum();
    run_ticks(&clock, 25).await;
    let final_expedited: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.peer_advertisements_expedited_total())
        .sum();
    assert_eq!(
        final_expedited, settled_expedited,
        "no content change → no expedited adverts",
    );

    a.actor.shutdown().await;
    b.actor.shutdown().await;
    drop(aggregator_tx);
    let _ = drain.await;
}

/// ADR-0083 behaviour 4: join sync. With the root's steady-state
/// refresh pushed far into the future, a later-joining peer still
/// converges on the real root promptly because the root (and any
/// node) replays its cached signed announcement on `PeerUp`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joining_peer_receives_targeted_root_replay() {
    // Root refresh so slow it never fires during the test: the ONLY
    // way the joiner can learn the root before the refresh is the
    // targeted join replay.
    let advert_interval = Duration::from_millis(20 * TICK_MS);
    let root_refresh = Duration::from_secs(3600);
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x10F1)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let a = spawn_node(
        0,
        &clock,
        nonce_rng.clone(),
        advert_interval,
        root_refresh,
        aggregator_tx.clone(),
    );
    let b = spawn_node(
        1,
        &clock,
        nonce_rng.clone(),
        advert_interval,
        root_refresh,
        aggregator_tx.clone(),
    );

    // Let both bootstrap in isolation (each roots itself and caches
    // its own announcement envelope).
    run_ticks(&clock, 5).await;

    // Join: wiring emits PeerUp on both sides → each replays its
    // cached announcement to the other; the lex-min side's replay
    // wins on the other node.
    wire_pair(&a, &b).await;
    run_ticks(&clock, 10).await;

    let expected_root = a.thumb.min(b.thumb);
    for n in [&a, &b] {
        let snap = n.actor.runner().snapshot();
        assert_eq!(
            snap.elected_root.as_ref().map(|r| r.root_pubkey_thumbprint),
            Some(expected_root),
            "node {} must converge on the lex-min root via the join replay \
             (steady-state refresh is 3600s away)",
            n.thumb.short_hex(),
        );
    }
    // The winning side's replay was consumed; at least one replay
    // happened somewhere (both sides replay — the loser's gets
    // rejected as WorseCandidate, which is fine).
    let replays: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.root_announcements_replayed_total())
        .sum();
    assert!(
        replays >= 1,
        "PeerUp must trigger a targeted root-announcement replay",
    );

    a.actor.shutdown().await;
    b.actor.shutdown().await;
    drop(aggregator_tx);
    let _ = drain.await;
}

/// ADR-0083 behaviour 5 (issue #22): join sync for PeerAdvertisement.
/// With the steady-state advert deadline pushed far into the future, a
/// later-joining peer still gets a peer-table entry for this node
/// promptly — because every node replays its cached signed
/// `PeerAdvertisement` on `PeerUp`, symmetric to the RootAnnouncement
/// replay. Without the replay the joiner would have no entry until the
/// next `advert_interval` (here 3600 s away), which is exactly the
/// same-tick-reconnect gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joining_peer_receives_targeted_advert_replay() {
    // Advert interval so slow it never fires again during the test: the
    // ONLY advert the joiner can receive is the targeted join replay of
    // the envelope each node cached from its first (tick-0) emission.
    let advert_interval = Duration::from_secs(3600);
    let root_refresh = Duration::from_secs(3600);
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xAD22)));
    let (aggregator_tx, mut aggregator_rx) = mpsc::channel(1024);
    let drain = tokio::spawn(async move { while aggregator_rx.recv().await.is_some() {} });

    let a = spawn_node(
        0,
        &clock,
        nonce_rng.clone(),
        advert_interval,
        root_refresh,
        aggregator_tx.clone(),
    );
    let b = spawn_node(
        1,
        &clock,
        nonce_rng.clone(),
        advert_interval,
        root_refresh,
        aggregator_tx.clone(),
    );

    // Bootstrap in isolation: each node emits its first advert on the
    // 0-initialised deadline (with no peers yet, so nothing is received)
    // and caches that signed envelope. The next periodic advert is now
    // 3600 s away.
    run_ticks(&clock, 5).await;

    // Before the join neither node has received any advert (they were
    // isolated), so the peer-table-populating ingest count is zero.
    for n in [&a, &b] {
        assert_eq!(
            n.metrics.peer_advertisements_accepted_total(),
            0,
            "node {} should have ingested no adverts before the join",
            n.thumb.short_hex(),
        );
    }

    // Join: wiring emits PeerUp on both sides → each replays its cached
    // PeerAdvertisement to the other. With the periodic deadline 3600 s
    // out, the replay is the ONLY advert either node can receive.
    wire_pair(&a, &b).await;
    run_ticks(&clock, 10).await;

    // Each node replayed its cached advert to the joiner at least once.
    let replays: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.peer_advertisements_replayed_total())
        .sum();
    assert!(
        replays >= 1,
        "PeerUp must trigger a targeted PeerAdvertisement replay (got {replays})",
    );
    // And it landed: each node ingested the peer's replayed advert, so
    // its peer-table now holds an entry for the other — the gap the fix
    // closes. Absent the replay this would still be 0 (next advert 3600 s
    // away).
    for n in [&a, &b] {
        assert!(
            n.metrics.peer_advertisements_accepted_total() >= 1,
            "node {} must have a peer-table entry from the join replay, \
             not wait out advert_interval (accepted={})",
            n.thumb.short_hex(),
            n.metrics.peer_advertisements_accepted_total(),
        );
    }
    // The replays came from a fresh cache — no stale skips.
    let stale_skips: u64 = [&a, &b]
        .iter()
        .map(|n| n.metrics.peer_advertisement_replay_skipped_stale_total())
        .sum();
    assert_eq!(
        stale_skips, 0,
        "a just-cached advert must not be skipped as stale",
    );

    a.actor.shutdown().await;
    b.actor.shutdown().await;
    drop(aggregator_tx);
    let _ = drain.await;
}
