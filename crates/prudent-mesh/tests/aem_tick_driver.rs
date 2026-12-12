//! AEM tick driver determinism (Phase 3F, ADR-0066 sub-batch 3F.1).
//!
//! Asserts that the production `TreeRunner` spawns a third tick task
//! that ticks the AEM `ReconciliationEngine` at the configured
//! cadence, observable via the `aem_ticks_elapsed_total` metric counter.
//!
//! Runs under both the standard tokio runtime and the deterministic
//! madsim lane via the `#[cfg_attr]` pair (L18: deterministic seeds
//! must reproduce byte-identical behaviour).

use std::sync::Arc;
use std::time::Duration;

use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::routing::election::NonceMaterial;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, RunnerSnapshot, TreeRunner};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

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
        // L26: aem_jitter_ms also caller-supplied (0 here for
        // deterministic test; production would draw from OsRng up to
        // BASELINE_JITTER_MAX_MS).
        NonceMaterial {
            epoch_id,
            aem_jitter_ms: 0,
            advert_jitter_ms: 0,
        }
    })
}

fn spawn_test_node(
    idx: u32,
    aem_tick_interval: Duration,
    clock: &FixedClock,
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    aggregator_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
) -> NodeActor<TreeRunner> {
    let mut seed = [0u8; 32];
    seed[0] = (idx & 0xFF) as u8;
    seed[2] = 0x3F; // distinguish from other test suites
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb: PubkeyThumbprint = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let runner_cfg = RunnerConfig {
        network_gid: prudent_core::address::NetworkGid::new([0; 5]),
        // Use a slow election tick so it doesn't crowd the AEM tick
        // out of the runtime's scheduler in the test window.
        tick_interval: Duration::from_millis(500),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(500),
        root_refresh_interval: Duration::from_millis(500),
        clock: Arc::new(clock.clone()) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: None,
        election_mode: Default::default(),
        initial_authorized_roots: Vec::new(),
        aem_tick_interval,
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 64;
    actor_cfg.report_interval = Duration::from_millis(100);
    actor_cfg.transport_seed = thumb.0;
    NodeActor::spawn(actor_cfg, aggregator_tx)
}

/// The AEM tick task ticks the engine at the configured cadence.
/// Observable via `aem_ticks_elapsed_total` (counter mirroring the
/// existing `ticks_elapsed_total`).
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn aem_tick_task_increments_metric() {
    let clock = FixedClock::new(1_700_000_000_000);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0x3F_3F)));
    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    // 50ms AEM tick → ~5 ticks expected in 250ms wall-clock. Lower bound
    // is `>= 3` — generous enough to absorb a loaded-CI scheduler stutter
    // (≥40% of expected count) while detecting a 2× cadence regression
    // (which would produce ~2-3 ticks instead of ~5 and pass the old
    // `>= 2` bound). Load-bearing assertion remains "the third tick task
    // is wired and ticking at roughly the configured cadence".
    let node = spawn_test_node(
        1,
        Duration::from_millis(50),
        &clock,
        nonce_rng,
        agg_tx.clone(),
    );

    // Wait a few AEM ticks worth of wall-clock time.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let aem_ticks = node.runner().metrics().aem_ticks_elapsed_total();
    assert!(
        aem_ticks >= 3,
        "AEM tick task should have fired at least 3 times in 250ms with a 50ms cadence; got {aem_ticks}",
    );

    // L27 negative invariant: the engine should not have emitted any
    // demerit/disconnect signals — no peer state is populated in 3F.1.
    // The only valid AemOutputs from a clean tick with no peers are
    // `NoChange` (silent) or `Rejected` (logged-trace only). If a
    // `DemeritPeer` fired here that would be a regression — but we
    // can't observe it directly until 3F.3 wires the demerit counters.

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}
