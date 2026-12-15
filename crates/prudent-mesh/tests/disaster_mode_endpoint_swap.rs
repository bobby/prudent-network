//! QUIC `PeerEndpoint` ↔ runner `TrustMode` swap tests (Phase 3E, ADR-0063).
//!
//! # Scope
//!
//! Phase 3D (ADR-0062) shipped the runner-side Disaster Mode state machine but
//! left the QUIC `PeerEndpoint`'s `TrustMode` switch as a production wiring
//! task. Phase 3E (ADR-0063) closes that hook point: the runner now publishes
//! `TrustMode::Disaster {..}` to an attached
//! [`prudent_mesh::quic::endpoint::TrustModeHandle`] on
//! `enter_disaster_mode_with_config` and restores the prior mode on
//! `exit_disaster_mode_with_batch`.
//!
//! These tests focus on the *swap mechanic* (the new wiring), not the per-VC
//! verifier behavior under Disaster Mode (already proven by Phase 3D's
//! `cached_snapshot_builds_working_verifier`). The end-to-end QUIC
//! interoperability tests live in `vc_handshake.rs`.
//!
//! # Scenarios
//!
//! 1. `runner_enter_disaster_mode_swaps_endpoint_trust_mode` — happy path:
//!    attached handle → flip → restore.
//! 2. `runner_enter_disaster_mode_with_no_handle_bumps_skipped` — L11 visible
//!    "skipped" path when the runner runs disaster bookkeeping without an
//!    endpoint.
//! 3. `unconditional_exit_after_enter_with_config_restores_endpoint` —
//!    cross-variant: `exit_disaster_mode` (no batch) must still restore the
//!    endpoint that `enter_disaster_mode_with_config` swapped.
//! 4. `vc_negotiate_picks_up_disaster_verifier_after_swap` — end-to-end:
//!    real QUIC handshake; the `vc_negotiate` path loads the post-swap
//!    `TrustMode::Disaster {..}` verifier rather than the pre-swap one.
//! 5. `late_attach_does_not_overwrite_foreign_endpoint_mode` — L27 negative:
//!    attaching a handle *after* `enter_disaster_mode_with_config` and then
//!    calling `exit_disaster_mode_with_batch` does NOT overwrite a foreign
//!    `TrustMode`. The runner declines the restore (no captured prior mode)
//!    rather than demoting `AdmissionGated` to a default.
//!
//! Gated `cfg(not(madsim))` because `aws_lc_rs` / `quinn` use system
//! syscalls that madsim does not intercept (same gating as `vc_handshake.rs`).

#![cfg(all(not(madsim), feature = "admission-trust"))]

#[path = "../../prudent-admission/tests/support/content.rs"]
mod content_log;
use prudent_core::transparency::{CheckpointRef, LoggedEnvelope44};
fn fixture_checkpoint() -> CheckpointRef {
    // Control-state tests without a presented credential need only a cached
    // test root. This fixture makes no content-inclusion claim.
    CheckpointRef {
        tree_size: 1,
        root_hash: [0x88; 32],
    }
}
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
use prudent_admission::verifier::{InMemoryStatusProvider, TrustedRoot, Verifier};
use prudent_core::address::NetworkGid;
use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::clock::{Clock, FixedClock};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{AdmissionAudience, DidUri, MemberVC, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle};
use prudent_core::status_list::StatusListBucket;
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::{accept, connect, PeerEndpoint};
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, RunnerSnapshot, TreeRunner};
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams};
use prudent_mesh::trust::disaster::{
    CachedRekorSth, CachedSnapshot, CachedStatusBucket, DisasterModeConfig, DisasterModeError,
};
use prudent_mesh::trust::{TrustMode, VcPresentation};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

// ── constants ──────────────────────────────────────────────────────────────

const TEST_GID: NetworkGid = NetworkGid([0x3E, 0x3E, 0x3E, 0x3E, 0x3E]);
const NOW_MS: u64 = 1_750_000_000_000;
const VALID_FROM: u64 = 1_700_000_000_000;
const VALID_UNTIL: u64 = 1_900_000_000_000;
const LOG_BYTE: u8 = 0xEE;
const BUCKET_URL: &str = "https://issuer.example/status/0.cbor";

fn audience() -> AdmissionAudience {
    AdmissionAudience::new([0x31; 32]).unwrap()
}

fn log_id() -> LogId {
    LogId([LOG_BYTE; 32])
}

// ── shared helpers ─────────────────────────────────────────────────────────

struct Party {
    did: DidUri,
    keyset_bytes: KeySetBytes,
    secrets: Arc<SecretKeyBundle>,
}

impl Party {
    fn from_seed(seed: u8, host: &str) -> Self {
        let (typed, secrets) = derive_keyset_from_seed([seed; 32]);
        let keyset_bytes = KeySetBytes::from(&typed);
        let did = DidUri::new(format!("did:web:{host}")).expect("valid DID");
        Self {
            did,
            keyset_bytes,
            secrets: Arc::new(secrets),
        }
    }
}

fn gzip_bits(size: u32) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let bits = vec![0u8; bytes_needed];
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

fn make_bucket(issuer_did: &DidUri) -> StatusListBucket {
    StatusListBucket {
        bucket: 0,
        bucket_url: BUCKET_URL.to_string(),
        issuer_did: issuer_did.clone(),
        size: 1024,
        frozen: false,
        issued_at: NOW_MS,
        valid_until: NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
        generation: 0,
        bitstring: gzip_bits(1024),
    }
}

fn build_vc_envelope(
    vc_id: &[u8; 16],
    subject: &Party,
    issuer: &Party,
    caps: ScopeSet,
    bucket_index: u32,
) -> LoggedEnvelope44 {
    let subject_thumb = subject
        .keyset_bytes
        .thumbprint()
        .expect("keyset_bytes has canonical lengths");
    let vc = MemberVC {
        vc_id: *vc_id,
        issuer: issuer.did.clone(),
        subject_pubkey_thumbprint: subject_thumb,
        subject_keys: subject.keyset_bytes.clone(),
        capabilities: caps,
        valid_from: VALID_FROM,
        valid_until: VALID_UNTIL,
        status_list_ref: StatusListRef::new(BUCKET_URL.to_string(), 0, bucket_index)
            .expect("URL within cap"),
    };
    let payload = vc.encode_payload();
    let audience = audience();
    let context = audience.context(prudent_core::codec::CosePurpose::MemberVc);

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        context,
        &issuer.secrets.ed25519,
        &issuer.secrets.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    content_log::logged(
        HybridEnvelope44 {
            payload,
            signature: sig,
        },
        context,
        &issuer.keyset_bytes,
        log_id(),
    )
}

fn build_live_verifier(issuer: &Party, checkpoint: &CheckpointRef) -> Arc<Verifier> {
    let sth_cache = Arc::new(MemorySTHCache::new());
    sth_cache
        .advance(
            &log_id(),
            SignedCheckpoint {
                origin: "test-log".into(),
                tree_size: checkpoint.tree_size,
                root_hash: checkpoint.root_hash,
                note_bytes: vec![],
                observed_at: NOW_MS / 1000,
            },
        )
        .expect("STH advance ok");

    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(BUCKET_URL.to_string(), make_bucket(&issuer.did));

    Arc::new(
        Verifier::new(
            vec![TrustedRoot {
                site: issuer.did.clone(),
                root_pubkeys: issuer.keyset_bytes.clone(),
            }],
            status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
            sth_cache as Arc<dyn STHCache>,
            log_id(),
        )
        .with_admission_audience(audience()),
    )
}

fn build_cached_snapshot(
    issuer: &Party,
    checkpoint: &CheckpointRef,
    captured_at_ms: u64,
) -> CachedSnapshot {
    CachedSnapshot {
        captured_at_ms,
        status_buckets: vec![CachedStatusBucket {
            url: BUCKET_URL.to_string(),
            bucket: make_bucket(&issuer.did),
        }],
        rekor_sth: Some(CachedRekorSth {
            log_id: [LOG_BYTE; 32],
            tree_size: checkpoint.tree_size,
            root_hash: checkpoint.root_hash,
            timestamp_ms: captured_at_ms,
        }),
    }
}

fn live_verifier_endpoint(
    long_term_seed: [u8; 32],
    tls_seed: [u8; 32],
    verifier: Arc<Verifier>,
    metrics: Arc<MeshMetrics>,
) -> PeerEndpoint {
    let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
    let params = HybridCertParams {
        not_before_unix_secs: 1_600_000_000,
        not_after_unix_secs: 1_900_000_000 + 365 * 24 * 60 * 60,
        serial_number: [0x3E; 20],
        tls_mldsa_seed: tls_seed,
    };
    let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params).unwrap();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let required_scope =
        Scope::admission("mesh.peer").expect("mesh.peer is a valid admission scope");
    PeerEndpoint::bind(
        bind,
        bundle,
        TEST_GID,
        TrustMode::AdmissionGated {
            verifier,
            required_scope,
        },
        metrics,
    )
    .unwrap()
}

fn nonce_factory(
    rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
) -> Arc<dyn Fn(u64) -> prudent_mesh::routing::election::NonceMaterial + Send + Sync> {
    use rand_chacha::rand_core::TryRng as _;
    Arc::new(move |_now_ms| {
        let mut epoch_id = [0u8; 16];
        rng.lock()
            .expect("nonce rng poisoned")
            .try_fill_bytes(&mut epoch_id)
            .expect("ChaCha20Rng never fails");
        prudent_mesh::routing::election::NonceMaterial {
            epoch_id,
            aem_jitter_ms: 0,
            advert_jitter_ms: 0,
        }
    })
}

/// Spawn an idle `TreeRunner` with the supplied shared `MeshMetrics` so
/// callers can observe runner-side counters (e.g.,
/// `endpoint_trust_mode_set_to_disaster_total`) from outside the actor.
///
/// `idx` differentiates seed material across concurrently-running tests
/// (each test instantiates its own node with a unique idx).
fn spawn_idle_node(
    idx: u32,
    metrics: Arc<MeshMetrics>,
    agg_tx: mpsc::Sender<TickReport<RunnerSnapshot>>,
) -> NodeActor<TreeRunner> {
    let mut seed = [0u8; 32];
    seed[0] = (idx & 0xFF) as u8;
    seed[1] = 0x3E;
    let (typed, secrets) = derive_keyset_from_seed(seed);
    let thumb = typed.thumbprint();
    let keyset_bytes: KeySetBytes = (&typed).into();
    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        idx as u64 * 0x3E_3E,
    )));
    let runner_cfg = RunnerConfig {
        network_gid: TEST_GID,
        tick_interval: Duration::from_millis(20),
        // ADR-0083: this test predates the cadence decoupling —
        // keep its historical per-tick advert + root-refresh cadence.
        advert_interval: Duration::from_millis(20),
        root_refresh_interval: Duration::from_millis(20),
        clock: Arc::new(clock) as Arc<dyn Clock>,
        mint_nonce: nonce_factory(nonce_rng),
        policy: None,
        metrics: Some(metrics),
        election_mode: Default::default(),
        initial_authorized_roots: vec![],
        aem_tick_interval: Duration::from_millis(50),
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 64;
    actor_cfg.report_interval = Duration::from_millis(50);
    actor_cfg.transport_seed = thumb.0;
    NodeActor::spawn(actor_cfg, agg_tx)
}

fn envelope_to_cbor(env: &LoggedEnvelope44) -> Vec<u8> {
    env.encode().expect("envelope encode ok")
}

// ── tests ──────────────────────────────────────────────────────────────────

/// Happy path: attached handle → enter swaps endpoint → exit restores.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_enter_disaster_mode_swaps_endpoint_trust_mode() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let _vc_id = [0x01u8; 16];
    let live = Arc::new(
        build_live_verifier(&issuer, &fixture_checkpoint())
            .with_status_max_age(std::num::NonZeroU64::new(60_000).unwrap()),
    );

    // Share one MeshMetrics between the endpoint and the runner so we
    // can read the swap counters off either side.
    let metrics = MeshMetrics::arc();
    let endpoint = live_verifier_endpoint(
        [0x20; 32],
        [0x21; 32],
        Arc::clone(&live),
        Arc::clone(&metrics),
    );

    // Sanity: starts in AdmissionGated.
    assert!(matches!(
        &*endpoint.trust_mode(),
        TrustMode::AdmissionGated { .. }
    ));

    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });
    let node = spawn_idle_node(0x20, Arc::clone(&metrics), agg_tx.clone());

    node.runner()
        .attach_endpoint_trust_mode(Some(endpoint.trust_mode_handle()))
        .await
        .expect("attach ok");

    let snapshot = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS - 1_000);
    let disaster_verifier = snapshot.build_verifier(&live).unwrap();
    let pre_disaster = endpoint.trust_mode();
    let mut other = *audience().as_bytes();
    other[31] ^= 1;
    let other_audience = AdmissionAudience::new(other).unwrap();
    let other_root = Party::from_seed(0x11, "issuer.example");
    let unscoped = Verifier::new(
        live.trusted_roots().to_vec(),
        Arc::new(InMemoryStatusProvider::new()),
        Arc::new(MemorySTHCache::new()),
        live.checkpoint_log_id(),
    )
    .with_status_max_age(std::num::NonZeroU64::new(60_000).unwrap());
    assert!(matches!(
        snapshot.build_verifier(&unscoped),
        Err(DisasterModeError::AuthorityPolicyMismatch)
    ));
    for verifier in [
        Arc::new(unscoped),
        Arc::new(live.with_admission_audience(other_audience)),
        Arc::new(
            build_live_verifier(&other_root, &fixture_checkpoint())
                .with_status_max_age(std::num::NonZeroU64::new(60_000).unwrap()),
        ),
        build_live_verifier(&issuer, &fixture_checkpoint()),
    ] {
        assert_eq!(
            node.runner()
                .enter_disaster_mode_with_config(
                    DisasterModeConfig {
                        verifier,
                        cached_snapshot: snapshot.clone(),
                        batch_submitter: None,
                    },
                    NOW_MS,
                )
                .await,
            Err(DisasterModeError::AuthorityPolicyMismatch)
        );
        assert!(!node.runner().is_disaster_mode_active().await);
        assert!(Arc::ptr_eq(&endpoint.trust_mode(), &pre_disaster));
        assert_eq!(metrics.endpoint_trust_mode_set_to_disaster_total(), 0);
    }
    let config = DisasterModeConfig {
        verifier: Arc::clone(&disaster_verifier),
        cached_snapshot: snapshot.clone(),
        batch_submitter: None,
    };

    node.runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect("enter ok");

    // The endpoint's trust mode flipped to Disaster, holding the
    // verifier supplied in the config.
    let after_enter = endpoint.trust_mode();
    match &*after_enter {
        TrustMode::Disaster {
            verifier,
            cached_snapshot,
        } => {
            assert!(
                Arc::ptr_eq(verifier, &disaster_verifier),
                "endpoint should hold the verifier supplied in DisasterModeConfig",
            );
            assert_eq!(cached_snapshot.captured_at_ms, snapshot.captured_at_ms);
        }
        other => panic!("expected TrustMode::Disaster after enter, got {other:?}"),
    }
    assert_eq!(metrics.endpoint_trust_mode_set_to_disaster_total(), 1);
    assert_eq!(metrics.endpoint_trust_mode_restored_total(), 0);
    // L27 negative: handle was attached, so no skips.
    assert_eq!(metrics.endpoint_trust_mode_switch_skipped_total(), 0);

    assert!(node
        .runner()
        .exit_disaster_mode_with_batch(None, NOW_MS)
        .await
        .expect("exit restores endpoint")
        .is_none());

    // The endpoint is restored to the original AdmissionGated mode.
    let after_exit = endpoint.trust_mode();
    match &*after_exit {
        TrustMode::AdmissionGated {
            verifier,
            required_scope,
        } => {
            assert!(
                Arc::ptr_eq(verifier, &live),
                "restored verifier must be the pre-disaster live one",
            );
            assert_eq!(required_scope.as_string(), "mesh.peer");
        }
        other => panic!("expected TrustMode::AdmissionGated after exit, got {other:?}"),
    }
    assert_eq!(metrics.endpoint_trust_mode_set_to_disaster_total(), 1);
    assert_eq!(metrics.endpoint_trust_mode_restored_total(), 1);
    assert_eq!(metrics.endpoint_trust_mode_switch_skipped_total(), 0);

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// Without an attached handle, the disaster state machine still runs and the
/// `endpoint_trust_mode_switch_skipped_total` counter bumps so the
/// no-endpoint configuration is visible from `/metrics` (L11).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_enter_disaster_mode_with_no_handle_bumps_skipped() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let _vc_id = [0x02u8; 16];
    let snapshot = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS - 1_000);
    let disaster_verifier = build_live_verifier(&issuer, &fixture_checkpoint());

    let metrics = MeshMetrics::arc();
    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });
    let node = spawn_idle_node(0x21, Arc::clone(&metrics), agg_tx.clone());
    // Deliberately do NOT call attach_endpoint_trust_mode.

    let config = DisasterModeConfig {
        verifier: disaster_verifier,
        cached_snapshot: snapshot,
        batch_submitter: None,
    };
    node.runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect("enter ok");

    let snapshot2 = node.runner().endpoint_trust_mode_snapshot().await;
    assert!(
        snapshot2.is_none(),
        "no handle attached → no snapshot to fetch"
    );

    assert!(node
        .runner()
        .exit_disaster_mode_with_batch(None, NOW_MS)
        .await
        .expect("exit restores endpoint")
        .is_none());

    // Both enter + exit ran without a handle → skipped == 2,
    // set_to_disaster + restored stay 0.
    assert_eq!(metrics.endpoint_trust_mode_set_to_disaster_total(), 0);
    assert_eq!(metrics.endpoint_trust_mode_restored_total(), 0);
    assert_eq!(metrics.endpoint_trust_mode_switch_skipped_total(), 2);
    // State machine still cleared correctly.
    assert!(!node.runner().is_disaster_mode_active().await);

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// `exit_disaster_mode` (unconditional, no batch) must still restore the
/// endpoint that `enter_disaster_mode_with_config` swapped. Otherwise an
/// operator that chose the lightweight exit path would leave the endpoint
/// stuck in Disaster Mode forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unconditional_exit_after_enter_with_config_restores_endpoint() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let _vc_id = [0x03u8; 16];
    let live = build_live_verifier(&issuer, &fixture_checkpoint());

    let metrics = MeshMetrics::arc();
    let endpoint = live_verifier_endpoint(
        [0x22; 32],
        [0x23; 32],
        Arc::clone(&live),
        Arc::clone(&metrics),
    );

    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });
    let node = spawn_idle_node(0x22, Arc::clone(&metrics), agg_tx.clone());
    node.runner()
        .attach_endpoint_trust_mode(Some(endpoint.trust_mode_handle()))
        .await
        .expect("attach ok");

    let snapshot = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS - 1_000);
    let config = DisasterModeConfig {
        verifier: build_live_verifier(&issuer, &fixture_checkpoint()),
        cached_snapshot: snapshot,
        batch_submitter: None,
    };
    node.runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect("enter ok");
    assert!(matches!(
        &*endpoint.trust_mode(),
        TrustMode::Disaster { .. }
    ));

    // Use the unconditional variant — no batch submission — but the
    // endpoint should still flip back to AdmissionGated.
    node.runner().exit_disaster_mode().await;

    assert!(matches!(
        &*endpoint.trust_mode(),
        TrustMode::AdmissionGated { .. }
    ));
    assert_eq!(metrics.endpoint_trust_mode_restored_total(), 1);

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// Real QUIC handshake: the post-swap `vc_negotiate` path picks up the
/// Disaster Mode verifier rather than the pre-swap AdmissionGated one.
///
/// Both verifiers in this test admit the same VC, so the handshake
/// succeeds in both modes. What we're asserting is the *plumbing*: the
/// `vc_negotiate` call dispatches against whatever `TrustMode` is
/// currently in the endpoint's cell at call time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vc_negotiate_picks_up_disaster_verifier_after_swap() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let alice = Party::from_seed(0x24, "alice.example");
    let bob = Party::from_seed(0x25, "bob.example");

    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let vc_id = [0x04u8; 16];
    let mut alice_env = build_vc_envelope(&vc_id, &alice, &issuer, mesh_peer.clone(), 10);
    let mut bob_env = build_vc_envelope(&vc_id, &bob, &issuer, mesh_peer.clone(), 11);
    let checkpoint = content_log::checkpoint(&mut [&mut alice_env, &mut bob_env]);

    let alice_vc = VcPresentation {
        vc_cbor: envelope_to_cbor(&alice_env),
        chain_cbor: vec![],
        federation_groups_cbor: Vec::new(),
    };
    let bob_vc = VcPresentation {
        vc_cbor: envelope_to_cbor(&bob_env),
        chain_cbor: vec![],
        federation_groups_cbor: Vec::new(),
    };

    let alice_live = build_live_verifier(&issuer, &checkpoint);
    let bob_live = build_live_verifier(&issuer, &checkpoint);

    let alice_metrics = MeshMetrics::arc();
    let bob_metrics = MeshMetrics::arc();
    let alice_ep = live_verifier_endpoint(
        [0x24; 32],
        [0x25; 32],
        Arc::clone(&alice_live),
        Arc::clone(&alice_metrics),
    );
    let bob_ep = live_verifier_endpoint(
        [0x26; 32],
        [0x27; 32],
        Arc::clone(&bob_live),
        Arc::clone(&bob_metrics),
    );

    let bob_addr = bob_ep.local_addr().unwrap();

    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });
    let alice_node = spawn_idle_node(0x24, Arc::clone(&alice_metrics), agg_tx.clone());
    alice_node
        .runner()
        .attach_endpoint_trust_mode(Some(alice_ep.trust_mode_handle()))
        .await
        .expect("attach ok");

    // Flip alice into disaster mode BEFORE the handshake. The disaster
    // verifier is a distinct Arc from the live one; we assert the swap
    // by pointer identity on the loaded mode.
    let snapshot = build_cached_snapshot(&issuer, &checkpoint, NOW_MS - 1_000);
    let alice_disaster_verifier = snapshot.build_verifier(&alice_live).unwrap();
    alice_node
        .runner()
        .enter_disaster_mode_with_config(
            DisasterModeConfig {
                verifier: Arc::clone(&alice_disaster_verifier),
                cached_snapshot: snapshot.clone(),
                batch_submitter: None,
            },
            NOW_MS,
        )
        .await
        .expect("enter ok");

    match &*alice_ep.trust_mode() {
        TrustMode::Disaster { verifier, .. } => {
            assert!(
                Arc::ptr_eq(verifier, &alice_disaster_verifier),
                "alice's endpoint should be in Disaster mode pre-handshake",
            );
        }
        other => panic!("expected Disaster, got {other:?}"),
    }

    let bob_task = tokio::spawn(async move {
        let conn = accept(&bob_ep).await.expect("accept ok").expect("incoming");
        conn.vc_negotiate(
            false,
            &bob_vc,
            prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        )
        .await
    });

    let alice_conn = connect(&alice_ep, bob_addr, "127.0.0.1")
        .await
        .expect("connect ok");
    alice_conn
        .vc_negotiate(
            true,
            &alice_vc,
            prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        )
        .await
        .expect("alice vc_negotiate (disaster mode) accepted");

    bob_task
        .await
        .expect("bob task ok")
        .expect("bob vc_negotiate accepted");

    assert_eq!(alice_metrics.endpoint_trust_mode_set_to_disaster_total(), 1);

    // Now exit. Subsequent handshakes would go back through the live
    // verifier.
    assert!(alice_node
        .runner()
        .exit_disaster_mode_with_batch(None, NOW_MS)
        .await
        .expect("exit restores endpoint")
        .is_none());
    match &*alice_ep.trust_mode() {
        TrustMode::AdmissionGated { verifier, .. } => {
            assert!(
                Arc::ptr_eq(verifier, &alice_live),
                "post-exit verifier must be the pre-disaster live one",
            );
        }
        other => panic!("expected AdmissionGated after exit, got {other:?}"),
    }
    assert_eq!(alice_metrics.endpoint_trust_mode_restored_total(), 1);

    alice_node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// L27 negative invariant: a runner that attaches an endpoint handle
/// *after* `enter_disaster_mode_with_config` must NOT silently overwrite
/// the endpoint's `TrustMode` on `exit_disaster_mode_with_batch`. The
/// runner has no captured prior mode for that endpoint; clobbering it
/// with a default would demote a live `AdmissionGated` to something
/// weaker. The runner declines the restore and the operator sees the
/// imbalance via `(set_to_disaster_total - restored_total) > 0`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_attach_does_not_overwrite_foreign_endpoint_mode() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let _vc_id = [0x05u8; 16];
    let live = build_live_verifier(&issuer, &fixture_checkpoint());

    let metrics = MeshMetrics::arc();
    let endpoint = live_verifier_endpoint(
        [0x28; 32],
        [0x29; 32],
        Arc::clone(&live),
        Arc::clone(&metrics),
    );

    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });
    let node = spawn_idle_node(0x28, Arc::clone(&metrics), agg_tx.clone());
    // Note: NO attach yet.

    let snapshot = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS - 1_000);
    let config = DisasterModeConfig {
        verifier: build_live_verifier(&issuer, &fixture_checkpoint()),
        cached_snapshot: snapshot,
        batch_submitter: None,
    };
    node.runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect("enter ok");

    // The endpoint was NOT touched on enter (no handle attached then).
    assert!(matches!(
        &*endpoint.trust_mode(),
        TrustMode::AdmissionGated { .. }
    ));

    // Late attach.
    node.runner()
        .attach_endpoint_trust_mode(Some(endpoint.trust_mode_handle()))
        .await
        .expect("attach ok");
    assert!(node
        .runner()
        .exit_disaster_mode_with_batch(None, NOW_MS)
        .await
        .expect("exit restores endpoint")
        .is_none());

    // The endpoint must STILL be in AdmissionGated — the runner declined
    // to restore a mode it never captured.
    assert!(matches!(
        &*endpoint.trust_mode(),
        TrustMode::AdmissionGated { .. }
    ));
    assert_eq!(metrics.endpoint_trust_mode_restored_total(), 0);
    // Enter ran without a handle → +1 skipped on the enter side. Exit ran
    // with a handle attached but no captured prior → +1 on the dedicated
    // restore-declined counter (review follow-up: the (set/restored)
    // imbalance reads 0/0 here, which would otherwise mask the wiring
    // fault — the explicit counter is the operator's signal).
    assert_eq!(metrics.endpoint_trust_mode_set_to_disaster_total(), 0);
    assert_eq!(metrics.endpoint_trust_mode_switch_skipped_total(), 1);
    assert_eq!(metrics.endpoint_trust_mode_restore_declined_total(), 1);

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// Phase 3E review follow-up: changing or detaching the attached handle
/// while a `pre_disaster_trust_mode` is captured must be refused with
/// `EndpointHandleChangeForbidden`. Allowing the swap would either write
/// the captured prior to a different endpoint on exit (corrupting it) or
/// strand the original endpoint in `Disaster` (detach). The runner state
/// — including the captured prior and the originally-attached handle —
/// stays intact across the refused attempts so a subsequent exit still
/// restores the original endpoint correctly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_endpoint_trust_mode_refused_while_prior_captured() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let _vc_id = [0x06u8; 16];
    let live = build_live_verifier(&issuer, &fixture_checkpoint());

    let metrics = MeshMetrics::arc();
    let endpoint_a = live_verifier_endpoint(
        [0x2A; 32],
        [0x2B; 32],
        Arc::clone(&live),
        Arc::clone(&metrics),
    );
    // A foreign endpoint we must NOT clobber.
    let endpoint_b = live_verifier_endpoint(
        [0x2C; 32],
        [0x2D; 32],
        Arc::clone(&live),
        Arc::clone(&metrics),
    );

    let (agg_tx, mut agg_rx) = mpsc::channel(8);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });
    let node = spawn_idle_node(0x2A, Arc::clone(&metrics), agg_tx.clone());

    // Attach A and enter — captures A's pre-disaster mode.
    node.runner()
        .attach_endpoint_trust_mode(Some(endpoint_a.trust_mode_handle()))
        .await
        .expect("initial attach ok");

    let snapshot = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS - 1_000);
    let config = DisasterModeConfig {
        verifier: build_live_verifier(&issuer, &fixture_checkpoint()),
        cached_snapshot: snapshot,
        batch_submitter: None,
    };
    node.runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect("enter ok");

    // Snapshot endpoint_b's mode pre-attempt so we can prove it's intact after.
    let b_pre = endpoint_b.trust_mode();

    // Attempt 1: swap to B → refused.
    let err = node
        .runner()
        .attach_endpoint_trust_mode(Some(endpoint_b.trust_mode_handle()))
        .await
        .expect_err("swap mid-disaster must be refused");
    assert!(
        matches!(err, DisasterModeError::EndpointHandleChangeForbidden),
        "expected EndpointHandleChangeForbidden, got {err:?}",
    );

    // L27 belt-and-suspenders: the refused swap must not have cleared
    // the disaster flag (which would imply the captured prior was also
    // dropped and the next exit would silently no-op).
    assert!(node.runner().is_disaster_mode_active().await);

    // Attempt 2: detach → also refused.
    let err = node
        .runner()
        .attach_endpoint_trust_mode(None)
        .await
        .expect_err("detach mid-disaster must be refused");
    assert!(matches!(
        err,
        DisasterModeError::EndpointHandleChangeForbidden
    ));

    // Same L27 check after the second refusal.
    assert!(node.runner().is_disaster_mode_active().await);

    // Both A and B are exactly as before the refused attempts.
    assert!(matches!(
        &*endpoint_a.trust_mode(),
        TrustMode::Disaster { .. }
    ));
    assert!(
        Arc::ptr_eq(&endpoint_b.trust_mode(), &b_pre),
        "endpoint_b's mode must be untouched after the refused attempts",
    );
    // Idempotent attach of the same handle is allowed.
    node.runner()
        .attach_endpoint_trust_mode(Some(endpoint_a.trust_mode_handle()))
        .await
        .expect("same-handle re-attach is allowed");

    // Exit restores A exactly — proves the runner's captured prior was
    // preserved across the refused swap attempts.
    assert!(node
        .runner()
        .exit_disaster_mode_with_batch(None, NOW_MS)
        .await
        .expect("exit restores endpoint")
        .is_none());
    match &*endpoint_a.trust_mode() {
        TrustMode::AdmissionGated { verifier, .. } => {
            assert!(
                Arc::ptr_eq(verifier, &live),
                "post-exit verifier must be the pre-disaster live one",
            );
        }
        other => panic!("expected AdmissionGated after exit, got {other:?}"),
    }
    assert_eq!(metrics.endpoint_trust_mode_set_to_disaster_total(), 1);
    assert_eq!(metrics.endpoint_trust_mode_restored_total(), 1);
    assert_eq!(metrics.endpoint_trust_mode_restore_declined_total(), 0);

    // Now that disaster is over, swapping to B is allowed.
    node.runner()
        .attach_endpoint_trust_mode(Some(endpoint_b.trust_mode_handle()))
        .await
        .expect("swap post-exit is allowed");

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}
