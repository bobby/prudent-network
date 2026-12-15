//! Disaster Mode integration tests (Phase 3D, ADR-0062).
//!
//! # Scope
//!
//! Tests the mesh runner's Disaster Mode state machine and retroactive
//! Rekor batch submission. Uses the sim's loopback transport where a
//! multi-node setup is needed; no live QUIC cluster required.
//!
//! # Scenarios
//!
//! 1. `cached_snapshot_validity_window` — 30-day boundary conditions.
//! 2. `cached_snapshot_cannot_extend_signed_bucket_expiry` — disaster-mode verifier
//!    accepts VCs within the 30-day staleness window.
//! 3. `enter_exit_disaster_mode_metrics` — gauge + counter transitions.
//! 4. `exit_with_batch_submits_retroactively` — full enter→issue→exit lifecycle.
//! 5. `seven_day_partition_and_24h_recovery` *(#[ignore])* — 3-node ring,
//!    7-day simulated partition, disaster issuance, 24-hour recovery.
//!
//! Gate: `cargo test -p prudent-mesh --test disaster_mode --features
//! admission-trust -- --ignored --nocapture`

#![cfg(feature = "admission-trust")]

#[path = "../../prudent-admission/tests/support/content.rs"]
mod content_log;
use prudent_admission::transparency::{ContentLogSubmitter, MemoryContentLog, MemorySTHCache};
use prudent_core::transparency::{CheckpointRef, LoggedEnvelope44};
fn fixture_checkpoint() -> CheckpointRef {
    // Control-state tests without a presented credential need only a cached
    // test root. This fixture makes no content-inclusion claim.
    CheckpointRef {
        tree_size: 1,
        root_hash: [0x88; 32],
    }
}
use std::sync::Arc;
use std::time::Duration;

use prudent_admission::disaster::{build_batch, DisasterIssuer, InMemoryDisasterLog};
use prudent_admission::transparency::LogId;
use prudent_admission::verifier::{InMemoryStatusProvider, TrustedRoot, Verifier, VerifierInput};
use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::clock::{Clock, DecisionTime, FixedClock};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{AdmissionAudience, DidUri, MemberVC, StatusListRef};
use prudent_core::disaster::{
    officer_signing_input, DisasterAuthorization, DisasterOfficerSet, IssuanceTarget, Officer,
    OfficerSig,
};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle};
use prudent_core::status_list::StatusListBucket;
use prudent_mesh::routing::runner::{AdapterConfig, RunnerConfig, TreeRunner};
use prudent_mesh::trust::disaster::{
    CachedRekorSth, CachedSnapshot, CachedStatusBucket, DisasterModeConfig, DisasterModeError,
    MAX_CACHED_STATUS_BUCKETS,
};
use prudent_sim::actor::{NodeActor, NodeActorConfig};
use prudent_sim::aggregator::TickReport;
use prudent_sim::link::LinkKind;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

// ── constants ──────────────────────────────────────────────────────────────

const NOW_MS: u64 = 1_750_000_000_000;
const VALID_FROM: u64 = 1_700_000_000_000;
const VALID_UNTIL: u64 = 1_900_000_000_000;
const LOG_BYTE: u8 = 0xDD;
const BUCKET_URL: &str = "https://issuer.example/status/0.cbor";

fn audience() -> AdmissionAudience {
    AdmissionAudience::new([0x31; 32]).unwrap()
}

fn log_id() -> LogId {
    LogId([LOG_BYTE; 32])
}

// ── helpers ────────────────────────────────────────────────────────────────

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
    use std::io::Write as _;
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
    // (secrets is Arc<SecretKeyBundle>; deref is automatic for field access)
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

fn configured_verifier(issuer: &Party) -> Verifier {
    Verifier::new(
        vec![TrustedRoot {
            site: issuer.did.clone(),
            root_pubkeys: issuer.keyset_bytes.clone(),
        }],
        Arc::new(InMemoryStatusProvider::new()),
        Arc::new(MemorySTHCache::new()),
        log_id(),
    )
    .with_admission_audience(audience())
}

fn build_verifier_from_snapshot(issuer: &Party, snap: &CachedSnapshot) -> Arc<Verifier> {
    snap.build_verifier(&configured_verifier(issuer))
        .expect("snapshot within caps")
}

// ── CachedSnapshot validity ────────────────────────────────────────────────

/// `CachedSnapshot::is_valid_at` boundary: valid exactly at MAX_AGE_MS,
/// expired 1 ms later. (30-day window per `ADMISSION.md §14`.)
#[test]
fn cached_snapshot_validity_window() {
    let snap = CachedSnapshot {
        captured_at_ms: NOW_MS,
        status_buckets: vec![],
        rekor_sth: None,
    };

    assert!(snap.is_valid_at(NOW_MS));
    assert!(!snap.is_valid_at(NOW_MS - 1));
    assert!(snap.is_valid_at(NOW_MS + CachedSnapshot::MAX_AGE_MS - 1));
    assert!(!snap.is_valid_at(NOW_MS + CachedSnapshot::MAX_AGE_MS));
    assert!(!CachedSnapshot {
        captured_at_ms: u64::MAX,
        ..snap.clone()
    }
    .is_valid_at(u64::MAX));
    assert!(!snap.is_valid_at(NOW_MS + CachedSnapshot::MAX_AGE_MS + 1));
    assert_eq!(snap.age_ms(NOW_MS), 0);
    assert_eq!(snap.age_ms(NOW_MS + 1_000), 1_000);
}

/// Disaster checkpoint caching does not widen the signed status lifetime.
/// Complete 30-day outage admission remains gated by #63/#79/#80.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_snapshot_cannot_extend_signed_bucket_expiry() {
    let issuer = Party::from_seed(0xD0, "disaster-issuer.example");
    let subject = Party::from_seed(0xD1, "member.example");
    let vc_id = [0xD1u8; 16];

    // Build a VC signed by the issuer, with subject = issuer (self-issued for
    // simplicity — the verifier checks the signing key, not the subject path).
    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let mut vc_envelope = build_vc_envelope(&vc_id, &subject, &issuer, mesh_peer, 10);
    let checkpoint = content_log::checkpoint(&mut [&mut vc_envelope]);

    let snap = build_cached_snapshot(&issuer, &checkpoint, NOW_MS);
    assert!(snap.is_valid_at(NOW_MS + 25 * 24 * 60 * 60 * 1_000));

    let disaster_verifier = build_verifier_from_snapshot(&issuer, &snap);

    let required_scope = Scope::admission("mesh.peer").expect("valid scope");
    disaster_verifier
        .verify(VerifierInput::new(
            vc_envelope.clone(),
            required_scope.clone(),
            prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        ))
        .expect("fresh signed status is accepted");
    let age_limited = configured_verifier(&issuer)
        .with_status_max_age(std::num::NonZeroU64::new(60_000).unwrap());
    let limited_snapshot = snap.build_verifier(&age_limited).unwrap();
    let at_age_limit = VerifierInput::new(
        vc_envelope.clone(),
        required_scope.clone(),
        FixedClock::new(NOW_MS + 60_000).decision(),
    );
    assert!(disaster_verifier.verify(at_age_limit.clone()).is_ok());
    assert!(matches!(
        limited_snapshot.verify(at_age_limit),
        Err(prudent_admission::verifier::VerifierError::DecisionTime(
            prudent_core::clock::DecisionTimeError::Expired { valid_until, .. }
        )) if valid_until == NOW_MS + 60_000
    ));

    // A fresh-enough disaster checkpoint cannot renew an expired signed bucket.
    let at_25_days = NOW_MS + 25 * 24 * 60 * 60 * 1_000;
    let verifier_input = VerifierInput::new(
        vc_envelope,
        required_scope,
        prudent_core::clock::FixedClock::new(at_25_days).decision(),
    );
    let result = disaster_verifier.verify(verifier_input);
    assert!(
        matches!(
            result,
            Err(prudent_admission::verifier::VerifierError::StatusBucket(
                prudent_core::status_list::StatusListBucketError::Expired { .. }
            ))
        ),
        "disaster mode must not override signed status expiry: {result:?}",
    );
}

// ── Runner helper ──────────────────────────────────────────────────────────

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

fn spawn_test_node(
    idx: u32,
    clock: &FixedClock,
    nonce_rng: Arc<std::sync::Mutex<ChaCha20Rng>>,
    aggregator_tx: mpsc::Sender<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>,
) -> NodeActor<TreeRunner> {
    let mut seed = [0u8; 32];
    seed[0] ^= (idx & 0xFF) as u8;
    seed[2] = 0xD1;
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
        initial_authorized_roots: vec![],
        aem_tick_interval: Duration::from_millis(50),
    };
    let cfg = AdapterConfig::with_secrets(keyset_bytes, secrets, runner_cfg);
    let mut actor_cfg = NodeActorConfig::<TreeRunner>::for_test(thumb, cfg);
    actor_cfg.mailbox_capacity = 256;
    actor_cfg.report_interval = Duration::from_millis(50);
    actor_cfg.transport_seed = thumb.0;
    NodeActor::spawn(actor_cfg, aggregator_tx)
}

// ── Runner disaster state machine ─────────────────────────────────────────

/// `enter_disaster_mode` / `exit_disaster_mode` (unconditional) flip the
/// `disaster_mode_active` gauge correctly and do not bump
/// `retroactive_ingestions_completed` (no submitter attached).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enter_exit_disaster_mode_metrics() {
    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xD1_D1)));
    let (agg_tx, mut agg_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node = spawn_test_node(0, &clock, nonce_rng, agg_tx.clone());

    assert!(!node.runner().is_disaster_mode_active().await);
    assert_eq!(node.runner().metrics().disaster_mode_active_gauge(), 0);
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestions_completed_total(),
        0
    );
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestion_failures_total(),
        0
    );

    node.runner()
        .enter_disaster_mode(NOW_MS)
        .await
        .expect("enter ok");
    assert!(node.runner().is_disaster_mode_active().await);
    assert_eq!(node.runner().metrics().disaster_mode_active_gauge(), 1);
    assert_eq!(node.runner().disaster_entered_at_ms().await, Some(NOW_MS));

    node.runner().exit_disaster_mode().await;
    assert!(!node.runner().is_disaster_mode_active().await);
    assert_eq!(node.runner().metrics().disaster_mode_active_gauge(), 0);
    // Unconditional exit: no submitter → counter stays 0.
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestions_completed_total(),
        0
    );
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestion_failures_total(),
        0
    );

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// `enter_disaster_mode_with_config` + `exit_disaster_mode_with_batch` must
/// fire the `MemoryContentLog` and bump `retroactive_ingestions_completed`.
///
/// The batch is assembled via `DisasterIssuer` with a 1-of-1 officer quorum
/// so the test is self-contained.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exit_with_batch_submits_retroactively() {
    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xD2_D2)));
    let (agg_tx, mut agg_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node = spawn_test_node(1, &clock, nonce_rng, agg_tx.clone());

    let issuer = Party::from_seed(0xD2, "disaster-issuer.example");
    let _vc_id = [0xD2u8; 16];
    let snap = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS);
    let verifier = build_verifier_from_snapshot(&issuer, &snap);
    let submitter = Arc::new(MemoryContentLog::new(
        prudent_admission::transparency::LogId([0xAB; 32]),
    ));

    let config = DisasterModeConfig {
        verifier,
        cached_snapshot: snap,
        batch_submitter: Some(Arc::clone(&submitter) as Arc<dyn ContentLogSubmitter>),
    };
    node.runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect("enter ok");
    assert!(node.runner().is_disaster_mode_active().await);
    assert_eq!(node.runner().metrics().disaster_mode_active_gauge(), 1);

    // Build a disaster batch via DisasterIssuer (1-of-1 quorum).
    let envelope = build_minimal_disaster_batch(&issuer, NOW_MS);

    let logged = node
        .runner()
        .exit_disaster_mode_with_batch(Some(&envelope), NOW_MS)
        .await
        .expect("logged exit")
        .expect("audit bundle is returned to caller");
    assert!(!node.runner().is_disaster_mode_active().await);
    assert_eq!(node.runner().metrics().disaster_mode_active_gauge(), 0);
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestions_completed_total(),
        1
    );
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestion_failures_total(),
        0
    );
    assert_eq!(
        submitter.len().expect("model length"),
        1,
        "submitter must have received exactly one batch"
    );
    // The Merkle leaf is the exact blinded canonical entry.
    let receipt = submitter.proof_at_latest(0).expect("submitted inclusion");
    assert_eq!(
        logged.receipt, receipt,
        "caller can retain complete audit evidence"
    );
    assert_eq!(
        receipt.inclusion.checkpoint.root_hash,
        envelope.public_request().leaf_hash()
    );
    assert_eq!(receipt.anchor, envelope.public_request().anchor());

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// Build a signed `HybridEnvelope44` wrapping a minimal closed disaster
/// batch. Uses a 1-of-1 officer quorum so the helper is self-contained.
fn build_minimal_disaster_batch(
    issuer: &Party,
    now_ms: u64,
) -> prudent_admission::transparency::PendingLogged44 {
    let (officer_typed, officer_secrets) = derive_keyset_from_seed([0xD3u8; 32]);
    let officer_set = DisasterOfficerSet {
        site_did: issuer.did.clone(),
        officers: vec![Officer {
            officer_id: "test-officer".to_string(),
            ed25519_pub: officer_typed.ed25519.to_bytes(),
            valid_from: VALID_FROM,
            valid_until: VALID_UNTIL,
        }],
        quorum_m: 1,
        quorum_n: 1,
        issued_at: NOW_MS,
    };

    let log = Arc::new(InMemoryDisasterLog::new());
    let disaster_issuer = DisasterIssuer::new(
        issuer.did.clone(),
        Arc::clone(&issuer.secrets),
        officer_set,
        Arc::clone(&log),
    );
    let round_id = [0xD4u8; 8];
    disaster_issuer
        .open_round(round_id, now_ms, vec![])
        .expect("open round");

    // Issue one credential to a subject.
    let (subject_typed, _) = derive_keyset_from_seed([0xD5u8; 32]);
    let target = IssuanceTarget {
        subject_pubkey_thumbprint: subject_typed.thumbprint().0,
        subject_keys: KeySetBytes::from(&subject_typed),
        capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        valid_from: now_ms,
        valid_until: now_ms + CachedSnapshot::MAX_AGE_MS,
    };
    let issuance_id = [0xD5u8; 16];

    // Build the authorization without signatures first (to get the signing input).
    let auth_for_signing = DisasterAuthorization {
        issuance_id,
        target: target.clone(),
        site_did: issuer.did.clone(),
        round_id,
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let signing_input = officer_signing_input(&auth_for_signing);
    let officer_sig_bytes =
        prudent_core::crypto::primitives::sign_ed25519(&officer_secrets.ed25519, &signing_input);
    let officer_sig = OfficerSig {
        officer_id: "test-officer".to_string(),
        ed25519_sig: officer_sig_bytes,
    };

    disaster_issuer
        .record_issuance(
            issuance_id,
            target,
            vec![officer_sig],
            vec![],
            DecisionTime::new(Arc::new(FixedClock::new(now_ms))),
        )
        .expect("record issuance");
    disaster_issuer
        .close_round(now_ms + 1_000, vec![])
        .expect("close round");

    let (_batch, envelope) =
        build_batch(&*log, issuer.did.clone(), &issuer.secrets).expect("build batch");
    prudent_admission::transparency::PendingLogged44::prepare(
        envelope,
        prudent_core::codec::CosePurpose::DisasterBatch,
        &issuer.keyset_bytes,
        LogId([0xAB; 32]),
        prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
        prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
    )
    .expect("prepare batch")
}

// ── Full lifecycle: 7-day partition + 24-hour recovery ────────────────────

/// Full 7-day simulated partition lifecycle using FixedClock (no real-time
/// delay). Three-node ring: all nodes enter disaster mode, one disaster
/// credential is issued, then all exit with retroactive batch submission.
///
/// Gates (per plan, ADR-0062):
/// - No spurious peer disconnections (routing plane is independent of
///   the admission plane).
/// - `retroactive_ingestions_completed = 1` on all nodes.
/// - `disaster_mode_active = 0` on all nodes after recovery.
#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seven_day_partition_and_24h_recovery() {
    const N: usize = 3;
    const SEVEN_DAYS_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
    const ONE_DAY_MS: u64 = 24 * 60 * 60 * 1_000;

    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(
        0x7D_7D_7D,
    )));
    let (agg_tx, mut agg_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(N * 16);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let nodes: Vec<NodeActor<TreeRunner>> = (0..N as u32)
        .map(|i| spawn_test_node(i + 10, &clock, Arc::clone(&nonce_rng), agg_tx.clone()))
        .collect();

    // Wire ring.
    let params = LinkKind::Loopback.default_params();
    for i in 0..N {
        let next = (i + 1) % N;
        let next_thumb = nodes[next].self_thumb();
        let self_thumb = nodes[i].self_thumb();
        nodes[i]
            .transport()
            .wire_link(
                next_thumb,
                nodes[next].mailbox_tx(),
                LinkKind::Loopback,
                params.clone(),
            )
            .await;
        nodes[next]
            .transport()
            .wire_link(
                self_thumb,
                nodes[i].mailbox_tx(),
                LinkKind::Loopback,
                params.clone(),
            )
            .await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // ── Phase 1: simulate 7-day partition ─────────────────────────────
    clock.advance(SEVEN_DAYS_MS);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let issuer = Party::from_seed(0xD6, "disaster-issuer.example");
    let _vc_id = [0xD6u8; 16];
    // Snapshot captured at the start (before the partition began).
    let snap = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS);

    // ── Phase 2: all nodes enter disaster mode ─────────────────────────
    let submitters: Vec<Arc<MemoryContentLog>> = (0..N)
        .map(|_| {
            Arc::new(MemoryContentLog::new(
                prudent_admission::transparency::LogId([0xAB; 32]),
            ))
        })
        .collect();

    for (i, node) in nodes.iter().enumerate() {
        let verifier = build_verifier_from_snapshot(&issuer, &snap);
        let config = DisasterModeConfig {
            verifier,
            cached_snapshot: snap.clone(),
            batch_submitter: Some(Arc::clone(&submitters[i]) as Arc<dyn ContentLogSubmitter>),
        };
        node.runner()
            .enter_disaster_mode_with_config(config, NOW_MS + SEVEN_DAYS_MS)
            .await
            .expect("enter ok");
    }
    for node in &nodes {
        assert!(node.runner().is_disaster_mode_active().await);
    }

    // ── Phase 3: issue one disaster credential ─────────────────────────
    let envelope = build_minimal_disaster_batch(&issuer, NOW_MS + SEVEN_DAYS_MS);

    // ── Phase 4: 24-hour recovery ──────────────────────────────────────
    clock.advance(ONE_DAY_MS);
    tokio::time::sleep(Duration::from_millis(50)).await;

    for node in &nodes {
        assert!(node
            .runner()
            .exit_disaster_mode_with_batch(Some(&envelope), NOW_MS)
            .await
            .expect("logged exit")
            .is_some());
    }

    // ── Assertions ────────────────────────────────────────────────────
    for (i, node) in nodes.iter().enumerate() {
        assert!(
            !node.runner().is_disaster_mode_active().await,
            "node {i}: disaster mode must be cleared after exit",
        );
        assert_eq!(
            node.runner().metrics().disaster_mode_active_gauge(),
            0,
            "node {i}: disaster_mode_active gauge must be 0 after recovery",
        );
        assert_eq!(
            node.runner()
                .metrics()
                .retroactive_ingestions_completed_total(),
            1,
            "node {i}: retroactive_ingestions_completed must be 1 after recovery",
        );
        assert_eq!(
            node.runner()
                .metrics()
                .retroactive_ingestion_failures_total(),
            0,
            "node {i}: retroactive_ingestion_failures must remain 0 on the success path",
        );
        assert_eq!(
            submitters[i].len().expect("model length"),
            1,
            "node {i}: submitter must have received one batch"
        );
    }

    // Routing must be intact — the routing plane is independent of the
    // admission plane. Peer connections must survive the partition simulation.
    for (i, node) in nodes.iter().enumerate() {
        let snap = node.snapshot();
        assert!(
            snap.registered_peer_count > 0,
            "node {i}: registered_peer_count dropped to 0 during partition — \
             routing plane must be independent of admission plane",
        );
    }

    for node in nodes {
        node.shutdown().await;
    }
    drop(agg_tx);
    let _ = drain.await;
}

// ── Negative paths (review follow-up) ─────────────────────────────────────

/// A `ContentLogSubmitter` that always returns `Err(EmptyLog)`. Used to verify
/// that the runner bumps the failure counter and clears disaster mode
/// regardless of the submission outcome.
struct FailingContentLogSubmitter;

impl ContentLogSubmitter for FailingContentLogSubmitter {
    fn log_id(&self) -> LogId {
        LogId([0xAB; 32])
    }
    fn submit<'a>(
        &'a self,
        _request: &'a prudent_core::transparency::AnchorRequest,
        _now_secs: u64,
    ) -> prudent_admission::transparency::SubmitFuture<'a> {
        Box::pin(async {
            Err(prudent_admission::transparency::ContentLogError::Transport(
                "synthetic outage".into(),
            ))
        })
    }
}

#[test]
fn snapshot_rejects_a_foreign_checkpoint_log() {
    let issuer = Party::from_seed(0xE0, "checkpoint-issuer.example");
    let mut snapshot = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS);
    snapshot.rekor_sth.as_mut().unwrap().log_id[31] ^= 1;
    assert!(matches!(
        snapshot.build_verifier(&configured_verifier(&issuer)),
        Err(DisasterModeError::CheckpointLogMismatch)
    ));
}

/// `build_verifier` rejects a snapshot with more than
/// [`MAX_CACHED_STATUS_BUCKETS`] entries.
#[test]
fn build_verifier_rejects_oversized_snapshot() {
    let issuer = Party::from_seed(0xE0, "oversize-issuer.example");
    let bucket = CachedStatusBucket {
        url: BUCKET_URL.to_string(),
        bucket: make_bucket(&issuer.did),
    };
    let snap = CachedSnapshot {
        captured_at_ms: NOW_MS,
        status_buckets: (0..MAX_CACHED_STATUS_BUCKETS + 1)
            .map(|_| bucket.clone())
            .collect(),
        rekor_sth: None,
    };

    let result = snap
        .build_verifier(&configured_verifier(&issuer))
        .map(|_| ());
    let err = result.expect_err("must reject");
    match err {
        DisasterModeError::TooManyCachedBuckets { count, max } => {
            assert_eq!(count, MAX_CACHED_STATUS_BUCKETS + 1);
            assert_eq!(max, MAX_CACHED_STATUS_BUCKETS);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

/// `enter_disaster_mode_with_config` rejects a snapshot already past the
/// 30-day window at `now_ms`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enter_rejects_expired_snapshot() {
    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xE1_E1)));
    let (agg_tx, mut agg_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node = spawn_test_node(0xE1, &clock, nonce_rng, agg_tx.clone());

    let issuer = Party::from_seed(0xE1, "expired-issuer.example");
    let _vc_id = [0xE1u8; 16];
    let snap = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS);
    // now_ms is 1 ms past the snapshot's 30-day window.
    let now_after_window = NOW_MS + CachedSnapshot::MAX_AGE_MS + 1;
    let verifier = build_verifier_from_snapshot(&issuer, &snap);

    let config = DisasterModeConfig {
        verifier,
        cached_snapshot: snap,
        batch_submitter: None,
    };
    let err = node
        .runner()
        .enter_disaster_mode_with_config(config, now_after_window)
        .await
        .expect_err("must reject expired snapshot");
    match err {
        DisasterModeError::SnapshotExpired { age_ms, max_age_ms } => {
            assert_eq!(age_ms, CachedSnapshot::MAX_AGE_MS + 1);
            assert_eq!(max_age_ms, CachedSnapshot::MAX_AGE_MS);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    // Runner must NOT have flipped the gauge or stored any state.
    assert!(!node.runner().is_disaster_mode_active().await);
    assert_eq!(node.runner().metrics().disaster_mode_active_gauge(), 0);

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// `enter_disaster_mode_with_config` rejects an oversized snapshot at the
/// runner boundary (L7 cap), without flipping the gauge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enter_rejects_oversized_snapshot() {
    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xE2_E2)));
    let (agg_tx, mut agg_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node = spawn_test_node(0xE2, &clock, nonce_rng, agg_tx.clone());

    let issuer = Party::from_seed(0xE2, "oversize-issuer.example");
    let bucket = CachedStatusBucket {
        url: BUCKET_URL.to_string(),
        bucket: make_bucket(&issuer.did),
    };
    let snap = CachedSnapshot {
        captured_at_ms: NOW_MS,
        status_buckets: (0..MAX_CACHED_STATUS_BUCKETS + 1)
            .map(|_| bucket.clone())
            .collect(),
        rekor_sth: None,
    };
    // Build a small verifier so we can construct the config; oversize is
    // a runner-boundary check, not a verifier-construction one (the
    // verifier never sees the bloated snapshot).
    let small_snap = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS);
    let verifier = build_verifier_from_snapshot(&issuer, &small_snap);

    let config = DisasterModeConfig {
        verifier,
        cached_snapshot: snap,
        batch_submitter: None,
    };
    let err = node
        .runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect_err("must reject oversized snapshot");
    match err {
        DisasterModeError::TooManyCachedBuckets { count, max } => {
            assert_eq!(count, MAX_CACHED_STATUS_BUCKETS + 1);
            assert_eq!(max, MAX_CACHED_STATUS_BUCKETS);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(!node.runner().is_disaster_mode_active().await);
    assert_eq!(node.runner().metrics().disaster_mode_active_gauge(), 0);

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// Re-entry into disaster mode is rejected without clobbering
/// `entered_at_ms` or the stored submitter, for both the unconditional
/// `enter_disaster_mode` and the feature-gated `enter_disaster_mode_with_config`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn re_entry_is_rejected() {
    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xE3_E3)));
    let (agg_tx, mut agg_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node = spawn_test_node(0xE3, &clock, nonce_rng, agg_tx.clone());

    // First enter: succeeds.
    node.runner()
        .enter_disaster_mode(NOW_MS)
        .await
        .expect("first enter");
    assert_eq!(node.runner().disaster_entered_at_ms().await, Some(NOW_MS));

    // Second unconditional enter: rejected. entered_at_ms preserved.
    let err = node
        .runner()
        .enter_disaster_mode(NOW_MS + 5_000)
        .await
        .expect_err("must reject re-entry");
    match err {
        DisasterModeError::AlreadyInDisasterMode { entered_at_ms } => {
            assert_eq!(entered_at_ms, NOW_MS);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(
        node.runner().disaster_entered_at_ms().await,
        Some(NOW_MS),
        "entered_at_ms must not be clobbered by a rejected re-entry",
    );

    // Re-entry with config also rejected, and rejected before we touch state.
    let issuer = Party::from_seed(0xE3, "reentry-issuer.example");
    let snap = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS);
    let verifier = build_verifier_from_snapshot(&issuer, &snap);
    let submitter = Arc::new(MemoryContentLog::new(
        prudent_admission::transparency::LogId([0xAB; 32]),
    ));
    let config = DisasterModeConfig {
        verifier,
        cached_snapshot: snap,
        batch_submitter: Some(Arc::clone(&submitter) as Arc<dyn ContentLogSubmitter>),
    };
    let err = node
        .runner()
        .enter_disaster_mode_with_config(config, NOW_MS + 10_000)
        .await
        .expect_err("must reject re-entry via _with_config too");
    match err {
        DisasterModeError::AlreadyInDisasterMode { entered_at_ms } => {
            assert_eq!(entered_at_ms, NOW_MS);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(node.runner().disaster_entered_at_ms().await, Some(NOW_MS));

    // Exit and re-enter must now succeed.
    node.runner().exit_disaster_mode().await;
    node.runner()
        .enter_disaster_mode(NOW_MS + 20_000)
        .await
        .expect("re-enter after exit");
    assert_eq!(
        node.runner().disaster_entered_at_ms().await,
        Some(NOW_MS + 20_000)
    );
    node.runner().exit_disaster_mode().await;

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// When `ContentLogSubmitter::submit` returns `Err`, the runner must:
///   1. Bump `retroactive_ingestion_failures_total`.
///   2. NOT bump `retroactive_ingestions_completed_total`.
///   3. Clear `disaster_mode_active` (the routing plane cannot stay
///      pinned just because Rekor rejected the batch).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exit_with_failing_submitter_bumps_failure_counter() {
    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xE4_E4)));
    let (agg_tx, mut agg_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node = spawn_test_node(0xE4, &clock, nonce_rng, agg_tx.clone());

    let issuer = Party::from_seed(0xE4, "failing-issuer.example");
    let snap = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS);
    let verifier = build_verifier_from_snapshot(&issuer, &snap);
    let failing: Arc<dyn ContentLogSubmitter> = Arc::new(FailingContentLogSubmitter);
    let config = DisasterModeConfig {
        verifier,
        cached_snapshot: snap,
        batch_submitter: Some(Arc::clone(&failing)),
    };
    node.runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect("enter ok");

    let envelope = build_minimal_disaster_batch(&issuer, NOW_MS);
    assert!(node
        .runner()
        .exit_disaster_mode_with_batch(Some(&envelope), NOW_MS)
        .await
        .is_err());

    assert!(!node.runner().is_disaster_mode_active().await);
    assert_eq!(node.runner().metrics().disaster_mode_active_gauge(), 0);
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestions_completed_total(),
        0,
        "success counter must NOT advance on submitter Err",
    );
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestion_failures_total(),
        1,
        "failure counter must bump on submitter Err (L11)",
    );

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}

/// `exit_disaster_mode` (unconditional variant) must drop any stored
/// submitter so a subsequent `enter_disaster_mode_with_config` starts
/// from a clean slate. Otherwise the original submitter would leak past
/// the operator's "I exited unconditionally" intent and re-fire on the
/// next exit_with_batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unconditional_exit_drops_stored_submitter() {
    let clock = FixedClock::new(NOW_MS);
    let nonce_rng = Arc::new(std::sync::Mutex::new(ChaCha20Rng::seed_from_u64(0xE5_E5)));
    let (agg_tx, mut agg_rx) =
        mpsc::channel::<TickReport<prudent_mesh::routing::runner::RunnerSnapshot>>(32);
    let drain = tokio::spawn(async move { while agg_rx.recv().await.is_some() {} });

    let node = spawn_test_node(0xE5, &clock, nonce_rng, agg_tx.clone());

    let issuer = Party::from_seed(0xE5, "leak-issuer.example");
    let snap = build_cached_snapshot(&issuer, &fixture_checkpoint(), NOW_MS);
    let verifier = build_verifier_from_snapshot(&issuer, &snap);
    let leaked = Arc::new(MemoryContentLog::new(
        prudent_admission::transparency::LogId([0xAB; 32]),
    ));
    let config = DisasterModeConfig {
        verifier,
        cached_snapshot: snap,
        batch_submitter: Some(Arc::clone(&leaked) as Arc<dyn ContentLogSubmitter>),
    };
    node.runner()
        .enter_disaster_mode_with_config(config, NOW_MS)
        .await
        .expect("enter ok");

    // Unconditional exit must drop the stored submitter.
    node.runner().exit_disaster_mode().await;
    assert!(!node.runner().is_disaster_mode_active().await);

    // Re-enter unconditionally (no submitter).
    node.runner()
        .enter_disaster_mode(NOW_MS + 1_000)
        .await
        .expect("re-enter");

    // exit_with_batch with an envelope must NOT fire the previously-leaked submitter.
    let envelope = build_minimal_disaster_batch(&issuer, NOW_MS);
    assert!(node
        .runner()
        .exit_disaster_mode_with_batch(Some(&envelope), NOW_MS)
        .await
        .is_err());

    assert_eq!(
        leaked.len().expect("model length"),
        0,
        "submitter stored in the prior enter_with_config must have been dropped by unconditional exit",
    );
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestions_completed_total(),
        0,
    );
    assert_eq!(
        node.runner()
            .metrics()
            .retroactive_ingestion_failures_total(),
        1, // Explicit batch intent without a configured log is a visible failure.
    );

    node.shutdown().await;
    drop(agg_tx);
    let _ = drain.await;
}
