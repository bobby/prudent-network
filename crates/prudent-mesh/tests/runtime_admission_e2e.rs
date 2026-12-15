//! 3-D.3c.4 — two-daemon e2e with the admission gate active.
//!
//! Spawns two `run_runtime` instances in-process under
//! `AdmissionGated` trust mode, pre-seeds the in-process status
//! provider + STH cache with valid entries, and proves both halves of
//! the gate's contract:
//!
//! 1. **Positive path** (`two_daemons_with_valid_vcs_register_peer`):
//!    both daemons present mutually-issued, properly-scoped VCs →
//!    `vc_negotiate` returns `Ok(claim)` on both sides → the gate
//!    proceeds to register + PeerReady →
//!    `production_peer_connected_total` ≥ 1 on both. Every per-
//!    variant `production_vc_negotiation_*_total` counter stays at
//!    zero (negative invariant per L11 + L28: a successful admission
//!    must NOT silently tick a failure counter).
//!
//! 2. **Negative path** (`wrong_scope_vc_blocked_at_gate`): the
//!    initiator (daemon-B's bootstrap connect) holds a VC granting
//!    only `audit.read`, not `mesh.peer`. daemon-A's local verifier
//!    rejects it (`PeerVcInvalid`); daemon-B observes the remote-
//!    side rejection (`PeerRejected`). The gate closes the
//!    connection cleanly with code `1` + reason "vc-rejected" and
//!    bumps the dedicated counters per L28; neither side registers
//!    the other in `QuicPeerLinks` and neither emits PeerReady from
//!    `handle_accepted_connection`.
//!
//! Credential, status and content-log fixtures are shared with the native
//! VC-handshake and connection-ownership tests.

#![cfg(all(unix, feature = "daemon", feature = "admission-trust", not(madsim)))]

#[path = "common/admission_fixtures.rs"]
mod admission_fixtures;
#[path = "../../prudent-admission/tests/support/content.rs"]
mod content_log;
use admission_fixtures::*;
use prudent_core::transparency::LoggedEnvelope44;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prudent_admission::verifier::{
    KnownStatusCeiling, KnownStatusReferences, StatusBucketProvider, StatusError, StatusHistory,
    StatusHistoryId, Verifier, WithdrawalEvidence,
};
use prudent_core::address::{derive_address_rfc4193, NetworkGid};
use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::clock::FixedClock;
use prudent_core::codec::{cose_sign1::Ed25519Envelope, CosePurpose};
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle};
use prudent_core::status_list::StatusListBucket;
use prudent_mesh::bootstrap::BootstrapPeer;
use prudent_mesh::daemon::runtime::{run_runtime, AdmissionContext, RevocationSource};
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::PeerEndpoint;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams};
use prudent_mesh::trust::{
    build_file_status_provider, AdmissionSnapshot, SiteRootPubkey, SnapshotBucket, TrustMode,
    VcPresentation, ADMISSION_SNAPSHOT_VERSION,
};
use prudent_mesh::tun::{MemoryTunDevice, NoOpTunDevice};
use tokio::sync::broadcast;
use tokio::time::timeout;

// ---- constants ----------------------------------------------------------------

const TEST_GID: NetworkGid = NetworkGid([0xE2, 0xE3, 0xE4, 0xE5, 0xE6]);
// ---- daemon scaffolding ------------------------------------------------------

/// One in-process daemon: an AdmissionGated `PeerEndpoint` bound to
/// an ephemeral 127.0.0.1 port, the parts needed to spawn
/// `run_runtime` against it, and a `FixedClock` pinned at `NOW_MS`
/// (matches the VC's `valid_from..valid_until` window).
struct Daemon {
    endpoint: PeerEndpoint,
    metrics: Arc<MeshMetrics>,
    secrets: SecretKeyBundle,
    self_keyset: KeySetBytes,
    thumb: prudent_core::identity::PubkeyThumbprint,
}

/// Build a daemon whose long-term identity is the same seed used to
/// construct the matching `Party` (so the VC signed for that Party
/// is what the daemon presents at the gate). Mirrors
/// `runtime_two_daemons::build_daemon`'s shape — re-derive the keys
/// from the seed rather than try to clone `SecretKeyBundle` (which
/// isn't `Clone`-derivable: ML-DSA / ML-KEM secrets are zeroize-
/// only and the bundle deliberately exposes no copy).
fn build_daemon(long_term_seed: [u8; 32], tls_seed: [u8; 32], verifier: Arc<Verifier>) -> Daemon {
    let (typed, secrets) = derive_keyset_from_seed(long_term_seed);
    let now: u64 = 1_900_000_000;
    let params = HybridCertParams {
        not_before_unix_secs: 1_600_000_000,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_mldsa_seed: tls_seed,
    };
    let bundle =
        build_self_signed_hybrid_cert(&typed, &secrets, TEST_GID, params).expect("cert build");
    let thumb = typed.thumbprint();
    let self_keyset = KeySetBytes::from(&typed);
    let metrics = MeshMetrics::arc();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let required_scope =
        Scope::admission("mesh.peer").expect("mesh.peer is a valid admission scope");
    let endpoint = PeerEndpoint::bind(
        bind,
        bundle,
        TEST_GID,
        TrustMode::AdmissionGated {
            verifier,
            required_scope,
        },
        metrics.clone(),
    )
    .expect("endpoint bind");
    Daemon {
        endpoint,
        metrics,
        secrets,
        self_keyset,
        thumb,
    }
}

fn dump_vc_counters(m: &MeshMetrics) -> String {
    format!(
        "peer_rejected={}, peer_vc_invalid={}, stream={}, codec={}, timeout={}, conn_closed={}",
        m.production_vc_negotiation_peer_rejected_total(),
        m.production_vc_negotiation_peer_vc_invalid_total(),
        m.production_vc_negotiation_stream_failed_total(),
        m.production_vc_negotiation_codec_failed_total(),
        m.production_vc_negotiation_timeout_total(),
        m.production_vc_negotiation_connection_closed_total(),
    )
}

fn admission_ctx(
    env: &LoggedEnvelope44,
    recipient: prudent_core::identity::PubkeyThumbprint,
) -> AdmissionContext {
    AdmissionContext {
        credential_recipients: Arc::new(std::collections::HashSet::from([recipient])),
        recipient_presentations: Arc::new(Default::default()),
        local_vc: Arc::new(VcPresentation {
            vc_cbor: env.encode().expect("envelope encode"),
            chain_cbor: vec![],
            federation_groups_cbor: Vec::new(),
        }),
        clock: prudent_core::clock::DecisionTimeSource::Point(Arc::new(FixedClock::new(NOW_MS))),
        revocation_source: None,
        admitted_members: Arc::new(Mutex::new(HashMap::new())),
    }
}

// ---- tests ------------------------------------------------------------------

/// Positive path. Both daemons present valid, mutually-issued,
/// mesh.peer-scoped VCs. The gate admits both and the existing
/// peer-registration path runs to completion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_daemons_with_valid_vcs_register_peer() {
    // Seeds are shared between the Party (which signs the VC) and
    // the daemon (which derives its long-term TLS identity), so the
    // identity inside the VC matches the cert the gate sees at
    // handshake time.
    const ALICE_SEED: u8 = 0x41;
    const BOB_SEED: u8 = 0x42;
    let issuer = Party::from_seed(0x40, "issuer.admission-e2e.example");
    let alice = Party::from_seed(ALICE_SEED, "alice.admission-e2e.example");
    let bob = Party::from_seed(BOB_SEED, "bob.admission-e2e.example");

    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
    let vc_id = [0xA0u8; 16];

    let mut alice_env = build_vc(&vc_id, &alice, &issuer, mesh_peer.clone(), 10);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer.clone(), 11);
    let checkpoint = content_log::checkpoint(&mut [&mut alice_env, &mut bob_env]);

    // Each daemon gets its own Verifier instance pre-seeded with the
    // same STH + status bucket. Sharing one Arc<Verifier> would also
    // work but builds out closer to the production shape, where each
    // daemon's verifier lives in its own process.
    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);

    let daemon_a = build_daemon([ALICE_SEED; 32], [0xC2; 32], alice_verifier);
    let daemon_b = build_daemon([BOB_SEED; 32], [0xC4; 32], bob_verifier);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;

    // daemon-A: no bootstrap entries (inbound only).
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_a.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&alice_env, b_thumb)),
        a_shutdown_rx,
    ));

    // daemon-B: bootstrap list points at daemon-A.
    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("admission-e2e daemon-A".into()),
    }];
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_b.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&bob_env, a_thumb)),
        b_shutdown_rx,
    ));

    // Poll for mutual peer_connected. The gate has to complete
    // before this counter ticks (handle_accepted_connection bumps it
    // post-gate). 8 s budget — vc_negotiate adds round-trip latency
    // on top of the TLS handshake.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut a_saw = false;
    let mut b_saw = false;
    while Instant::now() < deadline {
        a_saw = daemon_a.metrics.production_peer_connected_total() >= 1;
        b_saw = daemon_b.metrics.production_peer_connected_total() >= 1;
        if a_saw && b_saw {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(
        a_saw,
        "daemon-A never registered a peer through the gate; \
         peer_connected = {}, peer_vc_invalid = {}, peer_rejected = {}, \
         stream_failed = {}, codec_failed = {}, timeout = {}, conn_closed = {}",
        daemon_a.metrics.production_peer_connected_total(),
        daemon_a
            .metrics
            .production_vc_negotiation_peer_vc_invalid_total(),
        daemon_a
            .metrics
            .production_vc_negotiation_peer_rejected_total(),
        daemon_a
            .metrics
            .production_vc_negotiation_stream_failed_total(),
        daemon_a
            .metrics
            .production_vc_negotiation_codec_failed_total(),
        daemon_a.metrics.production_vc_negotiation_timeout_total(),
        daemon_a
            .metrics
            .production_vc_negotiation_connection_closed_total(),
    );
    assert!(
        b_saw,
        "daemon-B never registered a peer through the gate; \
         peer_connected = {}, attempts = {}, failures = {}",
        daemon_b.metrics.production_peer_connected_total(),
        daemon_b
            .metrics
            .production_bootstrap_connect_attempts_total(),
        daemon_b
            .metrics
            .production_bootstrap_connect_failures_total(),
    );

    // Negative invariant (per L11 + L28): a successful admission
    // must NOT silently tick any vc_negotiation failure counter. If
    // any of these are non-zero on a healthy mutual handshake the
    // counter mapping has drifted.
    for (label, count) in [
        (
            "peer_rejected_a",
            daemon_a
                .metrics
                .production_vc_negotiation_peer_rejected_total(),
        ),
        (
            "peer_vc_invalid_a",
            daemon_a
                .metrics
                .production_vc_negotiation_peer_vc_invalid_total(),
        ),
        (
            "stream_failed_a",
            daemon_a
                .metrics
                .production_vc_negotiation_stream_failed_total(),
        ),
        (
            "codec_failed_a",
            daemon_a
                .metrics
                .production_vc_negotiation_codec_failed_total(),
        ),
        (
            "timeout_a",
            daemon_a.metrics.production_vc_negotiation_timeout_total(),
        ),
        (
            "connection_closed_a",
            daemon_a
                .metrics
                .production_vc_negotiation_connection_closed_total(),
        ),
        (
            "peer_rejected_b",
            daemon_b
                .metrics
                .production_vc_negotiation_peer_rejected_total(),
        ),
        (
            "peer_vc_invalid_b",
            daemon_b
                .metrics
                .production_vc_negotiation_peer_vc_invalid_total(),
        ),
        (
            "stream_failed_b",
            daemon_b
                .metrics
                .production_vc_negotiation_stream_failed_total(),
        ),
        (
            "codec_failed_b",
            daemon_b
                .metrics
                .production_vc_negotiation_codec_failed_total(),
        ),
        (
            "timeout_b",
            daemon_b.metrics.production_vc_negotiation_timeout_total(),
        ),
        (
            "connection_closed_b",
            daemon_b
                .metrics
                .production_vc_negotiation_connection_closed_total(),
        ),
    ] {
        assert_eq!(
            count, 0,
            "{label} = {count} on the positive-path handshake; counter \
             must not tick on successful admission"
        );
    }

    // Assert clean shutdown: each runtime must observe the
    // broadcast signal, drain its loops, and return Ok within the
    // 8 s budget. Swallowing the result here would hide a regression
    // where shutdown wedges (e.g. an inbound task stuck on a closed
    // mailbox) or panics (JoinError::Panic).
    a_shutdown_tx
        .send(())
        .expect("daemon-A shutdown broadcast must reach the runtime");
    b_shutdown_tx
        .send(())
        .expect("daemon-B shutdown broadcast must reach the runtime");
    timeout(Duration::from_secs(8), a_handle)
        .await
        .expect("daemon-A did not exit within 8 s of shutdown signal")
        .expect("daemon-A panicked during shutdown")
        .expect("daemon-A run_runtime returned Err on shutdown");
    timeout(Duration::from_secs(8), b_handle)
        .await
        .expect("daemon-B did not exit within 8 s of shutdown signal")
        .expect("daemon-B panicked during shutdown")
        .expect("daemon-B run_runtime returned Err on shutdown");
}

/// Negative path. daemon-B presents a VC granting only `audit.read`
/// (not `mesh.peer`). daemon-A's local verifier rejects it
/// (`PeerVcInvalid`); daemon-B observes the remote-side rejection
/// (`PeerRejected`). The gate closes the connection and BOTH halves
/// of the dedicated counters tick. Neither side registers the other
/// peer in QuicPeerLinks (peer_connected stays at 0 on both sides),
/// and the gate's `Ok(())` return keeps both loops running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_scope_vc_blocked_at_gate() {
    const ALICE_SEED: u8 = 0x51;
    const BOB_SEED: u8 = 0x52;
    let issuer = Party::from_seed(0x50, "issuer.bad-scope-e2e.example");
    let alice = Party::from_seed(ALICE_SEED, "alice.bad-scope-e2e.example");
    let bob = Party::from_seed(BOB_SEED, "bob.bad-scope-e2e.example");

    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
    let wrong_scope = ScopeSet::from_strings(["audit.read"]).expect("scope set");
    let vc_id = [0xB0u8; 16];

    // alice (daemon-A) has the correct scope; bob (daemon-B,
    // initiator) has the wrong scope. The gate runs on both sides:
    // daemon-A's verifier rejects bob's presented VC; daemon-B then
    // sees daemon-A's `VcResult { accepted: false }` and surfaces
    // PeerRejected from its own `vc_negotiate` call.
    let mut alice_env = build_vc(&vc_id, &alice, &issuer, mesh_peer.clone(), 10);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, wrong_scope, 11);
    let checkpoint = content_log::checkpoint(&mut [&mut alice_env, &mut bob_env]);

    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);

    let daemon_a = build_daemon([ALICE_SEED; 32], [0xC6; 32], alice_verifier);
    let daemon_b = build_daemon([BOB_SEED; 32], [0xC8; 32], bob_verifier);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;

    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_a.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&alice_env, b_thumb)),
        a_shutdown_rx,
    ));

    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("bad-scope-e2e daemon-A".into()),
    }];
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_b.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&bob_env, a_thumb)),
        b_shutdown_rx,
    ));

    // Poll directly on the two counters we'll assert on, not on the
    // aggregate sum: an early return that satisfies the sum with
    // two ticks of an unrelated counter (e.g. two `stream_failed`s)
    // would otherwise reach the asserts only to fail there, masking
    // the real shape of the regression behind a misleading message.
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let a_invalid = daemon_a
            .metrics
            .production_vc_negotiation_peer_vc_invalid_total();
        let b_rejected = daemon_b
            .metrics
            .production_vc_negotiation_peer_rejected_total();
        if a_invalid >= 1 && b_rejected >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let a_invalid = daemon_a
        .metrics
        .production_vc_negotiation_peer_vc_invalid_total();
    let b_rejected = daemon_b
        .metrics
        .production_vc_negotiation_peer_rejected_total();
    let b_attempts = daemon_b
        .metrics
        .production_bootstrap_connect_attempts_total();

    assert!(
        a_invalid >= 1,
        "daemon-A never bumped peer_vc_invalid_total; got {a_invalid} (attempts on B = {b_attempts}); \
         full A counters: {}; full B counters: {}",
        dump_vc_counters(&daemon_a.metrics),
        dump_vc_counters(&daemon_b.metrics),
    );
    assert!(
        b_rejected >= 1,
        "daemon-B never bumped peer_rejected_total; got {b_rejected} (attempts on B = {b_attempts}); \
         full A counters: {}; full B counters: {}",
        dump_vc_counters(&daemon_a.metrics),
        dump_vc_counters(&daemon_b.metrics),
    );

    // Critical negative invariants. The gate's correctness depends
    // on these being zero — if either side registered a peer despite
    // the VC rejection, the gate failed open.
    assert_eq!(
        daemon_a.metrics.production_peer_connected_total(),
        0,
        "daemon-A registered a peer despite peer_vc_invalid; the gate failed open"
    );
    assert_eq!(
        daemon_b.metrics.production_peer_connected_total(),
        0,
        "daemon-B registered a peer despite peer_rejected; the gate failed open"
    );

    // The wrong-direction counters must stay at zero — the rejected-
    // bucket attribution is what makes operator alerting meaningful.
    assert_eq!(
        daemon_a
            .metrics
            .production_vc_negotiation_peer_rejected_total(),
        0,
        "daemon-A bumped peer_rejected (we sent VcResult to bob, we didn't receive one)"
    );
    assert_eq!(
        daemon_b
            .metrics
            .production_vc_negotiation_peer_vc_invalid_total(),
        0,
        "daemon-B bumped peer_vc_invalid (we never verified alice's VC — alice rejected us first)"
    );

    // Assert clean shutdown: each runtime must observe the
    // broadcast signal, drain its loops, and return Ok within the
    // 8 s budget. Swallowing the result here would hide a regression
    // where shutdown wedges (e.g. an inbound task stuck on a closed
    // mailbox) or panics (JoinError::Panic).
    a_shutdown_tx
        .send(())
        .expect("daemon-A shutdown broadcast must reach the runtime");
    b_shutdown_tx
        .send(())
        .expect("daemon-B shutdown broadcast must reach the runtime");
    timeout(Duration::from_secs(8), a_handle)
        .await
        .expect("daemon-A did not exit within 8 s of shutdown signal")
        .expect("daemon-A panicked during shutdown")
        .expect("daemon-A run_runtime returned Err on shutdown");
    timeout(Duration::from_secs(8), b_handle)
        .await
        .expect("daemon-B did not exit within 8 s of shutdown signal")
        .expect("daemon-B panicked during shutdown")
        .expect("daemon-B run_runtime returned Err on shutdown");
}

/// A seeded status file for the test log. The verifier has a separate checkpoint cache.
fn admission_snapshot_for(issuer: &Party, bucket: &StatusListBucket) -> AdmissionSnapshot {
    let envelope = Ed25519Envelope::sign(
        bucket.encode_payload(),
        CosePurpose::StatusBucket,
        &issuer.secret.ed25519,
    )
    .expect("COSE payload must fit the profile");
    AdmissionSnapshot {
        version: ADMISSION_SNAPSHOT_VERSION,
        log_id: [LOG_BYTE; 32],
        captured_at_ms: bucket.issued_at,
        buckets: vec![SnapshotBucket {
            url: BUCKET_URL.to_string(),
            envelope_bytes: envelope.encode().expect("envelope encode"),
        }],
    }
}

fn site_root_for(issuer: &Party) -> SiteRootPubkey {
    SiteRootPubkey::new(issuer.did.clone(), issuer.bytes.clone())
}

/// A signed status update from the configured file-backed source closes
/// the live native QUIC connection and halts traffic at both TUN boundaries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_poll_evicts_via_live_snapshot_file() {
    check_snapshot_withdrawal(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_poll_evicts_after_the_retained_revocation_publication_expires() {
    check_snapshot_withdrawal(true).await;
}

// Production history deliberately reports database contention without waiting.
// Serialize the fixture's two history handles so the test exercises signed
// expiry rather than whether a background poll wins the SQLite write lock.
struct CoordinatedStatusProvider {
    provider: Arc<dyn StatusBucketProvider>,
    gate: Arc<Mutex<()>>,
}

impl StatusBucketProvider for CoordinatedStatusProvider {
    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: u64,
    ) -> Result<StatusListBucket, StatusError> {
        let _guard = self.gate.lock().unwrap();
        self.provider.fetch(issuer, reference, now)
    }

    fn retained_withdrawals(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: u64,
    ) -> Result<Option<WithdrawalEvidence>, StatusError> {
        let _guard = self.gate.lock().unwrap();
        self.provider.retained_withdrawals(issuer, reference, now)
    }

    fn check_known(
        &self,
        references: &KnownStatusReferences,
        now: u64,
    ) -> Result<KnownStatusCeiling, StatusError> {
        let _guard = self.gate.lock().unwrap();
        self.provider.check_known(references, now)
    }
}

async fn check_snapshot_withdrawal(expire_before_poll: bool) {
    const ALICE_SEED: u8 = 0x71;
    const BOB_SEED: u8 = 0x72;
    let issuer = Party::from_seed(0x70, "issuer.poll-evict.example");
    let alice = Party::from_seed(ALICE_SEED, "alice.poll-evict.example");
    let bob = Party::from_seed(BOB_SEED, "bob.poll-evict.example");

    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
    let vc_id = [0xB0u8; 16];
    let mut alice_env = build_vc(&vc_id, &alice, &issuer, mesh_peer.clone(), 10);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer.clone(), 11);
    let checkpoint = content_log::checkpoint(&mut [&mut alice_env, &mut bob_env]);

    let site_root = site_root_for(&issuer);

    // daemon-A: FILE-backed verifier + live revocation source. Seed the file
    // with bob's bucket bit (index 11) CLEAR so A admits B initially.
    let dir = tempfile::tempdir().expect("tempdir");
    let snap_path = dir.path().join("admission-snapshot.cbor");
    let history_path = dir.path().join("status.sqlite");
    let history_id = StatusHistoryId::new([0xa9; 32]).unwrap();
    StatusHistory::initialize(&history_path, history_id).unwrap();
    let open_history = || {
        StatusHistory::open_existing(
            &history_path,
            history_id,
            prudent_mesh::trust::admission_snapshot::pinned_site_key(&site_root).unwrap(),
        )
        .unwrap()
    };
    let history = open_history();
    let gate = Arc::new(Mutex::new(()));
    let provider: Arc<dyn StatusBucketProvider> = Arc::new(CoordinatedStatusProvider {
        provider: build_file_status_provider(&snap_path, history).unwrap(),
        gate: gate.clone(),
    });
    let clear_snapshot = admission_snapshot_for(&issuer, &make_bucket(&issuer, &[]));
    std::fs::write(&snap_path, clear_snapshot.encode()).expect("write snapshot");
    let alice_verifier = clear_snapshot
        .build_verifier(
            vec![site_root.to_trusted_root()],
            Arc::clone(&provider),
            checkpoint_cache(&checkpoint),
            NOW_MS,
        )
        .expect("A file-backed verifier");

    // daemon-B: ordinary in-memory verifier (admits A; no revocation source).
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);

    let daemon_a = build_daemon([ALICE_SEED; 32], [0xE2; 32], alice_verifier);
    let daemon_b = build_daemon([BOB_SEED; 32], [0xE4; 32], bob_verifier);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let b_metrics = Arc::clone(&daemon_b.metrics);
    let a_address = derive_address_rfc4193(TEST_GID, &daemon_a.self_keyset).unwrap();
    let b_address = derive_address_rfc4193(TEST_GID, &daemon_b.self_keyset).unwrap();
    let (a_tun, mut a_control) = MemoryTunDevice::new();
    let (b_tun, mut b_control) = MemoryTunDevice::new();
    let packet = |reverse, marker| {
        let (src, dst) = if reverse {
            (b_address, a_address)
        } else {
            (a_address, b_address)
        };
        let mut packet = vec![0; 41];
        packet[0] = 0x60;
        packet[5] = 1;
        packet[6] = 59;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.0);
        packet[24..40].copy_from_slice(&dst.0);
        packet[40] = marker;
        packet
    };
    let a_metrics = Arc::clone(&daemon_a.metrics);

    // daemon-A AdmissionContext WITH a live poll source pointed at the file, at
    // a short interval so the test doesn't wait a full 30 s.
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let a_ctx = AdmissionContext {
        credential_recipients: Arc::new(std::collections::HashSet::from([b_thumb])),
        recipient_presentations: Arc::new(Default::default()),
        local_vc: Arc::new(VcPresentation {
            vc_cbor: alice_env.encode().expect("encode"),
            chain_cbor: vec![],
            federation_groups_cbor: Vec::new(),
        }),
        clock: prudent_core::clock::DecisionTimeSource::Point(clock.clone()),
        revocation_source: Some(RevocationSource {
            provider,
            poll_interval: Duration::from_millis(200),
        }),
        admitted_members: Arc::new(Mutex::new(HashMap::new())),
    };

    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        a_tun,
        Arc::clone(&daemon_a.metrics),
        false,
        tokio::sync::watch::channel(false).1,
        Vec::new(),                                // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(a_ctx),
        a_shutdown_rx,
    ));

    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("poll-evict daemon-A".into()),
    }];
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        b_tun,
        Arc::clone(&daemon_b.metrics),
        false,
        tokio::sync::watch::channel(false).1,
        Vec::new(),                                // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&bob_env, a_thumb)),
        b_shutdown_rx,
    ));

    timeout(Duration::from_secs(8), async {
        while a_metrics.production_peer_connected_total() == 0
            || b_metrics.production_peer_connected_total() == 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both peers must start with a live admitted connection");

    let outbound = packet(false, 1);
    a_control.inject_outbound(outbound.clone()).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), b_control.recv_inbound())
            .await
            .unwrap(),
        Some(outbound)
    );
    let inbound = packet(true, 2);
    b_control.inject_outbound(inbound.clone()).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), a_control.recv_inbound())
            .await
            .unwrap(),
        Some(inbound)
    );

    let updated = dir.path().join("updated.cbor");
    let mut revoked = make_bucket(&issuer, &[11]);
    if expire_before_poll {
        revoked.issued_at = NOW_MS + 1_000;
        revoked.valid_until = revoked.issued_at + 1;
    }
    let publication = admission_snapshot_for(&issuer, &revoked);
    std::fs::write(&updated, publication.encode()).expect("write updated snapshot");
    if expire_before_poll {
        // The issuer's publication is observed through an independent
        // SQLite handle. The native poll only sees it after its short
        // signed interval has ended; the original session is still live.
        let _guard = gate.lock().unwrap();
        let publisher = build_file_status_provider(&updated, open_history()).unwrap();
        publisher
            .fetch(
                &issuer.did,
                &StatusListRef::new(BUCKET_URL, 0, 11).unwrap(),
                revoked.issued_at,
            )
            .unwrap();
        drop(publisher);
        clock.set(revoked.valid_until);
    }
    std::fs::rename(updated, snap_path).expect("publish the complete snapshot");

    timeout(Duration::from_secs(5), async {
        while a_metrics.production_peer_disconnected_total() == 0
            || b_metrics.production_peer_disconnected_total() == 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the status poll must close the native connection at both ends");
    assert_eq!(a_metrics.peer_revocation_evicted_total(), 1);
    if expire_before_poll {
        assert!(a_metrics.revocation_poll_failed_total() > 0);
    } else {
        assert_eq!(a_metrics.revocation_poll_failed_total(), 0);
    }

    let a_drops = a_metrics.forwarding_drop_total();
    let b_drops = b_metrics.forwarding_drop_total();
    a_control.inject_outbound(packet(false, 3)).await.unwrap();
    b_control.inject_outbound(packet(true, 4)).await.unwrap();
    timeout(Duration::from_secs(3), async {
        while a_metrics.forwarding_drop_total() == a_drops
            || b_metrics.forwarding_drop_total() == b_drops
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both outbound loops must process and deny the new packets");
    let (at_a, at_b) = tokio::join!(
        timeout(Duration::from_millis(300), a_control.recv_inbound()),
        timeout(Duration::from_millis(300), b_control.recv_inbound()),
    );
    assert!(
        at_a.is_err() && at_b.is_err(),
        "traffic crossed the retired link"
    );

    a_shutdown_tx.send(()).unwrap();
    b_shutdown_tx.send(()).unwrap();
    timeout(Duration::from_secs(8), a_handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(8), b_handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_session_ends_at_authority_expiry_without_status_polling() {
    session_authority_end(AuthorityEnd::IdleExpiry).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_session_ends_at_authority_expiry_when_status_polling_fails() {
    session_authority_end(AuthorityEnd::ExpiryWithFailedStatus).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_session_ends_on_observed_clock_regression() {
    session_authority_end(AuthorityEnd::ClockRegression).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_session_uses_the_upper_bound_of_authenticated_time() {
    session_authority_end(AuthorityEnd::IntervalExpiry).await;
}

#[derive(Debug)]
struct BoundedClock(Arc<FixedClock>);

impl prudent_core::clock::IntervalClock for BoundedClock {
    fn checked_interval(
        &self,
    ) -> Result<prudent_core::clock::TimeInterval, prudent_core::clock::DecisionTimeError> {
        use prudent_core::clock::{Clock, TimeInterval};
        let upper = self.0.now_ms();
        TimeInterval::new(upper.saturating_sub(5), upper)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthorityEnd {
    IdleExpiry,
    IntervalExpiry,
    ExpiryWithFailedStatus,
    ClockRegression,
}

async fn session_authority_end(scenario: AuthorityEnd) {
    use prudent_admission::verifier::InMemoryStatusProvider;
    use prudent_core::clock::DecisionTimeSource;
    use prudent_mesh::quic::connect;

    let issuer = Party::from_seed(0x60, "issuer.authority.example");
    let alice = Party::from_seed(0x61, "alice.authority.example");
    let bob = Party::from_seed(0x62, "bob.authority.example");
    let scopes = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let mut alice_env = build_vc(&[1; 16], &alice, &issuer, scopes.clone(), 10);
    let mut bob_env = build_vc(&[2; 16], &bob, &issuer, scopes, 11);
    let checkpoint = content_log::checkpoint(&mut [&mut alice_env, &mut bob_env]);
    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    let daemon = build_daemon([0x61; 32], [0x64; 32], verifier.clone());
    let client = build_daemon([0x62; 32], [0x65; 32], verifier);
    let local_address = daemon.endpoint.local_addr().unwrap();
    let dst = derive_address_rfc4193(TEST_GID, &daemon.self_keyset).unwrap();
    let src = derive_address_rfc4193(TEST_GID, &client.self_keyset).unwrap();

    let clock = Arc::new(FixedClock::new(NOW_MS));
    let time = if scenario == AuthorityEnd::IntervalExpiry {
        clock.advance(10);
        DecisionTimeSource::Interval(Arc::new(BoundedClock(clock.clone())))
    } else {
        DecisionTimeSource::Point(clock.clone())
    };
    let mut context = admission_ctx(&alice_env, client.thumb);
    let failed_status = scenario == AuthorityEnd::ExpiryWithFailedStatus;
    context.clock = time.clone();
    context.revocation_source = failed_status.then(|| RevocationSource {
        provider: Arc::new(InMemoryStatusProvider::new()),
        poll_interval: Duration::from_millis(10),
    });
    let admitted = context.admitted_members.clone();
    let (tun, mut packets) = MemoryTunDevice::new();
    let (shutdown, shutdown_rx) = broadcast::channel(4);
    let metrics = daemon.metrics.clone();
    let runtime = tokio::spawn(run_runtime(
        daemon.thumb,
        daemon.self_keyset,
        daemon.secrets,
        Vec::new(),
        None,
        daemon.endpoint,
        tun,
        metrics.clone(),
        false,
        tokio::sync::watch::channel(false).1,
        Vec::new(),
        tokio::sync::watch::channel(Vec::new()).1,
        Some(context),
        shutdown_rx,
    ));

    let connection = timeout(
        Duration::from_secs(5),
        connect(
            &client.endpoint,
            local_address,
            prudent_mesh::daemon::runtime::BOOTSTRAP_SERVER_NAME,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let presentation = VcPresentation {
        vc_cbor: bob_env.encode().unwrap(),
        chain_cbor: vec![],
        federation_groups_cbor: vec![],
    };
    connection
        .vc_negotiate(true, &presentation, time.decision())
        .await
        .unwrap();
    timeout(Duration::from_secs(3), async {
        while metrics.production_peer_connected_total() == 0
            || (failed_status && metrics.revocation_poll_failed_total() == 0)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the connection must be active under the configured source condition");
    let deadline = admitted.lock().unwrap()[&client.thumb].valid_until();
    clock.set(deadline - 1);

    let mut packet = vec![0; 41];
    packet[0] = 0x60;
    packet[5] = 1;
    packet[6] = 59;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.0);
    packet[24..40].copy_from_slice(&dst.0);
    packet[40] = 1;
    connection.send_data(&packet).unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), packets.recv_inbound())
            .await
            .unwrap(),
        Some(packet.clone()),
    );

    match scenario {
        AuthorityEnd::IdleExpiry
        | AuthorityEnd::IntervalExpiry
        | AuthorityEnd::ExpiryWithFailedStatus => clock.set(deadline),
        AuthorityEnd::ClockRegression => clock.set(deadline - 2),
    }
    if scenario != AuthorityEnd::IdleExpiry {
        packet[40] = 2;
        // The peer can attempt to send as its connection is closing.
        let _ = connection.send_data(&packet);
    }
    let close = timeout(Duration::from_secs(3), connection.quinn().closed())
        .await
        .expect("the original decision clock must retire the native connection");
    assert!(
        matches!(close, quinn::ConnectionError::ApplicationClosed(close)
        if close.reason.as_ref() == b"member authority ended")
    );
    assert_eq!(metrics.production_connection_authority_ended_total(), 1);
    assert_eq!(metrics.peer_revocation_evicted_total(), 0);
    assert!(timeout(Duration::from_millis(300), packets.recv_inbound())
        .await
        .is_err());

    shutdown.send(()).unwrap();
    timeout(Duration::from_secs(5), runtime)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// ADR-0077 gateway-authorization gate, wired end-to-end through the DAEMON
/// admission path (#1 fix). daemon-B advertises `is_gateway = true` but its
/// Member-VC grants only `mesh.peer` (no `mesh.gateway`). daemon-A admits B via
/// `handle_accepted_connection`, which now emits `TransportEvent::PeerReady`
/// with `gateway: false` in its verified roles into the runner — so when B's advert
/// arrives, A downgrades the unauthorized `is_gateway` claim
/// (`gateway_claim_unauthorized`).
///
/// This closes the bypass where the daemon path left `vc_gateway_authorization`
/// unpopulated (it was only set by the runner's unused `admit_quic_peer_with_vc`),
/// so an unauthorized peer's self-signed gateway flag was trusted. A single
/// negative assertion suffices: if the event were not emitted the map entry
/// would be absent (no downgrade → fail), and if `authorized` were inverted the
/// entry would be `true` (no downgrade → fail).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_gateway_advert_downgraded() {
    const ALICE_SEED: u8 = 0x81;
    const BOB_SEED: u8 = 0x82;
    let issuer = Party::from_seed(0x80, "issuer.gw-downgrade.example");
    let alice = Party::from_seed(ALICE_SEED, "alice.gw-downgrade.example");
    let bob = Party::from_seed(BOB_SEED, "bob.gw-downgrade.example");

    // Both hold ONLY mesh.peer — crucially, bob has NO mesh.gateway, yet bob
    // will advertise is_gateway = true (gateway flag below).
    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
    let vc_id = [0xC0u8; 16];
    let mut alice_env = build_vc(&vc_id, &alice, &issuer, mesh_peer.clone(), 10);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer.clone(), 11);
    let checkpoint = content_log::checkpoint(&mut [&mut alice_env, &mut bob_env]);

    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let daemon_a = build_daemon([ALICE_SEED; 32], [0xF2; 32], alice_verifier);
    let daemon_b = build_daemon([BOB_SEED; 32], [0xF4; 32], bob_verifier);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let a_metrics = Arc::clone(&daemon_a.metrics);

    // daemon-A: inbound only, not a gateway.
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_a.metrics),
        false,
        tokio::sync::watch::channel(false).1,
        Vec::new(),                                // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&alice_env, b_thumb)),
        a_shutdown_rx,
    ));

    // daemon-B: bootstraps to A and ADVERTISES is_gateway = true (gateway flag
    // + matching startup watch value) despite its VC lacking mesh.gateway.
    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("gw-downgrade daemon-A".into()),
    }];
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_b.metrics),
        true,                                      // B advertises is_gateway = true
        tokio::sync::watch::channel(true).1,       // startup watch value matches
        Vec::new(),                                // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&bob_env, a_thumb)),
        b_shutdown_rx,
    ));

    // A must downgrade B's unauthorized is_gateway advert.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut downgraded = false;
    while Instant::now() < deadline {
        if a_metrics.gateway_claim_unauthorized_total() >= 1 {
            downgraded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        downgraded,
        "daemon-A did not downgrade B's unauthorized is_gateway advert \
         (gateway_claim_unauthorized = {}); the ADR-0077 gate is unwired on the \
         daemon admission path",
        a_metrics.gateway_claim_unauthorized_total(),
    );

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(8), a_handle).await;
    let _ = timeout(Duration::from_secs(8), b_handle).await;
}

/// M5 federation-authorization gate, wired end-to-end through the daemon
/// admission path — the `mesh.federation` mirror of
/// `unauthorized_gateway_advert_downgraded` above. daemon-B advertises a
/// federated prefix but its Member-VC grants only `mesh.peer` (no
/// `mesh.federation`). daemon-A admits B via `handle_accepted_connection`,
/// which emits `TransportEvent::PeerReady` with
/// `federation: false` in its verified roles into the runner — so when B's advert arrives, A
/// clears the unauthorized `federated_prefixes` claim
/// (`federation_claim_unauthorized`) and the forwarder never routes
/// federated traffic toward B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_federation_advert_cleared() {
    const ALICE_SEED: u8 = 0x85;
    const BOB_SEED: u8 = 0x86;
    let issuer = Party::from_seed(0x84, "issuer.fed-clear.example");
    let alice = Party::from_seed(ALICE_SEED, "alice.fed-clear.example");
    let bob = Party::from_seed(BOB_SEED, "bob.fed-clear.example");

    // Both hold ONLY mesh.peer — crucially, bob has NO mesh.federation,
    // yet bob will advertise a federated prefix (run_runtime arg below).
    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
    let vc_id = [0xC4u8; 16];
    let mut alice_env = build_vc(&vc_id, &alice, &issuer, mesh_peer.clone(), 10);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer.clone(), 11);
    let checkpoint = content_log::checkpoint(&mut [&mut alice_env, &mut bob_env]);

    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let daemon_a = build_daemon([ALICE_SEED; 32], [0xF6; 32], alice_verifier);
    let daemon_b = build_daemon([BOB_SEED; 32], [0xF8; 32], bob_verifier);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let a_metrics = Arc::clone(&daemon_a.metrics);

    // daemon-A: inbound only, no federation claim of its own.
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_a.metrics),
        false,
        tokio::sync::watch::channel(false).1,
        Vec::new(),                                // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&alice_env, b_thumb)),
        a_shutdown_rx,
    ));

    // daemon-B: bootstraps to A and ADVERTISES a federated prefix despite
    // its VC lacking mesh.federation.
    let bob_prefix = prudent_core::address::Ipv6Prefix::new(
        [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
    )
    .expect("canonical prefix");
    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("fed-clear daemon-A".into()),
    }];
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_b.metrics),
        false, // not an internet gateway — the federation-only shape
        tokio::sync::watch::channel(false).1,
        vec![bob_prefix], // B's unauthorized federation claim
        tokio::sync::watch::channel(vec![bob_prefix]).1, // no hot-reload (M5.1c)
        Some(admission_ctx(&bob_env, a_thumb)),
        b_shutdown_rx,
    ));

    // A must clear B's unauthorized federated_prefixes claim.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut cleared = false;
    while Instant::now() < deadline {
        if a_metrics.federation_claim_unauthorized_total() >= 1 {
            cleared = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        cleared,
        "daemon-A did not clear B's unauthorized federated_prefixes advert \
         (federation_claim_unauthorized = {}); the M5 gate is unwired on the \
         daemon admission path",
        a_metrics.federation_claim_unauthorized_total(),
    );

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(8), a_handle).await;
    let _ = timeout(Duration::from_secs(8), b_handle).await;
}
