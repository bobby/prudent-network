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
//!    proceeds to register + PeerUp →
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
//!    the other in `QuicPeerLinks` and neither emits PeerUp from
//!    `handle_accepted_connection`.
//!
//! The fixture-builder helpers (Party, build_vc, build_verifier with
//! pre-seeded STH + status bucket) mirror those in `vc_handshake.rs`
//! — duplicated here intentionally rather than factored into
//! `tests/common/` so that this test's L11 visibility assertions
//! remain self-contained. Extracting the shared fixture into a
//! common module is a separate refactor.
//!
//! TODO(extract-to-common): two copies of the ~150-LoC Party /
//! build_vc / build_verifier fixture now live in this tree
//! (`vc_handshake.rs` and here). A third copy is the trigger to
//! move them into `tests/common/admission_fixtures.rs` and drop the
//! duplication — at three copies the savings clear the cost of the
//! shared-module indirection.

#![cfg(all(unix, feature = "daemon", feature = "admission-trust", not(madsim)))]

#[path = "../../prudent-admission/tests/support/content.rs"]
mod content_log;
use prudent_core::transparency::{CheckpointRef, LoggedEnvelope44};
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prudent_core::identity::PubkeyThumbprint;
use tokio::sync::watch;

use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
use prudent_admission::verifier::{InMemoryStatusProvider, TrustedRoot, Verifier};
use prudent_core::address::NetworkGid;
use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::clock::FixedClock;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, MemberVC, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, KeySetTyped, SecretKeyBundle};
use prudent_core::status_list::StatusListBucket;
use prudent_mesh::bootstrap::BootstrapPeer;
use prudent_mesh::daemon::runtime::{run_runtime, AdmissionContext, RevocationSource};
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::PeerEndpoint;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams};
use prudent_mesh::trust::{
    build_file_status_provider, build_file_sth_cache, AdmissionSnapshot, SiteRootPubkey,
    SnapshotBucket, SnapshotSth, TrustMode, VcPresentation, ADMISSION_SNAPSHOT_VERSION,
};
use prudent_mesh::tun::NoOpTunDevice;
use tokio::sync::broadcast;
use tokio::time::timeout;

// ---- constants ----------------------------------------------------------------

const TEST_GID: NetworkGid = NetworkGid([0xE2, 0xE3, 0xE4, 0xE5, 0xE6]);
const NOW_MS: u64 = 1_750_000_000_000;
const VALID_FROM: u64 = 1_700_000_000_000;
const VALID_UNTIL: u64 = 1_900_000_000_000;
const LOG_BYTE: u8 = 0xCC;
const BUCKET_URL: &str = "https://issuer.example/status/0.cbor";

fn log_id() -> LogId {
    LogId([LOG_BYTE; 32])
}

// ---- fixture helpers (mirror vc_handshake.rs) --------------------------------

struct Party {
    did: DidUri,
    typed: KeySetTyped,
    secret: SecretKeyBundle,
    bytes: KeySetBytes,
}

impl Party {
    fn from_seed(seed: u8, host: &str) -> Self {
        let (typed, secret) = derive_keyset_from_seed([seed; 32]);
        let bytes = KeySetBytes::from(&typed);
        let did = DidUri::new(format!("did:web:{host}")).expect("valid DID");
        Self {
            did,
            typed,
            secret,
            bytes,
        }
    }
}

fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked {
        let byte = (*idx / 8) as usize;
        let bit = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit;
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

fn make_bucket(issuer: &Party, revoked: &[u32]) -> StatusListBucket {
    StatusListBucket {
        bucket: 0,
        bucket_url: BUCKET_URL.to_string(),
        issuer_did: issuer.did.clone(),
        size: 1024,
        frozen: false,
        issued_at: NOW_MS,
        valid_until: NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
        generation: u64::from(!revoked.is_empty()),
        bitstring: gzip_bitstring(1024, revoked),
    }
}

fn build_vc(
    vc_id: &[u8; 16],
    subject: &Party,
    issuer: &Party,
    caps: ScopeSet,
    bucket_index: u32,
) -> LoggedEnvelope44 {
    let vc = MemberVC {
        vc_id: *vc_id,
        issuer: issuer.did.clone(),
        subject_pubkey_thumbprint: subject.typed.thumbprint(),
        subject_keys: subject.bytes.clone(),
        capabilities: caps,
        valid_from: VALID_FROM,
        valid_until: VALID_UNTIL,
        status_list_ref: StatusListRef::new(BUCKET_URL.to_string(), 0, bucket_index)
            .expect("URL within cap"),
    };
    let payload = vc.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::MemberVc,
        &issuer.secret.ed25519,
        &issuer.secret.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    content_log::logged(
        HybridEnvelope44 {
            payload,
            signature: sig,
        },
        prudent_core::codec::CosePurpose::MemberVc,
        &issuer.bytes,
        log_id(),
    )
}

fn build_verifier(
    issuer: &Party,
    checkpoint: &CheckpointRef,
    revoked_indices: &[u32],
) -> Arc<Verifier> {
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
    status.insert(BUCKET_URL.to_string(), make_bucket(issuer, revoked_indices));

    Arc::new(Verifier::new(
        vec![TrustedRoot {
            site: issuer.did.clone(),
            root_pubkeys: issuer.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        log_id(),
    ))
}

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

/// Build an admission context plus the revocation-signal sender. The
/// sender drives `run_runtime`'s ADR-0075 sweep task; tests that exercise
/// mid-session eviction keep it and fire revoked thumbprints.
fn admission_ctx_revocable(
    env: &LoggedEnvelope44,
) -> (
    AdmissionContext,
    watch::Sender<Arc<HashSet<PubkeyThumbprint>>>,
) {
    let presentation = VcPresentation {
        vc_cbor: env.encode().expect("envelope encode"),
        chain_cbor: vec![],
        federation_groups_cbor: Vec::new(),
    };
    let (revoked_tx, revoked_rx) = watch::channel(Arc::new(HashSet::new()));
    (
        AdmissionContext {
            local_vc: Arc::new(presentation),
            clock: Arc::new(FixedClock::new(NOW_MS)),
            revoked_rx,
            revoked_tx: revoked_tx.clone(),
            // These tests fire `revoked_tx` directly; no live poll source.
            revocation_source: None,
            admitted_members: Arc::new(Mutex::new(HashMap::new())),
        },
        revoked_tx,
    )
}

/// Admission context for tests that don't exercise revocation. The
/// signal sender is dropped, so the sweep task exits immediately (a
/// no-op) — leaving the connection paths exactly as before ADR-0075.
fn admission_ctx(env: &LoggedEnvelope44) -> AdmissionContext {
    admission_ctx_revocable(env).0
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
        Some(admission_ctx(&alice_env)),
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
        Some(admission_ctx(&bob_env)),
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
        Some(admission_ctx(&alice_env)),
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
        Some(admission_ctx(&bob_env)),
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

/// ADR-0075 / issue #11: mid-session revocation eviction, end-to-end at
/// the daemon level. Two daemons connect under admission gating; once
/// daemon-A has B registered as a direct peer, firing a revocation naming
/// B on A's revocation signal makes A's `run_runtime` sweep task call
/// `TreeRunner::disconnect_revoked`, evicting B and bumping the dedicated
/// `peer_revocation_evicted` counter. In production a `RevocationPoller`
/// drives this signal; here the test does. This closes the loop the
/// runner-level `revocation_eviction.rs` test exercises in isolation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_signal_evicts_connected_peer() {
    const ALICE_SEED: u8 = 0x51;
    const BOB_SEED: u8 = 0x52;
    let issuer = Party::from_seed(0x50, "issuer.evict-e2e.example");
    let alice = Party::from_seed(ALICE_SEED, "alice.evict-e2e.example");
    let bob = Party::from_seed(BOB_SEED, "bob.evict-e2e.example");

    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
    let vc_id = [0xB0u8; 16];
    let mut alice_env = build_vc(&vc_id, &alice, &issuer, mesh_peer.clone(), 10);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer.clone(), 11);
    let checkpoint = content_log::checkpoint(&mut [&mut alice_env, &mut bob_env]);

    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);

    let daemon_a = build_daemon([ALICE_SEED; 32], [0xD2; 32], alice_verifier);
    let daemon_b = build_daemon([BOB_SEED; 32], [0xD4; 32], bob_verifier);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;
    let a_metrics = Arc::clone(&daemon_a.metrics);

    // daemon-A keeps its revocation sender so the test can fire it.
    let (a_ctx, a_revoked_tx) = admission_ctx_revocable(&alice_env);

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
        Some(a_ctx),
        a_shutdown_rx,
    ));

    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("evict-e2e daemon-A".into()),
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
        Some(admission_ctx(&bob_env)),
        b_shutdown_rx,
    ));

    // Wait until A has registered B through the gate.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut connected = false;
    while Instant::now() < deadline {
        if a_metrics.production_peer_connected_total() >= 1 {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "daemon-A never registered B before revocation");
    // Let the PeerUp reach the runner's direct_peers.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Fire a revocation naming B on A's signal.
    a_revoked_tx
        .send(Arc::new(HashSet::from([b_thumb])))
        .expect("A revocation receiver alive");

    // A's sweep must evict B — the dedicated counter bumps.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut evicted = false;
    while Instant::now() < deadline {
        if a_metrics.peer_revocation_evicted_total() >= 1 {
            evicted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        evicted,
        "daemon-A did not evict revoked peer B (peer_revocation_evicted = {})",
        a_metrics.peer_revocation_evicted_total(),
    );

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(8), a_handle).await;
    let _ = timeout(Duration::from_secs(8), b_handle).await;
}

// ---- M4.2b: the RevocationPoller as the production revocation SOURCE ---------

/// Use the strict RFC COSE signing/verification API with the operation-selected
/// expected purpose/context (PROTOCOLS §3.1 / ADR-0090).
fn signed_bucket_envelope_bytes(issuer: &Party, revoked: &[u32]) -> Vec<u8> {
    let payload = make_bucket(issuer, revoked).encode_payload();

    let signature = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::StatusBucket,
        &issuer.secret.ed25519,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    Ed25519Envelope { payload, signature }
        .encode()
        .expect("envelope encode")
}

/// An on-disk-shaped `AdmissionSnapshot` (one signed bucket + matching STH) for
/// the file-backed status source. `revoked` sets the given bucket indices.
fn admission_snapshot_for(
    issuer: &Party,
    checkpoint: &CheckpointRef,
    revoked: &[u32],
) -> AdmissionSnapshot {
    AdmissionSnapshot {
        version: ADMISSION_SNAPSHOT_VERSION,
        log_id: [LOG_BYTE; 32],
        captured_at_ms: NOW_MS,
        buckets: vec![SnapshotBucket {
            url: BUCKET_URL.to_string(),
            envelope_bytes: signed_bucket_envelope_bytes(issuer, revoked),
        }],
        rekor_sth: Some(SnapshotSth {
            tree_size: checkpoint.tree_size,
            root_hash: checkpoint.root_hash,
            observed_at_ms: NOW_MS,
        }),
    }
}

fn site_root_for(issuer: &Party) -> SiteRootPubkey {
    SiteRootPubkey::new(issuer.did.clone(), issuer.bytes.clone())
}

/// M4.2b (ADR-0080 / ADR-0024): the RevocationPoller drives eviction from the
/// LIVE snapshot file — no test-fired `revoked_tx`. Two daemons admit each
/// other; daemon-A runs a poll loop over a file-backed status source. When the
/// operator rewrites the snapshot file to revoke B (out-of-band), A's poll loop
/// detects it against the live file, publishes the delta to the sweep, and
/// evicts B (`peer_revocation_evicted`). This is the production replacement for
/// the dormant `revoked_tx.closed()` holder — the whole point of M4.2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_poll_evicts_via_live_snapshot_file() {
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
    let clear_snapshot = admission_snapshot_for(&issuer, &checkpoint, &[]);
    std::fs::write(&snap_path, clear_snapshot.encode()).expect("write snapshot");
    let alice_verifier = clear_snapshot
        .build_verifier(
            vec![site_root.to_trusted_root()],
            build_file_status_provider(
                &snap_path,
                prudent_admission::verifier::StatusHistory::in_memory(
                    prudent_mesh::trust::admission_snapshot::pinned_site_key(&site_root).unwrap(),
                ),
            )
            .expect("A file provider"),
            build_file_sth_cache(&snap_path),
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
    let a_metrics = Arc::clone(&daemon_a.metrics);

    // daemon-A AdmissionContext WITH a live poll source pointed at the file, at
    // a short interval so the test doesn't wait a full 30 s.
    let (a_revoked_tx, a_revoked_rx) = watch::channel(Arc::new(HashSet::new()));
    let a_ctx = AdmissionContext {
        local_vc: Arc::new(VcPresentation {
            vc_cbor: alice_env.encode().expect("encode"),
            chain_cbor: vec![],
            federation_groups_cbor: Vec::new(),
        }),
        clock: Arc::new(FixedClock::new(NOW_MS)),
        revoked_rx: a_revoked_rx,
        revoked_tx: a_revoked_tx,
        revocation_source: Some(RevocationSource {
            provider: build_file_status_provider(
                &snap_path,
                prudent_admission::verifier::StatusHistory::in_memory(
                    prudent_mesh::trust::admission_snapshot::pinned_site_key(&site_root).unwrap(),
                ),
            )
            .expect("poll provider"),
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
        Arc::new(NoOpTunDevice::new()),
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
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_b.metrics),
        false,
        tokio::sync::watch::channel(false).1,
        Vec::new(),                                // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        Some(admission_ctx(&bob_env)),
        b_shutdown_rx,
    ));

    // Wait until A has admitted B.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut connected = false;
    while Instant::now() < deadline {
        if a_metrics.production_peer_connected_total() >= 1 {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "daemon-A never admitted B before revocation");
    // Let the PeerUp reach direct_peers AND the poll loop register B (while its
    // bucket bit is still clear, so B is in the poller's active set).
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Operator revokes B out-of-band: rewrite the snapshot file with bob's
    // bucket index (11) SET. NO manual `revoked_tx` fire — the POLL LOOP must
    // detect it against the live file and drive the eviction.
    std::fs::write(
        &snap_path,
        admission_snapshot_for(&issuer, &checkpoint, &[11]).encode(),
    )
    .expect("rewrite snapshot");

    // The poll loop must evict B — the dedicated counter bumps.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut evicted = false;
    while Instant::now() < deadline {
        if a_metrics.peer_revocation_evicted_total() >= 1 {
            evicted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        evicted,
        "daemon-A poll loop did not evict revoked peer B via the live file \
         (peer_revocation_evicted = {})",
        a_metrics.peer_revocation_evicted_total(),
    );

    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());
    let _ = timeout(Duration::from_secs(8), a_handle).await;
    let _ = timeout(Duration::from_secs(8), b_handle).await;
}

/// ADR-0077 gateway-authorization gate, wired end-to-end through the DAEMON
/// admission path (#1 fix). daemon-B advertises `is_gateway = true` but its
/// Member-VC grants only `mesh.peer` (no `mesh.gateway`). daemon-A admits B via
/// `handle_accepted_connection`, which now emits `TransportEvent::VcGatewayAuthorization
/// { thumb: B, authorized: false }` into the runner — so when B's advert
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
        Some(admission_ctx(&alice_env)),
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
        Some(admission_ctx(&bob_env)),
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
/// which emits `TransportEvent::VcFederationAuthorization { thumb: B,
/// authorized: false }` into the runner — so when B's advert arrives, A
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
        Some(admission_ctx(&alice_env)),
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
        Some(admission_ctx(&bob_env)),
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
