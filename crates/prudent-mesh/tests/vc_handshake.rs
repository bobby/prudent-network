//! VC handshake integration test (Phase 3A.4, ADR-0059).
//!
//! Two nodes with valid member VCs complete a QUIC handshake and
//! post-handshake VC presentation exchange (stream-0 symmetric protocol).
//!
//! Scenarios covered:
//!   1. `accepts_mutual_valid_vcs` — both sides hold valid mesh-scoped VCs;
//!      both are admitted.
//!   2. `rejects_revoked_vc` — the initiator holds a revoked VC; the
//!      acceptor rejects it and the initiator sees `PeerRejected`.
//!   3. `rejects_wrong_scope_vc` — the initiator holds a VC that does not
//!      grant `mesh.peer`; rejected with `PeerVcInvalid`.
//!
//! Only compiled when the `admission-trust` feature is enabled.
//! Gated `cfg(not(madsim))` because `aws_lc_rs` / `quinn` use
//! `getrandom` internally (L26).

#![cfg(all(not(madsim), feature = "admission-trust"))]

#[path = "../../prudent-admission/tests/support/content.rs"]
mod content_log;
use prudent_core::transparency::{CheckpointRef, LoggedEnvelope44};
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;

use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
use prudent_admission::verifier::{InMemoryStatusProvider, TrustedRoot, Verifier};
use prudent_core::address::NetworkGid;
use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{DidUri, MemberVC, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, KeySetTyped, SecretKeyBundle};
use prudent_core::status_list::StatusListBucket;
use prudent_mesh::quic::{accept, connect, PeerEndpoint};
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams};
use prudent_mesh::trust::{TrustMode, VcPresentation};

// ---- constants ----------------------------------------------------------------

const TEST_GID: NetworkGid = NetworkGid([0x3A, 0x3A, 0x3A, 0x3A, 0x3A]);
const NOW_MS: u64 = 1_750_000_000_000;
const VALID_FROM: u64 = 1_700_000_000_000;
const VALID_UNTIL: u64 = 1_900_000_000_000;
const LOG_BYTE: u8 = 0xCC;
const BUCKET_URL: &str = "https://issuer.example/status/0.cbor";

fn log_id() -> LogId {
    LogId([LOG_BYTE; 32])
}

// ---- helpers ------------------------------------------------------------------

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
        generation: 0,
        bitstring: gzip_bitstring(1024, revoked),
    }
}

/// Build a signed MemberVC envelope for `subject`, issued by `issuer`.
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

/// Build a `Verifier` wired to `issuer` as trusted root.
///
/// The shared model checkpoint commits to distinct signed credentials and
/// is used by both endpoints; a credential UUID alone proves no content.
///
/// `revoked_indices` marks which bucket positions are revoked.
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

/// Build a `PeerEndpoint` in `AdmissionGated` mode.
fn build_endpoint_admission(
    long_term_seed: [u8; 32],
    tls_seed: [u8; 32],
    verifier: Arc<Verifier>,
) -> PeerEndpoint {
    let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
    let params = HybridCertParams {
        not_before_unix_secs: 1_900_000_000,
        not_after_unix_secs: 1_900_000_000 + 365 * 24 * 60 * 60,
        serial_number: [0x3A; 20],
        tls_ed25519_seed: tls_seed,
    };
    let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params).unwrap();
    let metrics = prudent_mesh::metrics::MeshMetrics::arc();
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

fn envelope_to_cbor(env: &LoggedEnvelope44) -> Vec<u8> {
    env.encode().expect("envelope encode ok")
}

// ---- tests --------------------------------------------------------------------

/// Peer-result delivery is a blocking boundary after local verification. The
/// peer sends ordinary valid messages; only the injected local clock advances.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_expiring_while_waiting_for_peer_result_is_not_admitted() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let alice = Party::from_seed(0x20, "alice.example");
    let bob = Party::from_seed(0x30, "bob.example");
    let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let mut a = build_vc(&[1; 16], &alice, &issuer, caps.clone(), 10);
    let mut b = build_vc(&[2; 16], &bob, &issuer, caps, 11);
    let checkpoint = content_log::checkpoint(&mut [&mut a, &mut b]);
    let alice_vc = VcPresentation {
        vc_cbor: envelope_to_cbor(&a),
        chain_cbor: vec![],
        federation_groups_cbor: vec![],
    };
    let bob_vc = VcPresentation {
        vc_cbor: envelope_to_cbor(&b),
        chain_cbor: vec![],
        federation_groups_cbor: vec![],
    };
    let alice_ep = build_endpoint_admission(
        [0x20; 32],
        [0x21; 32],
        build_verifier(&issuer, &checkpoint, &[]),
    );
    let bob_ep = build_endpoint_admission(
        [0x30; 32],
        [0x31; 32],
        build_verifier(&issuer, &checkpoint, &[]),
    );
    let addr = bob_ep.local_addr().unwrap();
    let clock = prudent_core::clock::FixedClock::new(NOW_MS);
    let remote_clock = clock.clone();
    let (release, released) = tokio::sync::oneshot::channel();
    let remote = tokio::spawn(async move {
        let conn = accept(&bob_ep).await.unwrap().unwrap();
        let (mut send, mut recv) = conn.quinn().accept_bi().await.unwrap();
        let mut size = [0; 4];
        recv.read_exact(&mut size).await.unwrap();
        let size = u32::from_le_bytes(size) as usize;
        assert!(size <= prudent_mesh::trust::vc_present::MAX_VC_PRESENTATION_BYTES);
        let mut bytes = vec![0; size];
        recv.read_exact(&mut bytes).await.unwrap();
        VcPresentation::decode(&bytes).unwrap();
        let bytes = bob_vc.encode().unwrap();
        send.write_all(&(bytes.len() as u32).to_le_bytes())
            .await
            .unwrap();
        send.write_all(&bytes).await.unwrap();

        let mut header = [0; 4];
        recv.read_exact(&mut header).await.unwrap();
        let size = u32::from_le_bytes(header) as usize;
        assert!(size <= prudent_mesh::trust::vc_present::MAX_VC_RESULT_BYTES);
        let mut bytes = vec![0; size];
        recv.read_exact(&mut bytes).await.unwrap();
        assert!(
            prudent_mesh::trust::vc_present::VcResult::decode(&bytes)
                .unwrap()
                .accepted,
            "local membership verification must have succeeded before this delay"
        );
        remote_clock.set(NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS);
        let bytes = prudent_mesh::trust::vc_present::VcResult {
            accepted: true,
            error: None,
        }
        .encode();
        send.write_all(&(bytes.len() as u32).to_le_bytes())
            .await
            .unwrap();
        send.write_all(&bytes).await.unwrap();
        send.finish().unwrap();
        let _ = send.stopped().await;
        let _ = released.await;
    });
    let conn = connect(&alice_ep, addr, "127.0.0.1").await.unwrap();
    let result = conn.vc_negotiate(true, &alice_vc, clock.decision()).await;
    let _ = release.send(());
    assert!(matches!(
        result,
        Err(prudent_mesh::trust::TrustError::PeerVcInvalid)
    ));
    remote.await.unwrap();
}

/// Both sides hold valid mesh-scoped VCs issued by the same trusted issuer.
/// Expect mutual admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepts_mutual_valid_vcs() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let alice = Party::from_seed(0x20, "alice.example");
    let bob = Party::from_seed(0x30, "bob.example");

    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).unwrap();

    // Both VCs use vc_id = [0x01; 16] so both verifiers warm the same
    // single-leaf STH root (avoids SameSizeRootMismatch). Different
    // subjects and capabilities are enforced by the subject_keys field.
    let vc_id = [0x01u8; 16];
    let mut alice_env = build_vc(&vc_id, &alice, &issuer, mesh_peer.clone(), 10);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer.clone(), 11);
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

    // Each verifier has its own STH cache warmed for vc_id.
    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);

    let alice_ep = build_endpoint_admission([0x20; 32], [0x21; 32], alice_verifier);
    let bob_ep = build_endpoint_admission([0x30; 32], [0x31; 32], bob_verifier);

    let bob_addr = bob_ep.local_addr().unwrap();
    let alice_metrics = alice_ep.metrics().clone();
    let bob_metrics = bob_ep.metrics().clone();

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
        .expect("alice vc_negotiate accepted");

    bob_task
        .await
        .expect("bob task ok")
        .expect("bob vc_negotiate accepted");

    assert_eq!(alice_metrics.quic_handshakes_succeeded_total(), 1);
    assert_eq!(bob_metrics.quic_handshakes_succeeded_total(), 1);
    assert_eq!(alice_metrics.quic_handshakes_failed_total(), 0);
    assert_eq!(bob_metrics.quic_handshakes_failed_total(), 0);
}

/// Initiator (alice) holds a VC whose status-list bit is revoked.
/// Bob's verifier rejects it; alice sees `PeerRejected`, bob sees `PeerVcInvalid`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_revoked_vc() {
    let issuer = Party::from_seed(0x11, "issuer.example");
    let alice = Party::from_seed(0x21, "alice.example");
    let bob = Party::from_seed(0x31, "bob.example");

    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let vc_id = [0x02u8; 16];

    // Alice's VC is at bucket index 5 (will be revoked on bob's verifier).
    let mut alice_env = build_vc(&vc_id, &alice, &issuer, mesh_peer.clone(), 5);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer.clone(), 6);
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

    // Alice's verifier: index 5 is NOT revoked (bob's VC at index 6 is fine).
    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    // Bob's verifier: index 5 IS revoked (alice's VC is revoked).
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[5]);

    let alice_ep = build_endpoint_admission([0x21; 32], [0x22; 32], alice_verifier);
    let bob_ep = build_endpoint_admission([0x31; 32], [0x32; 32], bob_verifier);

    let bob_addr = bob_ep.local_addr().unwrap();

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
    let alice_result = alice_conn
        .vc_negotiate(
            true,
            &alice_vc,
            prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        )
        .await;
    let bob_result = bob_task.await.expect("bob task ok");

    assert!(
        alice_result.is_err(),
        "alice must be rejected when her VC is revoked: {alice_result:?}",
    );
    assert!(
        bob_result.is_err(),
        "bob must fail when alice's VC is revoked: {bob_result:?}",
    );

    use prudent_mesh::trust::TrustError;
    assert!(
        matches!(alice_result.unwrap_err(), TrustError::PeerRejected { .. }),
        "alice should see PeerRejected (bob rejected our VC)",
    );
    assert!(
        matches!(bob_result.unwrap_err(), TrustError::PeerVcInvalid),
        "bob should see PeerVcInvalid (we rejected alice's revoked VC)",
    );
}

/// Initiator holds a VC granting `audit.read` only — not `mesh.peer`.
/// The acceptor's `required_scope` is `mesh.peer`; expect rejection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_wrong_scope_vc() {
    let issuer = Party::from_seed(0x12, "issuer.example");
    let alice = Party::from_seed(0x22, "alice.example");
    let bob = Party::from_seed(0x32, "bob.example");

    let wrong_scope = ScopeSet::from_strings(["audit.read"]).unwrap();
    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let vc_id = [0x03u8; 16];

    // Alice's VC grants only `audit.read`, not `mesh.peer`.
    let mut alice_env = build_vc(&vc_id, &alice, &issuer, wrong_scope, 10);
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer, 11);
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

    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);

    let alice_ep = build_endpoint_admission([0x22; 32], [0x23; 32], alice_verifier);
    let bob_ep = build_endpoint_admission([0x32; 32], [0x33; 32], bob_verifier);

    let bob_addr = bob_ep.local_addr().unwrap();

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
    let alice_result = alice_conn
        .vc_negotiate(
            true,
            &alice_vc,
            prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        )
        .await;
    let bob_result = bob_task.await.expect("bob task ok");

    assert!(
        alice_result.is_err(),
        "alice with wrong scope must be rejected"
    );
    assert!(
        bob_result.is_err(),
        "bob sees capability mismatch on alice's VC"
    );

    use prudent_mesh::trust::TrustError;
    assert!(
        matches!(alice_result.unwrap_err(), TrustError::PeerRejected { .. }),
        "alice should see PeerRejected",
    );
    assert!(
        matches!(bob_result.unwrap_err(), TrustError::PeerVcInvalid),
        "bob should see PeerVcInvalid (capability mismatch)",
    );
}

/// Initiator's `vc_cbor` is intentional garbage that fails `HybridEnvelope44`
/// decode inside the acceptor's verifier. The fix from the Phase 3A review
/// guarantees that:
///   1. Both sides still receive a `VcResult` (no hang on the second read).
///   2. The negotiation completes well under [`VC_NEGOTIATION_TIMEOUT_MS`].
///   3. The initiator sees `PeerRejected`; the acceptor sees `PeerVcInvalid`.
///
/// Pre-fix this test would have hung the acceptor's second read until its
/// own stream timeout fired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_malformed_vc_envelope_without_hang() {
    let issuer = Party::from_seed(0x13, "issuer.example");
    // Alice has no real VC — her `vc_cbor` is hand-crafted garbage below.
    let bob = Party::from_seed(0x33, "bob.example");

    let mesh_peer = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let vc_id = [0x04u8; 16];

    // Alice's `vc_cbor` is garbage — neither a valid HybridEnvelope44 nor
    // anything the verifier can extract a claim from. `VcPresentation`
    // itself still decodes (it's a 3-field map of bytes); the failure
    // surfaces inside `verify_peer_vc` and exercises the
    // "send-rejection-then-propagate" path on bob's side.
    let mut bob_env = build_vc(&vc_id, &bob, &issuer, mesh_peer, 11);
    let checkpoint = content_log::checkpoint(&mut [&mut bob_env]);
    let alice_vc = VcPresentation {
        vc_cbor: vec![0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE],
        chain_cbor: vec![],
        federation_groups_cbor: Vec::new(),
    };
    let bob_vc = VcPresentation {
        vc_cbor: envelope_to_cbor(&bob_env),
        chain_cbor: vec![],
        federation_groups_cbor: Vec::new(),
    };

    let alice_verifier = build_verifier(&issuer, &checkpoint, &[]);
    let bob_verifier = build_verifier(&issuer, &checkpoint, &[]);

    let alice_ep = build_endpoint_admission([0x23; 32], [0x24; 32], alice_verifier);
    let bob_ep = build_endpoint_admission([0x33; 32], [0x34; 32], bob_verifier);

    let bob_addr = bob_ep.local_addr().unwrap();

    let bob_task = tokio::spawn(async move {
        let conn = accept(&bob_ep).await.expect("accept ok").expect("incoming");
        conn.vc_negotiate(
            false,
            &bob_vc,
            prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        )
        .await
    });

    // Wrap both sides in an external timeout well under
    // VC_NEGOTIATION_TIMEOUT_MS (30 s) so a regression of the
    // send-rejection-before-fail behaviour fails the test fast instead of
    // burning the negotiation timeout.
    let alice_conn = connect(&alice_ep, bob_addr, "127.0.0.1")
        .await
        .expect("connect ok");
    let alice_fut = alice_conn.vc_negotiate(
        true,
        &alice_vc,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    );
    let alice_result = tokio::time::timeout(std::time::Duration::from_secs(5), alice_fut)
        .await
        .expect("alice negotiation must complete within 5 s (no hang)");

    let bob_result = tokio::time::timeout(std::time::Duration::from_secs(5), bob_task)
        .await
        .expect("bob negotiation must complete within 5 s (no hang)")
        .expect("bob task panicked");

    use prudent_mesh::trust::TrustError;
    let alice_err = alice_result.unwrap_err();
    let bob_err = bob_result.unwrap_err();
    assert!(
        matches!(alice_err, TrustError::PeerRejected { .. }),
        "alice (sender of garbage) should see PeerRejected from bob, got: {alice_err:?}",
    );
    // Bob's discriminated rejection is `Codec` for a malformed
    // HybridEnvelope (decode fails before verify); a future change that
    // routes this through the verifier instead would surface
    // PeerVcInvalid. Either is a valid L11 discriminated rejection;
    // both prove bob did NOT hang on its second read.
    assert!(
        matches!(bob_err, TrustError::Codec(_) | TrustError::PeerVcInvalid),
        "bob (receiver) should see Codec or PeerVcInvalid for unparseable envelope, got: {bob_err:?}",
    );
}
