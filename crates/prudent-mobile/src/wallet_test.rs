use std::{
    io::Write as _,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use axum::{http::StatusCode, response::IntoResponse as _, routing::get};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use prudent_admission::{
    issuer::oid4vci::{
        http::{wallet_routes, CredentialMaterial, RequestMaterial, TokenMaterial},
        InMemoryAccessTokenStore, InMemoryPreAuthCodeStore, OID4VCIIssuerBuilder,
    },
    transparency::MemoryContentLog,
    verifier::{SnapshotBucket, ADMISSION_SNAPSHOT_VERSION},
};
use prudent_core::{
    capability::ScopeSet,
    clock::FixedClock,
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{MemberVC, StatusListRef},
    status_list::StatusListBucket,
    transparency::{AnchorEntropy, CommitmentOpening, LoggedEnvelope44},
};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;

use super::*;

#[path = "../../prudent-admission/tests/support/local_tls.rs"]
mod local_tls;
use local_tls::LocalTls;

const DEPLOYMENT: [u8; 32] = [0x21; 32];
const STATUS_AGE_MS: u64 = 30_000;
const NOW: u64 = 1_750_000_000_000;
const ORIGIN: &str = "log.example/mobile-wallet-test";

#[derive(Default)]
struct FixtureMaterial {
    token_requests: AtomicUsize,
    credential_requests: AtomicUsize,
}

impl RequestMaterial for FixtureMaterial {
    fn token(&self) -> Option<TokenMaterial> {
        let offset = u8::try_from(self.token_requests.fetch_add(1, Ordering::SeqCst)).ok()?;
        Some(TokenMaterial {
            access_token: [0x31_u8.checked_add(offset)?; 32],
            nonce: [0x32_u8.checked_add(offset)?; 32],
        })
    }

    fn credential(&self) -> Option<CredentialMaterial> {
        let offset = u8::try_from(self.credential_requests.fetch_add(1, Ordering::SeqCst)).ok()?;
        Some(CredentialMaterial {
            vc_id: [0x33_u8.checked_add(offset)?; 16],
            opening: CommitmentOpening::new([0x34_u8.checked_add(offset)?; 32]),
            anchor_entropy: AnchorEntropy::new([0x35_u8.checked_add(offset)?; 32]),
        })
    }
}

fn signed_note(signer: &signed_note::Ed25519NoteSigner, size: u64, root: [u8; 32]) -> Vec<u8> {
    let body = format!("{ORIGIN}\n{size}\n{}\n", STANDARD.encode(root));
    let mut note = signed_note::Note::new(body.as_bytes(), &[]).expect("checkpoint");
    note.add_sigs(&[signer]).expect("sign synthetic checkpoint");
    note.to_bytes()
}

#[test]
fn mobile_wallet_recovers_pending_credential_after_restart_without_redeeming_again() {
    let server = tokio::runtime::Runtime::new().expect("fixture runtime");
    let tcp = server
        .block_on(TcpListener::bind("127.0.0.1:0"))
        .expect("loopback fixture");
    let address = tcp.local_addr().expect("fixture address");
    let tls_key = rcgen::generate_simple_self_signed(vec![address.ip().to_string()])
        .expect("TLS certificate for fixture");
    let root_der = tls_key.cert.der().to_vec();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![tls_key.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(tls_key.signing_key.serialize_der()).into(),
    )
    .expect("TLS server");
    let listener = LocalTls {
        tcp,
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
    };

    let did = DidUri::new("did:web:issuer.example").expect("fixture issuer");
    let wallet_signer = Arc::new(EnrollmentSigner::new(vec![0xa1; 32]).expect("synthetic member"));
    let issuer_signer = EnrollmentSigner::new(vec![0xa2; 32]).expect("synthetic issuer");
    let issuer_root_keys = issuer_signer.public_keys();
    let status_signing_key = issuer_signer.keys.ed25519.clone();
    let issuer_url = url::Url::parse(&format!("https://{address}/enroll/")).expect("issuer URL");
    let log_key = ed25519_dalek::SigningKey::from_bytes(&[0xa3; 32]);
    let name = signed_note::KeyName::new(ORIGIN.into()).expect("log key name");
    let verifier_key =
        signed_note::new_encoded_ed25519_verifier_key(&name, &log_key.verifying_key());
    let note_signer = Arc::new(signed_note::Ed25519NoteSigner::new(name, log_key));
    let pin = PinnedContentLog::new(ORIGIN.into(), verifier_key.clone()).expect("issued log pin");
    let log = Arc::new(MemoryContentLog::new(pin.id()));
    let issuer = Arc::new(
        OID4VCIIssuerBuilder::new(
            did.clone(),
            AdmissionAudience::new(DEPLOYMENT).unwrap(),
            issuer_signer.keys,
            Arc::new(InMemoryPreAuthCodeStore::new()),
            Arc::new(InMemoryAccessTokenStore::new()),
            log.clone(),
        )
        .credential_issuer(issuer_url.clone())
        .expect("issuer HTTPS location")
        .build(),
    );
    let status_url = format!("https://{address}/status/0.cbor");
    let enrollment = DeviceEnrollment::new(&did, &wallet_signer.keys);
    let offer = issuer
        .generate_offer(
            [0xa4; 32],
            enrollment.thumbprint().expect("witnessed identity"),
            ScopeSet::from_strings(["mesh.peer"]).expect("pilot scope"),
            StatusListRef::new(&status_url, 0, 1).expect("status reference"),
            NOW,
            NOW + 60_000,
            None,
            FixedClock::new(NOW).decision(),
        )
        .expect("witnessed offer");

    let mut bits = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    bits.write_all(&[0]).expect("clear synthetic bitmap");
    let status = StatusListBucket {
        issuer_did: did.clone(),
        bucket_url: status_url.clone(),
        bucket: 0,
        size: 8,
        frozen: false,
        issued_at: NOW,
        valid_until: NOW + 60_000,
        generation: 0,
        bitstring: bits.finish().expect("compressed bitmap"),
    };
    let status_wire = Ed25519Envelope::sign(
        status.encode_payload(),
        CosePurpose::StatusBucket,
        &status_signing_key,
    )
    .expect("authenticate status")
    .encode()
    .expect("encode status");
    // The witnessed member occupies index 1 (MSB first).
    let mut revoked_bits =
        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    revoked_bits.write_all(&[0x40]).unwrap();
    let refreshed_status = StatusListBucket {
        generation: 1,
        issued_at: NOW + STATUS_AGE_MS,
        ..status
    };
    let refreshed_wire = Ed25519Envelope::sign(
        refreshed_status.encode_payload(),
        CosePurpose::StatusBucket,
        &status_signing_key,
    )
    .unwrap()
    .encode()
    .unwrap();
    let refreshed = Arc::new(AtomicBool::new(false));
    let revoked_status = StatusListBucket {
        generation: 2,
        bitstring: revoked_bits.finish().unwrap(),
        ..refreshed_status
    };
    let revoked_wire = Ed25519Envelope::sign(
        revoked_status.encode_payload(),
        CosePurpose::StatusBucket,
        &status_signing_key,
    )
    .unwrap()
    .encode()
    .unwrap();
    let revoked = Arc::new(AtomicBool::new(false));
    let catalogue = AdmissionSnapshot {
        version: ADMISSION_SNAPSHOT_VERSION,
        log_id: pin.id().0,
        captured_at_ms: NOW,
        buckets: vec![SnapshotBucket {
            url: status_url,
            envelope_bytes: status_wire.clone(),
        }],
    };
    let clock = Arc::new(FixedClock::new(NOW));
    let status_available = Arc::new(AtomicBool::new(false));
    let status_requests = Arc::new(AtomicUsize::new(0));
    let tile_available = Arc::new(AtomicBool::new(false));
    let checkpoint_requests = Arc::new(AtomicUsize::new(0));
    let material = Arc::new(FixtureMaterial::default());
    let routes = axum::Router::new()
        .nest(
            "/enroll",
            wallet_routes(issuer.clone(), material.clone(), clock.clone()),
        )
        .route(
            "/status/0.cbor",
            get({
                let available = status_available.clone();
                let revoked = revoked.clone();
                let refreshed = refreshed.clone();
                let requests = status_requests.clone();
                move || {
                    requests.fetch_add(1, Ordering::SeqCst);
                    let ready = available.load(Ordering::SeqCst);
                    let bytes = if revoked.load(Ordering::SeqCst) {
                        revoked_wire.clone()
                    } else if refreshed.load(Ordering::SeqCst) {
                        refreshed_wire.clone()
                    } else {
                        status_wire.clone()
                    };
                    async move {
                        if ready {
                            bytes.into_response()
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE.into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/log/tile/0/000.p/2",
            get({
                let log = log.clone();
                let available = tile_available.clone();
                move || {
                    let log = log.clone();
                    let ready = available.load(Ordering::SeqCst);
                    async move {
                        if !ready {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        // A two-leaf proof consists of the other leaf's hash.
                        assert_eq!(log.len().unwrap(), 2);
                        let mut tile = Vec::new();
                        for index in [1, 0] {
                            let proof = log.proof_at_latest(index).unwrap();
                            tile.extend_from_slice(&proof.inclusion.merkle_path[0]);
                        }
                        tile.into_response()
                    }
                }
            }),
        )
        .route(
            "/log/checkpoint",
            get({
                let log = log.clone();
                let signer = note_signer.clone();
                let requests = checkpoint_requests.clone();
                move || {
                    requests.fetch_add(1, Ordering::SeqCst);
                    let log = log.clone();
                    let signer = signer.clone();
                    async move {
                        let receipt = log.proof_at_latest(0).expect("logged fixture");
                        let checkpoint = receipt.inclusion.checkpoint;
                        signed_note(&signer, checkpoint.tree_size, checkpoint.root_hash)
                    }
                }
            }),
        );
    let task = server.spawn(async move {
        axum::serve(listener, routes)
            .await
            .expect("serve loopback fixture");
    });

    let status_id = [0xa5; 32];
    let new_storage = || {
        let directory = tempfile::tempdir().expect("wallet state");
        StatusHistory::initialize(
            &directory.path().join("status-history.sqlite"),
            StatusHistoryId::new(status_id).expect("history ID"),
        )
        .expect("initialize wallet status floor");
        CheckpointHistory::initialize(
            &directory.path().join("checkpoint.sqlite"),
            &pin,
            &signed_note(&note_signer, 0, Sha256::digest([]).into()),
            NOW / 1_000,
        )
        .expect("initialize wallet log floor");

        directory
    };
    let open_at = |directory: &tempfile::TempDir, deployment: [u8; 32]| {
        EnrollmentWallet::open_with_clock(
            EnrollmentSite {
                issuer_did: did.as_str().to_owned(),
                issuer_url: issuer_url.to_string(),
                deployment_id: deployment.to_vec(),
                issuer_tls_root_der: root_der.clone(),
                root_keys: EnrollmentPublicKeys {
                    ed25519: issuer_root_keys.ed25519.clone(),
                    mldsa: issuer_root_keys.mldsa.clone(),
                    x25519: issuer_root_keys.x25519.clone(),
                    mlkem: issuer_root_keys.mlkem.clone(),
                },
                required_capability: "mesh.peer".into(),
                status_catalogue: catalogue.encode(),
                status_tls_root_der: root_der.clone(),
                status_history_id: status_id.to_vec(),
                status_max_age_ms: STATUS_AGE_MS,
                log_origin: ORIGIN.into(),
                log_verifier_key: verifier_key.clone(),
                log_tiles_url: format!("https://{address}/log/"),
                log_tls_root_der: root_der.clone(),
            },
            directory.path(),
            clock.clone(),
        )
        .expect("open protected mobile wallet")
    };
    let directory = new_storage();
    let open_wallet = |deployment| open_at(&directory, deployment);
    let wallet = open_wallet(DEPLOYMENT);
    let thumbprint = wallet_signer.thumbprint();
    let pending = wallet
        .redeem_offer(
            wallet_signer.clone(),
            serde_json::to_vec(&offer).expect("offer JSON"),
            None,
        )
        .expect("redeem over pinned HTTPS");
    assert_eq!(log.len().expect("issued count"), 1);
    assert!(matches!(
        wallet.verify_pending(pending.clone()),
        Err(EnrollmentWalletError::AuthorityRefresh)
    ));

    let stored = directory.path().join("pending-enrollment.cbor");
    std::fs::write(
        &stored,
        pending.retry_bytes().expect("save pending response"),
    )
    .unwrap();
    drop(wallet);
    let wallet = open_wallet(DEPLOYMENT);
    let reads = (
        status_requests.load(Ordering::SeqCst),
        checkpoint_requests.load(Ordering::SeqCst),
    );
    assert!(reads.0 > 0 && reads.1 > 0);
    assert!(matches!(
        wallet.verify_pending(pending),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    assert_eq!(
        reads,
        (
            status_requests.load(Ordering::SeqCst),
            checkpoint_requests.load(Ordering::SeqCst),
        )
    );
    let saved = std::fs::read(stored).unwrap();
    let mut other_deployment = DEPLOYMENT;
    other_deployment[31] ^= 1;
    let other_wallet = open_wallet(other_deployment);
    assert!(matches!(
        other_wallet.restore_pending(wallet_signer.clone(), saved.clone()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    assert!(matches!(
        other_wallet.check_saved_credential(wallet_signer.clone(), saved.clone()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    assert_eq!(
        reads,
        (
            status_requests.load(Ordering::SeqCst),
            checkpoint_requests.load(Ordering::SeqCst),
        )
    );
    drop(other_wallet);
    let other_signer = Arc::new(EnrollmentSigner::new(vec![0xa7; 32]).unwrap());
    assert!(matches!(
        wallet.restore_pending(other_signer.clone(), saved.clone()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    let mut altered = LoggedEnvelope44::decode(&saved).unwrap();
    altered.receipt.inclusion.log_id[0] ^= 1;
    assert!(matches!(
        wallet.restore_pending(wallet_signer.clone(), altered.encode().unwrap()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    let pending = wallet
        .restore_pending(wallet_signer.clone(), saved)
        .expect("resume the original response");
    clock.set(NOW - 1);
    assert!(matches!(
        wallet.verify_pending(pending.clone()),
        Err(EnrollmentWalletError::Clock)
    ));
    assert_eq!(
        reads,
        (
            status_requests.load(Ordering::SeqCst),
            checkpoint_requests.load(Ordering::SeqCst),
        )
    );
    clock.set(NOW);
    assert!(matches!(
        wallet.verify_pending(pending.clone()),
        Err(EnrollmentWalletError::AuthorityRefresh)
    ));

    status_available.store(true, Ordering::SeqCst);
    let verified = wallet
        .verify_pending(pending)
        .expect("verify the original response after authority recovers");
    let envelope = LoggedEnvelope44::decode(&verified).expect("portable signed credential");
    let member = MemberVC::decode_from_envelope(&envelope.envelope).expect("member claim");
    assert_eq!(
        member.subject_pubkey_thumbprint.0.as_slice(),
        thumbprint.as_slice()
    );
    assert_eq!(member.issuer, did);
    status_available.store(false, Ordering::SeqCst);
    let wallet = open_wallet(DEPLOYMENT);
    let reads = (
        status_requests.load(Ordering::SeqCst),
        checkpoint_requests.load(Ordering::SeqCst),
    );
    wallet
        .check_saved_credential(wallet_signer.clone(), verified.clone())
        .expect("the same saved credential remains exportable offline");
    assert!(matches!(
        wallet.check_saved_credential(other_signer.clone(), verified.clone()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    let next_device = PubkeyThumbprint(other_signer.thumbprint().try_into().unwrap());
    let slot = member.status_list_ref.bucket_index + 1;
    let approval = wallet
        .approve_device(
            EnrollmentDeviceApproval::Add,
            wallet_signer.clone(),
            verified.clone(),
            next_device.0.to_vec(),
            slot,
        )
        .expect("saved credential and local keys can approve a second device offline");
    let audience = AdmissionAudience::new(DEPLOYMENT).unwrap();
    let approved = DeviceApproval::verify(
        &approval,
        DeviceApprovalAction::Add,
        audience,
        &member.subject_keys,
        prudent_core::clock::TimeInterval::at(NOW),
    )
    .unwrap();
    assert_eq!(
        approved.member,
        MemberCredentialDigest::from_envelope(&envelope.envelope).unwrap()
    );
    assert_eq!(approved.device, next_device);
    assert_eq!(approved.status.bucket_index, slot);
    assert_eq!(approved.status.bucket, member.status_list_ref.bucket);
    assert_eq!(
        approved.status.bucket_url,
        member.status_list_ref.bucket_url
    );
    assert_eq!(
        approved.valid_until,
        member
            .valid_until
            .min(NOW + MAX_DEVICE_APPROVAL_VALIDITY_MS)
    );

    let rotation = wallet
        .approve_device(
            EnrollmentDeviceApproval::Rotate,
            wallet_signer.clone(),
            verified.clone(),
            next_device.0.to_vec(),
            slot,
        )
        .expect("saved credential and local keys can authorize rotation offline");
    let now = prudent_core::clock::TimeInterval::at(NOW);
    assert_eq!(
        DeviceApproval::verify(
            &rotation,
            DeviceApprovalAction::Rotate,
            audience,
            &member.subject_keys,
            now
        )
        .unwrap(),
        approved
    );
    assert!(DeviceApproval::verify(
        &rotation,
        DeviceApprovalAction::Add,
        audience,
        &member.subject_keys,
        now
    )
    .is_err());
    assert!(DeviceApproval::verify(
        &approval,
        DeviceApprovalAction::Rotate,
        audience,
        &member.subject_keys,
        now
    )
    .is_err());

    for (device, index) in [
        (thumbprint.clone(), slot),
        (vec![0; 31], slot),
        (next_device.0.to_vec(), member.status_list_ref.bucket_index),
        (next_device.0.to_vec(), MAX_BUCKET_SIZE),
    ] {
        assert!(matches!(
            wallet.approve_device(
                EnrollmentDeviceApproval::Rotate,
                wallet_signer.clone(),
                verified.clone(),
                device,
                index
            ),
            Err(EnrollmentWalletError::DeviceApproval)
        ));
    }
    let foreign = open_wallet(other_deployment);
    assert!(matches!(
        foreign.approve_device(
            EnrollmentDeviceApproval::Rotate,
            wallet_signer.clone(),
            verified.clone(),
            next_device.0.to_vec(),
            slot
        ),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    drop(foreign);
    clock.set(member.valid_until);
    assert!(matches!(
        wallet.approve_device(
            EnrollmentDeviceApproval::Rotate,
            wallet_signer.clone(),
            verified.clone(),
            next_device.0.to_vec(),
            slot
        ),
        Err(EnrollmentWalletError::Clock)
    ));
    drop(wallet);
    clock.set(NOW);
    let wallet = open_wallet(DEPLOYMENT);
    let mut wrong_log = LoggedEnvelope44::decode(&verified).unwrap();
    wrong_log.receipt.inclusion.log_id[0] ^= 1;
    assert!(matches!(
        wallet.check_saved_credential(wallet_signer.clone(), wrong_log.encode().unwrap()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    let mut damaged_signature = LoggedEnvelope44::decode(&verified).unwrap();
    damaged_signature.envelope.signature.ed25519[0] ^= 1;
    assert!(matches!(
        wallet.check_saved_credential(wallet_signer.clone(), damaged_signature.encode().unwrap()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    assert!(matches!(
        wallet.check_saved_credential(wallet_signer.clone(), vec![0xf6]),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    assert_eq!(
        reads,
        (
            status_requests.load(Ordering::SeqCst),
            checkpoint_requests.load(Ordering::SeqCst),
        )
    );
    assert_eq!(log.len().expect("issued count after retry"), 1);
    assert_eq!(material.token_requests.load(Ordering::SeqCst), 1);
    assert_eq!(material.credential_requests.load(Ordering::SeqCst), 1);

    let foreign_offer = issuer
        .generate_offer(
            [0xa8; 32],
            enrollment.thumbprint().unwrap(),
            ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            StatusListRef::new(format!("https://{address}/status/0.cbor"), 0, 2).unwrap(),
            NOW,
            NOW + 60_000,
            None,
            FixedClock::new(NOW).decision(),
        )
        .unwrap();
    let other_wallet = open_wallet(other_deployment);
    assert!(matches!(
        other_wallet.redeem_offer(
            wallet_signer.clone(),
            serde_json::to_vec(&foreign_offer).unwrap(),
            None
        ),
        Err(EnrollmentWalletError::OfferRejected)
    ));
    assert_eq!(
        log.len().unwrap(),
        1,
        "issuer A refused the foreign proof before logging"
    );
    assert_eq!(
        reads,
        (
            status_requests.load(Ordering::SeqCst),
            checkpoint_requests.load(Ordering::SeqCst),
        ),
        "a foreign wallet must stop before authority refresh"
    );
    let issuer_requests = || {
        (
            material.token_requests.load(Ordering::SeqCst),
            material.credential_requests.load(Ordering::SeqCst),
        )
    };
    let before_recheck = issuer_requests();
    let wallet = open_wallet(DEPLOYMENT);
    assert!(matches!(
        other_wallet.recheck_membership(wallet_signer.clone(), verified.clone()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    assert!(matches!(
        wallet.recheck_membership(other_signer.clone(), verified.clone()),
        Err(EnrollmentWalletError::IssuerResponse)
    ));
    assert_eq!(
        reads,
        (
            status_requests.load(Ordering::SeqCst),
            checkpoint_requests.load(Ordering::SeqCst),
        )
    );
    // An offline export remains possible. A new comparison needs current evidence.
    assert!(matches!(
        wallet.recheck_membership(wallet_signer.clone(), verified.clone()),
        Err(EnrollmentWalletError::AuthorityRefresh)
    ));
    status_available.store(true, Ordering::SeqCst);
    wallet
        .recheck_membership(wallet_signer.clone(), verified.clone())
        .unwrap();
    // The signed publication is valid for another 30 seconds, but this
    // Site requires more recent evidence. HTTPS success cannot renew it.
    clock.set(NOW + STATUS_AGE_MS - 1);
    wallet
        .recheck_membership(wallet_signer.clone(), verified.clone())
        .unwrap();
    clock.set(NOW + STATUS_AGE_MS);
    let reads = status_requests.load(Ordering::SeqCst);
    assert!(matches!(
        wallet.recheck_membership(wallet_signer.clone(), verified.clone()),
        Err(EnrollmentWalletError::Verification)
    ));
    drop(wallet);
    let wallet = open_wallet(DEPLOYMENT);
    let pending = wallet
        .restore_pending(wallet_signer.clone(), verified.clone())
        .unwrap();
    assert!(matches!(
        wallet.verify_pending(pending.clone()),
        Err(EnrollmentWalletError::Verification)
    ));
    assert_eq!(status_requests.load(Ordering::SeqCst), reads + 2);
    refreshed.store(true, Ordering::SeqCst);
    assert_eq!(wallet.verify_pending(pending).unwrap(), verified);
    revoked.store(true, Ordering::SeqCst);
    assert!(matches!(
        wallet.recheck_membership(wallet_signer.clone(), verified.clone()),
        Err(EnrollmentWalletError::Revoked)
    ));
    // The same authenticated decision must survive reopening the app.
    drop(wallet);
    assert!(matches!(
        open_wallet(DEPLOYMENT).recheck_membership(wallet_signer.clone(), verified.clone()),
        Err(EnrollmentWalletError::Revoked)
    ));
    assert_eq!(
        issuer_requests(),
        before_recheck,
        "a membership recheck must not redeem another offer"
    );
    assert_eq!(log.len().unwrap(), 1);
    // Re-enroll with a fresh signer and independent histories after loss.
    // The Site keeps the original slot revoked while its log grows.
    let replacement_dir = new_storage();
    let replacement = open_at(&replacement_dir, DEPLOYMENT);
    let replacement_offer = issuer
        .generate_offer(
            [0xb1; 32],
            next_device,
            ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            StatusListRef::new(format!("https://{address}/status/0.cbor"), 0, slot).unwrap(),
            NOW + STATUS_AGE_MS,
            NOW + 60_000,
            None,
            clock.decision(),
        )
        .unwrap();
    let pending = replacement
        .redeem_offer(
            other_signer.clone(),
            serde_json::to_vec(&replacement_offer).unwrap(),
            None,
        )
        .expect("redeem replacement on its own wallet");
    let current = replacement
        .verify_pending(pending)
        .expect("replacement slot is clear");
    drop(replacement);
    let checked = LoggedEnvelope44::decode(&current).unwrap();
    let member = MemberVC::decode_from_envelope(&checked.envelope).unwrap();
    assert_eq!(member.subject_pubkey_thumbprint, next_device);
    assert_eq!(member.status_list_ref.bucket_index, slot);
    assert_eq!(log.len().unwrap(), 2);
    let after_replacement = issuer_requests();
    assert_eq!(
        after_replacement,
        (before_recheck.0 + 1, before_recheck.1 + 1)
    );
    // The first wallet must prove growth from size one. A missing tile
    // is a source outage, and must not be presented as a fresh revocation.
    assert!(matches!(
        open_wallet(DEPLOYMENT).recheck_membership(wallet_signer.clone(), verified.clone()),
        Err(EnrollmentWalletError::AuthorityRefresh)
    ));
    open_at(&replacement_dir, DEPLOYMENT)
        .recheck_membership(other_signer, current)
        .expect("the restarted replacement remains current");
    tile_available.store(true, Ordering::SeqCst);
    assert!(matches!(
        open_wallet(DEPLOYMENT).recheck_membership(wallet_signer, verified),
        Err(EnrollmentWalletError::Revoked)
    ));
    assert_eq!(issuer_requests(), after_replacement);
    task.abort();
}
