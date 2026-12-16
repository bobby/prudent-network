#![cfg(all(feature = "enrollment-service", unix, not(madsim)))]

use std::{
    fs,
    future::IntoFuture as _,
    io::{Read as _, Seek as _, Write as _},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{response::IntoResponse as _, routing::get, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::{write::GzEncoder, Compression};
use prudent_admission::{
    issuer::oid4vci::{
        wallet::DeviceEnrollment, CredentialOffer, CredentialRequest, CredentialResponse,
        TokenResponse, PRE_AUTHORIZED_CODE_GRANT,
    },
    transparency::{
        verify_signed_checkpoint, CheckpointHistory, LogId, PendingLogged44, PinnedContentLog,
    },
    verifier::{
        admission_snapshot::{AdmissionSnapshot, SnapshotBucket, ADMISSION_SNAPSHOT_VERSION},
        StatusHistory, StatusHistoryId,
    },
};
use prudent_core::{
    capability::ScopeSet,
    clock::{Clock, SystemClock, TimeInterval},
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{
        AdmissionAudience, CapabilityDelta, DeviceApproval, DeviceApprovalAction, DidUri,
        FederationGroup, MemberCredentialDigest, MemberVC, StatusListRef, XSiteTC,
        XSiteTrustBundle,
    },
    identity::{derive_keyset_from_seed, keyfile::write_keyset, KeySetBytes},
    status_list::StatusListBucket,
    transparency::LoggedEnvelope44,
};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[path = "support/local_tls.rs"]
mod local_tls;

#[cfg(target_os = "linux")]
#[path = "support/roughtime.rs"]
mod roughtime;

const STATUS_URL: &str = "https://site.example/status/0.cbor";
const ORIGIN: &str = "fixture.example/site";
const BIN: &str = env!("CARGO_BIN_EXE_prudent-enrollmentd");

fn fixture_log_response(
    request: &[u8],
    log_id: LogId,
    signer: &signed_note::Ed25519NoteSigner,
) -> (Vec<u8>, String) {
    let (body, note, _, _) = fixture_log_entry(request, log_id, signer, &[]);
    (body, note)
}

fn fixture_log_entry(
    request: &[u8],
    log_id: LogId,
    signer: &signed_note::Ed25519NoteSigner,
    peaks: &[(u64, [u8; 32])],
) -> (Vec<u8>, String, [u8; 32], [u8; 32]) {
    let payload: Value = serde_json::from_slice(request).expect("public log request");
    let anchor = &payload["hashedRekordRequestV002"];
    assert_eq!(anchor.as_object().expect("anchor fields").len(), 2);
    let canonical_entry = json!({
        "apiVersion": "0.0.2",
        "kind": "hashedrekord",
        "spec": {"hashedRekordV002": {
            "data": {"algorithm": "SHA2_512", "digest": anchor["digest"]},
            "signature": anchor["signature"],
        }},
    });
    let mut leaf = Sha256::new();
    leaf.update([0]);
    leaf.update(serde_json::to_vec(&canonical_entry).expect("canonical entry JSON"));
    let leaf: [u8; 32] = leaf.finalize().into();
    let index: u64 = peaks.iter().map(|(size, _)| size).sum();
    let mut root = leaf;
    let mut siblings = Vec::new();
    for (_, prior) in peaks.iter().rev() {
        let mut parent = Sha256::new();
        parent.update([1]);
        parent.update(prior);
        parent.update(root);
        root = parent.finalize().into();
        siblings.push(STANDARD.encode(prior));
    }
    let text = format!("{ORIGIN}\n{}\n{}\n", index + 1, STANDARD.encode(root));
    let mut note = signed_note::Note::new(text.as_bytes(), &[]).expect("checkpoint");
    note.add_sigs(&[signer]).expect("signed checkpoint");
    let note = String::from_utf8(note.to_bytes()).expect("signed note bytes");
    let body = serde_json::to_vec(&json!({
        "logIndex": index.to_string(), "logId": {"keyId": STANDARD.encode(log_id.0)},
        "kindVersion": {"kind": "hashedrekord", "version": "0.0.2"},
        "integratedTime": "0", "inclusionProof": {"hashes": siblings, "checkpoint": {"envelope": note}},
    }))
    .expect("log response JSON");
    (body, note, root, leaf)
}

#[tokio::test]
async fn federation_commands_retry_the_exact_request_and_stage_only_the_configured_audience() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let did = DidUri::new("did:web:site.example").unwrap();
    let (_, site_keys) = derive_keyset_from_seed([0x71; 32]);
    let (peer_keys, _) = derive_keyset_from_seed([0x72; 32]);
    let keys_dir = root.join("keys");
    fs::create_dir(&keys_dir).unwrap();
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700)).unwrap();
    write_keyset(&keys_dir, &site_keys).unwrap();
    let log_key = ed25519_dalek::SigningKey::from_bytes(&[0x73; 32]);
    let name = signed_note::KeyName::new(ORIGIN.to_owned()).unwrap();
    let verifier_key =
        signed_note::new_encoded_ed25519_verifier_key(&name, &log_key.verifying_key());
    let pin = PinnedContentLog::new(ORIGIN.to_owned(), verifier_key.clone()).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let certificate = rcgen::generate_simple_self_signed(vec![address.ip().to_string()]).unwrap();
    fs::write(root.join("log.der"), certificate.cert.der()).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let listener = local_tls::LocalTls {
        tcp,
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
    };
    let requests = Arc::new(Mutex::new(Vec::new()));
    let signer = Arc::new(signed_note::Ed25519NoteSigner::new(name, log_key));
    let log_id = pin.id();
    let log_task = tokio::spawn(
        axum::serve(
            listener,
            Router::new().route(
                "/api/v2/log/entries",
                axum::routing::post({
                    let requests = requests.clone();
                    let signer = signer.clone();
                    move |body: axum::body::Bytes| {
                        let requests = requests.clone();
                        let signer = signer.clone();
                        async move {
                            let mut requests = requests.lock().unwrap();
                            requests.push(body.to_vec());
                            if requests.len() == 1 {
                                return StatusCode::SERVICE_UNAVAILABLE.into_response();
                            }
                            let (response, _) =
                                fixture_log_response(&body, log_id, signer.as_ref());
                            (StatusCode::OK, response).into_response()
                        }
                    }
                }),
            ),
        )
        .into_future(),
    );
    let now = SystemClock.now_ms();
    let audience = AdmissionAudience::new([0x21; 32]).unwrap();
    let unsigned = XSiteTC {
        tc_id: [0x75; 16],
        issuer: did.clone(),
        subject: DidUri::new("did:web:peer.example").unwrap(),
        subject_root_pubkeys: KeySetBytes::from(&peer_keys),
        recognised_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        valid_from: now - 1_000,
        valid_until: now + 150_000,
        status_list_ref: StatusListRef::new("https://site.example/federation-status", 0, 1)
            .unwrap(),
    };
    let claim = root.join("claim.cbor");
    fs::write(&claim, unsigned.encode_payload()).unwrap();

    let configuration = |audience: &str| {
        format!(
            r#"
issuer_did = "{did}"
issuer_url = "https://site.example/enroll/"
admission_audience = "{audience}"
site_keys = "{keys}"
wallet_socket = "{root}/wallet.sock"
admin_socket = "{root}/admin.sock"
slot_directory = "{root}/slots"
member_scope = "mesh.peer"
member_validity_hours = 24
status_url = "{STATUS_URL}"
status_bucket = 0
status_capacity = 8
status_history = "{root}/status.sqlite"
status_history_id = "{audience}"
log_submit_url = "https://{address}/api/v2/log/entries"
log_tls_root_der = "{root}/log.der"
log_origin = "{ORIGIN}"
log_verifier_key = "{verifier_key}"
"#,
            root = root.display(),
            keys = keys_dir.display(),
        )
    };
    let config = root.join("site.toml");
    fs::write(&config, configuration(&hex::encode(audience.as_bytes()))).unwrap();
    // The Site stages the exact document companion without consulting the log.
    let document = root.join("did.json");
    let companion = root.join("did.json.sig");
    let sign_document = || {
        Command::new(BIN)
            .args(["sign-did-document", "--config"])
            .arg(&config)
            .arg("--document")
            .arg(&document)
            .arg("--out")
            .arg(&companion)
            .output()
            .unwrap()
    };
    fs::write(&document, br#"{"id":"did:web:other.example"}"#).unwrap();
    let rejected = sign_document();
    assert!(!rejected.status.success() && !companion.exists());
    let body = br#"{"id":"did:web:site.example"}"#;
    fs::write(&document, body).unwrap();
    let signed = sign_document();
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let revision: [u8; 32] = Sha256::digest(body).into();
    assert_eq!(
        String::from_utf8(signed.stdout).unwrap().trim(),
        hex::encode(revision)
    );
    let signed_bytes = fs::read(&companion).unwrap();
    let pinned = prudent_admission::verifier::TrustedRoot {
        site: did.clone(),
        root_pubkeys: KeySetBytes::from(&site_keys.public_keys()),
    };
    assert_eq!(
        prudent_admission::did_resolver::verify_did_sig(&signed_bytes, body, &pinned, revision)
            .unwrap()
            .id,
        did.as_str()
    );
    assert!(!sign_document().status.success());
    assert_eq!(fs::read(&companion).unwrap(), signed_bytes);
    assert!(requests.lock().unwrap().is_empty());

    let group = FederationGroup {
        group_id: [0x79; 16],
        member_sites: vec![did.clone(), unsigned.subject.clone()],
        unified_capabilities: unsigned.recognised_capabilities.clone(),
        valid_from: unsigned.valid_from,
        valid_until: unsigned.valid_until,
        issuer: did.clone(),
        status_list_ref: StatusListRef::new(STATUS_URL, 0, 4).unwrap(),
    };
    let delta = CapabilityDelta {
        delta_id: [0x7a; 16],
        vc_id_ref: [0x7b; 16],
        added_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        removed_capabilities: ScopeSet::from_strings(["audit.read"]).unwrap(),
        valid_from: unsigned.valid_from,
        valid_until: unsigned.valid_until,
        issuer: did.clone(),
        status_list_ref: StatusListRef::new(STATUS_URL, 0, 5).unwrap(),
    };
    let issuer_keys = KeySetBytes::from(&site_keys.public_keys());
    for (kind, purpose, payload) in [
        (
            "federation-group",
            CosePurpose::FederationGroup,
            group.encode_payload(),
        ),
        (
            "capability-delta",
            CosePurpose::CapabilityDelta,
            delta.encode_payload(),
        ),
    ] {
        let claim = root.join(format!("{kind}.cbor"));
        let pending = root.join(format!("{kind}.pending"));
        fs::write(&claim, &payload).unwrap();
        let result = Command::new(BIN)
            .args(["federation-prepare", "--config"])
            .arg(&config)
            .args(["--kind", kind, "--claim"])
            .arg(&claim)
            .arg("--out")
            .arg(&pending)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let retained = fs::read(pending).unwrap();
        let pending = PendingLogged44::restore_private(
            &retained,
            audience.context(purpose),
            &issuer_keys,
            pin.id(),
        )
        .unwrap();
        assert_eq!(pending.artifact().payload, payload);
    }
    let pending = root.join("pending.bin");
    let prepare = |scope| {
        Command::new(BIN)
            .args(["federation-prepare", "--config"])
            .arg(&config)
            .args(["--kind", "x-site-trust", "--parent-scope", scope, "--claim"])
            .arg(&claim)
            .arg("--out")
            .arg(&pending)
            .output()
            .unwrap()
    };
    assert!(!prepare("audit.read").status.success());
    assert!(!pending.exists());
    let result = prepare("mesh.peer");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let prepared = fs::read(&pending).unwrap();
    assert_eq!(
        fs::metadata(&pending).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(requests.lock().unwrap().is_empty());

    let input = root.join("link.cbor");
    let submit = || {
        let mut command = Command::new(BIN);
        command
            .args(["federation-submit", "--config"])
            .arg(&config)
            .args(["--kind", "x-site-trust", "--pending"])
            .arg(&pending)
            .arg("--out")
            .arg(&input);
        tokio::task::spawn_blocking(move || command.output().unwrap())
    };

    let mut wrong_audience = *audience.as_bytes();
    wrong_audience[31] ^= 1;
    fs::write(&config, configuration(&hex::encode(wrong_audience))).unwrap();
    assert!(!submit().await.unwrap().status.success());
    assert!(!input.exists());
    assert!(requests.lock().unwrap().is_empty());
    fs::write(&config, configuration(&hex::encode(audience.as_bytes()))).unwrap();

    let mut damaged = prepared.clone();
    damaged[8] ^= 1;
    fs::write(&pending, damaged).unwrap();
    assert!(!submit().await.unwrap().status.success());
    assert!(requests.lock().unwrap().is_empty());
    fs::write(&pending, &prepared).unwrap();

    let failed = submit().await.unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("HTTP 503"));
    assert!(!input.exists());
    assert_eq!(fs::read(&pending).unwrap(), prepared);
    let result = submit().await.unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let (_, note) = {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        fixture_log_response(&requests[0], log_id, signer.as_ref())
    };
    log_task.abort();
    let carrier = fs::read(&input).unwrap();
    let logged = LoggedEnvelope44::decode(&carrier).unwrap();
    assert_eq!(
        XSiteTC::decode_from_envelope(&logged.envelope).unwrap(),
        unsigned
    );
    let history = root.join("checkpoint.sqlite");
    CheckpointHistory::initialize(&history, &pin, note.as_bytes(), now / 1_000).unwrap();

    let run = |history: &Path, output: &Path| {
        Command::new(BIN)
            .args(["federation-bundle", "--config"])
            .arg(&config)
            .arg("--checkpoint-history")
            .arg(history)
            .arg("--carrier")
            .arg(&input)
            .arg("--out")
            .arg(output)
            .output()
            .unwrap()
    };
    let path = root.join("publish.cbor");
    let result = run(&history, &path);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let published = fs::read(&path).unwrap();
    let bundle = XSiteTrustBundle::decode_payload(&published).unwrap();
    assert_eq!(bundle.issuer, did);
    assert_eq!(bundle.tcs, vec![carrier]);
    assert!(!run(&history, &path).status.success());
    assert_eq!(fs::read(&path).unwrap(), published);

    let rejected = root.join("rejected.cbor");
    assert!(!run(&root.join("absent.sqlite"), &rejected).status.success());
    assert!(!rejected.exists());
    let mut wrong_audience = *audience.as_bytes();
    wrong_audience[31] ^= 1;
    fs::write(&config, configuration(&hex::encode(wrong_audience))).unwrap();
    assert!(!run(&history, &rejected).status.success());
    assert!(!rejected.exists());
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn service_command(root: &Path, expected: Option<&str>) -> Command {
    let mut command = Command::new(BIN);
    command
        .args(["serve", "--config"])
        .arg(root.join("config.toml"));
    if let Some(expected) = expected {
        command.args(["--expected-state-fingerprint", expected]);
    }
    command.stdin(Stdio::null());
    command
}

// Capture the real service streams without a pipe that can block the issuer
// or forward sensitive diagnostics to CI when the assertion fails.
struct RunningIssuer {
    process: Server,
    stdout: fs::File,
    stderr: fs::File,
}

impl RunningIssuer {
    fn stop(self) -> Vec<u8> {
        let Self {
            process,
            stdout,
            mut stderr,
        } = self;
        drop(process);
        assert_eq!(
            stdout.metadata().unwrap().len(),
            0,
            "unexpected issuer stdout"
        );
        stderr.rewind().unwrap();
        let mut log = Vec::new();
        stderr.take(4097).read_to_end(&mut log).unwrap();
        assert!(log.len() <= 4096, "unexpected issuer diagnostic volume");
        assert!(
            log.split_inclusive(|&byte| byte == b'\n')
                .all(|line| matches!(
                    line,
                    b"enrollment status refresh unavailable\n"
                        | b"enrollment status refresh recovered\n"
                        | b"authenticated time refresh failed: time transport unavailable\n"
                        | b"authenticated time refresh failed: time response deadline exceeded\n"
                        | b"authenticated time refresh failed: decision clock regressed\n"
                        | b"authenticated time refresh recovered\n"
                )),
            "issuer emitted a diagnostic outside the aggregate allowlist"
        );
        log
    }

    fn expect_silent(self) {
        assert!(self.stop().is_empty(), "unexpected issuer diagnostic");
    }
}

async fn start(root: &Path) -> RunningIssuer {
    start_checked(root, None).await
}

async fn start_checked(root: &Path, expected: Option<&str>) -> RunningIssuer {
    let stdout = tempfile::tempfile().unwrap();
    let stderr = tempfile::tempfile().unwrap();
    let mut server = Server(
        service_command(root, expected)
            .stdout(stdout.try_clone().unwrap())
            .stderr(stderr.try_clone().unwrap())
            .spawn()
            .expect("start service"),
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while !root.join("wallet/wallet.sock").exists() || !root.join("private/admin.sock").exists()
        {
            assert!(
                server.0.try_wait().expect("service status").is_none(),
                "issuer exited before listening"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("issuer startup");
    RunningIssuer {
        process: server,
        stdout,
        stderr,
    }
}

fn state_fingerprint(root: &Path, expected: Option<&str>) -> std::process::Output {
    let mut command = Command::new(BIN);
    command
        .args(["enrollment-state-fingerprint", "--config"])
        .arg(root.join("config.toml"));
    if let Some(expected) = expected {
        command.args(["--expected", expected]);
    }
    command.output().expect("read enrollment state fingerprint")
}

async fn require_restore_refusal(root: &Path, expected: &str) {
    let mut rejected = Server(service_command(root, Some(expected)).spawn().unwrap());
    let exit = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(exit) = rejected.0.try_wait().unwrap() {
                break exit;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the enrollment service must decline to start with older state");
    assert!(!exit.success());
    assert!(!root.join("wallet/wallet.sock").exists() && !root.join("private/admin.sock").exists());
}

fn run_offer(root: &Path, device: &str, slot: u32, output: &str) -> std::process::Output {
    let result = Command::new(BIN)
        .args(["offer", "--admin-socket"])
        .arg(root.join("private/admin.sock"))
        .args([
            "--witnessed-device",
            device,
            "--status-index",
            &slot.to_string(),
            "--pin-file",
        ])
        .arg(root.join("private/pin"))
        .arg("--out")
        .arg(root.join("private").join(output))
        .output()
        .expect("operator command");
    assert!(result.stdout.is_empty());
    if result.status.success() {
        assert!(result.stderr.is_empty());
    } else {
        assert!(
            matches!(
                result.stderr.as_slice(),
                b"operator request failed with HTTP 400\n"
                    | b"operator request failed with HTTP 409\n"
                    | b"operator request failed with HTTP 503\n"
            ),
            "unexpected offer diagnostic"
        );
    }
    result
}

fn unix_client(path: &Path) -> reqwest::Client {
    reqwest::Client::builder()
        .unix_socket(path)
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("Unix client")
}

fn publish_status(
    path: &Path,
    issuer: &DidUri,
    key: &ed25519_dalek::SigningKey,
    generation: u64,
    bits: u16,
    frozen: bool,
) {
    publish_status_at(
        path,
        issuer,
        key,
        generation,
        bits,
        frozen,
        SystemClock.now_ms(),
    );
}

fn publish_status_at(
    path: &Path,
    issuer: &DidUri,
    key: &ed25519_dalek::SigningKey,
    generation: u64,
    bits: u16,
    frozen: bool,
    issued_at: u64,
) {
    let envelope = sign_status(
        STATUS_URL,
        issuer,
        key,
        generation,
        &bits.to_be_bytes(),
        frozen,
        issued_at,
    );
    let snapshot = AdmissionSnapshot {
        version: ADMISSION_SNAPSHOT_VERSION,
        log_id: [0x31; 32],
        captured_at_ms: issued_at,
        buckets: vec![SnapshotBucket {
            url: STATUS_URL.into(),
            envelope_bytes: envelope,
        }],
    };
    let temporary = path.with_extension("next");
    fs::write(&temporary, snapshot.encode()).expect("new fixture publication");
    fs::rename(temporary, path).expect("publish fixture status atomically");
}

fn sign_status(
    url: &str,
    issuer: &DidUri,
    key: &ed25519_dalek::SigningKey,
    generation: u64,
    bits: &[u8],
    frozen: bool,
    issued_at: u64,
) -> Vec<u8> {
    let mut compressed = GzEncoder::new(Vec::new(), Compression::default());
    compressed.write_all(bits).expect("fixture status byte");
    let bucket = StatusListBucket {
        bucket: 0,
        bucket_url: url.into(),
        issuer_did: issuer.clone(),
        size: u32::try_from(bits.len() * 8).unwrap(),
        frozen,
        issued_at,
        valid_until: issued_at + 600_000,
        generation,
        bitstring: compressed.finish().expect("compressed status"),
    };
    Ed25519Envelope::sign(bucket.encode_payload(), CosePurpose::StatusBucket, key)
        .expect("signed status")
        .encode()
        .expect("encoded status")
}

#[tokio::test]
async fn stock_service_creates_and_issues_one_witnessed_offer() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let root = directory.path();
    for name in ["private", "wallet", "slots", "keys"] {
        let path = root.join(name);
        fs::create_dir(&path).expect("private fixture directory");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("restricted directory");
    }
    let did = DidUri::new("did:web:site.example").expect("issuer DID");
    let (issuer_public, issuer_keys) = derive_keyset_from_seed([0xdb; 32]);
    let issuer_public = KeySetBytes::from(&issuer_public);
    write_keyset(&root.join("keys"), &issuer_keys).expect("save synthetic Site keys");
    let status_path = root.join("status.cbor");
    let history_id = StatusHistoryId::new([0xd1; 32]).expect("status history ID");
    StatusHistory::initialize(&root.join("status.sqlite"), history_id)
        .expect("initialize protected status history");
    publish_status(
        &status_path,
        &did,
        &issuer_keys.ed25519,
        1,
        0b0010_0000_0000_0000,
        false,
    );
    let initial_snapshot = fs::read(&status_path).expect("original publication");
    let (_, device_keys) = derive_keyset_from_seed([0xdc; 32]);
    let enrollment = DeviceEnrollment::new(&did, &device_keys);
    let thumbprint = enrollment.thumbprint().expect("device thumbprint");
    let device_hex = hex::encode(thumbprint.0);
    fs::write(root.join("private/pin"), "174091\n").expect("fixture PIN");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("log socket");
    let address = listener.local_addr().expect("log address");
    let certificate = rcgen::generate_simple_self_signed(vec![address.ip().to_string()])
        .expect("log TLS certificate");
    fs::write(root.join("log.der"), certificate.cert.der()).expect("configured TLS root");
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocols")
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
    )
    .expect("log TLS server");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let log_key = ed25519_dalek::SigningKey::from_bytes(&[0xdd; 32]);
    let name = signed_note::KeyName::new(ORIGIN.to_owned()).expect("log name");
    let key = signed_note::new_encoded_ed25519_verifier_key(&name, &log_key.verifying_key());
    let pin = PinnedContentLog::new(ORIGIN.into(), key.clone()).expect("log pin");
    let log_id = pin.id();
    let log_status = status_path.clone();
    let displaced_status = root.join("displaced-status.cbor");
    let log_displaced_status = displaced_status.clone();
    let (first_note_tx, first_note) = tokio::sync::oneshot::channel();
    let (second_note_tx, second_note) = tokio::sync::oneshot::channel();
    let (third_note_tx, third_note) = tokio::sync::oneshot::channel();
    let log_task = tokio::spawn(async move {
        let signer = signed_note::Ed25519NoteSigner::new(name, log_key);
        let mut previous_request = None;
        let mut checked_note = None;
        let mut first_note_tx = Some(first_note_tx);
        let mut second_note_tx = Some(second_note_tx);
        let mut third_note_tx = Some(third_note_tx);
        let mut peaks = Vec::new();
        for attempt in 0..5 {
            let (stream, _) = listener.accept().await.expect("log connection");
            let mut stream = acceptor.accept(stream).await.expect("pinned TLS");
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                assert!(headers.len() < 8192);
                headers.push(stream.read_u8().await.expect("HTTP headers"));
            }
            let headers = str::from_utf8(&headers).expect("header text");
            assert!(headers.starts_with("POST /api/v2/log/entries HTTP/1.1\r\n"));
            let length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .expect("length header")
                .parse::<usize>()
                .expect("length");
            assert!(length < 4096);
            let mut request = vec![0; length];
            stream.read_exact(&mut request).await.expect("log request");
            if attempt >= 2 {
                assert_ne!(previous_request.as_ref(), Some(&request));
            }
            if attempt == 1 {
                assert_eq!(
                    previous_request.as_ref(),
                    Some(&request),
                    "retry must log the same credential commitment"
                );
            }
            let (body, note, log_root, leaf) = fixture_log_entry(&request, log_id, &signer, &peaks);
            previous_request = Some(request);
            if attempt == 1 {
                peaks.push((1, log_root));
                first_note_tx.take().unwrap().send(note.clone()).unwrap();
            } else if attempt == 2 {
                peaks[0] = (2, log_root);
                second_note_tx.take().unwrap().send(note.clone()).unwrap();
            } else if attempt == 3 {
                peaks.push((1, leaf));
                third_note_tx.take().unwrap().send(note.clone()).unwrap();
            }
            if attempt == 0 {
                fs::rename(&log_status, &log_displaced_status)
                    .expect("isolate status during logging");
            }
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .expect("response headers");
            stream.write_all(&body).await.expect("log response");
            stream.shutdown().await.expect("close log response");
            checked_note = Some(note);
        }
        checked_note.expect("logged checkpoint")
    });
    fs::write(
        root.join("config.toml"),
        format!(
            r#"
issuer_did = "did:web:site.example"
issuer_url = "https://site.example/enroll/"
admission_audience = "2121212121212121212121212121212121212121212121212121212121212121"
site_keys = "{root}/keys"
wallet_socket = "{root}/wallet/wallet.sock"
admin_socket = "{root}/private/admin.sock"
slot_directory = "{root}/slots"
member_scope = "mesh.peer"
member_validity_hours = 24
status_url = "https://site.example/status/0.cbor"
status_bucket = 0
status_capacity = 16
status_max_age_ms = 180000
status_snapshot = "{root}/status.cbor"
status_history = "{root}/status.sqlite"
status_history_id = "{history_id}"
log_submit_url = "https://{address}/api/v2/log/entries"
log_tls_root_der = "{root}/log.der"
log_origin = "{ORIGIN}"
log_verifier_key = "{key}"
"#,
            root = root.display(),
            history_id = hex::encode(history_id.as_bytes())
        ),
    )
    .expect("issuer configuration");

    let service = start(root).await;
    let wallet_path = root.join("wallet/wallet.sock");
    let admin_path = root.join("private/admin.sock");
    let inspect = || {
        let output = Command::new(BIN)
            .args(["status-history-inspect", "--config"])
            .arg(root.join("config.toml"))
            .output()
            .expect("inspect retained issuer observation");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(inspect(), Value::Null);
    let in_use = state_fingerprint(root, None);
    assert!(!in_use.status.success() && in_use.stdout.is_empty());
    assert!(String::from_utf8_lossy(&in_use.stderr).contains("slot namespace is already in use"));

    let competing_wallet = root.join("wallet/other-wallet.sock");
    let competing_admin = root.join("private/other-admin.sock");
    let competing_config = root.join("other-config.toml");
    let config = fs::read_to_string(root.join("config.toml")).unwrap();
    fs::write(
        &competing_config,
        config
            .replace("wallet/wallet.sock", "wallet/other-wallet.sock")
            .replace("private/admin.sock", "private/other-admin.sock"),
    )
    .unwrap();
    let mut competitor = Server(
        Command::new(BIN)
            .args(["serve", "--config"])
            .arg(competing_config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let exit = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(exit) = competitor.0.try_wait().unwrap() {
                break exit;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the competing service must refuse the occupied slot namespace");
    assert!(!exit.success() && !competing_wallet.exists() && !competing_admin.exists());
    let mut error = String::new();
    competitor
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut error)
        .unwrap();
    assert!(error.contains("slot namespace is already in use"));

    assert_eq!(
        fs::metadata(&wallet_path).unwrap().permissions().mode() & 0o777,
        0o660
    );
    assert_eq!(
        fs::metadata(&admin_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let wallet = unix_client(&wallet_path);
    let admin = unix_client(&admin_path);
    assert_eq!(
        wallet
            .post("http://localhost/offer")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        admin
            .post("http://localhost/token")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let rejected = run_offer(root, &device_hex, 16, "out-of-range.json");
    assert!(!rejected.status.success());
    assert!(!root.join("private/out-of-range.json").exists());
    publish_status_at(
        &status_path,
        &did,
        &issuer_keys.ed25519,
        0,
        0b0010_0000_0000_0000,
        false,
        SystemClock.now_ms() - 240_000,
    );
    let aged_offer = run_offer(root, &device_hex, 3, "aged-status.json");
    assert!(!aged_offer.status.success());
    assert!(String::from_utf8_lossy(&aged_offer.stderr).contains("HTTP 503"));
    assert!(!root.join("private/aged-status.json").exists());
    let aged = inspect();
    assert_eq!(
        aged["generation"], 0,
        "the old status authenticated successfully"
    );
    assert!(aged["valid_until_ms"].as_u64().unwrap() > SystemClock.now_ms());
    fs::write(&status_path, &initial_snapshot).expect("restore fresh signed status");
    let revoked_offer = run_offer(root, &device_hex, 2, "revoked.json");
    assert!(!revoked_offer.status.success());
    assert!(String::from_utf8_lossy(&revoked_offer.stderr).contains("HTTP 409"));
    fs::rename(&status_path, &displaced_status).expect("isolate status before offer");
    let missing_offer = run_offer(root, &device_hex, 3, "missing-status.json");
    assert!(!missing_offer.status.success());
    assert!(String::from_utf8_lossy(&missing_offer.stderr).contains("HTTP 503"));
    assert!(!root.join("private/missing-status.json").exists());
    fs::rename(&displaced_status, &status_path).expect("restore current status");
    let output = run_offer(root, &device_hex, 3, "offer.json");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let offer_path = root.join("private/offer.json");
    assert_eq!(
        fs::metadata(&offer_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let offer: CredentialOffer =
        serde_json::from_slice(&fs::read(offer_path).unwrap()).expect("offer JSON");
    assert_eq!(offer.credential_issuer, "https://site.example/enroll/");
    let observation = inspect();
    assert_eq!(observation["generation"], 1);
    let fields = observation.as_object().unwrap();
    assert_eq!(fields.len(), 5);
    for field in [
        "generation",
        "issued_at_ms",
        "valid_until_ms",
        "observed_at_ms",
    ] {
        assert!(fields.get(field).is_some_and(Value::is_u64));
    }
    assert!(fields.get("frozen").is_some_and(Value::is_boolean));
    let code = offer.grants.pre_authorized_code.pre_authorized_code;
    let token_response = || {
        wallet
            .post("http://localhost/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type={PRE_AUTHORIZED_CODE_GRANT}&pre-authorized_code={code}&tx_code=174091"
            ))
    };
    fs::rename(&status_path, &displaced_status).expect("isolate status before token exchange");
    assert_eq!(
        inspect(),
        observation,
        "inspection must work with the source unavailable"
    );
    assert_eq!(
        token_response().send().await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    fs::rename(&displaced_status, &status_path).expect("restore status for same offer");
    let result = token_response().send().await.expect("token response");
    assert_eq!(result.status(), StatusCode::OK);
    let token: TokenResponse =
        serde_json::from_slice(&result.bytes().await.unwrap()).expect("token JSON");
    assert_eq!(
        token_response().send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let audience = AdmissionAudience::new([0x21; 32]).unwrap();
    let issuer_url = url::Url::parse("https://site.example/enroll/").unwrap();
    let proof = enrollment
        .credential_request_for_deployment(&token.c_nonce, issuer_url.clone(), &audience)
        .expect("device proof");
    let credential_response = |proof: &CredentialRequest| {
        wallet
            .post("http://localhost/credential")
            .bearer_auth(&token.access_token)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(proof).unwrap())
    };
    let mut other = *audience.as_bytes();
    other[31] ^= 1;
    let other_audience = AdmissionAudience::new(other).unwrap();
    let mut empty_binding = proof.clone();
    empty_binding.proof.cose_sign1 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        prudent_core::oid4vci::sign_proof_with_context(
            &token.c_nonce,
            &did,
            CosePurpose::Oid4vciProof.into(),
            &device_keys.ed25519,
        )
        .unwrap(),
    );
    for rejected in [
        empty_binding,
        enrollment
            .credential_request_for_deployment(&token.c_nonce, issuer_url, &other_audience)
            .unwrap(),
        enrollment
            .credential_request_for_deployment(
                &token.c_nonce,
                url::Url::parse("https://site.example/other-enrollment/").unwrap(),
                &audience,
            )
            .unwrap(),
    ] {
        let result = credential_response(&rejected).send().await.unwrap();
        assert_eq!(result.status(), StatusCode::BAD_REQUEST);
        let error: Value = serde_json::from_slice(&result.bytes().await.unwrap()).unwrap();
        assert_eq!(error, json!({"error": "invalid_proof"}));
    }
    let withheld = credential_response(&proof)
        .send()
        .await
        .expect("withheld response");
    assert_eq!(withheld.status(), StatusCode::SERVICE_UNAVAILABLE);
    let error: Value = serde_json::from_slice(&withheld.bytes().await.unwrap()).unwrap();
    assert_eq!(error, json!({"error": "temporarily_unavailable"}));
    fs::rename(&displaced_status, &status_path).expect("restore status for same proof");
    let result = credential_response(&proof)
        .send()
        .await
        .expect("credential response");
    assert_eq!(result.status(), StatusCode::OK);
    let response: CredentialResponse =
        serde_json::from_slice(&result.bytes().await.unwrap()).expect("credential JSON");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(response.credential)
        .unwrap();
    let bundle = LoggedEnvelope44::decode(&bytes).expect("logged credential");
    let context = audience.context(CosePurpose::MemberVc);
    bundle
        .envelope
        .verify_bytes(context, &issuer_public.ed25519, &issuer_public.mldsa)
        .unwrap();
    let other = AdmissionAudience::new([0x22; 32]).unwrap();
    for wrong in [
        CosePurpose::MemberVc.into(),
        other.context(CosePurpose::MemberVc),
    ] {
        assert!(bundle
            .envelope
            .verify_bytes(wrong, &issuer_public.ed25519, &issuer_public.mldsa)
            .is_err());
    }
    let claim = MemberVC::decode_from_envelope(&bundle.envelope).unwrap();
    assert_eq!(claim.subject_pubkey_thumbprint, thumbprint);
    assert_eq!(claim.status_list_ref.bucket_index, 3);
    let note = first_note.await.expect("initial signed checkpoint");
    let first_checkpoint =
        verify_signed_checkpoint(note.as_bytes(), pin.verifier_key(), Some(pin.origin()), 0)
            .unwrap();
    assert_eq!(
        first_checkpoint.root_hash,
        bundle.receipt.inclusion.checkpoint.root_hash
    );
    assert_eq!(
        bundle
            .expected_leaf(context, &issuer_public, &log_id.0)
            .unwrap(),
        first_checkpoint.root_hash
    );

    service.expect_silent();
    fs::remove_file(wallet_path).expect("clear stopped fixture socket");
    fs::remove_file(admin_path).expect("clear stopped fixture socket");
    let database = root.join("status.sqlite");
    let older_database = root.join("older-status.sqlite");
    let history = rusqlite::Connection::open(&database).unwrap();
    let busy: i32 = history
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy, 0);
    drop(history);
    fs::copy(&database, &older_database).expect("retain the older consistent history");
    let restarted = start(root).await;
    let duplicate = run_offer(root, &device_hex, 3, "duplicate.json");
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("HTTP 409"));
    assert!(!root.join("private/duplicate.json").exists());

    let reservation_report = |device: &str, output: &Path| {
        Command::new(BIN)
            .args(["device-reservations", "--config"])
            .arg(root.join("config.toml"))
            .args(["--device", device, "--out"])
            .arg(output)
            .output()
            .unwrap()
    };
    let report_path = root.join("private/device-reservations.json");
    let locked = reservation_report(&device_hex, &report_path);
    assert!(!locked.status.success() && !report_path.exists());
    assert!(String::from_utf8_lossy(&locked.stderr).contains("slot namespace is already in use"));

    let second_offer = run_offer(root, &device_hex, 1, "second-offer.json");
    assert!(
        second_offer.status.success(),
        "a fresh witnessed offer for the same device uses another slot"
    );
    let (new_keys, new_device_keys) = derive_keyset_from_seed([0xCD; 32]);
    let new_device = hex::encode(new_keys.thumbprint().as_bytes());
    let replacement =
        |old_device: &str, old_slot: u32, successor: &str, slot: u32, output: &str| {
            Command::new(BIN)
                .args(["offer", "--admin-socket"])
                .arg(root.join("private/admin.sock"))
                .args([
                    "--witnessed-device",
                    successor,
                    "--status-index",
                    &slot.to_string(),
                    "--replaces-device",
                    old_device,
                    "--replaces-status-index",
                    &old_slot.to_string(),
                ])
                .arg("--out")
                .arg(root.join("private").join(output))
                .output()
                .expect("replacement operator command")
        };
    let still_active = replacement(&device_hex, 3, &new_device, 4, "replacement.json");
    assert!(!still_active.status.success());
    assert!(String::from_utf8_lossy(&still_active.stderr).contains("HTTP 409"));
    assert!(!root.join("private/replacement.json").exists());

    publish_status(
        &status_path,
        &did,
        &issuer_keys.ed25519,
        2,
        0b0011_0000_0000_0000,
        false,
    );
    let wrong_predecessor = replacement(&"e3".repeat(32), 3, &new_device, 4, "replacement.json");
    assert!(!wrong_predecessor.status.success());
    assert!(String::from_utf8_lossy(&wrong_predecessor.stderr).contains("HTTP 409"));
    assert!(!root.join("private/replacement.json").exists());
    let partial_withdrawal = replacement(&device_hex, 3, &new_device, 4, "replacement.json");
    assert!(!partial_withdrawal.status.success());
    assert!(String::from_utf8_lossy(&partial_withdrawal.stderr).contains("HTTP 409"));
    assert!(!root.join("private/replacement.json").exists());
    publish_status(
        &status_path,
        &did,
        &issuer_keys.ed25519,
        3,
        0b0111_0000_0000_0000,
        false,
    );
    let authorized = replacement(&device_hex, 3, &new_device, 4, "replacement.json");
    assert!(
        authorized.status.success(),
        "{}",
        String::from_utf8_lossy(&authorized.stderr)
    );
    let earlier_offer: CredentialOffer =
        serde_json::from_slice(&fs::read(root.join("private/second-offer.json")).unwrap()).unwrap();
    let earlier_code = earlier_offer.grants.pre_authorized_code.pre_authorized_code;
    let earlier_token = wallet
        .post("http://localhost/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type={PRE_AUTHORIZED_CODE_GRANT}&pre-authorized_code={earlier_code}&tx_code=174091"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(earlier_token.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&earlier_token.bytes().await.unwrap()).unwrap(),
        json!({"error": "invalid_grant"})
    );
    let offer = fs::read(root.join("private/replacement.json")).unwrap();
    // The private predecessor link is not sent in the wallet offer.
    assert!(serde_json::from_slice::<Value>(&offer)
        .unwrap()
        .get("replaces")
        .is_none());
    let offer: CredentialOffer = serde_json::from_slice(&offer).unwrap();
    let replacement_token = wallet
        .post("http://localhost/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type={PRE_AUTHORIZED_CODE_GRANT}&pre-authorized_code={}",
            offer.grants.pre_authorized_code.pre_authorized_code
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(replacement_token.status(), StatusCode::OK);
    let replacement_token: TokenResponse =
        serde_json::from_slice(&replacement_token.bytes().await.unwrap()).unwrap();
    let replacement_response = |device: &DeviceEnrollment<'_>| {
        let proof = device
            .credential_request_for_deployment(
                &replacement_token.c_nonce,
                url::Url::parse(&offer.credential_issuer).unwrap(),
                &audience,
            )
            .unwrap();
        wallet
            .post("http://localhost/credential")
            .bearer_auth(&replacement_token.access_token)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&proof).unwrap())
    };
    let old_proof = replacement_response(&enrollment).send().await.unwrap();
    assert_eq!(old_proof.status(), StatusCode::BAD_REQUEST);
    let replacement_device = DeviceEnrollment::new(&did, &new_device_keys);
    let new_proof = replacement_response(&replacement_device)
        .send()
        .await
        .unwrap();
    assert_eq!(new_proof.status(), StatusCode::OK);
    let replacement_credential: CredentialResponse =
        serde_json::from_slice(&new_proof.bytes().await.unwrap()).unwrap();
    let replacement_credential = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(replacement_credential.credential)
        .unwrap();
    let replacement_bundle = LoggedEnvelope44::decode(&replacement_credential).unwrap();
    let replacement_claim = MemberVC::decode_from_envelope(&replacement_bundle.envelope).unwrap();
    assert_eq!(
        replacement_claim.subject_pubkey_thumbprint,
        new_keys.thumbprint()
    );
    assert_eq!(replacement_claim.status_list_ref.bucket_index, 4);
    assert_eq!(replacement_bundle.receipt.inclusion.checkpoint.tree_size, 2);
    let note = second_note.await.expect("replacement signed checkpoint");
    let checkpoint =
        verify_signed_checkpoint(note.as_bytes(), pin.verifier_key(), Some(pin.origin()), 0)
            .unwrap();
    assert_eq!(
        checkpoint.root_hash,
        replacement_bundle.receipt.inclusion.checkpoint.root_hash
    );

    // Exercise the relying admission verifier against both authentic
    // receipts and the same signed revocation used by the issuer.
    let checkpoint_path = root.join("admission-checkpoints.sqlite");
    let decision = || prudent_core::clock::FixedClock::new(SystemClock.now_ms()).decision();
    CheckpointHistory::initialize(
        &checkpoint_path,
        &pin,
        &first_checkpoint.note_bytes,
        SystemClock.now_ms() / 1_000,
    )
    .unwrap();
    let checkpoints = CheckpointHistory::open_existing(&checkpoint_path, pin.clone()).unwrap();
    let right_leaf = replacement_bundle
        .expected_leaf(context, &issuer_public, &log_id.0)
        .unwrap();
    checkpoints
        .observe(note.as_bytes(), &[right_leaf], decision())
        .unwrap();
    let status_history = StatusHistory::open_existing(
        &database,
        history_id,
        [(did.clone(), issuer_keys.ed25519.verifying_key())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let status = prudent_admission::verifier::admission_snapshot::build_file_status_provider(
        &status_path,
        status_history,
    )
    .unwrap();
    let relying = prudent_admission::verifier::Verifier::new(
        vec![prudent_admission::verifier::TrustedRoot {
            site: did.clone(),
            root_pubkeys: issuer_public,
        }],
        status,
        Arc::new(checkpoints),
        log_id,
    )
    .with_admission_audience(audience);
    let verify = |bundle| {
        relying.verify(prudent_admission::verifier::VerifierInput::new(
            bundle,
            prudent_core::capability::Scope::admission("mesh.peer").unwrap(),
            decision(),
        ))
    };
    assert!(verify(replacement_bundle.clone()).is_ok());
    assert!(matches!(
        verify(bundle),
        Err(prudent_admission::verifier::VerifierError::Revoked {
            bucket_index: 3,
            ..
        })
    ));

    restarted.expect_silent();
    fs::remove_file(root.join("wallet/wallet.sock")).unwrap();
    fs::remove_file(root.join("private/admin.sock")).unwrap();
    let config_path = root.join("config.toml");
    let config = fs::read_to_string(&config_path).unwrap();
    fs::write(
        &config_path,
        format!(
            "{config}\ndevice_addition_checkpoint_history = {:?}\n",
            checkpoint_path
        ),
    )
    .unwrap();
    let restarted = start(root).await;
    let (third_keys, third_secret) = derive_keyset_from_seed([0xCE; 32]);
    let third_device = hex::encode(third_keys.thumbprint().as_bytes());
    let duplicate_replacement = replacement(
        &device_hex,
        1,
        &third_device,
        5,
        "duplicate-replacement.json",
    );
    assert!(!duplicate_replacement.status.success());
    assert!(String::from_utf8_lossy(&duplicate_replacement.stderr).contains("HTTP 409"));
    assert!(!root.join("private/duplicate-replacement.json").exists());
    let retired_key = run_offer(root, &device_hex, 5, "retired-device.json");
    assert!(!retired_key.status.success());
    assert!(String::from_utf8_lossy(&retired_key.stderr).contains("HTTP 409"));
    assert!(!root.join("private/retired-device.json").exists());

    let approval_file = root.join("private/device-approval.cbor");
    let member_file = root.join("private/approving-credential.cbor");
    fs::write(&member_file, &replacement_credential).unwrap();
    let digest = MemberCredentialDigest::from_envelope(&replacement_bundle.envelope).unwrap();
    let issued_at = SystemClock.now_ms();
    let approval = |device, slot| DeviceApproval {
        member: digest,
        device,
        status: StatusListRef::new(STATUS_URL, 0, slot).unwrap(),
        issued_at,
        valid_until: issued_at + 60_000,
    };
    let add = |thumb: &str, slot: u32, out: &str| {
        Command::new(BIN)
            .args(["offer", "--admin-socket"])
            .arg(root.join("private/admin.sock"))
            .args([
                "--witnessed-device",
                thumb,
                "--status-index",
                &slot.to_string(),
                "--approving-credential",
            ])
            .arg(&member_file)
            .arg("--addition-approval")
            .arg(&approval_file)
            .arg("--out")
            .arg(root.join("private").join(out))
            .output()
            .unwrap()
    };
    let approving_keys = root.join("approving-device-keys");
    fs::create_dir(&approving_keys).unwrap();
    fs::set_permissions(&approving_keys, fs::Permissions::from_mode(0o700)).unwrap();
    write_keyset(&approving_keys, &new_device_keys).unwrap();
    let sign_approval = |action: &str| {
        Command::new(BIN)
            .args([action, "--member"])
            .arg(&member_file)
            .arg("--device-keys")
            .arg(&approving_keys)
            .args([
                "--audience",
                &hex::encode(audience.as_bytes()),
                "--new-device",
                &third_device,
                "--status-url",
                STATUS_URL,
                "--status-bucket",
                "0",
                "--status-index",
                "5",
            ])
            .arg("--out")
            .arg(&approval_file)
            .output()
            .unwrap()
    };
    let rotation = sign_approval("approve-device-rotation");
    assert!(
        rotation.status.success(),
        "{}",
        String::from_utf8_lossy(&rotation.stderr)
    );
    let rotation = DeviceApproval::verify(
        &fs::read(&approval_file).unwrap(),
        DeviceApprovalAction::Rotate,
        audience,
        &replacement_claim.subject_keys,
        TimeInterval::at(SystemClock.now_ms()),
    )
    .expect("the real CLI signs the approved rotation claim");
    assert_eq!(rotation.member, digest);
    assert_eq!(rotation.device, third_keys.thumbprint());
    assert_eq!(
        rotation.status,
        StatusListRef::new(STATUS_URL, 0, 5).unwrap()
    );
    let wrong_action = add(&third_device, 5, "wrong-action.json");
    assert!(!wrong_action.status.success());
    assert!(String::from_utf8_lossy(&wrong_action.stderr).contains("HTTP 403"));
    assert!(!root.join("private/wrong-action.json").exists());
    fs::remove_file(&approval_file).unwrap();
    let signed = sign_approval("approve-device-addition");
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let wrong_slot = add(&third_device, 6, "wrong-slot.json");
    assert!(!wrong_slot.status.success());
    assert!(String::from_utf8_lossy(&wrong_slot.stderr).contains("HTTP 403"));
    assert!(!root.join("private/wrong-slot.json").exists());
    let authorized = add(&third_device, 5, "added-device.json");
    assert!(
        authorized.status.success(),
        "{}",
        String::from_utf8_lossy(&authorized.stderr)
    );
    let replay = add(&third_device, 5, "replayed-addition.json");
    assert!(!replay.status.success());
    assert!(String::from_utf8_lossy(&replay.stderr).contains("HTTP 409"));
    assert!(!root.join("private/replayed-addition.json").exists());
    let issue_added = |name: &str| {
        let offer: CredentialOffer =
            serde_json::from_slice(&fs::read(root.join("private").join(name)).unwrap()).unwrap();
        wallet
            .post("http://localhost/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type={PRE_AUTHORIZED_CODE_GRANT}&pre-authorized_code={}",
                offer.grants.pre_authorized_code.pre_authorized_code
            ))
            .send()
    };
    let token = issue_added("added-device.json").await.unwrap();
    assert_eq!(token.status(), StatusCode::OK);
    let token: TokenResponse = serde_json::from_slice(&token.bytes().await.unwrap()).unwrap();
    let prove = |token: &TokenResponse, secret| {
        let device = DeviceEnrollment::new(&did, secret);
        let proof = device
            .credential_request_for_deployment(
                &token.c_nonce,
                url::Url::parse("https://site.example/enroll/").unwrap(),
                &audience,
            )
            .unwrap();
        wallet
            .post("http://localhost/credential")
            .bearer_auth(&token.access_token)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&proof).unwrap())
    };
    let added = prove(&token, &third_secret).send().await.unwrap();
    assert_eq!(added.status(), StatusCode::OK);
    let added: CredentialResponse = serde_json::from_slice(&added.bytes().await.unwrap()).unwrap();
    let added = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(added.credential)
        .unwrap();
    let added = LoggedEnvelope44::decode(&added).unwrap();
    let claim = MemberVC::decode_from_envelope(&added.envelope).unwrap();
    assert_eq!(claim.subject_pubkey_thumbprint, third_keys.thumbprint());
    assert_eq!(claim.status_list_ref.bucket_index, 5);
    assert!(claim.valid_until <= replacement_claim.valid_until);
    let note = third_note.await.expect("added device logged");
    let checkpoint =
        verify_signed_checkpoint(note.as_bytes(), pin.verifier_key(), Some(pin.origin()), 0)
            .unwrap();
    assert_eq!(checkpoint.tree_size, 3);
    assert_eq!(
        checkpoint.root_hash,
        added.receipt.inclusion.checkpoint.root_hash
    );

    let (fourth_keys, fourth_secret) = derive_keyset_from_seed([0xD1; 32]);
    let fourth_device = hex::encode(fourth_keys.thumbprint().as_bytes());
    fs::write(
        &approval_file,
        approval(fourth_keys.thumbprint(), 6)
            .sign(DeviceApprovalAction::Add, audience, &new_device_keys)
            .unwrap(),
    )
    .unwrap();
    let pending = add(&fourth_device, 6, "pending-addition.json");
    assert!(
        pending.status.success(),
        "{}",
        String::from_utf8_lossy(&pending.stderr)
    );
    let token = issue_added("pending-addition.json").await.unwrap();
    assert_eq!(token.status(), StatusCode::OK);
    let token: TokenResponse = serde_json::from_slice(&token.bytes().await.unwrap()).unwrap();
    let rotation_path = root.join("private/planned-rotation.cbor");
    let prepare = |device: &str, slot: u32| {
        Command::new(BIN)
            .args(["prepare-device-rotation", "--admin-socket"])
            .arg(root.join("private/admin.sock"))
            .args([
                "--witnessed-device",
                device,
                "--status-index",
                &slot.to_string(),
                "--approving-credential",
            ])
            .arg(&member_file)
            .arg("--rotation-approval")
            .arg(&rotation_path)
            .output()
            .unwrap()
    };
    let cancel = |device: &str, slot: u32| {
        Command::new(BIN)
            .args(["cancel-device-rotation", "--admin-socket"])
            .arg(root.join("private/admin.sock"))
            .args([
                "--witnessed-device",
                device,
                "--status-index",
                &slot.to_string(),
            ])
            .output()
            .unwrap()
    };
    let (unused_keys, _) = derive_keyset_from_seed([0xD3; 32]);
    let unused = hex::encode(unused_keys.thumbprint().as_bytes());
    fs::write(
        &rotation_path,
        approval(unused_keys.thumbprint(), 0)
            .sign(DeviceApprovalAction::Rotate, audience, &new_device_keys)
            .unwrap(),
    )
    .unwrap();
    assert!(prepare(&unused, 0).status.success());
    let wrong_cancel = cancel(&new_device, 0);
    assert!(String::from_utf8_lossy(&wrong_cancel.stderr).contains("HTTP 409"));
    assert_eq!(
        wallet
            .post("http://localhost/cancel-rotation")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
    );
    fs::rename(&status_path, &displaced_status).expect("isolate status before cancellation");
    assert!(cancel(&unused, 0).status.success());
    assert!(cancel(&unused, 0).status.success());
    fs::rename(&displaced_status, &status_path).expect("restore status after cancellation");
    let cancelled_replay = prepare(&unused, 0);
    assert!(String::from_utf8_lossy(&cancelled_replay.stderr).contains("HTTP 409"));

    let (successor_keys, successor_secret) = derive_keyset_from_seed([0xD2; 32]);
    let successor = hex::encode(successor_keys.thumbprint().as_bytes());
    fs::write(
        &rotation_path,
        approval(successor_keys.thumbprint(), 7)
            .sign(DeviceApprovalAction::Rotate, audience, &new_device_keys)
            .unwrap(),
    )
    .unwrap();
    let prepared = prepare(&successor, 7);
    assert!(
        prepared.status.success(),
        "{}",
        String::from_utf8_lossy(&prepared.stderr)
    );
    assert!(!prepare(&successor, 7).status.success());
    let complete = || {
        Command::new(BIN)
            .args(["offer", "--admin-socket"])
            .arg(root.join("private/admin.sock"))
            .args([
                "--witnessed-device",
                &successor,
                "--status-index",
                "7",
                "--complete-rotation",
                "--out",
            ])
            .arg(root.join("private/rotation-offer.json"))
            .output()
            .unwrap()
    };
    let prior_active = complete();
    assert!(String::from_utf8_lossy(&prior_active.stderr).contains("HTTP 409"));
    assert!(!root.join("private/rotation-offer.json").exists());
    let bypass = run_offer(root, &successor, 8, "unprepared-slot.json");
    assert!(String::from_utf8_lossy(&bypass.stderr).contains("HTTP 409"));
    assert!(!root.join("private/unprepared-slot.json").exists());

    publish_status(
        &status_path,
        &did,
        &issuer_keys.ed25519,
        4,
        0b0111_1000_0000_0000,
        false,
    );
    let rejected = prove(&token, &fourth_secret).send().await.unwrap();
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&rejected.bytes().await.unwrap()).unwrap(),
        json!({"error":"invalid_grant"})
    );
    restarted.expect_silent();
    fs::remove_file(root.join("wallet/wallet.sock")).unwrap();
    fs::remove_file(root.join("private/admin.sock")).unwrap();
    let rotation_config = root.join("config.toml");
    let approved_config = fs::read_to_string(&rotation_config).unwrap();
    let changed_scope = approved_config.replace(
        "member_scope = \"mesh.peer\"",
        "member_scope = \"mesh.offer\"",
    );
    assert_ne!(approved_config, changed_scope);
    fs::write(&rotation_config, changed_scope).unwrap();
    let changed = start(root).await;
    let wrong_policy = complete();
    assert!(String::from_utf8_lossy(&wrong_policy.stderr).contains("HTTP 409"));
    assert!(!root.join("private/rotation-offer.json").exists());
    changed.expect_silent();
    fs::remove_file(root.join("wallet/wallet.sock")).unwrap();
    fs::remove_file(root.join("private/admin.sock")).unwrap();
    fs::write(&rotation_config, approved_config).unwrap();
    let restarted = start(root).await;

    let completed = complete();
    assert!(
        completed.status.success(),
        "{}",
        String::from_utf8_lossy(&completed.stderr)
    );
    let committed_cancel = cancel(&successor, 7);
    assert!(String::from_utf8_lossy(&committed_cancel.stderr).contains("HTTP 409"));
    let cancelled_target = run_offer(root, &unused, 8, "cancelled-target.json");
    assert!(String::from_utf8_lossy(&cancelled_target.stderr).contains("HTTP 409"));
    assert!(!root.join("private/cancelled-target.json").exists());
    let rotated_token = issue_added("rotation-offer.json").await.unwrap();
    assert_eq!(rotated_token.status(), StatusCode::OK);
    let rotated_token: TokenResponse =
        serde_json::from_slice(&rotated_token.bytes().await.unwrap()).unwrap();
    assert_eq!(
        prove(&rotated_token, &new_device_keys)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let issued = prove(&rotated_token, &successor_secret)
        .send()
        .await
        .unwrap();
    assert_eq!(issued.status(), StatusCode::OK);
    let issued: CredentialResponse =
        serde_json::from_slice(&issued.bytes().await.unwrap()).unwrap();
    let successor_bundle = LoggedEnvelope44::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(issued.credential)
            .unwrap(),
    )
    .unwrap();
    let successor_claim = MemberVC::decode_from_envelope(&successor_bundle.envelope).unwrap();
    assert_eq!(
        successor_claim.subject_pubkey_thumbprint,
        successor_keys.thumbprint()
    );
    assert_eq!(successor_claim.status_list_ref.bucket_index, 7);
    assert!(successor_claim.valid_until <= replacement_claim.valid_until);
    let last_note = log_task.await.expect("successor logged");
    let last_checkpoint = verify_signed_checkpoint(
        last_note.as_bytes(),
        pin.verifier_key(),
        Some(pin.origin()),
        0,
    )
    .unwrap();
    assert_eq!(last_checkpoint.tree_size, 4);
    assert_eq!(
        successor_bundle.receipt.inclusion.checkpoint.root_hash,
        last_checkpoint.root_hash
    );
    let replay = complete();
    assert!(String::from_utf8_lossy(&replay.stderr).contains("offer output already exists"));
    fs::remove_file(root.join("private/rotation-offer.json")).unwrap();
    let replay = complete();
    assert!(String::from_utf8_lossy(&replay.stderr).contains("HTTP 409"));

    let (recovery_keys, _) = derive_keyset_from_seed([0xD4; 32]);
    let recovery = hex::encode(recovery_keys.thumbprint().as_bytes());
    let early_recovery = replacement(&successor, 7, &recovery, 8, "recovery.json");
    assert!(String::from_utf8_lossy(&early_recovery.stderr).contains("HTTP 409"));
    publish_status(
        &status_path,
        &did,
        &issuer_keys.ed25519,
        5,
        0b0111_1001_0000_0000,
        false,
    );
    let recovered = replacement(&successor, 7, &recovery, 8, "recovery.json");
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );

    publish_status(
        &status_path,
        &did,
        &issuer_keys.ed25519,
        6,
        0b0111_1001_0000_0000,
        true,
    );
    let frozen = run_offer(root, &fourth_device, 9, "frozen.json");
    assert!(!frozen.status.success());
    assert!(String::from_utf8_lossy(&frozen.stderr).contains("HTTP 409"));

    restarted.expect_silent();
    fs::remove_file(root.join("wallet/wallet.sock")).expect("clear stopped fixture socket");
    fs::remove_file(root.join("private/admin.sock")).expect("clear stopped fixture socket");
    let report = reservation_report(&device_hex, &report_path);
    assert!(report.status.success() && report.stdout.is_empty());
    let report = fs::read(&report_path).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&report).unwrap(),
        json!({
            "status_url": STATUS_URL,
            "status_bucket": 0,
            "reserved_slots": [1, 3],
            "successor_reserved": true
        })
    );
    assert_eq!(
        fs::metadata(&report_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!reservation_report(&device_hex, &report_path)
        .status
        .success());
    assert_eq!(fs::read(&report_path).unwrap(), report);
    let unknown = root.join("private/unknown-device.json");
    assert!(!reservation_report(&"e3".repeat(32), &unknown)
        .status
        .success());
    assert!(!unknown.exists());
    let shared_directory = root.join("shared-report");
    fs::create_dir(&shared_directory).unwrap();
    fs::set_permissions(&shared_directory, fs::Permissions::from_mode(0o750)).unwrap();
    let unsafe_output = shared_directory.join("device-reservations.json");
    assert!(!reservation_report(&device_hex, &unsafe_output)
        .status
        .success());
    assert!(!unsafe_output.exists());

    let cancelled_report = root.join("private/cancelled-reservation.json");
    assert!(reservation_report(&unused, &cancelled_report)
        .status
        .success());
    let cancelled_report: Value =
        serde_json::from_slice(&fs::read(cancelled_report).unwrap()).unwrap();
    assert_eq!(cancelled_report["rotation_state"], "cancelled");
    assert_eq!(cancelled_report["reserved_slots"], json!([0]));
    let committed_report = root.join("private/committed-reservation.json");
    assert!(reservation_report(&successor, &committed_report)
        .status
        .success());
    let committed_report: Value =
        serde_json::from_slice(&fs::read(committed_report).unwrap()).unwrap();
    assert_eq!(committed_report["rotation_state"], "committed");
    assert_eq!(committed_report["successor_reserved"], true);
    let approved = state_fingerprint(root, None);
    assert!(approved.status.success());
    let approved = std::str::from_utf8(&approved.stdout).unwrap().trim();
    assert_eq!(hex::decode(approved).unwrap().len(), 32);
    let config_path = root.join("config.toml");
    let config = fs::read_to_string(&config_path).unwrap();
    let wrong_audience = config.replace(&"21".repeat(32), &"22".repeat(32));
    assert_ne!(config, wrong_audience);
    fs::write(&config_path, wrong_audience).unwrap();
    let foreign = root.join("private/other-deployment-report.json");
    assert!(!reservation_report(&device_hex, &foreign).status.success());
    assert!(!foreign.exists());
    assert!(!state_fingerprint(root, Some(approved)).status.success());
    require_restore_refusal(root, approved).await;

    let restored = config.replace(database.to_str().unwrap(), older_database.to_str().unwrap());
    assert_ne!(config, restored);
    fs::write(&config_path, restored).unwrap();
    let old = state_fingerprint(root, None);
    assert!(old.status.success(), "the old database is valid on its own");
    assert_ne!(std::str::from_utf8(&old.stdout).unwrap().trim(), approved);
    let rejected = state_fingerprint(root, Some(approved));
    assert!(!rejected.status.success() && rejected.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("independently retained fingerprint")
    );

    require_restore_refusal(root, approved).await;
    fs::write(&config_path, config).unwrap();

    let namespace = fs::read_dir(root.join("slots"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let reservation = namespace.join("4");
    let retained_reservation = root.join("private/slot-4");
    assert!(
        reservation.is_file(),
        "the replacement offer reserved slot 4"
    );
    let original_reservation = fs::read(&reservation).unwrap();
    let mut substituted = original_reservation.clone();
    substituted[32] ^= 1;
    fs::write(&reservation, substituted).unwrap();
    assert!(!state_fingerprint(root, Some(approved)).status.success());
    fs::write(&reservation, original_reservation).unwrap();
    let reservation = namespace.join("8");
    fs::rename(&reservation, &retained_reservation).unwrap();
    let older = state_fingerprint(root, None);
    assert!(
        older.status.success(),
        "the earlier reservation set is valid on its own"
    );
    assert_ne!(std::str::from_utf8(&older.stdout).unwrap().trim(), approved);
    require_restore_refusal(root, approved).await;
    fs::rename(&retained_reservation, &reservation).unwrap();
    let alias = namespace.join("03");
    fs::write(&alias, []).unwrap();
    let malformed = state_fingerprint(root, None);
    assert!(!malformed.status.success());
    assert!(
        String::from_utf8_lossy(&malformed.stderr).contains("invalid enrollment slot reservation")
    );
    fs::remove_file(alias).unwrap();
    assert!(state_fingerprint(root, Some(approved)).status.success());
    fs::write(&status_path, initial_snapshot).expect("put older signed status back");
    let restored = start_checked(root, Some(approved)).await;
    let rollback = run_offer(root, &third_device, 6, "roll-back.json");
    assert!(!rollback.status.success());
    assert!(String::from_utf8_lossy(&rollback.stderr).contains("HTTP 503"));
    restored.expect_silent();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stock_service_refreshes_status_independently_and_retains_it_during_outage() {
    exercise_online_status(false).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stock_service_requires_fresh_authenticated_time_after_expiry_and_restart() {
    exercise_online_status(true).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receiver_time_service_runs_without_issuer_state_and_stops_serving_expired_time() {
    use prudent_admission::local_time::{load_holdover, load_operator_time, OPERATOR_TIME_PATH};
    use prudent_core::{
        clock::{ElapsedClock, IntervalClock},
        roughtime::RoughtimeHoldover,
    };
    use std::sync::atomic::AtomicU64;

    async fn assert_go_time(socket: &Path, unavailable: bool) {
        let Some(witness) = std::env::var_os("PRUDENT_GO_OPERATOR_TIME_WITNESS") else {
            return;
        };
        let socket = socket.to_path_buf();
        let observed = tokio::task::spawn_blocking(move || {
            Command::new(witness)
                .args(["-test.run=^TestStockOperatorTimePublication$", "-test.v"])
                .env("PRUDENT_TEST_OPERATOR_TIME_SOCKET", socket)
                .env(
                    "PRUDENT_TEST_OPERATOR_TIME_UNAVAILABLE",
                    if unavailable { "1" } else { "0" },
                )
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            observed.status.success(),
            "{}{}",
            String::from_utf8_lossy(&observed.stdout),
            String::from_utf8_lossy(&observed.stderr)
        );
    }

    let sources = roughtime::TimeServers::start().await;
    let directory = tempfile::tempdir().expect("private receiver directory");
    let config = directory.path().join("time.toml");
    let socket = directory.path().join("time.sock");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&config, sources.config()).unwrap();
    sources.set_available(false);
    let start = || {
        Server(
            Command::new(BIN)
                .arg("serve-time")
                .arg("--config")
                .arg(&config)
                .arg("--socket")
                .arg(&socket)
                .spawn()
                .expect("start time-only service"),
        )
    };
    let mut service = start();
    let client = unix_client(&socket);
    let endpoint = format!("http://localhost{OPERATOR_TIME_PATH}");
    let unavailable = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let Ok(response) = client.get(&endpoint).send().await {
                break response;
            }
            assert!(
                service.0.try_wait().unwrap().is_none(),
                "time service exited"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("time-only service starts without upstream time");
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_go_time(&socket, true).await;
    for route in ["offer", "token", "credential"] {
        let response = client
            .post(format!("http://localhost/{route}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    sources.set_available(true);
    let imported = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let Ok(clock) = load_operator_time(&socket).await {
                break clock;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("receiver obtains the first authenticated observation");
    assert_go_time(&socket, false).await;
    let (live_anchor, _) = load_holdover(&socket)
        .await
        .unwrap()
        .trusted_anchor()
        .unwrap();
    #[derive(Debug)]
    struct BootReading(AtomicU64);
    impl ElapsedClock for BootReading {
        fn elapsed_ms(&self) -> Option<u64> {
            Some(self.0.load(Ordering::SeqCst))
        }
    }
    let elapsed = Arc::new(BootReading(AtomicU64::new(live_anchor.received_at_ms)));
    let held = RoughtimeHoldover::from_trusted_anchor(live_anchor, elapsed.clone()).unwrap();
    elapsed.0.store(
        live_anchor.received_at_ms + live_anchor.policy.max_elapsed_ms.get() + 1,
        Ordering::SeqCst,
    );
    assert!(held.checked_interval().is_err());
    elapsed
        .0
        .store(live_anchor.received_at_ms, Ordering::SeqCst);
    assert!(held.checked_interval().is_err());

    sources.set_available(false);
    assert!(
        imported.sample().is_ok(),
        "retained observation still usable"
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(
        imported.sample().is_err(),
        "importing time cannot reset its age"
    );
    assert_eq!(
        client.get(&endpoint).send().await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE,
    );
    assert_go_time(&socket, true).await;
    drop(service);
    fs::remove_file(&socket).unwrap();
    let _restarted = start();
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let Ok(response) = client.get(&endpoint).send().await {
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("restarted publisher serves without stale time");
    assert_go_time(&socket, true).await;
    sources.set_available(true);
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if load_operator_time(&socket).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("restarted publisher obtained fresh signed time");
    assert_go_time(&socket, false).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receiver_guard_notifies_only_while_time_has_shutdown_margin() {
    use prudent_admission::local_time::load_operator_time;
    use tokio::net::UnixDatagram;

    let sources = roughtime::TimeServers::start().await;
    let directory = tempfile::tempdir().expect("private receiver directory");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let config = directory.path().join("time.toml");
    let socket = directory.path().join("time.sock");
    fs::write(&config, sources.config().replace("3500", "5500")).unwrap();
    let _time = Server(
        Command::new(BIN)
            .args(["serve-time", "--config"])
            .arg(&config)
            .arg("--socket")
            .arg(&socket)
            .spawn()
            .unwrap(),
    );
    let spawn_guard = |notify: &Path| {
        Server(
            Command::new(BIN)
                .arg("guard-receiver-time")
                .arg("--socket")
                .arg(&socket)
                .env("NOTIFY_SOCKET", notify)
                .spawn()
                .unwrap(),
        )
    };
    let notify = directory.path().join("notify-first.sock");
    let reader = UnixDatagram::bind(&notify).unwrap();
    let mut guard = spawn_guard(&notify);
    let mut message = [0; 32];
    let size = tokio::time::timeout(Duration::from_secs(6), reader.recv(&mut message))
        .await
        .expect("guard confirms startup")
        .unwrap();
    assert_eq!(&message[..size], b"READY=1");
    let original = load_operator_time(&socket).await.unwrap();
    sources.set_available(false);
    let size = tokio::time::timeout(Duration::from_secs(1), reader.recv(&mut message))
        .await
        .expect("usable holdover keeps the guard running")
        .unwrap();
    assert_eq!(&message[..size], b"WATCHDOG=1");
    let status = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(status) = guard.0.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("guard stops before the original time authority ends");
    assert!(!status.success());
    assert!(
        original.sample().is_ok(),
        "the stop margin preserves time to shut down"
    );

    let notify = directory.path().join("notify-restart.sock");
    let reader = UnixDatagram::bind(&notify).unwrap();
    let _guard = spawn_guard(&notify);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), reader.recv(&mut message))
            .await
            .is_err()
    );
    sources.set_available(true);
    let size = tokio::time::timeout(Duration::from_secs(6), reader.recv(&mut message))
        .await
        .expect("restart waits for a fresh observation")
        .unwrap();
    assert_eq!(&message[..size], b"READY=1");
}

async fn exercise_online_status(use_authenticated_time: bool) {
    #[cfg(target_os = "linux")]
    let time_servers = if use_authenticated_time {
        let sources = roughtime::TimeServers::start().await;
        sources.set_available(false);
        Some(sources)
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let time_config = time_servers.as_ref().map(roughtime::TimeServers::config);
    #[cfg(not(target_os = "linux"))]
    let time_config: Option<String> = None;
    let continuity_config = if time_config.is_some() {
        ""
    } else {
        "max_clock_deviation_ms = 1000"
    };
    let directory = tempfile::tempdir().expect("fixture directory");
    let root = directory.path();
    for name in ["private", "wallet", "slots", "keys"] {
        let path = root.join(name);
        fs::create_dir(&path).expect("fixture directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("private directory");
    }
    let issuer = DidUri::new("did:web:site.example").expect("issuer DID");
    let (_, keys) = derive_keyset_from_seed([0xdb; 32]);
    write_keyset(&root.join("keys"), &keys).expect("save fixture Site keys");
    let history_id = StatusHistoryId::new([0xda; 32]).expect("history identifier");
    StatusHistory::initialize(&root.join("status.sqlite"), history_id).expect("status history");
    let (device, _) = derive_keyset_from_seed([0xdc; 32]);
    let thumbprint = hex::encode(device.thumbprint().0);
    fs::write(
        root.join("private/pin"),
        "174091
",
    )
    .expect("fixture PIN");

    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("status listener");
    let address = tcp.local_addr().expect("status address");
    let status_url = format!("https://{address}/status/0.cbor");
    let certificate = rcgen::generate_simple_self_signed(vec![address.ip().to_string()])
        .expect("status TLS certificate");
    fs::write(root.join("tls.der"), certificate.cert.der()).expect("configured TLS root");
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocols")
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
    )
    .expect("status TLS server");
    let body = Arc::new(Mutex::new(None::<Vec<u8>>));
    let requests = Arc::new(AtomicUsize::new(0));
    let replies = body.clone();
    let observed = requests.clone();
    let router = Router::new().route(
        "/status/0.cbor",
        get(move || {
            let body = replies.lock().expect("fixture response").clone();
            observed.fetch_add(1, Ordering::SeqCst);
            async move {
                match body {
                    Some(bytes) => (StatusCode::OK, bytes).into_response(),
                    None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                }
            }
        }),
    );
    let listener = local_tls::LocalTls {
        tcp,
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
    };
    let status_task = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("fixture publisher");
    });

    let log_key = ed25519_dalek::SigningKey::from_bytes(&[0xdd; 32]);
    let name = signed_note::KeyName::new(ORIGIN.to_owned()).expect("log name");
    let log_pin = signed_note::new_encoded_ed25519_verifier_key(&name, &log_key.verifying_key());
    fs::write(
        root.join("config.toml"),
        format!(
            r#"
issuer_did = "did:web:site.example"
issuer_url = "https://site.example/enroll/"
admission_audience = "2121212121212121212121212121212121212121212121212121212121212121"
site_keys = "{root}/keys"
wallet_socket = "{root}/wallet/wallet.sock"
admin_socket = "{root}/private/admin.sock"
slot_directory = "{root}/slots"
member_scope = "mesh.peer"
member_validity_hours = 24
status_url = "{status_url}"
status_bucket = 0
status_capacity = 8
status_tls_root_der = "{root}/tls.der"
{continuity_config}
status_history = "{root}/status.sqlite"
status_history_id = "{history_id}"
log_submit_url = "https://{address}/api/v2/log/entries"
log_tls_root_der = "{root}/tls.der"
log_origin = "{ORIGIN}"
log_verifier_key = "{log_pin}"
{time_config}
"#,
            root = root.display(),
            history_id = hex::encode(history_id.as_bytes()),
            time_config = time_config.as_deref().unwrap_or(""),
        ),
    )
    .expect("issuer configuration");

    let wait_for_requests = |expected| {
        let requests = &requests;
        async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                while requests.load(Ordering::SeqCst) < expected {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("background status request");
        }
    };
    let service = start(root).await;
    if !use_authenticated_time {
        wait_for_requests(1).await;
    }
    let admin = unix_client(&root.join("private/admin.sock"));
    let submit = |slot: u32| {
        admin
            .post("http://localhost/offer")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(json!({"device": device.thumbprint().0, "status_index": slot}).to_string())
            .send()
    };
    assert_eq!(
        submit(1).await.expect("cold-start offer").status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    if !use_authenticated_time {
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "offers do not fetch status"
        );
    }

    // The authenticated clock can place the earliest possible time more
    // than one second before the wall sample. Leave room below that bound.
    let issued_at = SystemClock.now_ms() - if use_authenticated_time { 3_000 } else { 0 };
    *body.lock().expect("fixture response") = Some(sign_status(
        &status_url,
        &issuer,
        &keys.ed25519,
        1,
        &[0b0001_0000], // Slot 3, with bit 0 at the most significant position.
        false,
        issued_at,
    ));
    #[cfg(target_os = "linux")]
    if let Some(sources) = &time_servers {
        // Cold start without time cannot contact the status authority. Once
        // time recovers the first request must not wait an entire 15s period.
        // Wait until the issuer observed source loss before restoring time.
        // Listening sockets alone do not imply that the first poll finished.
        tokio::time::timeout(Duration::from_secs(5), async {
            use std::os::unix::fs::FileExt as _;
            let mut buf = [0; 4096];
            loop {
                let n = service.stderr.read_at(&mut buf, 0).unwrap();
                if buf[..n]
                    .split(|&byte| byte == b'\n')
                    .any(|line| line.starts_with(b"authenticated time refresh failed:"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("issuer reported time source loss");
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        sources.set_available(true);
        wait_for_requests(1).await;
    }
    let refresh_wait = 20;
    let offer = tokio::time::timeout(Duration::from_secs(refresh_wait), async {
        loop {
            let response = submit(1).await.expect("offer after refresh");
            if response.status() == StatusCode::OK {
                let bytes = response.bytes().await.expect("offer body");
                break serde_json::from_slice::<CredentialOffer>(&bytes).expect("offer document");
            }
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        let retained = Command::new(BIN)
            .args(["status-history-inspect", "--config"])
            .arg(root.join("config.toml"))
            .output()
            .expect("inspect synthetic status history");
        panic!(
            "background refresh did not enable the unused slot after {} requests, retained status {}",
            requests.load(Ordering::SeqCst),
            String::from_utf8_lossy(&retained.stdout).trim(),
        );
    });
    assert_eq!(
        submit(3).await.expect("revoked slot").status(),
        StatusCode::CONFLICT
    );
    if !use_authenticated_time {
        assert_eq!(
            requests.load(Ordering::SeqCst),
            2,
            "the catalogue request stays independent"
        );
    }

    if use_authenticated_time {
        use prudent_admission::local_time::{load_operator_time, OPERATOR_TIME_PATH};
        let path = root.join("private/admin.sock");
        let imported = load_operator_time(&path)
            .await
            .expect("operator time from the running service");
        let observation = imported.sample().unwrap();
        assert!(observation.earliest_ms() < observation.latest_ms());
        assert_eq!(
            unix_client(&root.join("wallet/wallet.sock"))
                .get(format!("http://localhost{OPERATOR_TIME_PATH}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
        );
        #[cfg(target_os = "linux")]
        time_servers.as_ref().unwrap().set_available(false);
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(imported.sample().is_err());
        assert!(load_operator_time(&path).await.is_err());
        assert_eq!(
            submit(2).await.expect("offer after holdover").status(),
            StatusCode::SERVICE_UNAVAILABLE,
        );
        let code = offer.grants.pre_authorized_code.pre_authorized_code;
        let token = unix_client(&root.join("wallet/wallet.sock"))
            .post("http://localhost/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type={PRE_AUTHORIZED_CODE_GRANT}&pre-authorized_code={code}"
            ))
            .send()
            .await
            .expect("token request after holdover");
        assert_eq!(token.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    let log = service.stop();
    if use_authenticated_time {
        assert!(log
            .split(|&byte| byte == b'\n')
            .any(|line| line == b"authenticated time refresh recovered"));
    } else {
        // The initial outage and the successful sweep exercise both log paths.
        assert!(
            log == b"enrollment status refresh unavailable\nenrollment status refresh recovered\n"
        );
    }
    for socket in ["wallet/wallet.sock", "private/admin.sock"] {
        fs::remove_file(root.join(socket)).expect("remove socket after process exit");
    }
    *body.lock().expect("fixture response") = None;
    let restarted = start(root).await;
    #[cfg(target_os = "linux")]
    if let Some(time_servers) = &time_servers {
        assert_eq!(
            submit(2)
                .await
                .expect("offer after time-less restart")
                .status(),
            StatusCode::SERVICE_UNAVAILABLE,
        );
        time_servers.set_available(true);
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let status = submit(2).await.expect("offer after time recovery").status();
                if status == StatusCode::OK {
                    break;
                }
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("authenticated time permits use of retained status");
    }
    if !use_authenticated_time {
        wait_for_requests(3).await;
        assert!(run_offer(root, &thumbprint, 2, "retained.json")
            .status
            .success());
    }
    assert_eq!(
        submit(3).await.expect("retained revocation").status(),
        StatusCode::CONFLICT
    );
    restarted.stop();
    status_task.abort();
}
