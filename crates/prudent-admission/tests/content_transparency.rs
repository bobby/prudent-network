use base64::{engine::general_purpose::STANDARD, Engine as _};
use prudent_admission::transparency::{
    verify_content_inclusion, ContentLogSubmitter, LogId, MemoryContentLog, MemorySTHCache,
    PinnedContentLog, STHCache, STHLookup,
};
use prudent_core::{
    codec::{cose::HybridEnvelope44, CosePurpose},
    identity::{derive_keyset_from_seed, KeySetBytes},
    transparency::{AnchorEntropy, AnchorRequest, CommitmentOpening, LogBinding},
};
use serde_json::json;
#[cfg(not(madsim))]
use std::sync::Arc;

fn request(byte: u8) -> AnchorRequest {
    request_for(byte, [0x42; 32])
}
fn request_for(byte: u8, log: [u8; 32]) -> AnchorRequest {
    let (pk, sk) = derive_keyset_from_seed([0x69; 32]);
    let issuer: KeySetBytes = (&pk).into();
    let artifact = HybridEnvelope44::sign(
        vec![byte; 32],
        CosePurpose::MemberVc,
        &sk.ed25519,
        &sk.mldsa,
    )
    .expect("sign")
    .encode()
    .expect("encode");
    let opening = CommitmentOpening::new([byte; 32]);
    let binding = LogBinding::new(&artifact, CosePurpose::MemberVc, &issuer, &log, &opening)
        .expect("binding");
    AnchorRequest::prepare(&binding, AnchorEntropy::new([byte.wrapping_add(1); 32]))
        .expect("request")
}
fn note_key(origin: &str) -> (signed_note::Ed25519NoteSigner, String) {
    let name = signed_note::KeyName::new(origin.to_owned()).expect("fixture name");
    let key = ed25519_dalek::SigningKey::from_bytes(&[0xe1; 32]);
    let vk = signed_note::new_encoded_ed25519_verifier_key(&name, &key.verifying_key());
    (signed_note::Ed25519NoteSigner::new(name, key), vk)
}
fn pinned_request(byte: u8) -> AnchorRequest {
    let (_, vk) = note_key("rekor.example/log");
    let pin = PinnedContentLog::new("rekor.example/log".into(), vk).expect("pin");
    request_for(byte, pin.id().0)
}
fn response(request: &AnchorRequest, origin: &str) -> (PinnedContentLog, serde_json::Value) {
    let (signer, vk) = note_key(origin);
    let pin = PinnedContentLog::new(origin.into(), vk).expect("pin");
    let root = request.leaf_hash();
    let text = format!("{origin}\n1\n{}\n", STANDARD.encode(root));
    let mut note = signed_note::Note::new(text.as_bytes(), &[]).expect("note");
    note.add_sigs(&[&signer]).expect("sign note");
    let note = String::from_utf8(note.to_bytes()).expect("note utf8");
    let body = json!({"logIndex":"0","logId":{"keyId":STANDARD.encode(pin.id().0)},"kindVersion":{"kind":"hashedrekord","version":"0.0.2"},"integratedTime":"0","canonicalizedBody":STANDARD.encode(request.canonicalized_body()),"inclusionProof":{"hashes":[],"checkpoint":{"envelope":note}}});
    (pin, body)
}
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn model_builds_real_multi_entry_trees_and_refreshes_old_receipts() {
    let log = MemoryContentLog::new(LogId([0x42; 32]));
    let mut requests = Vec::new();
    for byte in 1..=17 {
        let req = request(byte);
        let receipt = log.submit(&req, 100).await.expect("submit");
        assert_eq!(receipt.inclusion.log_index, (byte - 1) as u64);
        assert_eq!(receipt.inclusion.checkpoint.tree_size, byte as u64);
        requests.push(req);
    }
    for (index, request) in requests.iter().enumerate() {
        let receipt = log.proof_at_latest(index as u64).expect("refresh");
        let cp = prudent_admission::transparency::SignedCheckpoint {
            origin: "trusted local test model".into(),
            tree_size: 17,
            root_hash: receipt.inclusion.checkpoint.root_hash,
            note_bytes: vec![],
            observed_at: 100,
        };
        verify_content_inclusion(&request.leaf_hash(), &receipt.inclusion, &cp)
            .expect("real odd/even RFC6962 paths");
        let retry = log.submit(request, 101).await.expect("retry");
        assert_eq!(retry, receipt);
    }
    assert_eq!(log.len().expect("len"), 17);
}
#[test]
fn pinned_response_checks_content_log_checkpoint_and_negative_cases_before_cache_advance() {
    let request = pinned_request(0xa1);
    let (pin, body) = response(&request, "rekor.example/log");
    for mutation in 0..8 {
        let cache = MemorySTHCache::new();
        let mut body = body.clone();
        match mutation {
            0 => {}
            1 => body["canonicalizedBody"] = json!(STANDARD.encode(b"wrong entry")),
            2 => body["logId"]["keyId"] = json!(STANDARD.encode([0; 32])),
            3 => body["kindVersion"]["version"] = json!("0.0.1"),
            4 => body["inclusionProof"]["hashes"] = json!(vec![STANDARD.encode([0; 32]); 33]),
            5 => body["inclusionProof"]["checkpoint"]["envelope"] = json!("forged checkpoint"),
            6 => body["logIndex"] = json!("1"),
            7 => body["canonicalizedBody"] = json!("A".repeat(1401)),
            _ => unreachable!(),
        }
        let result = pin.verify_response(
            &serde_json::to_vec(&body).expect("json"),
            &request,
            100,
            &cache,
        );
        if mutation == 0 {
            result.expect("real-format response");
            assert!(matches!(cache.lookup(&pin.id(), 100), STHLookup::Fresh(..)));
        } else {
            assert!(result.is_err(), "mutation {mutation} accepted");
            assert!(matches!(cache.lookup(&pin.id(), 100), STHLookup::Missing));
        }
    }
    // Current Rekor can omit canonicalizedBody; local reconstruction is authoritative.
    let mut compact = body;
    compact
        .as_object_mut()
        .expect("object")
        .remove("canonicalizedBody");
    pin.verify_response(
        &serde_json::to_vec(&compact).expect("json"),
        &request,
        100,
        &MemorySTHCache::new(),
    )
    .expect("standard compact response");
}

#[cfg(not(madsim))]
#[tokio::test]
async fn http_submitter_posts_real_request_and_verifies_signed_response() {
    use prudent_admission::transparency::HttpContentLog;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let request = pinned_request(0xa1);
    let (pin, body) = response(&request, "rekor.example/log");
    let log_id = pin.id();
    let body = serde_json::to_vec(&body).expect("response");
    let expected = request.create_entry_request();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut received = Vec::new();
        loop {
            let byte = socket.read_u8().await.expect("header");
            received.push(byte);
            assert!(received.len() < 16384);
            if received.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        assert!(received.starts_with(b"POST /api/v2/log/entries HTTP/1.1\r\n"));
        let mut payload = vec![0; expected.len()];
        socket.read_exact(&mut payload).await.expect("payload");
        assert_eq!(payload, expected);
        let header=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len());
        socket.write_all(header.as_bytes()).await.expect("header");
        socket.write_all(&body).await.expect("body");
    });
    let cache = Arc::new(MemorySTHCache::new());
    let client = HttpContentLog::loopback(
        url::Url::parse(&format!("http://{addr}/api/v2/log/entries")).expect("URL"),
        pin,
        cache.clone(),
    )
    .expect("client");
    let receipt = client
        .submit(&request, 100)
        .await
        .expect("real HTTP protocol path");
    assert_eq!(receipt.inclusion.log_id, log_id.0);
    assert!(matches!(cache.lookup(&log_id, 100), STHLookup::Fresh(..)));
    task.await.expect("server");
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn logged_mutation_roundtrip_rejects_freshly_signed_replacement_and_stale_event() {
    use prudent_admission::issuer::status_mutation::{
        prepare_status_mutation, verify_status_mutation, MAX_MUTATION_AGE_MS,
    };
    use prudent_core::{
        codec::cose_sign1::Ed25519Envelope,
        status_list::{StatusCatalogueId, StatusMutation},
    };
    let (pk, sk) = derive_keyset_from_seed([0x69; 32]);
    let keys = KeySetBytes::from(&pk);
    let site = prudent_admission::verifier::TrustedRoot {
        site: prudent_core::credentials::DidUri::new("did:web:issuer.example").expect("Site"),
        root_pubkeys: keys.clone(),
    };
    let catalogue = StatusCatalogueId::new([0xC1; 32]).expect("catalogue");
    let binding = catalogue.bind(&site.site);
    let context = binding.mutation_context();
    let origin = "rekor.example/status-mutation";
    let (signer, verifier_key) = note_key(origin);
    let pin = PinnedContentLog::new(origin.into(), verifier_key.clone()).expect("test log pin");
    let log = MemoryContentLog::new(pin.id());
    let now = 1_750_000_000_000;
    let mutation = StatusMutation {
        seq: 7,
        bucket: 0,
        index: 42,
        new_value: true,
        timestamp: now,
    };
    let pending = prepare_status_mutation(
        &mutation,
        &sk,
        &binding,
        log.log_id(),
        CommitmentOpening::new([0x31; 32]),
        AnchorEntropy::new([0x32; 32]),
        now,
    )
    .expect("prepare");
    let mut logged = pending.submit(&log, now / 1000).await.expect("log");
    let cp = &logged.receipt.inclusion.checkpoint;
    let cache = MemorySTHCache::new();
    let body = format!(
        "{origin}\n{}\n{}\n",
        cp.tree_size,
        STANDARD.encode(cp.root_hash)
    );
    let mut note = signed_note::Note::new(body.as_bytes(), &[]).expect("checkpoint body");
    note.add_sigs(&[&signer]).expect("sign checkpoint");
    let note_bytes = note.to_bytes();
    let checkpoint = prudent_admission::transparency::verify_signed_checkpoint(
        &note_bytes,
        &verifier_key,
        Some(origin),
        now / 1000,
    )
    .expect("authenticate checkpoint");
    cache
        .advance(&log.log_id(), checkpoint)
        .expect("retain checkpoint");
    assert_eq!(
        logged.encode().expect("encode"),
        include_bytes!("../../../spec/vectors/status-mutation/logged.cbor")
    );
    assert_eq!(
        note_bytes,
        include_bytes!("../../../spec/vectors/status-mutation/checkpoint.note")
    );
    assert_eq!(
        verify_status_mutation(&logged, &site, catalogue, log.log_id(), &cache, now)
            .expect("verify"),
        mutation
    );
    assert!(verify_status_mutation(
        &logged,
        &site,
        catalogue,
        log.log_id(),
        &cache,
        now + MAX_MUTATION_AGE_MS + 1
    )
    .is_err());
    let mut other_site = site.clone();
    other_site.site =
        prudent_core::credentials::DidUri::new("did:web:other.example").expect("other Site");
    assert!(
        verify_status_mutation(&logged, &other_site, catalogue, log.log_id(), &cache, now).is_err(),
        "shared keys must not allow cross-Site event replay"
    );
    let other_catalogue = StatusCatalogueId::new([0xC2; 32]).unwrap();
    assert!(matches!(
        verify_status_mutation(&logged, &site, other_catalogue, log.log_id(), &cache, now),
        Err(prudent_admission::issuer::status_mutation::MutationLogError::Sign1(_))
    ));
    let mut relabelled = logged.clone();
    relabelled.envelope = Ed25519Envelope::sign(
        mutation.encode_payload(),
        other_catalogue.bind(&site.site).mutation_context(),
        &sk.ed25519,
    )
    .expect("fresh signature for another catalogue");
    assert!(matches!(
        verify_status_mutation(
            &relabelled,
            &site,
            other_catalogue,
            log.log_id(),
            &cache,
            now
        ),
        Err(
            prudent_admission::issuer::status_mutation::MutationLogError::Bundle(
                prudent_core::transparency::BundleError::Commitment(
                    prudent_core::transparency::CommitmentError::AnchorSignature
                )
            )
        )
    ));
    let mut replacement = mutation;
    replacement.index += 1;
    logged.envelope = Ed25519Envelope::sign(replacement.encode_payload(), context, &sk.ed25519)
        .expect("fresh authorized signature");
    assert!(verify_status_mutation(&logged, &site, catalogue, log.log_id(), &cache, now).is_err());
    replacement.new_value = false;
    assert!(prepare_status_mutation(
        &replacement,
        &sk,
        &binding,
        log.log_id(),
        CommitmentOpening::new([0x41; 32]),
        AnchorEntropy::new([0x42; 32]),
        now
    )
    .is_err());
}

/// Full production issuance/codec/HTTP/checkpoint/verifier path. The loopback
/// server speaks real Rekor v2 wire format; upstream algorithm/canonical-entry
/// acceptance is independently checked by dev/rekor-oracle.
#[cfg(not(madsim))]
#[tokio::test]
async fn oid4vci_http_logged_credential_verifies_against_pinned_checkpoint() {
    use prudent_admission::{
        issuer::oid4vci::{
            self,
            wallet::{DeviceEnrollment, EnrollmentResponseError},
            InMemoryAccessTokenStore, InMemoryPreAuthCodeStore, OID4VCIIssuerBuilder,
        },
        transparency::HttpContentLog,
        verifier::{InMemoryStatusProvider, TrustedRoot, Verifier},
    };
    use prudent_core::{
        capability::{Scope, ScopeSet},
        credentials::{DidUri, StatusListRef},
        status_list::StatusListBucket,
    };
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let now = 1_750_000_000_000;
    let origin = "rekor.example/log";
    let (note_signer, note_vk) = note_key(origin);
    let pin = PinnedContentLog::new(origin.into(), note_vk).expect("pin");
    let log_id = pin.id();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(socket.read_u8().await.expect("header"));
            assert!(headers.len() < 8192);
        }
        let header = String::from_utf8(headers).expect("HTTP header");
        assert!(header.starts_with("POST /api/v2/log/entries HTTP/1.1\r\n"));
        let length: usize = header
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|n| n.trim().parse().expect("length"))
            })
            .expect("content length");
        assert!(length <= 1024);
        let mut body = vec![0; length];
        socket.read_exact(&mut body).await.expect("request");
        assert!(!String::from_utf8_lossy(&body).contains("did:web:"));
        let request: serde_json::Value = serde_json::from_slice(&body).expect("Rekor request");
        let submitted = &request["hashedRekordRequestV002"];
        let entry = json!({"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{
            "data":{"algorithm":"SHA2_512","digest":submitted["digest"]},"signature":submitted["signature"]}}});
        let canonical = serde_json::to_vec(&entry).expect("canonical restricted ASCII entry");
        let mut hash = Sha256::new();
        hash.update([0]);
        hash.update(&canonical);
        let root = hash.finalize();
        let signer = note_signer;
        let text = format!("{origin}\n1\n{}\n", STANDARD.encode(root));
        let mut note = signed_note::Note::new(text.as_bytes(), &[]).expect("note");
        note.add_sigs(&[&signer]).expect("sign checkpoint");
        let response = json!({"logIndex":"0","logId":{"keyId":STANDARD.encode(log_id.0)},
            "kindVersion":{"kind":"hashedrekord","version":"0.0.2"},
            "canonicalizedBody":STANDARD.encode(canonical),
            "inclusionProof":{"hashes":[],"checkpoint":{"envelope":String::from_utf8(note.to_bytes()).expect("UTF8 note")}}});
        let response = serde_json::to_vec(&response).expect("response");
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",response.len()).as_bytes()).await.expect("headers");
        socket.write_all(&response).await.expect("body");
    });
    let cache = Arc::new(MemorySTHCache::new());
    let client = Arc::new(
        HttpContentLog::loopback(
            url::Url::parse(&format!("http://{addr}/api/v2/log/entries")).expect("URL"),
            pin,
            cache.clone(),
        )
        .expect("client"),
    );
    let (issuer_pk, issuer_sk) = derive_keyset_from_seed([0x69; 32]);
    let issuer_keys = KeySetBytes::from(&issuer_pk);
    let (_, member_sk) = derive_keyset_from_seed([0x55; 32]);
    let did = DidUri::new("did:web:issuer.example").expect("DID");
    let audience = prudent_core::credentials::AdmissionAudience::new([0x21; 32]).unwrap();
    let device = DeviceEnrollment::new(&did, &member_sk);
    let issuer = OID4VCIIssuerBuilder::new(
        did.clone(),
        audience,
        issuer_sk,
        Arc::new(InMemoryPreAuthCodeStore::new()),
        Arc::new(InMemoryAccessTokenStore::new()),
        client,
    )
    .build();
    let bucket_url = "https://issuer.example/status/0.cbor";
    let offer = issuer.generate_offer(
        [0x11; 32],
        device.thumbprint().expect("witnessed device thumbprint"),
        ScopeSet::from_strings(["mesh.peer"]).expect("caps"),
        StatusListRef::new(bucket_url, 0, 42).expect("status"),
        now - 1000,
        now + 100_000,
        None,
        prudent_core::clock::FixedClock::new(now).decision(),
    );
    let offer = offer.expect("witnessed offer");
    let token = issuer
        .handle_token_request(
            &oid4vci::TokenRequest {
                grant_type: oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x22; 32],
            [0x23; 32],
            prudent_core::clock::FixedClock::new(now).decision(),
        )
        .expect("token");
    let request = device
        .credential_request_for_deployment(
            &token.c_nonce,
            "https://issuer.example/".parse().unwrap(),
            &audience,
        )
        .expect("PoP request");
    let request_json = serde_json::to_vec(&request).expect("wallet request JSON");
    let request = serde_json::from_slice(&request_json).expect("issuer request JSON");
    let issued = issuer
        .handle_credential_request(
            &token.access_token,
            &request,
            [0xaa; 16],
            CommitmentOpening::new([0x31; 32]),
            AnchorEntropy::new([0x32; 32]),
            prudent_core::clock::FixedClock::new(now).decision(),
        )
        .await
        .expect("logged issuance");
    let response_json = serde_json::to_vec(&issued.response).expect("issuer response JSON");
    let response = serde_json::from_slice(&response_json).expect("wallet response JSON");
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&[0; 16]).expect("bits");
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(
        bucket_url,
        StatusListBucket {
            bucket: 0,
            bucket_url: bucket_url.to_string(),
            issuer_did: did.clone(),
            size: 128,
            frozen: false,
            issued_at: now,
            valid_until: (now) + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: 0,
            bitstring: gzip.finish().expect("gzip"),
        },
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: did.clone(),
            root_pubkeys: issuer_keys,
        }],
        status,
        cache.clone(),
        log_id,
    )
    .with_admission_audience(audience);
    let scope = || Scope::admission("mesh.peer").expect("scope");
    let clock = prudent_core::clock::FixedClock::new(now);
    let (logged, verified) = device
        .verify_credential(&response, &verifier, scope(), clock.decision())
        .await
        .expect("wallet credential verification");
    assert_eq!(logged, issued.envelope);
    assert_eq!(verified.claim, issued.vc);

    let (_, other_member) = derive_keyset_from_seed([0x56; 32]);
    let unexpected_did = DidUri::new("did:web:other-site.example").expect("other DID");
    let wrong_device = DeviceEnrollment::new(&did, &other_member);
    assert!(matches!(
        wrong_device
            .verify_credential(&response, &verifier, scope(), clock.decision())
            .await,
        Err(EnrollmentResponseError::Device),
    ));
    let wrong_site = DeviceEnrollment::new(&unexpected_did, &member_sk);
    assert!(matches!(
        wrong_site
            .verify_credential(&response, &verifier, scope(), clock.decision())
            .await,
        Err(EnrollmentResponseError::Issuer),
    ));
    let mut over_limit = response.clone();
    over_limit.credential = "a".repeat(oid4vci::types::MAX_OID4VCI_ENVELOPE_STRING_BYTES + 1);
    assert!(matches!(
        device
            .verify_credential(&over_limit, &verifier, scope(), clock.decision())
            .await,
        Err(EnrollmentResponseError::Encoding),
    ));

    assert!(matches!(
        cache.lookup(&log_id, now / 1000),
        STHLookup::Fresh(..)
    ));
    server.await.expect("server");
}
