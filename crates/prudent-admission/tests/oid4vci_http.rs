#![cfg(all(feature = "issuer-http", not(madsim)))]

use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use prudent_admission::{
    issuer::oid4vci::{
        http::{wallet_routes, CredentialMaterial, RequestMaterial, TokenMaterial},
        wallet::DeviceEnrollment,
        CredentialResponse, InMemoryAccessTokenStore, InMemoryPreAuthCodeStore,
        OID4VCIIssuerBuilder, TokenResponse, PRE_AUTHORIZED_CODE_GRANT,
    },
    transparency::{LogId, MemoryContentLog},
};
use prudent_core::{
    capability::ScopeSet,
    clock::FixedClock,
    codec::CosePurpose,
    credentials::{DidUri, MemberVC, StatusListRef},
    identity::{derive_keyset_from_seed, KeySetBytes},
    transparency::{AnchorEntropy, CommitmentOpening, LoggedEnvelope44},
};
use reqwest::{header, StatusCode};
use tokio::net::TcpListener;

#[path = "support/local_tls.rs"]
mod local_tls;
use local_tls::LocalTls;

const NOW: u64 = 1_750_000_000_000;

#[derive(Default)]
struct FixtureMaterial(AtomicU8);

impl RequestMaterial for FixtureMaterial {
    fn token(&self) -> Option<TokenMaterial> {
        let first = self.0.fetch_add(2, Ordering::Relaxed);
        Some(TokenMaterial {
            access_token: [first + 1; 32],
            nonce: [first + 2; 32],
        })
    }

    fn credential(&self) -> Option<CredentialMaterial> {
        let first = self.0.fetch_add(3, Ordering::Relaxed);
        Some(CredentialMaterial {
            vc_id: [first + 1; 16],
            opening: CommitmentOpening::new([first + 2; 32]),
            anchor_entropy: AnchorEntropy::new([first + 3; 32]),
        })
    }
}

fn audience() -> prudent_core::credentials::AdmissionAudience {
    prudent_core::credentials::AdmissionAudience::new([0x21; 32]).unwrap()
}

#[tokio::test]
async fn witnessed_offer_redeems_over_http_once() {
    let did = DidUri::new("did:web:issuer.example").expect("DID");
    let (issuer_public, issuer_keys) = derive_keyset_from_seed([0xa1; 32]);
    let issuer_public = KeySetBytes::from(&issuer_public);
    let (_, device_keys) = derive_keyset_from_seed([0xa2; 32]);
    let device = DeviceEnrollment::new(&did, &device_keys);
    let log = Arc::new(MemoryContentLog::new(LogId([0xa3; 32])));
    let issuer = OID4VCIIssuerBuilder::new(
        did.clone(),
        audience(),
        issuer_keys,
        Arc::new(InMemoryPreAuthCodeStore::new()),
        Arc::new(InMemoryAccessTokenStore::new()),
        log.clone(),
    )
    .build();
    let offer = issuer.generate_offer(
        [0x33; 32],
        device.thumbprint().expect("witnessed key"),
        ScopeSet::from_strings(["mesh.peer"]).expect("scope"),
        StatusListRef::new("https://issuer.example/status/0.cbor", 0, 5).expect("status ref"),
        NOW,
        NOW + 60_000,
        Some("184475".into()),
        FixedClock::new(NOW).decision(),
    );
    let offer = offer.expect("witnessed offer");
    let witness_code = offer.grants.pre_authorized_code.pre_authorized_code;
    let token_form = |pin| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", PRE_AUTHORIZED_CODE_GRANT)
            .append_pair("pre-authorized_code", &witness_code)
            .append_pair("tx_code", pin)
            .finish()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let base = format!("http://{}", listener.local_addr().expect("address"));
    let router = wallet_routes(
        Arc::new(issuer),
        Arc::new(FixtureMaterial::default()),
        Arc::new(FixedClock::new(NOW)),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let client = reqwest::Client::new();
    let token_post = |form: String| {
        client
            .post(format!("{base}/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form)
    };

    let oversized = token_post("x".repeat(8193))
        .send()
        .await
        .expect("oversize form");
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let bad_pin = token_post(token_form("not-the-pin"))
        .send()
        .await
        .expect("incorrect PIN");
    assert_eq!(bad_pin.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_pin.text().await.expect("error body"),
        r#"{"error":"invalid_grant"}"#
    );

    let token = token_post(token_form("184475"))
        .send()
        .await
        .expect("token request");
    assert_eq!(token.status(), StatusCode::OK);
    assert_eq!(token.headers()[header::CACHE_CONTROL], "no-store");
    let token: TokenResponse =
        serde_json::from_slice(&token.bytes().await.expect("token body")).expect("token response");
    assert_eq!(token.expires_in, 60);
    assert_eq!(token.c_nonce_expires_in, 60);

    let credential_post = |body: Vec<u8>| {
        client
            .post(format!("{base}/credential"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
    };
    let wrong_proof = device
        .credential_request_for_deployment(
            "wrong challenge",
            "https://issuer.example/".parse().unwrap(),
            &audience(),
        )
        .expect("request");
    let rejected = credential_post(serde_json::to_vec(&wrong_proof).expect("JSON"))
        .bearer_auth(&token.access_token)
        .send()
        .await
        .expect("incorrect proof");
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        rejected.text().await.expect("error body"),
        r#"{"error":"invalid_proof"}"#
    );

    let request = device
        .credential_request_for_deployment(
            &token.c_nonce,
            "https://issuer.example/".parse().unwrap(),
            &audience(),
        )
        .expect("request");
    let request = serde_json::to_vec(&request).expect("request JSON");
    let no_auth = credential_post(request.clone())
        .send()
        .await
        .expect("missing bearer");
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        no_auth.headers()[header::WWW_AUTHENTICATE],
        r#"Bearer error="invalid_token""#
    );
    let oversized = credential_post(vec![b'x'; 65_537])
        .bearer_auth(&token.access_token)
        .send()
        .await
        .expect("oversize credential request");
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let issued = credential_post(request.clone())
        .bearer_auth(&token.access_token)
        .send()
        .await
        .expect("credential request");
    assert_eq!(issued.status(), StatusCode::OK);
    assert_eq!(issued.headers()[header::CACHE_CONTROL], "no-store");
    let response: CredentialResponse =
        serde_json::from_slice(&issued.bytes().await.expect("response body"))
            .expect("response JSON");
    let received = URL_SAFE_NO_PAD.decode(response.credential).expect("wire");
    let logged = LoggedEnvelope44::decode(&received).expect("logged credential");
    logged
        .envelope
        .verify_bytes(
            audience().context(CosePurpose::MemberVc),
            &issuer_public.ed25519,
            &issuer_public.mldsa,
        )
        .expect("issuer signatures");
    let claim = MemberVC::decode_from_envelope(&logged.envelope).expect("credential");
    assert_eq!(claim.issuer, did);
    assert_eq!(
        claim.subject_pubkey_thumbprint,
        device.thumbprint().expect("subject")
    );
    assert_eq!(log.len().expect("entry count"), 1);

    let replay = credential_post(request)
        .bearer_auth(&token.access_token)
        .send()
        .await
        .expect("replayed credential request");
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(log.len().expect("entry count"), 1);
    server.abort();
}

struct TestLog {
    log: MemoryContentLog,
    cache: Arc<prudent_admission::transparency::MemorySTHCache>,
}

impl prudent_admission::transparency::ContentLogSubmitter for TestLog {
    fn log_id(&self) -> LogId {
        self.log.log_id()
    }

    fn submit<'a>(
        &'a self,
        request: &'a prudent_core::transparency::AnchorRequest,
        now_secs: u64,
    ) -> prudent_admission::transparency::SubmitFuture<'a> {
        use prudent_admission::transparency::{STHCache, SignedCheckpoint};
        Box::pin(async move {
            let receipt = self.log.submit(request, now_secs).await?;
            let checkpoint = &receipt.inclusion.checkpoint;
            self.cache
                .advance(
                    &self.log_id(),
                    SignedCheckpoint {
                        origin: "synthetic".into(),
                        tree_size: checkpoint.tree_size,
                        root_hash: checkpoint.root_hash,
                        note_bytes: Vec::new(),
                        observed_at: now_secs,
                    },
                )
                .expect("advance synthetic checkpoint");
            Ok(receipt)
        })
    }
}

#[tokio::test]
async fn wallet_redeems_only_over_the_approved_https_endpoint() {
    use axum::{body::Body, response::Redirect, routing::post};
    use prudent_admission::{
        issuer::oid4vci::{
            wallet::EnrollmentResponseError,
            wallet_https::{WalletHttps, WalletHttpsError},
        },
        transparency::{MemorySTHCache, RekorError, STHCache},
        verifier::{InMemoryStatusProvider, TrustedRoot, Verifier, VerifierError},
    };
    use prudent_core::{capability::Scope, status_list::StatusListBucket};
    use std::io::Write as _;

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = tcp.local_addr().expect("address");
    let tls_key =
        rcgen::generate_simple_self_signed(vec![address.ip().to_string()]).expect("TLS fixture");
    let root = reqwest::Certificate::from_der(tls_key.cert.der()).expect("pinned TLS root");
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![tls_key.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(tls_key.signing_key.serialize_der()).into(),
    )
    .expect("server certificate");
    let listener = LocalTls {
        tcp,
        acceptor: Arc::new(tls).into(),
    };
    let issuer_url = url::Url::parse(&format!("https://{address}/site")).expect("HTTPS URL");
    assert!(matches!(
        WalletHttps::new(
            url::Url::parse(&format!("http://{address}/site")).unwrap(),
            root.clone(),
            audience(),
        ),
        Err(WalletHttpsError::IssuerUrl)
    ));

    let did = DidUri::new("did:web:issuer.example").expect("DID");
    let (issuer_public, issuer_keys) = derive_keyset_from_seed([0xb1; 32]);
    let (_, device_keys) = derive_keyset_from_seed([0xb2; 32]);
    let enrollment = DeviceEnrollment::new(&did, &device_keys);
    let log_id = LogId([0xb3; 32]);
    let cache = Arc::new(MemorySTHCache::new());
    let log = Arc::new(TestLog {
        log: MemoryContentLog::new(log_id),
        cache: cache.clone(),
    });
    let issuer = OID4VCIIssuerBuilder::new(
        did.clone(),
        audience(),
        issuer_keys,
        Arc::new(InMemoryPreAuthCodeStore::new()),
        Arc::new(InMemoryAccessTokenStore::new()),
        log.clone(),
    )
    .credential_issuer(issuer_url.clone())
    .expect("issuer configuration")
    .build();
    let status_url = "https://issuer.example/status/0.cbor";
    let mut status_bytes =
        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    status_bytes.write_all(&[0]).expect("fixture status bits");
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(
        status_url,
        StatusListBucket {
            bucket: 0,
            bucket_url: status_url.into(),
            issuer_did: did.clone(),
            size: 8,
            frozen: false,
            issued_at: NOW,
            valid_until: NOW + 60_000,
            generation: 0,
            bitstring: status_bytes.finish().expect("fixture bitstring"),
        },
    );
    let wallet_cache = Arc::new(MemorySTHCache::new());
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: did.clone(),
            root_pubkeys: KeySetBytes::from(&issuer_public),
        }],
        status,
        wallet_cache.clone(),
        log_id,
    )
    .with_admission_audience(audience());
    let offer = issuer.generate_offer(
        [0xb4; 32],
        enrollment.thumbprint().expect("witnessed device"),
        ScopeSet::from_strings(["mesh.peer"]).expect("scope"),
        StatusListRef::new(status_url, 0, 5).expect("status"),
        NOW,
        NOW + 60_000,
        None,
        FixedClock::new(NOW).decision(),
    );
    let offer = offer.expect("witnessed offer");
    let destination = issuer_url.join("/site/token").expect("token URL");
    let router = axum::Router::new()
        .nest(
            "/site",
            wallet_routes(
                Arc::new(issuer),
                Arc::new(FixtureMaterial::default()),
                Arc::new(FixedClock::new(NOW)),
            ),
        )
        .route(
            "/redirect/token",
            post(move || async move { Redirect::temporary(destination.as_str()) }),
        )
        .route(
            "/large/token",
            post(|| async {
                Body::from_stream(futures_util::stream::iter([
                    Ok::<_, std::io::Error>(vec![b'x'; 16384]),
                    Ok(vec![b'x'; 16384]),
                    Ok(vec![b'x'; 1]),
                ]))
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let client =
        WalletHttps::new(issuer_url.clone(), root.clone(), audience()).expect("wallet client");
    let scope = || Scope::admission("mesh.peer").expect("scope");
    let clock = FixedClock::new(NOW);
    let foreign_verifier = verifier.with_admission_audience(
        prudent_core::credentials::AdmissionAudience::new([0x22; 32]).unwrap(),
    );
    assert!(matches!(
        client
            .redeem(
                &enrollment,
                &offer,
                None,
                &foreign_verifier,
                scope(),
                clock.decision()
            )
            .await,
        Err(WalletHttpsError::Audience),
    ));
    let mut wrong_site = offer.clone();
    wrong_site.credential_issuer = format!("https://{address}/unexpected");
    assert!(matches!(
        client
            .redeem(
                &enrollment,
                &wrong_site,
                None,
                &verifier,
                scope(),
                clock.decision()
            )
            .await,
        Err(WalletHttpsError::Offer)
    ));

    for (base, expected_status) in [
        ("redirect/", Some(StatusCode::TEMPORARY_REDIRECT)),
        ("large/", None),
    ] {
        let base = url::Url::parse(&format!("https://{address}/{base}")).expect("fixture base");
        let client =
            WalletHttps::new(base.clone(), root.clone(), audience()).expect("fixture wallet");
        let mut routed_offer = offer.clone();
        routed_offer.credential_issuer = base.into();
        let outcome = client
            .redeem(
                &enrollment,
                &routed_offer,
                None,
                &verifier,
                scope(),
                clock.decision(),
            )
            .await;
        match expected_status {
            Some(status) => assert!(
                matches!(outcome, Err(WalletHttpsError::Status(actual)) if actual == status)
            ),
            None => assert!(matches!(outcome, Err(WalletHttpsError::ResponseTooLarge))),
        }
    }
    assert!(log.log.is_empty().expect("no issuance on rejected routes"));
    let pending = client
        .request_credential(&enrollment, &offer, None)
        .await
        .expect("one issued credential");
    assert!(matches!(
        pending.verify(&verifier, scope(), clock.decision()).await,
        Err(EnrollmentResponseError::Verification(VerifierError::Rekor(
            RekorError::NoCachedSTH
        )))
    ));
    let checkpoint = cache
        .latest(&log_id, NOW / 1_000)
        .expect("synthetic checkpoint obtained independently of the response");
    wallet_cache
        .advance(&log_id, checkpoint)
        .expect("install independently observed fixture checkpoint");
    let (_, verified) = pending
        .verify(&verifier, scope(), clock.decision())
        .await
        .expect("verified HTTPS enrollment after observing the checkpoint");
    assert!(matches!(
        client.request_credential(&enrollment, &offer, None).await,
        Err(WalletHttpsError::Status(StatusCode::BAD_REQUEST))
    ));
    assert_eq!(
        verified.claim.subject_pubkey_thumbprint,
        enrollment.thumbprint().expect("device")
    );
    assert_eq!(log.log.len().expect("entry count"), 1);
    server.abort();
}

#[tokio::test]
#[ignore = "launches against the independent Go HTTPS fixture"]
async fn wallet_redeems_go_https_fixture() {
    use prudent_admission::{
        issuer::oid4vci::{
            wallet_https::{WalletHttps, WalletHttpsError},
            CredentialOffer,
        },
        transparency::{MemorySTHCache, STHCache, SignedCheckpoint},
        verifier::{InMemoryStatusProvider, TrustedRoot, Verifier},
    };
    use prudent_core::{capability::Scope, status_list::StatusListBucket};
    use std::io::Write as _;

    const NOW_MS: u64 = 1_700_500_000_200;
    const STATUS_URL: &str = "https://test-issuer.example/status/0.cbor";
    let base = std::env::var("PRUDENT_TEST_GO_ISSUER_URL").expect("Go fixture URL");
    let cert = std::fs::read(
        std::env::var_os("PRUDENT_TEST_GO_ISSUER_TLS_DER").expect("Go fixture TLS pin path"),
    )
    .expect("Go fixture TLS pin bytes");
    let offer: CredentialOffer = serde_json::from_value(serde_json::json!({
        "credential_issuer": base,
        "credential_configuration_ids": ["MeshMembershipCredential"],
        "grants": {
            PRE_AUTHORIZED_CODE_GRANT: {
                "pre-authorized_code":
                    std::env::var("PRUDENT_TEST_GO_ISSUER_OFFER").expect("witnessed offer"),
                "tx_code": {"length": 6, "input_mode": "numeric"}
            }
        }
    }))
    .expect("wallet offer");
    let wallet = WalletHttps::new(
        url::Url::parse(&base).expect("issuer URL"),
        reqwest::Certificate::from_der(&cert).expect("Go fixture TLS pin"),
        audience(),
    )
    .expect("wallet");

    let did = DidUri::new("did:web:test-issuer.example").expect("DID");
    let (issuer_public, _) = derive_keyset_from_seed([0x10; 32]);
    let (_, device_keys) = derive_keyset_from_seed([0x20; 32]);
    let device = DeviceEnrollment::new(&did, &device_keys);
    let log_id = LogId([0xab; 32]);
    let expected = include_bytes!("../../../spec/vectors/oid4vci-enrollment/logged-member.cbor");
    let fixture = LoggedEnvelope44::decode(expected).expect("locked Rust issuer fixture");
    let checkpoint = fixture.receipt.inclusion.checkpoint;
    let cache = Arc::new(MemorySTHCache::new());
    cache
        .advance(
            &log_id,
            SignedCheckpoint {
                origin: "synthetic".into(),
                tree_size: checkpoint.tree_size,
                root_hash: checkpoint.root_hash,
                note_bytes: Vec::new(),
                observed_at: NOW_MS / 1_000,
            },
        )
        .expect("pre-provisioned synthetic log floor");
    let status = Arc::new(InMemoryStatusProvider::new());
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&[0]).expect("fixture status bits");
    status.insert(
        STATUS_URL,
        StatusListBucket {
            bucket: 0,
            bucket_url: STATUS_URL.into(),
            issuer_did: did.clone(),
            size: 8,
            frozen: false,
            issued_at: NOW_MS - 200,
            valid_until: NOW_MS + 60_000,
            generation: 1,
            bitstring: gzip.finish().expect("fixture bitstring"),
        },
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: did.clone(),
            root_pubkeys: KeySetBytes::from(&issuer_public),
        }],
        status,
        cache,
        log_id,
    )
    .with_admission_audience(audience());

    assert!(matches!(
        wallet
            .request_credential(&device, &offer, Some("234567"))
            .await,
        Err(WalletHttpsError::Status(StatusCode::BAD_REQUEST))
    ));
    let (wire, verified) = wallet
        .redeem(
            &device,
            &offer,
            Some("123456"),
            &verifier,
            Scope::admission("mesh.peer").expect("required scope"),
            FixedClock::new(NOW_MS).decision(),
        )
        .await
        .expect("Go-issued credential passes the Rust wallet's admission decision");
    assert_eq!(wire.encode().expect("encode verified credential"), expected);
    assert_eq!(
        verified.claim.subject_pubkey_thumbprint,
        device.thumbprint().unwrap()
    );
    assert!(matches!(
        wallet
            .request_credential(&device, &offer, Some("123456"))
            .await,
        Err(WalletHttpsError::Status(StatusCode::BAD_REQUEST))
    ));
}
