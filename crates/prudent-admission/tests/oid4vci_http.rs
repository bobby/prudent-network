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
    codec::CosePurpose,
    credentials::{DidUri, MemberVC, StatusListRef},
    identity::{derive_keyset_from_seed, KeySetBytes},
    transparency::{AnchorEntropy, CommitmentOpening, LoggedEnvelope44},
};
use reqwest::{header, StatusCode};
use tokio::net::TcpListener;

const NOW: u64 = 1_750_000_000_000;

#[derive(Default)]
struct FixtureMaterial(AtomicU8);

impl RequestMaterial for FixtureMaterial {
    fn token(&self) -> Option<TokenMaterial> {
        let first = self.0.fetch_add(2, Ordering::Relaxed);
        Some(TokenMaterial {
            access_token: [first + 1; 32],
            nonce: [first + 2; 32],
            now_ms: NOW,
        })
    }

    fn credential(&self) -> Option<CredentialMaterial> {
        let first = self.0.fetch_add(3, Ordering::Relaxed);
        Some(CredentialMaterial {
            vc_id: [first + 1; 16],
            opening: CommitmentOpening::new([first + 2; 32]),
            anchor_entropy: AnchorEntropy::new([first + 3; 32]),
            now_ms: NOW,
        })
    }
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
        NOW,
    );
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
    let router = wallet_routes(Arc::new(issuer), Arc::new(FixtureMaterial::default()));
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

    let credential_post = |body: Vec<u8>| {
        client
            .post(format!("{base}/credential"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
    };
    let wrong_proof = device
        .credential_request("wrong challenge")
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

    let request = device.credential_request(&token.c_nonce).expect("request");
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
            CosePurpose::MemberVc,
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
