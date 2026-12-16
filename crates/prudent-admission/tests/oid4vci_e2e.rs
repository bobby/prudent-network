//! End-to-end coverage for the OID4VCI Pre-Authorized Code Flow
//! issuer (Phase 1B.2, ADR-0019).
//!
//! Drives the three-step flow through `OID4VCIIssuer` and confirms
//! the issued credential round-trips cleanly through
//! `Verifier::verify`. Negative tests cover one attack class per
//! test (replayed code, wrong PIN, wrong proof, L15 mismatch,
//! expired tokens, etc.).

use prudent_admission::issuer::oid4vci::issuer::{
    DEFAULT_ACCESS_TOKEN_TTL_MS, DEFAULT_PRE_AUTH_CODE_TTL_MS,
};
use prudent_admission::transparency::MemoryContentLog;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use prudent_admission::issuer::oid4vci::{
    wallet::DeviceEnrollment, InMemoryAccessTokenStore, InMemoryPreAuthCodeStore, OID4VCIError,
    OID4VCIIssuer, OID4VCIIssuerBuilder,
};
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
use prudent_admission::verifier::{
    InMemoryStatusProvider, StatusBucketProvider, TrustedRoot, Verifier,
};
use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::clock::FixedClock;
use prudent_core::credentials::{AdmissionAudience, DidUri, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, KeySetTyped, PubkeyThumbprint};
use prudent_core::status_list::StatusListBucket;

use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::Write;

const NOW_MS: u64 = 1_700_500_000_000;
const VC_VALID_FROM: u64 = 1_700_000_000_000;
const VC_VALID_UNTIL: u64 = 1_800_000_000_000;
const LOG_BYTE: u8 = 0xAB;

const ISSUER_BASE: &str = "https://test-issuer.example/";

fn audience() -> AdmissionAudience {
    AdmissionAudience::new([0x21; 32]).unwrap()
}

fn build_fixture_proof(
    nonce: &str,
    issuer: &DidUri,
    device: PubkeyThumbprint,
    signer: &ed25519_dalek::SigningKey,
) -> prudent_admission::issuer::oid4vci::ProofOfPossession {
    use prudent_core::oid4vci::{sign_proof_with_context, DeploymentProofBinding};
    use sha2::{Digest, Sha256};

    let binding =
        DeploymentProofBinding::new(&audience(), &device, Sha256::digest(ISSUER_BASE).into());
    let wire = sign_proof_with_context(nonce, issuer, binding.context(), signer).unwrap();
    prudent_admission::issuer::oid4vci::ProofOfPossession {
        proof_type: "cose_sign1_admission_vc".into(),
        cose_sign1: B64URL.encode(wire),
    }
}

fn decision_at(now_ms: u64) -> prudent_core::clock::DecisionTime {
    FixedClock::new(now_ms).decision()
}

fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked {
        let byte = (*idx / 8) as usize;
        let bit_in_byte = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit_in_byte;
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bits).unwrap();
    enc.finish().unwrap()
}

/// Site + member fixture.
#[allow(dead_code)]
struct Fixture {
    issuer_did: DidUri,
    site_typed: KeySetTyped,
    site_bytes: KeySetBytes,
    member_typed: KeySetTyped,
    member_secrets: prudent_core::identity::SecretKeyBundle,
    member_bytes: KeySetBytes,
    issuer: OID4VCIIssuer,
    rekor: Arc<MemoryContentLog>,
}

fn fixture(site_seed: u8, member_seed: u8) -> Fixture {
    let issuer_did = DidUri::new("did:web:test-issuer.example").unwrap();
    let (site_typed, site_secrets) = derive_keyset_from_seed([site_seed; 32]);
    let site_bytes = KeySetBytes::from(&site_typed);
    let (member_typed, member_secrets) = derive_keyset_from_seed([member_seed; 32]);
    let member_bytes = KeySetBytes::from(&member_typed);
    let rekor = Arc::new(MemoryContentLog::new(LogId([LOG_BYTE; 32])));
    let issuer = OID4VCIIssuerBuilder::new(
        issuer_did.clone(),
        audience(),
        site_secrets,
        Arc::new(InMemoryPreAuthCodeStore::new()),
        Arc::new(InMemoryAccessTokenStore::new()),
        rekor.clone() as Arc<dyn prudent_admission::transparency::ContentLogSubmitter>,
    )
    .build();
    Fixture {
        issuer_did,
        site_typed,
        site_bytes,
        member_typed,
        member_secrets,
        member_bytes,
        issuer,
        rekor,
    }
}

// --- happy path ---------------------------------------------------------

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn full_flow_round_trip_with_no_pin() {
    let fx = fixture(0x10, 0x20);
    let wallet = DeviceEnrollment::new(&fx.issuer_did, &fx.member_secrets);
    // Step 1: issuer generates offer.
    let offer = fx.issuer.generate_offer(
        [0x42; 32],
        wallet.thumbprint().expect("witnessed thumbprint"),
        ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap(),
        StatusListRef::new("https://test-issuer.example/status/0.cbor", 0, 5).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let code = offer.grants.pre_authorized_code.pre_authorized_code.clone();

    // Step 2: wallet redeems at /token.
    let token_req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: code,
        tx_code: None,
    };
    let token_resp = fx
        .issuer
        .handle_token_request(
            &token_req,
            [0x55; 32],
            [0x66; 32],
            decision_at(NOW_MS + 100),
        )
        .expect("/token");
    assert_eq!(token_resp.token_type, "Bearer");
    assert_eq!(token_resp.expires_in, 300);

    // Step 3: wallet posts proof at /credential.
    let cred_req = wallet
        .credential_request_for_deployment(
            &token_resp.c_nonce,
            ISSUER_BASE.parse().unwrap(),
            &audience(),
        )
        .expect("wallet credential request");
    let issued = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &cred_req,
            [0xAA; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS + 200),
        )
        .await
        .expect("/credential");
    assert_eq!(
        serde_json::to_vec(&token_resp).unwrap(),
        include_bytes!("../../../spec/vectors/oid4vci-enrollment/token.json"),
    );
    assert_eq!(
        issued.envelope.encode().unwrap(),
        include_bytes!("../../../spec/vectors/oid4vci-enrollment/logged-member.cbor"),
    );
    assert_eq!(issued.vc.vc_id, [0xAA; 16]);
    assert_eq!(issued.vc.issuer, fx.issuer_did);
    assert_eq!(
        issued.vc.subject_pubkey_thumbprint,
        fx.member_typed.thumbprint()
    );
    assert_eq!(issued.response.format, "cose_sign_admission_vc");
    // The issuer logged one credential.
    assert_eq!(fx.rekor.len().expect("model length"), 1);

    // The issued credential verifies cleanly against the verifier.
    let sth_cache = Arc::new(MemorySTHCache::new());
    let log_id = LogId([LOG_BYTE; 32]);
    let leaf_hash = issued.envelope.receipt.inclusion.checkpoint.root_hash;
    sth_cache
        .advance(
            &log_id,
            SignedCheckpoint {
                origin: "test".into(),
                tree_size: 1,
                root_hash: leaf_hash,
                note_bytes: vec![],
                observed_at: NOW_MS / 1000,
            },
        )
        .unwrap();
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(
        "https://test-issuer.example/status/0.cbor",
        StatusListBucket {
            bucket: 0,
            bucket_url: "https://test-issuer.example/status/0.cbor".to_string(),
            issuer_did: fx.issuer_did.clone(),
            size: 128,
            frozen: false,
            issued_at: NOW_MS,
            valid_until: NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: 0,
            bitstring: gzip_bitstring(128, &[]),
        },
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: fx.issuer_did.clone(),
            root_pubkeys: fx.site_bytes.clone(),
        }],
        status as Arc<dyn StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        log_id,
    )
    .with_admission_audience(audience());
    let req = Scope::admission("mesh.peer").unwrap();
    let (logged, verified) = wallet
        .verify_credential(
            &issued.response,
            &verifier,
            req.clone(),
            decision_at(NOW_MS + 1000),
        )
        .await
        .expect("wallet accepts the issued credential");
    assert_eq!(logged, issued.envelope);
    assert!(verified.effective_capabilities.contains(&req));
}

#[test]
fn full_flow_with_pin_succeeds_when_pin_matches() {
    let fx = fixture(0x11, 0x21);
    let offer = fx.issuer.generate_offer(
        [0x77; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        Some("123456".into()),
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    // Offer advertises a 6-digit numeric tx_code.
    let tx_cfg = offer.grants.pre_authorized_code.tx_code.unwrap();
    assert_eq!(tx_cfg.length, 6);
    assert_eq!(tx_cfg.input_mode, "numeric");
    let token_req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: Some("123456".into()),
    };
    let token_resp = fx
        .issuer
        .handle_token_request(&token_req, [0x88; 32], [0x99; 32], decision_at(NOW_MS + 10))
        .expect("PIN accepted");
    assert!(!token_resp.access_token.is_empty());
}

// --- negative paths -----------------------------------------------------

#[test]
fn rejects_unsupported_grant_type() {
    let fx = fixture(0x12, 0x22);
    let bad_req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: "authorization_code".into(),
        pre_authorized_code: "anything".into(),
        tx_code: None,
    };
    let err = fx
        .issuer
        .handle_token_request(&bad_req, [0; 32], [0; 32], decision_at(NOW_MS))
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::UnsupportedGrant(_)));
}

#[test]
fn rejects_unknown_pre_auth_code() {
    let fx = fixture(0x13, 0x23);
    let bad_req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: "never-generated".into(),
        tx_code: None,
    };
    let err = fx
        .issuer
        .handle_token_request(&bad_req, [0; 32], [0; 32], decision_at(NOW_MS))
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::PreAuthCodeNotFound));
}

#[test]
fn rejects_replayed_pre_auth_code() {
    let fx = fixture(0x14, 0x24);
    let offer = fx.issuer.generate_offer(
        [0xAB; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: None,
    };
    // First redemption succeeds.
    fx.issuer
        .handle_token_request(&req, [0; 32], [0; 32], decision_at(NOW_MS))
        .unwrap();
    // Second redemption of the same code fires PreAuthCodeNotFound.
    let err = fx
        .issuer
        .handle_token_request(&req, [0; 32], [0; 32], decision_at(NOW_MS))
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::PreAuthCodeNotFound));
}

#[test]
fn rejects_expired_pre_auth_code() {
    let fx = fixture(0x15, 0x25);
    let offer = fx.issuer.generate_offer(
        [0xCD; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: None,
    };
    let deadline = NOW_MS + DEFAULT_PRE_AUTH_CODE_TTL_MS;
    let err = fx
        .issuer
        .handle_token_request(&req, [0; 32], [0; 32], decision_at(deadline))
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::PreAuthCodeExpired));
}

#[test]
fn rejects_missing_tx_code_when_required() {
    let fx = fixture(0x16, 0x26);
    let offer = fx.issuer.generate_offer(
        [0xEF; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        Some("987654".into()),
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: None, // missing
    };
    let err = fx
        .issuer
        .handle_token_request(&req, [0; 32], [0; 32], decision_at(NOW_MS))
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::TxCodeRequired));
}

#[test]
fn rejects_wrong_tx_code() {
    let fx = fixture(0x17, 0x27);
    let offer = fx.issuer.generate_offer(
        [0x10; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        Some("987654".into()),
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: Some("000000".into()),
    };
    let err = fx
        .issuer
        .handle_token_request(&req, [0; 32], [0; 32], decision_at(NOW_MS))
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::TxCodeMismatch));
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn rejects_unknown_access_token() {
    let fx = fixture(0x18, 0x28);
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof: prudent_admission::issuer::oid4vci::ProofOfPossession {
            proof_type: "cose_sign1_admission_vc".into(),
            cose_sign1: "dGVzdA".into(),
        },
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(
            "nonexistent-token",
            &cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::AccessTokenNotFound));
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn rejects_wrong_credential_configuration_id() {
    let fx = fixture(0x19, 0x29);
    // Drive through to a valid access token.
    let offer = fx.issuer.generate_offer(
        [0x31; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token_resp = fx
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x55; 32],
            [0x66; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id: "SomeOtherCredential".into(),
        proof: build_fixture_proof(
            &token_resp.c_nonce,
            &fx.issuer_did,
            fx.member_typed.thumbprint(),
            &fx.member_secrets.ed25519,
        ),
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::UnsupportedConfiguration(_)));
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn rejects_l15_thumbprint_mismatch() {
    let fx = fixture(0x21, 0x2A);
    let other_member = derive_keyset_from_seed([0x99; 32]);
    let other_bytes = KeySetBytes::from(&other_member.0);
    // Bind the pre-auth to fx.member's thumbprint, but present
    // other_member's keys in the credential request.
    let offer = fx.issuer.generate_offer(
        [0x52; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token_resp = fx
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x88; 32],
            [0x99; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof: build_fixture_proof(
            &token_resp.c_nonce,
            &fx.issuer_did,
            other_member.0.thumbprint(),
            &other_member.1.ed25519, // signed with other_member, payload matches expected
        ),
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &other_bytes, // wrong keys
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::L15ThumbprintMismatch));
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn rejects_wrong_c_nonce_in_proof() {
    let fx = fixture(0x22, 0x2B);
    let offer = fx.issuer.generate_offer(
        [0x73; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token_resp = fx
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x88; 32],
            [0x99; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    // Build proof with a different c_nonce than the server cached.
    let proof = build_fixture_proof(
        "totally-wrong-nonce",
        &fx.issuer_did,
        fx.member_typed.thumbprint(),
        &fx.member_secrets.ed25519,
    );
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof,
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::ProofPayloadMismatch));
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn rejects_bad_proof_signature() {
    let fx = fixture(0x23, 0x2C);
    let offer = fx.issuer.generate_offer(
        [0x94; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token_resp = fx
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x88; 32],
            [0x99; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    // Build proof with the correct c_nonce + DID but signed by a
    // DIFFERENT signing key than the one in subject_keys.
    let (_other_typed, other_secrets) = derive_keyset_from_seed([0xFE; 32]);
    let proof = build_fixture_proof(
        &token_resp.c_nonce,
        &fx.issuer_did,
        fx.member_typed.thumbprint(),
        &other_secrets.ed25519,
    );
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof,
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes, // matches fx.member, NOT other_secrets
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::ProofSignatureFailed));
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn rejects_unsupported_proof_type() {
    let fx = fixture(0x24, 0x2D);
    let offer = fx.issuer.generate_offer(
        [0xA5; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token_resp = fx
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x88; 32],
            [0x99; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof: prudent_admission::issuer::oid4vci::ProofOfPossession {
            proof_type: "jwt".into(),
            cose_sign1: B64URL.encode([0u8; 4]),
        },
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::UnsupportedProofType(_)));
}

// --- review follow-up: validate-before-take + cross-issuer + access-token TTL --

/// **Critical-review regression test.** With the prior take-then-
/// validate flow, a wallet whose /credential request was rejected on
/// any validation step (proof_type, L15, signature, payload) had its
/// access token consumed — a DoS surface where an attacker who could
/// fire a malformed /credential at a guessed/leaked access token
/// burned the legit wallet's allowance. The follow-up commit reorders
/// to read-only `get` → validate → atomic `take` → sign, so a
/// validation failure leaves the token intact for retry. This test
/// asserts the new behaviour.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn access_token_survives_failed_validation_for_retry() {
    let fx = fixture(0x30, 0x40);
    let offer = fx.issuer.generate_offer(
        [0x42; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://test-issuer.example/status/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token_resp = fx
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x55; 32],
            [0x66; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    // Attempt 1: malformed proof (unsupported proof_type). Should
    // fail BEFORE the access token is consumed.
    let bad_proof = prudent_admission::issuer::oid4vci::ProofOfPossession {
        proof_type: "wrong".into(),
        cose_sign1: B64URL.encode([0u8; 4]),
    };
    let bad_cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof: bad_proof,
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &bad_cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS + 10),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::UnsupportedProofType(_)));
    // Attempt 2: the SAME access token, now with a valid proof.
    // Must succeed — the bad attempt did NOT burn the token.
    let good_proof = build_fixture_proof(
        &token_resp.c_nonce,
        &fx.issuer_did,
        fx.member_typed.thumbprint(),
        &fx.member_secrets.ed25519,
    );
    let good_cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof: good_proof,
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    fx.issuer
        .handle_credential_request(
            &token_resp.access_token,
            &good_cred_req,
            [0xAA; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS + 20),
        )
        .await
        .expect("retry against same token succeeds");
    // After a successful issuance the token IS consumed; a third
    // attempt now fails with AccessTokenNotFound.
    let err = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &good_cred_req,
            [0xBB; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS + 30),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::AccessTokenNotFound));
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn rejects_cross_issuer_proof_transplant() {
    // Issuer A and Issuer B; wallet builds a proof against A's
    // c_nonce + A's issuer_did, then tries to redeem it at B against
    // a fresh access_token from B. The proof's payload differs from
    // what B expects (different issuer_did baked in), so B rejects
    // with ProofPayloadMismatch.
    let fx_a = fixture(0x31, 0x41);
    let fx_b = fixture(0x32, 0x42);

    // Wallet redeems pre-auth at BOTH issuers.
    let offer_a = fx_a.issuer.generate_offer(
        [0x11; 32],
        fx_a.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://a/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer_a = offer_a.expect("witnessed offer");
    let offer_b = fx_b.issuer.generate_offer(
        [0x22; 32],
        fx_b.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://b/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer_b = offer_b.expect("witnessed offer");
    let token_a = fx_a
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer_a.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x55; 32],
            [0x66; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    let token_b = fx_b
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer_b.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x77; 32],
            [0x88; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    // Build proof targeted at issuer A.
    let proof_for_a = build_fixture_proof(
        &token_a.c_nonce,
        &fx_a.issuer_did,
        fx_a.member_typed.thumbprint(),
        &fx_a.member_secrets.ed25519,
    );
    // Try to redeem at B with B's access token but A's proof.
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof: proof_for_a,
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx_b.member_bytes,
        ),
    };
    let err = fx_b
        .issuer
        .handle_credential_request(
            &token_b.access_token,
            &cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS + 5),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::ProofPayloadMismatch));
    // Cross-issuer transplant maps to the standard OAuth invalid_proof.
    assert_eq!(err.as_oauth_code(), "invalid_proof");
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn rejects_expired_access_token_distinct_from_not_found() {
    // The access token TTL is 5 min (300_000 ms). After expiry,
    // /credential surfaces AccessTokenExpired — distinct from
    // AccessTokenNotFound so the wallet knows whether to re-run
    // /token (expired) vs. give up (never existed).
    let fx = fixture(0x33, 0x43);
    let offer = fx.issuer.generate_offer(
        [0x99; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token_resp = fx
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0xAA; 32],
            [0xBB; 32],
            decision_at(NOW_MS),
        )
        .unwrap();
    let proof = build_fixture_proof(
        &token_resp.c_nonce,
        &fx.issuer_did,
        fx.member_typed.thumbprint(),
        &fx.member_secrets.ed25519,
    );
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof,
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    let deadline = NOW_MS + DEFAULT_ACCESS_TOKEN_TTL_MS;
    let err = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &cred_req,
            [0; 16],
            prudent_core::transparency::CommitmentOpening::new([0x31; 32]),
            prudent_core::transparency::AnchorEntropy::new([0x32; 32]),
            decision_at(deadline),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::AccessTokenExpired));
    assert_eq!(err.as_oauth_code(), "invalid_token");
}

#[test]
fn tx_code_unexpected_surfaces_l11_discriminator() {
    // Wallet presents a PIN against an offer that didn't require one.
    // L11: don't silently ignore.
    let fx = fixture(0x34, 0x44);
    let offer = fx.issuer.generate_offer(
        [0xCC; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None, // NO PIN required
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token_req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: Some("unsolicited-pin".into()), // wallet supplies one anyway
    };
    let err = fx
        .issuer
        .handle_token_request(&token_req, [0; 32], [0; 32], decision_at(NOW_MS))
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::TxCodeUnexpected));
    assert_eq!(err.as_oauth_code(), "invalid_grant");
}

#[test]
fn oauth_error_codes_cover_expected_variants() {
    // Smoke-test that the OID4VCIError → OAuth code mapping is
    // wired for the variants the HTTP wrapper (Phase 1B.5) will
    // pattern-match on.
    assert_eq!(
        OID4VCIError::UnsupportedGrant("foo".into()).as_oauth_code(),
        "unsupported_grant_type"
    );
    assert_eq!(
        OID4VCIError::PreAuthCodeNotFound.as_oauth_code(),
        "invalid_grant"
    );
    assert_eq!(
        OID4VCIError::PreAuthCodeExpired.as_oauth_code(),
        "invalid_grant"
    );
    assert_eq!(
        OID4VCIError::AccessTokenNotFound.as_oauth_code(),
        "invalid_token"
    );
    assert_eq!(
        OID4VCIError::UnsupportedProofType("foo".into()).as_oauth_code(),
        "invalid_proof"
    );
    assert_eq!(
        OID4VCIError::L15ThumbprintMismatch.as_oauth_code(),
        "invalid_proof"
    );
}

// --- silence dead-code warnings on test fixture fields --------------------

#[allow(dead_code)]
fn _unused() -> (
    KeySetBytes,
    KeySetTyped,
    PubkeyThumbprint,
    prudent_core::identity::SecretKeyBundle,
) {
    let (typed, secrets) = derive_keyset_from_seed([0u8; 32]);
    let bytes = KeySetBytes::from(&typed);
    let thumb = typed.thumbprint();
    (bytes, typed, thumb, secrets)
}

/// Transient log failure must preserve one exact prepared artifact and the
/// legitimate user's allowance. Retry inputs cannot silently change it.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn log_failure_retries_same_content_without_consuming_allowance() {
    use prudent_admission::transparency::{ContentLogError, ContentLogSubmitter, SubmitFuture};
    use prudent_core::transparency::{AnchorEntropy, AnchorRequest, CommitmentOpening};
    use std::sync::Mutex;
    struct FailOnce {
        log: MemoryContentLog,
        attempts: Mutex<Vec<AnchorRequest>>,
    }
    impl ContentLogSubmitter for FailOnce {
        fn log_id(&self) -> LogId {
            self.log.log_id()
        }
        fn submit<'a>(&'a self, request: &'a AnchorRequest, now: u64) -> SubmitFuture<'a> {
            Box::pin(async move {
                let first = {
                    let mut attempts = self.attempts.lock().expect("test mutex");
                    attempts.push(request.clone());
                    attempts.len() == 1
                };
                if first {
                    return Err(ContentLogError::Transport("synthetic outage".into()));
                }
                self.log.submit(request, now).await
            })
        }
    }
    let mut fx = fixture(0x10, 0x20);
    let log = Arc::new(FailOnce {
        log: MemoryContentLog::new(LogId([LOG_BYTE; 32])),
        attempts: Mutex::new(vec![]),
    });
    let (_, sk) = derive_keyset_from_seed([0x10; 32]);
    fx.issuer = OID4VCIIssuerBuilder::new(
        fx.issuer_did.clone(),
        audience(),
        sk,
        Arc::new(InMemoryPreAuthCodeStore::new()),
        Arc::new(InMemoryAccessTokenStore::new()),
        log.clone(),
    )
    .build();
    let offer = fx.issuer.generate_offer(
        [0x42; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).expect("caps"),
        StatusListRef::new("https://test-issuer.example/status/0.cbor", 0, 5).expect("status"),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let token = fx
        .issuer
        .handle_token_request(
            &prudent_admission::issuer::oid4vci::TokenRequest {
                grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
                pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                tx_code: None,
            },
            [0x55; 32],
            [0x66; 32],
            decision_at(NOW_MS),
        )
        .expect("token");
    let request = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof: build_fixture_proof(
            &token.c_nonce,
            &fx.issuer_did,
            fx.member_typed.thumbprint(),
            &fx.member_secrets.ed25519,
        ),
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    let failed = fx
        .issuer
        .handle_credential_request(
            &token.access_token,
            &request,
            [0xaa; 16],
            CommitmentOpening::new([0x31; 32]),
            AnchorEntropy::new([0x32; 32]),
            decision_at(NOW_MS),
        )
        .await;
    assert!(matches!(
        failed,
        Err(OID4VCIError::ContentLog(ContentLogError::Transport(_)))
    ));
    assert_eq!(log.log.len().expect("length"), 0);
    let issued = fx
        .issuer
        .handle_credential_request(
            &token.access_token,
            &request,
            [0xbb; 16],
            CommitmentOpening::new([0x41; 32]),
            AnchorEntropy::new([0x42; 32]),
            decision_at(NOW_MS + 1),
        )
        .await
        .expect("retry");
    assert_eq!(issued.vc.vc_id, [0xaa; 16]);
    assert_eq!(issued.envelope.opening, CommitmentOpening::new([0x31; 32]));
    assert_eq!(log.log.len().expect("length"), 1);
    {
        let attempts = log.attempts.lock().expect("attempts");
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0], attempts[1]);
    }
    let replay = fx
        .issuer
        .handle_credential_request(
            &token.access_token,
            &request,
            [0xcc; 16],
            CommitmentOpening::new([0x51; 32]),
            AnchorEntropy::new([0x52; 32]),
            decision_at(NOW_MS + 2),
        )
        .await;
    assert!(matches!(replay, Err(OID4VCIError::AccessTokenNotFound)));
    assert_eq!(log.attempts.lock().expect("attempts").len(), 2);
}

#[test]
fn invalid_pin_does_not_consume_offer_and_oversize_codes_are_explicit_errors() {
    let fx = fixture(0x10, 0x20);
    let offer = fx.issuer.generate_offer(
        [0x42; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).expect("caps"),
        StatusListRef::new("https://test-issuer.example/status/0.cbor", 0, 5).expect("status"),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        Some("123456".into()),
        decision_at(NOW_MS),
    );
    let offer = offer.expect("witnessed offer");
    let mut request = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: Some("654321".into()),
    };
    assert!(matches!(
        fx.issuer
            .handle_token_request(&request, [0x51; 32], [0x52; 32], decision_at(NOW_MS)),
        Err(OID4VCIError::TxCodeMismatch)
    ));
    request.tx_code = Some("123456".into());
    fx.issuer
        .handle_token_request(&request, [0x61; 32], [0x62; 32], decision_at(NOW_MS))
        .expect("valid request still redeems original allowance");
    assert!(matches!(
        fx.issuer
            .handle_token_request(&request, [0x71; 32], [0x72; 32], decision_at(NOW_MS)),
        Err(OID4VCIError::PreAuthCodeNotFound)
    ));
    request.pre_authorized_code =
        "x".repeat(prudent_admission::issuer::oid4vci::types::MAX_OID4VCI_TOKEN_STRING_BYTES + 1);
    assert!(matches!(
        fx.issuer
            .handle_token_request(&request, [0x81; 32], [0x82; 32], decision_at(NOW_MS)),
        Err(OID4VCIError::TokenInputTooLarge)
    ));
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn transparency_completion_requires_current_enrollment_time() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use prudent_admission::{
        issuer::oid4vci::{TokenRequest, PRE_AUTHORIZED_CODE_GRANT},
        transparency::{ContentLogSubmitter, SubmitFuture},
    };
    use prudent_core::{
        clock::{Clock, ContinuityCheckedClock, DecisionTime, DecisionTimeError, ElapsedClock},
        transparency::{AnchorEntropy, AnchorRequest, CommitmentOpening},
    };

    #[derive(Debug)]
    struct StationaryElapsed;
    impl ElapsedClock for StationaryElapsed {
        fn elapsed_ms(&self) -> Option<u64> {
            Some(0)
        }
    }

    struct CompletionClockLog {
        inner: MemoryContentLog,
        clock: Arc<FixedClock>,
        completed_at_ms: u64,
        jump_once: AtomicBool,
    }

    impl ContentLogSubmitter for CompletionClockLog {
        fn log_id(&self) -> LogId {
            self.inner.log_id()
        }

        fn submit<'a>(&'a self, request: &'a AnchorRequest, now_secs: u64) -> SubmitFuture<'a> {
            Box::pin(async move {
                let receipt = self.inner.submit(request, now_secs).await?;
                if self.jump_once.swap(false, Ordering::SeqCst) {
                    self.clock.set(self.completed_at_ms);
                }
                Ok(receipt)
            })
        }
    }

    let token_deadline = NOW_MS + DEFAULT_ACCESS_TOKEN_TTL_MS;
    let vc_deadline = NOW_MS + 1_000;
    for (credential_expiry, completed_at_ms, guarded, status_age_ms) in [
        (VC_VALID_UNTIL, token_deadline, false, None),
        (vc_deadline, vc_deadline, false, None),
        (VC_VALID_UNTIL, NOW_MS - 1, false, None),
        (VC_VALID_UNTIL, NOW_MS + 500, true, None),
        (VC_VALID_UNTIL, NOW_MS + 500, false, Some(500)),
    ] {
        let did = DidUri::new("did:web:test-issuer.example").unwrap();
        let clock = Arc::new(FixedClock::new(NOW_MS));
        let log = Arc::new(CompletionClockLog {
            inner: MemoryContentLog::new(LogId([LOG_BYTE; 32])),
            clock: clock.clone(),
            completed_at_ms,
            jump_once: AtomicBool::new(true),
        });
        let (_, site_keys) = derive_keyset_from_seed([0x61; 32]);
        let (_, device_keys) = derive_keyset_from_seed([0x62; 32]);
        let enrollment = DeviceEnrollment::new(&did, &device_keys);
        let url = "https://test-issuer.example/status/0.cbor";
        let status = Arc::new(InMemoryStatusProvider::new());
        status.insert(
            url,
            StatusListBucket {
                bucket: 0,
                bucket_url: url.into(),
                issuer_did: did.clone(),
                size: 128,
                frozen: false,
                issued_at: NOW_MS,
                valid_until: NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
                generation: 0,
                bitstring: gzip_bitstring(128, &[]),
            },
        );
        let mut builder = OID4VCIIssuerBuilder::new(
            did.clone(),
            audience(),
            site_keys,
            Arc::new(InMemoryPreAuthCodeStore::new()),
            Arc::new(InMemoryAccessTokenStore::new()),
            log.clone(),
        )
        .status_provider(status);
        if let Some(age) = status_age_ms {
            builder = builder.status_max_age(std::num::NonZeroU64::new(age).unwrap());
        }
        let issuer = builder.build();
        let offer = issuer.generate_offer(
            [0x63; 32],
            enrollment.thumbprint().unwrap(),
            ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            StatusListRef::new(url, 0, 5).unwrap(),
            NOW_MS,
            credential_expiry,
            None,
            decision_at(NOW_MS),
        );
        let offer = offer.expect("witnessed offer");
        let token = issuer
            .handle_token_request(
                &TokenRequest {
                    grant_type: PRE_AUTHORIZED_CODE_GRANT.into(),
                    pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
                    tx_code: None,
                },
                [0x64; 32],
                [0x65; 32],
                decision_at(NOW_MS),
            )
            .expect("token");
        let request = enrollment
            .credential_request_for_deployment(
                &token.c_nonce,
                ISSUER_BASE.parse().unwrap(),
                &audience(),
            )
            .expect("proof");
        let source: Arc<dyn Clock> = if guarded {
            Arc::new(
                ContinuityCheckedClock::new(
                    clock.clone(),
                    Arc::new(StationaryElapsed),
                    std::num::NonZeroU64::new(50).unwrap(),
                )
                .unwrap(),
            )
        } else {
            clock
        };
        let outcome = issuer
            .handle_credential_request(
                &token.access_token,
                &request,
                [0x66; 16],
                CommitmentOpening::new([0x67; 32]),
                AnchorEntropy::new([0x68; 32]),
                DecisionTime::new(source.clone()),
            )
            .await;
        // Logging completed, but the detached artifact must never reach the wallet.
        assert_eq!(log.inner.len().unwrap(), 1);
        let error = outcome.expect_err("release must be refused");
        if guarded {
            assert!(matches!(
                error,
                OID4VCIError::Clock(DecisionTimeError::ClockDiscontinuity)
            ));
            log.clock.set(NOW_MS);
            let recovered = issuer
                .handle_credential_request(
                    &token.access_token,
                    &request,
                    [0x70; 16],
                    CommitmentOpening::new([0x71; 32]),
                    AnchorEntropy::new([0x72; 32]),
                    DecisionTime::new(source),
                )
                .await
                .expect("corrected clock permits the original issuance within its deadline");
            assert_eq!(recovered.vc.vc_id, [0x66; 16]);
            assert_eq!(log.inner.len().unwrap(), 1);
        } else if completed_at_ms == token_deadline {
            assert!(matches!(error, OID4VCIError::AccessTokenExpired));
        } else if completed_at_ms == vc_deadline {
            assert!(matches!(error, OID4VCIError::CredentialWindowElapsed));
        } else {
            assert!(matches!(error, OID4VCIError::Clock(_)));
        }
    }
}

#[test]
fn bounded_enrollment_state_preserves_offers_after_rejected_token_reservations() {
    use prudent_admission::issuer::oid4vci::{
        store::{AccessTokenStore, PreAuthCodeStore, StoreError},
        TokenRequest, PRE_AUTHORIZED_CODE_GRANT,
    };

    let did = DidUri::new("did:web:test-issuer.example").unwrap();
    let (_, site_keys) = derive_keyset_from_seed([0x71; 32]);
    let (member, _) = derive_keyset_from_seed([0x72; 32]);
    let (other, _) = derive_keyset_from_seed([0x73; 32]);
    let offers = Arc::new(InMemoryPreAuthCodeStore::with_capacity(2).unwrap());
    let tokens = Arc::new(InMemoryAccessTokenStore::with_capacity(1).unwrap());
    let issuer = OID4VCIIssuerBuilder::new(
        did,
        audience(),
        site_keys,
        offers.clone(),
        tokens.clone(),
        Arc::new(MemoryContentLog::new(LogId([LOG_BYTE; 32]))),
    )
    .build();
    let make_offer = |code, thumbprint| {
        issuer.generate_offer(
            [code; 32],
            thumbprint,
            ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            StatusListRef::new("https://test-issuer.example/status/0.cbor", 0, 5).unwrap(),
            VC_VALID_FROM,
            VC_VALID_UNTIL,
            None,
            decision_at(NOW_MS),
        )
    };
    let first = make_offer(0x74, member.thumbprint()).expect("first offer");
    assert!(matches!(
        make_offer(0x74, other.thumbprint()),
        Err(OID4VCIError::Store(StoreError::Duplicate)),
    ));
    let second = make_offer(0x75, other.thumbprint()).expect("second offer");
    assert!(matches!(
        make_offer(0x76, other.thumbprint()),
        Err(OID4VCIError::Store(StoreError::Full)),
    ));
    let request = |offer: prudent_admission::issuer::oid4vci::CredentialOffer| TokenRequest {
        grant_type: PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: None,
    };
    let first_token = issuer
        .handle_token_request(&request(first), [0x77; 32], [0x78; 32], decision_at(NOW_MS))
        .expect("first token");
    assert_eq!(
        tokens
            .get(&first_token.access_token)
            .unwrap()
            .pre_auth
            .subject_pubkey_thumbprint,
        member.thumbprint(),
    );
    let second = request(second);
    assert!(matches!(
        issuer.handle_token_request(&second, [0x77; 32], [0x79; 32], decision_at(NOW_MS)),
        Err(OID4VCIError::Store(StoreError::Duplicate)),
    ));
    assert!(matches!(
        issuer.handle_token_request(&second, [0x7a; 32], [0x79; 32], decision_at(NOW_MS)),
        Err(OID4VCIError::Store(StoreError::Full)),
    ));
    assert_eq!(offers.len(), 1);
    assert_eq!(tokens.len(), 1);

    let deadline = NOW_MS + DEFAULT_ACCESS_TOKEN_TTL_MS;
    issuer.tick_evict(deadline - 1).expect("retention check");
    assert_eq!(tokens.len(), 1);
    let second_token = issuer
        .handle_token_request(&second, [0x7a; 32], [0x79; 32], decision_at(deadline))
        .expect("same offer after the old token expires");
    assert!(offers.is_empty());
    assert!(tokens.get(&first_token.access_token).is_none());
    assert_eq!(
        tokens
            .get(&second_token.access_token)
            .unwrap()
            .pre_auth
            .subject_pubkey_thumbprint,
        other.thumbprint(),
    );
}

#[test]
fn token_reservation_cannot_outlive_or_consume_the_expiring_offer() {
    use prudent_admission::issuer::oid4vci::{
        store::{AccessTokenEntry, AccessTokenStore, PreAuthCodeStore, StoreError},
        TokenRequest, PRE_AUTHORIZED_CODE_GRANT,
    };

    struct TokenStoreWithDelayedInsert {
        inner: InMemoryAccessTokenStore,
        clock: Arc<FixedClock>,
        completed_at: u64,
    }

    impl AccessTokenStore for TokenStoreWithDelayedInsert {
        fn insert(&self, token: &str, entry: AccessTokenEntry) -> Result<(), StoreError> {
            self.inner.insert(token, entry)?;
            self.clock.set(self.completed_at);
            Ok(())
        }

        fn get(&self, token: &str) -> Option<AccessTokenEntry> {
            self.inner.get(token)
        }

        fn take_current(
            &self,
            token: &str,
            expected: &AccessTokenEntry,
        ) -> Option<AccessTokenEntry> {
            self.inner.take_current(token, expected)
        }

        fn evict_expired(&self, now_ms: u64) {
            self.inner.evict_expired(now_ms)
        }

        fn len(&self) -> usize {
            self.inner.len()
        }
    }

    let deadline = NOW_MS + 1_000;
    for completed_at in [deadline, NOW_MS - 1] {
        let clock = Arc::new(FixedClock::new(NOW_MS));
        let offers = Arc::new(InMemoryPreAuthCodeStore::new());
        let tokens = Arc::new(TokenStoreWithDelayedInsert {
            inner: InMemoryAccessTokenStore::new(),
            clock: clock.clone(),
            completed_at,
        });
        let (_, site_keys) = derive_keyset_from_seed([0x82; 32]);
        let (member, _) = derive_keyset_from_seed([0x83; 32]);
        let issuer = OID4VCIIssuerBuilder::new(
            DidUri::new("did:web:test-issuer.example").unwrap(),
            audience(),
            site_keys,
            offers.clone(),
            tokens.clone(),
            Arc::new(MemoryContentLog::new(LogId([LOG_BYTE; 32]))),
        )
        .build();
        let offer = issuer
            .generate_offer(
                [0x84; 32],
                member.thumbprint(),
                ScopeSet::from_strings(["mesh.peer"]).unwrap(),
                StatusListRef::new("https://test-issuer.example/status/0.cbor", 0, 5).unwrap(),
                NOW_MS,
                deadline,
                None,
                clock.decision(),
            )
            .expect("witnessed offer with a short credential window");
        let request = TokenRequest {
            grant_type: PRE_AUTHORIZED_CODE_GRANT.into(),
            pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
            tx_code: None,
        };
        let error = issuer
            .handle_token_request(&request, [0x85; 32], [0x86; 32], clock.decision())
            .expect_err("the delayed token cannot cross the approval deadline or clock regression");
        if completed_at == deadline {
            assert!(matches!(error, OID4VCIError::PreAuthCodeExpired));
        } else {
            assert!(matches!(error, OID4VCIError::Clock(_)));
        }
        assert!(offers.get(&request.pre_authorized_code).is_some());
        assert!(tokens.is_empty());
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn enrollment_respects_both_ends_of_authenticated_time() {
    use prudent_admission::{
        issuer::oid4vci::{TokenRequest, PRE_AUTHORIZED_CODE_GRANT},
        transparency::{ContentLogSubmitter, SubmitFuture},
    };
    use prudent_core::{
        clock::{Clock, DecisionTime, ElapsedClock},
        roughtime::{HoldoverPolicy, RoughtimeHoldover, RoughtimeProbe},
        transparency::{AnchorEntropy, AnchorRequest, CommitmentOpening},
    };
    use std::num::{NonZeroU32, NonZeroU64};

    #[derive(Debug)]
    struct Elapsed(FixedClock);
    impl ElapsedClock for Elapsed {
        fn elapsed_ms(&self) -> Option<u64> {
            Some(self.0.now_ms())
        }
    }

    struct TimedLog {
        inner: MemoryContentLog,
        advance_on_completion: Option<FixedClock>,
    }
    impl ContentLogSubmitter for TimedLog {
        fn log_id(&self) -> LogId {
            self.inner.log_id()
        }

        fn submit<'a>(&'a self, request: &'a AnchorRequest, now_secs: u64) -> SubmitFuture<'a> {
            Box::pin(async move {
                let receipt = self.inner.submit(request, now_secs).await?;
                if let Some(clock) = &self.advance_on_completion {
                    clock.set(14_000);
                }
                Ok(receipt)
            })
        }
    }

    const KEY: &[u8; 32] = include_bytes!("../../../spec/vectors/roughtime/server-key.bin");
    const WIRE: &[u8] = include_bytes!("../../../spec/vectors/roughtime/single-leaf.bin");
    for (valid_until, should_issue) in [(NOW_MS + 6_500, false), (NOW_MS + 8_000, true)] {
        let observed = RoughtimeProbe::new(*KEY, [0x73; 32])
            .unwrap()
            .verify(
                WIRE,
                750,
                NonZeroU64::new(1000).unwrap(),
                NonZeroU32::new(2).unwrap(),
            )
            .unwrap();
        let elapsed = FixedClock::new(10_000);
        let clock = Arc::new(
            RoughtimeHoldover::new(
                observed,
                10_000,
                Arc::new(Elapsed(elapsed.clone())),
                HoldoverPolicy {
                    max_elapsed_ms: NonZeroU64::new(10_000).unwrap(),
                    max_width_ms: NonZeroU64::new(5_000).unwrap(),
                    max_drift_ppm: 0,
                },
            )
            .unwrap(),
        );
        let did = DidUri::new("did:web:test-issuer.example").unwrap();
        let (_, site) = derive_keyset_from_seed([0x61; 32]);
        let (_, member) = derive_keyset_from_seed([0x62; 32]);
        let device = DeviceEnrollment::new(&did, &member);
        let url = "https://test-issuer.example/status/0.cbor";
        let status = Arc::new(InMemoryStatusProvider::new());
        status.insert(
            url,
            StatusListBucket {
                bucket: 0,
                bucket_url: url.into(),
                issuer_did: did.clone(),
                size: 128,
                frozen: false,
                issued_at: NOW_MS,
                valid_until: NOW_MS + 30_000,
                generation: 1,
                bitstring: gzip_bitstring(128, &[]),
            },
        );
        let log = Arc::new(TimedLog {
            inner: MemoryContentLog::new(LogId([LOG_BYTE; 32])),
            advance_on_completion: (!should_issue).then(|| elapsed.clone()),
        });
        let issuer = OID4VCIIssuerBuilder::new(
            did.clone(),
            audience(),
            site,
            Arc::new(InMemoryPreAuthCodeStore::new()),
            Arc::new(InMemoryAccessTokenStore::new()),
            log.clone(),
        )
        .status_provider(status)
        .build();
        let offer = issuer
            .generate_offer(
                [0x63; 32],
                device.thumbprint().unwrap(),
                ScopeSet::from_strings(["mesh.peer"]).unwrap(),
                StatusListRef::new(url, 0, 5).unwrap(),
                NOW_MS + 1_500,
                valid_until,
                None,
                decision_at(NOW_MS),
            )
            .unwrap();
        let token_req = TokenRequest {
            grant_type: PRE_AUTHORIZED_CODE_GRANT.into(),
            pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
            tx_code: None,
        };
        let token = || {
            issuer.handle_token_request(
                &token_req,
                [0x64; 32],
                [0x65; 32],
                DecisionTime::from_interval_clock(clock.clone()),
            )
        };
        assert!(matches!(token(), Err(OID4VCIError::StatusUnavailable)));
        elapsed.set(12_200);
        let token = token().expect("offer is still available after the lower bound catches up");
        assert_eq!(token.expires_in, if should_issue { 3 } else { 1 });
        let request = device
            .credential_request_for_deployment(
                &token.c_nonce,
                ISSUER_BASE.parse().unwrap(),
                &audience(),
            )
            .unwrap();
        let redeem = || {
            issuer.handle_credential_request(
                &token.access_token,
                &request,
                [0x66; 16],
                CommitmentOpening::new([0x67; 32]),
                AnchorEntropy::new([0x68; 32]),
                DecisionTime::from_interval_clock(clock.clone()),
            )
        };
        assert!(matches!(
            redeem().await,
            Err(OID4VCIError::CredentialWindowNotStarted)
        ));
        assert_eq!(log.inner.len().unwrap(), 0);
        elapsed.set(13_700);
        let result = redeem().await;
        if should_issue {
            assert!(result.is_ok());
            assert_eq!(log.inner.len().unwrap(), 1);
        } else {
            assert!(matches!(result, Err(OID4VCIError::CredentialWindowElapsed)));
            assert_eq!(log.inner.len().unwrap(), 1); // The log completed before release was refused.
        }
    }
}
