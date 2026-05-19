//! End-to-end coverage for the OID4VCI Pre-Authorized Code Flow
//! issuer (Phase 1B.2, ADR-0019).
//!
//! Drives the three-step flow through `OID4VCIIssuer` and confirms
//! the issued credential round-trips cleanly through
//! `Verifier::verify`. Negative tests cover one attack class per
//! test (replayed code, wrong PIN, wrong proof, L15 mismatch,
//! expired tokens, etc.).

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use prudent_admission::issuer::oid4vci::{
    InMemoryAccessTokenStore, InMemoryPreAuthCodeStore, InMemoryRekorSubmitter, OID4VCIError,
    OID4VCIIssuer, OID4VCIIssuerBuilder,
};
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
use prudent_admission::verifier::{
    InMemoryStatusProvider, StatusBucketProvider, TrustedRoot, Verifier, VerifierInput,
};
use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, KeySetTyped, PubkeyThumbprint};
use prudent_core::status_list::StatusListBucket;

use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::Write;

const NOW_MS: u64 = 1_700_500_000_000;
const VC_VALID_FROM: u64 = 1_700_000_000_000;
const VC_VALID_UNTIL: u64 = 1_800_000_000_000;
const LOG_BYTE: u8 = 0xAB;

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
    rekor: Arc<InMemoryRekorSubmitter>,
}

fn fixture(site_seed: u8, member_seed: u8) -> Fixture {
    let issuer_did = DidUri::new("did:web:test-issuer.example").unwrap();
    let (site_typed, site_secrets) = derive_keyset_from_seed([site_seed; 32]);
    let site_bytes = KeySetBytes::from(&site_typed);
    let (member_typed, member_secrets) = derive_keyset_from_seed([member_seed; 32]);
    let member_bytes = KeySetBytes::from(&member_typed);
    let rekor = Arc::new(InMemoryRekorSubmitter::new([LOG_BYTE; 32]));
    let issuer = OID4VCIIssuerBuilder::new(
        issuer_did.clone(),
        site_secrets,
        Arc::new(InMemoryPreAuthCodeStore::new()),
        Arc::new(InMemoryAccessTokenStore::new()),
        rekor.clone() as Arc<dyn prudent_admission::issuer::oid4vci::RekorSubmitter>,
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

#[test]
fn full_flow_round_trip_with_no_pin() {
    let fx = fixture(0x10, 0x20);
    // Step 1: issuer generates offer.
    let offer = fx.issuer.generate_offer(
        [0x42; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap(),
        StatusListRef::new("https://test-issuer.example/status/0.cbor", 5).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        NOW_MS,
    );
    let code = offer.grants.pre_authorized_code.pre_authorized_code.clone();

    // Step 2: wallet redeems at /token.
    let token_req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: code,
        tx_code: None,
    };
    let token_resp = fx
        .issuer
        .handle_token_request(&token_req, [0x55; 32], [0x66; 32], NOW_MS + 100)
        .expect("/token");
    assert_eq!(token_resp.token_type, "Bearer");
    assert_eq!(token_resp.expires_in, 300);

    // Step 3: wallet posts proof at /credential.
    let proof = prudent_admission::issuer::oid4vci::issuer::build_proof(
        &token_resp.c_nonce,
        &fx.issuer_did,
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
    let issued = fx
        .issuer
        .handle_credential_request(
            &token_resp.access_token,
            &cred_req,
            [0xAA; 16],
            NOW_MS + 200,
        )
        .expect("/credential");
    assert_eq!(issued.vc.vc_id, [0xAA; 16]);
    assert_eq!(issued.vc.issuer, fx.issuer_did);
    assert_eq!(
        issued.vc.subject_pubkey_thumbprint,
        fx.member_typed.thumbprint()
    );
    assert_eq!(issued.response.format, "cose_sign_admission_vc");
    // The issuer logged one credential.
    assert_eq!(fx.rekor.submissions().len(), 1);

    // The issued credential verifies cleanly against the verifier.
    let sth_cache = Arc::new(MemorySTHCache::new());
    let log_id = LogId([LOG_BYTE; 32]);
    let leaf_hash = prudent_admission::transparency::leaf_hash(&issued.vc.vc_id);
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
            issuer_did: fx.issuer_did.clone(),
            size: 128,
            frozen: false,
            issued_at: VC_VALID_FROM,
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
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let verified = verifier
        .verify(VerifierInput::new(
            issued.envelope.clone(),
            req.clone(),
            NOW_MS + 1000,
        ))
        .expect("verifier accepts the issued credential");
    assert!(verified.effective_capabilities.contains(&req));
}

#[test]
fn full_flow_with_pin_succeeds_when_pin_matches() {
    let fx = fixture(0x11, 0x21);
    let offer = fx.issuer.generate_offer(
        [0x77; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        Some("123456".into()),
        NOW_MS,
    );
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
        .handle_token_request(&token_req, [0x88; 32], [0x99; 32], NOW_MS + 10)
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
        .handle_token_request(&bad_req, [0; 32], [0; 32], NOW_MS)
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
        .handle_token_request(&bad_req, [0; 32], [0; 32], NOW_MS)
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
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        NOW_MS,
    );
    let req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: None,
    };
    // First redemption succeeds.
    fx.issuer
        .handle_token_request(&req, [0; 32], [0; 32], NOW_MS)
        .unwrap();
    // Second redemption of the same code fires PreAuthCodeNotFound.
    let err = fx
        .issuer
        .handle_token_request(&req, [0; 32], [0; 32], NOW_MS)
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
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        NOW_MS,
    );
    let req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: None,
    };
    // 30 minutes later — past the 10-minute TTL.
    let too_late = NOW_MS + 30 * 60 * 1000;
    let err = fx
        .issuer
        .handle_token_request(&req, [0; 32], [0; 32], too_late)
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
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        Some("987654".into()),
        NOW_MS,
    );
    let req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: None, // missing
    };
    let err = fx
        .issuer
        .handle_token_request(&req, [0; 32], [0; 32], NOW_MS)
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
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        Some("987654".into()),
        NOW_MS,
    );
    let req = prudent_admission::issuer::oid4vci::TokenRequest {
        grant_type: prudent_admission::issuer::oid4vci::PRE_AUTHORIZED_CODE_GRANT.into(),
        pre_authorized_code: offer.grants.pre_authorized_code.pre_authorized_code,
        tx_code: Some("000000".into()),
    };
    let err = fx
        .issuer
        .handle_token_request(&req, [0; 32], [0; 32], NOW_MS)
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::TxCodeMismatch));
}

#[test]
fn rejects_unknown_access_token() {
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
        .handle_credential_request("nonexistent-token", &cred_req, [0; 16], NOW_MS)
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::AccessTokenNotFound));
}

#[test]
fn rejects_wrong_credential_configuration_id() {
    let fx = fixture(0x19, 0x29);
    // Drive through to a valid access token.
    let offer = fx.issuer.generate_offer(
        [0x31; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        NOW_MS,
    );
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
            NOW_MS,
        )
        .unwrap();
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id: "SomeOtherCredential".into(),
        proof: prudent_admission::issuer::oid4vci::issuer::build_proof(
            &token_resp.c_nonce,
            &fx.issuer_did,
            &fx.member_secrets.ed25519,
        ),
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &fx.member_bytes,
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(&token_resp.access_token, &cred_req, [0; 16], NOW_MS)
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::UnsupportedConfiguration(_)));
}

#[test]
fn rejects_l15_thumbprint_mismatch() {
    let fx = fixture(0x21, 0x2A);
    let other_member = derive_keyset_from_seed([0x99; 32]);
    let other_bytes = KeySetBytes::from(&other_member.0);
    // Bind the pre-auth to fx.member's thumbprint, but present
    // other_member's keys in the credential request.
    let offer = fx.issuer.generate_offer(
        [0x52; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        NOW_MS,
    );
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
            NOW_MS,
        )
        .unwrap();
    let cred_req = prudent_admission::issuer::oid4vci::CredentialRequest {
        credential_configuration_id:
            prudent_admission::issuer::oid4vci::SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
        proof: prudent_admission::issuer::oid4vci::issuer::build_proof(
            &token_resp.c_nonce,
            &fx.issuer_did,
            &other_member.1.ed25519, // signed with other_member, payload matches expected
        ),
        subject_keys: prudent_admission::issuer::oid4vci::types::SubjectKeysWire::from_keyset_bytes(
            &other_bytes, // wrong keys
        ),
    };
    let err = fx
        .issuer
        .handle_credential_request(&token_resp.access_token, &cred_req, [0; 16], NOW_MS)
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::L15ThumbprintMismatch));
}

#[test]
fn rejects_wrong_c_nonce_in_proof() {
    let fx = fixture(0x22, 0x2B);
    let offer = fx.issuer.generate_offer(
        [0x73; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        NOW_MS,
    );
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
            NOW_MS,
        )
        .unwrap();
    // Build proof with a different c_nonce than the server cached.
    let proof = prudent_admission::issuer::oid4vci::issuer::build_proof(
        "totally-wrong-nonce",
        &fx.issuer_did,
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
        .handle_credential_request(&token_resp.access_token, &cred_req, [0; 16], NOW_MS)
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::ProofPayloadMismatch));
}

#[test]
fn rejects_bad_proof_signature() {
    let fx = fixture(0x23, 0x2C);
    let offer = fx.issuer.generate_offer(
        [0x94; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        NOW_MS,
    );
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
            NOW_MS,
        )
        .unwrap();
    // Build proof with the correct c_nonce + DID but signed by a
    // DIFFERENT signing key than the one in subject_keys.
    let (_other_typed, other_secrets) = derive_keyset_from_seed([0xFE; 32]);
    let proof = prudent_admission::issuer::oid4vci::issuer::build_proof(
        &token_resp.c_nonce,
        &fx.issuer_did,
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
        .handle_credential_request(&token_resp.access_token, &cred_req, [0; 16], NOW_MS)
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::ProofSignatureFailed));
}

#[test]
fn rejects_unsupported_proof_type() {
    let fx = fixture(0x24, 0x2D);
    let offer = fx.issuer.generate_offer(
        [0xA5; 32],
        fx.member_typed.thumbprint(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        StatusListRef::new("https://x/0.cbor", 0).unwrap(),
        VC_VALID_FROM,
        VC_VALID_UNTIL,
        None,
        NOW_MS,
    );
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
            NOW_MS,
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
        .handle_credential_request(&token_resp.access_token, &cred_req, [0; 16], NOW_MS)
        .unwrap_err();
    assert!(matches!(err, OID4VCIError::UnsupportedProofType(_)));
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
