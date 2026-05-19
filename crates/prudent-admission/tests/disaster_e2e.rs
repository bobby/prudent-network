//! End-to-end coverage for Phase 1B.5: disaster issuance flow,
//! retroactive batch submission, verifier acceptance, and the STH
//! cache disaster-mode toggle (ADR-0022).

use std::sync::Arc;

use prudent_admission::disaster::{
    build_batch, BatchSubmitter, DisasterIssuer, DisasterIssuerError, DisasterLog,
    InMemoryBatchSubmitter, InMemoryDisasterLog,
};
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_admission::verifier::{TrustedRoot, Verifier, VerifierError};
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::DidUri;
use prudent_core::crypto::primitives::sign_ed25519;
use prudent_core::disaster::{
    officer_signing_input, verify_log_chain, DisasterAuthorization, DisasterOfficerSet,
    IssuanceTarget, Officer, OfficerSig,
};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle};

const NOW_MS: u64 = 1_700_500_000_000;

struct SiteSetup {
    site_did: DidUri,
    site_secrets: Arc<SecretKeyBundle>,
    officer_set: DisasterOfficerSet,
    officer_signing: Vec<ed25519_dalek::SigningKey>,
}

fn site_setup() -> SiteSetup {
    let (_ks, sks) = derive_keyset_from_seed([0x77; 32]);
    let site_did = DidUri::new("did:web:site.example").unwrap();

    // 3 officers, 2-of-3 quorum.
    let (a_ks, a_sks) = derive_keyset_from_seed([0x01; 32]);
    let (b_ks, b_sks) = derive_keyset_from_seed([0x02; 32]);
    let (c_ks, c_sks) = derive_keyset_from_seed([0x03; 32]);

    let officer_set = DisasterOfficerSet {
        site_did: site_did.clone(),
        officers: vec![
            Officer {
                officer_id: "alice".to_string(),
                ed25519_pub: a_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
            Officer {
                officer_id: "bob".to_string(),
                ed25519_pub: b_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
            Officer {
                officer_id: "carol".to_string(),
                ed25519_pub: c_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
        ],
        quorum_m: 3,
        quorum_n: 2,
        issued_at: 1_700_000_000_000,
    };

    let officer_signing = vec![
        a_sks.ed25519.clone(),
        b_sks.ed25519.clone(),
        c_sks.ed25519.clone(),
    ];

    SiteSetup {
        site_did,
        site_secrets: Arc::new(sks),
        officer_set,
        officer_signing,
    }
}

fn build_target(now_ms: u64) -> IssuanceTarget {
    let (subj_ks, _) = derive_keyset_from_seed([0xFF; 32]);
    let subj_bytes: KeySetBytes = (&subj_ks).into();
    IssuanceTarget {
        subject_pubkey_thumbprint: *subj_ks.thumbprint().as_bytes(),
        subject_keys: subj_bytes,
        capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap(),
        valid_from: now_ms,
        valid_until: now_ms + 7 * 24 * 60 * 60 * 1000, // 7 days
    }
}

fn officer_sigs_two_of_three(
    auth: &DisasterAuthorization,
    officer_signing: &[ed25519_dalek::SigningKey],
) -> Vec<OfficerSig> {
    let signing_input = officer_signing_input(auth);
    vec![
        OfficerSig {
            officer_id: "alice".to_string(),
            ed25519_sig: sign_ed25519(&officer_signing[0], &signing_input),
        },
        OfficerSig {
            officer_id: "bob".to_string(),
            ed25519_sig: sign_ed25519(&officer_signing[1], &signing_input),
        },
    ]
}

#[test]
fn happy_path_round_issuance_batch_and_verify() {
    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        officer_signing,
    } = site_setup();
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(
        site_did.clone(),
        site_secrets.clone(),
        officer_set.clone(),
        log.clone(),
    );

    // Open round.
    let round_id = [0xAA; 8];
    issuer
        .open_round(round_id, NOW_MS - 1000, vec![0xCC; 64])
        .expect("open_round");
    assert_eq!(log.len(), 1);

    // Build authorization with officer signatures.
    let target = build_target(NOW_MS);
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: target.clone(),
        site_did: site_did.clone(),
        round_id,
        officer_signatures: vec![],
    };
    let sigs = officer_sigs_two_of_three(&placeholder, &officer_signing);

    let (auth, _seq) = issuer
        .record_issuance([0x55; 16], target, sigs, NOW_MS, vec![0xCC; 64], NOW_MS)
        .expect("issuance must succeed");
    assert_eq!(log.len(), 2);

    // Close round.
    issuer
        .close_round(NOW_MS + 1000, vec![0xCC; 64])
        .expect("close_round");
    assert_eq!(log.len(), 3);

    // Build batch.
    let (batch, envelope) =
        build_batch(&*log, site_did.clone(), &site_secrets).expect("build_batch");
    assert_eq!(batch.log_entries.len(), 3);
    assert_eq!(batch.round_id, round_id);

    // Submit batch to in-memory submitter.
    let submitter = InMemoryBatchSubmitter::new();
    let receipt = submitter.submit(&envelope).expect("submit");
    assert_eq!(receipt.rekor_log_index, 0);

    // Verifier accepts the disaster-issued credential.
    let (site_ks, site_sks_for_chain) = derive_keyset_from_seed([0x77; 32]);
    let root = TrustedRoot {
        site: site_did.clone(),
        root_pubkeys: (&site_ks).into(),
    };
    let _ = &site_sks_for_chain;
    let cache = Arc::new(MemorySTHCache::new());
    let log_id = LogId::new([0xAA; 32]);
    let verifier = Verifier::new(
        vec![root],
        Arc::new(InMemoryStatusProvider::new()),
        cache.clone(),
        log_id,
    );

    // Cache starts in normal mode.
    assert!(!cache.cache_stats().disaster_mode);

    let claim = verifier
        .verify_disaster_issued(&auth, &officer_set, NOW_MS)
        .expect("verify_disaster_issued");
    assert_eq!(
        claim.subject_pubkey_thumbprint,
        auth.target.subject_pubkey_thumbprint
    );
    assert_eq!(claim.issuer, site_did);

    // After acceptance, the STH cache is flipped into disaster mode.
    assert!(cache.cache_stats().disaster_mode);

    // Chain verifies end-to-end too — defensive cross-check that the
    // issuer signed every entry correctly.
    let entries: Vec<_> = log.snapshot().into_iter().map(|(e, _)| e).collect();
    let envelopes: Vec<_> = log.snapshot().into_iter().map(|(_, env)| env).collect();
    verify_log_chain(&entries, &envelopes, &site_ks.ed25519).expect("chain");
    let _ = &site_sks_for_chain;
}

#[test]
fn verifier_rejects_disaster_auth_from_unknown_site() {
    let SiteSetup { officer_set, .. } = site_setup();
    let cache = Arc::new(MemorySTHCache::new());
    let (other_ks, _) = derive_keyset_from_seed([0x99; 32]);
    let unrelated_root = TrustedRoot {
        site: DidUri::new("did:web:other.example").unwrap(),
        root_pubkeys: (&other_ks).into(),
    };
    let verifier = Verifier::new(
        vec![unrelated_root],
        Arc::new(InMemoryStatusProvider::new()),
        cache,
        LogId::new([0xAA; 32]),
    );

    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: build_target(NOW_MS),
        site_did: DidUri::new("did:web:site.example").unwrap(),
        round_id: [0xAA; 8],
        officer_signatures: vec![],
    };

    let err = verifier
        .verify_disaster_issued(&placeholder, &officer_set, NOW_MS)
        .unwrap_err();
    assert!(matches!(err, VerifierError::IssuerPubkeysUnauthenticated));
}

#[test]
fn verifier_rejects_officer_set_for_different_site() {
    let SiteSetup {
        site_did,
        officer_signing,
        ..
    } = site_setup();

    // Build an officer_set claiming a DIFFERENT site.
    let evil_set = DisasterOfficerSet {
        site_did: DidUri::new("did:web:attacker.example").unwrap(),
        officers: vec![Officer {
            officer_id: "alice".to_string(),
            ed25519_pub: officer_signing[0].verifying_key().to_bytes(),
            valid_from: 1_700_000_000_000,
            valid_until: 1_900_000_000_000,
        }],
        quorum_m: 1,
        quorum_n: 1,
        issued_at: 1_700_000_000_000,
    };

    let auth = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: build_target(NOW_MS),
        site_did,
        round_id: [0xAA; 8],
        officer_signatures: vec![],
    };

    let (ks, _) = derive_keyset_from_seed([0x77; 32]);
    let root = TrustedRoot {
        site: DidUri::new("did:web:site.example").unwrap(),
        root_pubkeys: (&ks).into(),
    };
    let cache = Arc::new(MemorySTHCache::new());
    let verifier = Verifier::new(
        vec![root],
        Arc::new(InMemoryStatusProvider::new()),
        cache,
        LogId::new([0xAA; 32]),
    );

    let err = verifier
        .verify_disaster_issued(&auth, &evil_set, NOW_MS)
        .unwrap_err();
    assert!(matches!(err, VerifierError::DisasterSubjectMismatch));
}

#[test]
fn verifier_rejects_out_of_window_authorization() {
    let SiteSetup {
        site_did,
        officer_set,
        officer_signing,
        ..
    } = site_setup();
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: build_target(NOW_MS),
        site_did: site_did.clone(),
        round_id: [0xAA; 8],
        officer_signatures: vec![],
    };
    let sigs = officer_sigs_two_of_three(&placeholder, &officer_signing);
    let auth = DisasterAuthorization {
        officer_signatures: sigs,
        ..placeholder
    };

    let (ks, _) = derive_keyset_from_seed([0x77; 32]);
    let root = TrustedRoot {
        site: site_did.clone(),
        root_pubkeys: (&ks).into(),
    };
    let cache = Arc::new(MemorySTHCache::new());
    let verifier = Verifier::new(
        vec![root],
        Arc::new(InMemoryStatusProvider::new()),
        cache,
        LogId::new([0xAA; 32]),
    );

    // Now is BEFORE the auth's valid_from.
    let too_early = auth.target.valid_from - 1;
    let err = verifier
        .verify_disaster_issued(&auth, &officer_set, too_early)
        .unwrap_err();
    assert!(matches!(err, VerifierError::DisasterAuthOutOfWindow { .. }));
}

#[test]
fn issuer_rejects_authorization_with_below_quorum_sigs() {
    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        officer_signing,
    } = site_setup();
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(
        site_did.clone(),
        site_secrets.clone(),
        officer_set.clone(),
        log.clone(),
    );

    let round_id = [0xAA; 8];
    issuer
        .open_round(round_id, NOW_MS - 1000, vec![0xCC; 64])
        .expect("open_round");

    let target = build_target(NOW_MS);
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: target.clone(),
        site_did: site_did.clone(),
        round_id,
        officer_signatures: vec![],
    };
    let signing_input = officer_signing_input(&placeholder);
    // ONLY 1 signature — below 2-of-3 quorum.
    let only_alice = vec![OfficerSig {
        officer_id: "alice".to_string(),
        ed25519_sig: sign_ed25519(&officer_signing[0], &signing_input),
    }];

    let err = issuer
        .record_issuance(
            [0x55; 16],
            target,
            only_alice,
            NOW_MS,
            vec![0xCC; 64],
            NOW_MS,
        )
        .unwrap_err();
    assert!(matches!(err, DisasterIssuerError::QuorumInvalid(_)));
    // Log MUST still have only the open entry; the bad issuance was rejected.
    assert_eq!(log.len(), 1);
}

#[test]
fn batch_submission_captures_canonical_envelope_bytes() {
    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        officer_signing,
    } = site_setup();
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(
        site_did.clone(),
        site_secrets.clone(),
        officer_set,
        log.clone(),
    );
    let round_id = [0xAA; 8];
    issuer
        .open_round(round_id, NOW_MS - 1000, vec![0xCC; 64])
        .unwrap();
    let target = build_target(NOW_MS);
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: target.clone(),
        site_did: site_did.clone(),
        round_id,
        officer_signatures: vec![],
    };
    let sigs = officer_sigs_two_of_three(&placeholder, &officer_signing);
    issuer
        .record_issuance([0x55; 16], target, sigs, NOW_MS, vec![0xCC; 64], NOW_MS)
        .unwrap();
    issuer.close_round(NOW_MS + 1000, vec![0xCC; 64]).unwrap();

    let (batch, envelope) =
        build_batch(&*log, site_did.clone(), &site_secrets).expect("build_batch");
    let submitter = InMemoryBatchSubmitter::new();
    let receipt = submitter.submit(&envelope).expect("submit");

    // The submitter captured exactly the canonical batch bytes.
    assert_eq!(receipt.batch_bytes, batch.encode_payload());
    assert_eq!(receipt.batch_bytes, envelope.payload);
}

#[test]
fn build_batch_rejects_open_round() {
    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        ..
    } = site_setup();
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(
        site_did.clone(),
        site_secrets.clone(),
        officer_set,
        log.clone(),
    );
    let round_id = [0xAA; 8];
    issuer
        .open_round(round_id, NOW_MS - 1000, vec![0xCC; 64])
        .unwrap();

    // Round is OPEN. build_batch must reject.
    let err = build_batch(&*log, site_did, &site_secrets).unwrap_err();
    assert!(matches!(err, DisasterIssuerError::RoundNotClosed));
}

#[test]
fn issuer_rejects_double_open_round() {
    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        ..
    } = site_setup();
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(site_did, site_secrets, officer_set, log);
    issuer
        .open_round([0xAA; 8], NOW_MS - 1000, vec![0xCC; 64])
        .expect("first open ok");
    let err = issuer
        .open_round([0xBB; 8], NOW_MS, vec![0xCC; 64])
        .unwrap_err();
    assert!(matches!(err, DisasterIssuerError::RoundAlreadyOpen));
}

#[test]
fn issuer_rejects_issuance_before_round_open() {
    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        ..
    } = site_setup();
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(site_did.clone(), site_secrets, officer_set, log);

    let target = build_target(NOW_MS);
    let err = issuer
        .record_issuance([0x55; 16], target, vec![], NOW_MS, vec![0xCC; 64], NOW_MS)
        .unwrap_err();
    assert!(matches!(err, DisasterIssuerError::RoundNotOpen));
}
