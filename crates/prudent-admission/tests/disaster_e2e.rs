//! End-to-end coverage for Phase 1B.5: disaster issuance flow,
//! retroactive batch submission, and isolated verification (ADR-0147).

#[path = "support/rac_world.rs"]
mod support;

use futures_util::FutureExt as _;
use prudent_admission::transparency::MemoryContentLog;
use prudent_admission::transparency::{ContentLogSubmitter, PendingLogged44};
use prudent_core::transparency::{AnchorEntropy, CommitmentOpening};
use std::sync::Arc;

use prudent_admission::disaster::{
    build_batch, DisasterIssuer, DisasterIssuerError, DisasterLog, InMemoryDisasterLog,
};
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_admission::verifier::{TrustedRoot, Verifier, VerifierError};
use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::DidUri;
use prudent_core::crypto::primitives::sign_ed25519;
use prudent_core::disaster::{
    officer_signing_input, verify_log_chain, DisasterAuthorization, DisasterLogEntry,
    DisasterOfficerSet, EntryType, IssuanceTarget, Officer, OfficerSig,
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

/// Sign a `DisasterOfficerSet` under the Site root Ed25519 key,
/// producing the [`Ed25519Envelope`] the verifier requires (it
/// re-checks this signature against the trusted-root pubkey before
/// trusting the decoded roster).
fn sign_officer_set_envelope(
    set: &DisasterOfficerSet,
    site_ed25519_sk: &ed25519_dalek::SigningKey,
) -> Ed25519Envelope {
    // Sign the L25 domain-separated signing input (ADR-0038).
    let payload = set.encode_payload();

    let signature = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::DisasterOfficerSet,
        site_ed25519_sk,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    Ed25519Envelope { payload, signature }
}

/// Extract the `RoundOpen` log-entry envelope from a log. Verifier
/// inputs require this evidence to flip into disaster mode.
fn round_open_envelope<L: DisasterLog>(log: &L) -> Ed25519Envelope {
    let entries = log.snapshot();
    entries
        .into_iter()
        .find(|(e, _)| matches!(e.entry_type, EntryType::RoundOpen))
        .map(|(_, env)| env)
        .expect("log must contain a round_open entry")
}

/// Synthesize a signed `RoundOpen` log-entry envelope outside of the
/// issuer (useful in negative-path tests that don't actually open a
/// round but still need to satisfy the verifier's API).
fn synthesize_round_open_envelope(
    site_secrets: &SecretKeyBundle,
    round_id: [u8; 8],
    timestamp_ms: u64,
) -> Ed25519Envelope {
    let entry = DisasterLogEntry {
        seq: 0,
        prev_hash: DisasterLogEntry::genesis_prev_hash(),
        round_id,
        timestamp: timestamp_ms,
        roughtime_proof: vec![0xCC; 64],
        entry_type: EntryType::RoundOpen,
        payload: vec![],
    };
    let payload = entry.encode_payload();

    let signature = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
        (entry).encode_payload().to_vec(),
        prudent_core::codec::CosePurpose::DisasterLogEntry,
        &site_secrets.ed25519,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    Ed25519Envelope { payload, signature }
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
        site_root_sig: None,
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
    let submitter = MemoryContentLog::new(prudent_admission::transparency::LogId([0xAB; 32]));
    let pending = PendingLogged44::prepare(
        envelope.clone(),
        prudent_core::codec::CosePurpose::DisasterBatch,
        &KeySetBytes::from(&site_secrets.public_keys()),
        submitter.log_id(),
        CommitmentOpening::new([0x31; 32]),
        AnchorEntropy::new([0x32; 32]),
    )
    .expect("prepare batch");
    let receipt = pending
        .submit(&submitter, NOW_MS / 1000)
        .now_or_never()
        .expect("model has no I/O")
        .expect("submit");
    assert_eq!(receipt.receipt.inclusion.log_index, 0);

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

    let officer_set_env = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    let round_open_env = round_open_envelope(&*log);
    let claim = verifier
        .verify_disaster_issued(&auth, &officer_set_env, &round_open_env, NOW_MS)
        .expect("verify_disaster_issued");
    assert_eq!(
        claim.subject_pubkey_thumbprint,
        auth.target.subject_pubkey_thumbprint
    );
    assert_eq!(claim.issuer, site_did);

    assert!(!cache.cache_stats().disaster_mode);

    // Chain verifies end-to-end too — defensive cross-check that the
    // issuer signed every entry correctly.
    let entries: Vec<_> = log.snapshot().into_iter().map(|(e, _)| e).collect();
    let envelopes: Vec<_> = log.snapshot().into_iter().map(|(_, env)| env).collect();
    verify_log_chain(&entries, &envelopes, &site_ks.ed25519).expect("chain");
    let _ = &site_sks_for_chain;
}

#[test]
fn disaster_verification_cannot_extend_ordinary_checkpoint_authority() {
    use prudent_admission::transparency::{cache::NOMINAL_TTL_SECS, RekorError};
    use prudent_admission::verifier::VerifierInput;
    use prudent_core::{capability::Scope, clock::FixedClock};

    let mut world = support::World::with_root_seed(0, NOW_MS, 0x77);
    world.seed_checkpoint_observation(NOW_MS / 1_000 - NOMINAL_TTL_SECS + 1);
    let ordinary = world.verifier.clone();
    let input = |now| VerifierInput {
        evidence: world.evidence.clone(),
        required_capability: Scope::admission("mesh.peer").unwrap(),
        time: FixedClock::new(now).decision(),
    };
    let expires = NOW_MS + 1_000;
    assert_eq!(
        ordinary.verify(input(NOW_MS)).unwrap().valid_until(),
        expires
    );
    assert!(matches!(
        ordinary.verify(input(expires)),
        Err(VerifierError::Rekor(RekorError::STHStale))
    ));

    let site = &world.sites[0];
    let SiteSetup {
        site_secrets,
        mut officer_set,
        officer_signing,
        ..
    } = site_setup();
    officer_set.site_did = site.did.clone();
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(
        site.did.clone(),
        site_secrets.clone(),
        officer_set.clone(),
        log.clone(),
    );
    let round_id = [0xAA; 8];
    issuer.open_round(round_id, NOW_MS, vec![]).unwrap();
    let unsigned = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: build_target(NOW_MS),
        site_did: site.did.clone(),
        round_id,
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let signatures = officer_sigs_two_of_three(&unsigned, &officer_signing);
    let (auth, _) = issuer
        .record_issuance(
            unsigned.issuance_id,
            unsigned.target,
            signatures,
            NOW_MS,
            vec![],
            NOW_MS,
        )
        .unwrap();
    let roster = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    let round_open = round_open_envelope(log.as_ref());
    world
        .verifier
        .verify_disaster_issued(&auth, &roster, &round_open, expires)
        .unwrap();
    assert!(matches!(
        ordinary.verify(input(expires)),
        Err(VerifierError::Rekor(RekorError::STHStale))
    ));
    assert!(matches!(
        world
            .verifier
            .verify_disaster_issued(&auth, &roster, &round_open, auth.target.valid_until),
        Err(VerifierError::DisasterAuthOutOfWindow { .. })
    ));
}

#[test]
fn verifier_rejects_disaster_auth_from_unknown_site() {
    let SiteSetup {
        officer_set,
        site_secrets,
        ..
    } = site_setup();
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
        site_root_sig: None,
    };

    // The verifier should reject before any envelope is examined,
    // so the contents of these envelopes don't matter — but the API
    // requires them.
    let officer_set_env = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    let round_open_env = synthesize_round_open_envelope(&site_secrets, [0xAA; 8], NOW_MS - 1000);
    let err = verifier
        .verify_disaster_issued(&placeholder, &officer_set_env, &round_open_env, NOW_MS)
        .unwrap_err();
    assert!(matches!(err, VerifierError::IssuerPubkeysUnauthenticated));
}

#[test]
fn verifier_rejects_officer_set_for_different_site() {
    let SiteSetup {
        site_did,
        site_secrets,
        officer_signing,
        ..
    } = site_setup();

    // Build an officer_set claiming a DIFFERENT site, then sign it
    // under the genuine Site root (so the envelope verifies but the
    // decoded site_did mismatches).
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
        site_root_sig: None,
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

    let evil_env = sign_officer_set_envelope(&evil_set, &site_secrets.ed25519);
    let round_open_env = synthesize_round_open_envelope(&site_secrets, [0xAA; 8], NOW_MS - 1000);
    let err = verifier
        .verify_disaster_issued(&auth, &evil_env, &round_open_env, NOW_MS)
        .unwrap_err();
    assert!(matches!(err, VerifierError::DisasterOfficerSetSiteMismatch));
}

#[test]
fn verifier_rejects_out_of_window_authorization() {
    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        officer_signing,
    } = site_setup();
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: build_target(NOW_MS),
        site_did: site_did.clone(),
        round_id: [0xAA; 8],
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let sigs = officer_sigs_two_of_three(&placeholder, &officer_signing);
    let mut auth = DisasterAuthorization {
        officer_signatures: sigs,
        ..placeholder
    };
    // Populate the inline Site root sig so the verifier doesn't
    // reject the auth before it gets to the temporal check.
    let signing_input = auth.site_root_signing_input();
    let hybrid = prudent_core::crypto::hybrid::sign_hybrid_44(
        &site_secrets.ed25519,
        &site_secrets.mldsa,
        &signing_input,
    );
    auth.site_root_sig = Some(hybrid);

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
    let officer_set_env = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    let round_open_env = synthesize_round_open_envelope(&site_secrets, [0xAA; 8], NOW_MS - 1000);
    let err = verifier
        .verify_disaster_issued(&auth, &officer_set_env, &round_open_env, too_early)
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
        site_root_sig: None,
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
        site_root_sig: None,
    };
    let sigs = officer_sigs_two_of_three(&placeholder, &officer_signing);
    issuer
        .record_issuance([0x55; 16], target, sigs, NOW_MS, vec![0xCC; 64], NOW_MS)
        .unwrap();
    issuer.close_round(NOW_MS + 1000, vec![0xCC; 64]).unwrap();

    let (batch, envelope) =
        build_batch(&*log, site_did.clone(), &site_secrets).expect("build_batch");
    let submitter = MemoryContentLog::new(prudent_admission::transparency::LogId([0xAB; 32]));
    let pending = PendingLogged44::prepare(
        envelope.clone(),
        prudent_core::codec::CosePurpose::DisasterBatch,
        &KeySetBytes::from(&site_secrets.public_keys()),
        submitter.log_id(),
        CommitmentOpening::new([0x31; 32]),
        AnchorEntropy::new([0x32; 32]),
    )
    .expect("prepare batch");
    let receipt = pending
        .submit(&submitter, NOW_MS / 1000)
        .now_or_never()
        .expect("model has no I/O")
        .expect("submit");

    // The submitter captured exactly the canonical batch bytes.
    assert_eq!(
        receipt.envelope.payload,
        batch.encode_payload().expect("bounded batch")
    );
    assert_eq!(receipt.envelope.payload, envelope.payload);
    let cache = MemorySTHCache::new();
    let cp = &receipt.receipt.inclusion.checkpoint;
    cache
        .advance(
            &submitter.log_id(),
            prudent_admission::transparency::SignedCheckpoint {
                origin: "explicit model trust".into(),
                tree_size: cp.tree_size,
                root_hash: cp.root_hash,
                note_bytes: vec![],
                observed_at: NOW_MS / 1000,
            },
        )
        .expect("model checkpoint");
    let root = TrustedRoot {
        site: site_did,
        root_pubkeys: KeySetBytes::from(&site_secrets.public_keys()),
    };
    let checked = prudent_admission::disaster::verify_logged_batch(
        &receipt,
        &root,
        submitter.log_id(),
        &cache,
        NOW_MS / 1000,
    )
    .expect("audit verification");
    assert_eq!(checked, batch);
    // Every original signature survives the batch encode/decode path.
    for (record, (_, original)) in checked.log_entries.iter().zip(log.snapshot()) {
        assert_eq!(record.envelope(), &original);
    }
    let mut replacement = batch;
    replacement.round_closed_at += 1;
    let mut replay = receipt;
    replay.envelope = prudent_core::codec::cose::HybridEnvelope44::sign(
        replacement.encode_payload().expect("bounded replacement"),
        prudent_core::codec::CosePurpose::DisasterBatch,
        &site_secrets.ed25519,
        &site_secrets.mldsa,
    )
    .expect("fresh genuine signature");
    assert!(matches!(
        prudent_admission::disaster::verify_logged_batch(
            &replay,
            &root,
            submitter.log_id(),
            &cache,
            NOW_MS / 1000
        ),
        Err(DisasterIssuerError::ContentLog(_))
    ));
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
fn verifier_rejects_officer_set_envelope_signed_by_wrong_key() {
    // The verifier MUST authenticate the officer-set envelope before
    // trusting its decoded fields. An attacker who hands the
    // verifier a hostile (but structurally valid) set signed by the
    // WRONG key must be rejected with DisasterOfficerSetSigFailed.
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
        .unwrap();
    let target = build_target(NOW_MS);
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: target.clone(),
        site_did: site_did.clone(),
        round_id,
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let sigs = officer_sigs_two_of_three(&placeholder, &officer_signing);
    let (auth, _) = issuer
        .record_issuance([0x55; 16], target, sigs, NOW_MS, vec![0xCC; 64], NOW_MS)
        .unwrap();

    let (ks, _) = derive_keyset_from_seed([0x77; 32]);
    let root = TrustedRoot {
        site: site_did.clone(),
        root_pubkeys: (&ks).into(),
    };
    let cache = Arc::new(MemorySTHCache::new());
    let verifier = Verifier::new(
        vec![root],
        Arc::new(InMemoryStatusProvider::new()),
        cache.clone(),
        LogId::new([0xAA; 32]),
    );

    // Sign the officer set under the WRONG key.
    let (_, attacker_sks) = derive_keyset_from_seed([0xEE; 32]);
    let bad_env = sign_officer_set_envelope(&officer_set, &attacker_sks.ed25519);
    let round_open_env = round_open_envelope(&*log);

    let err = verifier
        .verify_disaster_issued(&auth, &bad_env, &round_open_env, NOW_MS)
        .unwrap_err();
    assert!(
        matches!(err, VerifierError::DisasterOfficerSetSigFailed(_)),
        "expected officer-set sig failure; got {err:?}"
    );
    assert!(!cache.cache_stats().disaster_mode);
}

#[test]
fn verifier_rejects_round_open_with_wrong_round_id() {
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
        .unwrap();
    let target = build_target(NOW_MS);
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: target.clone(),
        site_did: site_did.clone(),
        round_id,
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let sigs = officer_sigs_two_of_three(&placeholder, &officer_signing);
    let (auth, _) = issuer
        .record_issuance([0x55; 16], target, sigs, NOW_MS, vec![0xCC; 64], NOW_MS)
        .unwrap();

    let (ks, _) = derive_keyset_from_seed([0x77; 32]);
    let root = TrustedRoot {
        site: site_did.clone(),
        root_pubkeys: (&ks).into(),
    };
    let cache = Arc::new(MemorySTHCache::new());
    let verifier = Verifier::new(
        vec![root],
        Arc::new(InMemoryStatusProvider::new()),
        cache.clone(),
        LogId::new([0xAA; 32]),
    );

    let officer_set_env = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    // round_open for a DIFFERENT round_id than the auth claims.
    let mismatched = synthesize_round_open_envelope(&site_secrets, [0xBB; 8], NOW_MS - 500);
    let err = verifier
        .verify_disaster_issued(&auth, &officer_set_env, &mismatched, NOW_MS)
        .unwrap_err();
    assert!(matches!(
        err,
        VerifierError::DisasterRoundOpenInvalid { .. }
    ));
    assert!(!cache.cache_stats().disaster_mode);
}

#[test]
fn verifier_rejects_authorization_missing_inline_site_root_sig() {
    // An auth assembled outside the issuer with site_root_sig = None
    // MUST be rejected with DisasterSiteRootSigFailed.
    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        officer_signing,
    } = site_setup();
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: build_target(NOW_MS),
        site_did: site_did.clone(),
        round_id: [0xAA; 8],
        officer_signatures: vec![],
        site_root_sig: None,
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
        cache.clone(),
        LogId::new([0xAA; 32]),
    );

    let officer_set_env = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    let round_open_env = synthesize_round_open_envelope(&site_secrets, [0xAA; 8], NOW_MS - 1000);
    let err = verifier
        .verify_disaster_issued(&auth, &officer_set_env, &round_open_env, NOW_MS)
        .unwrap_err();
    assert!(
        matches!(err, VerifierError::DisasterSiteRootSigFailed(_)),
        "expected site_root_sig failure; got {err:?}"
    );
    assert!(!cache.cache_stats().disaster_mode);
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
