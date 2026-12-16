//! End-to-end coverage for Phase 1B.5: disaster issuance flow,
//! retroactive batch submission, and isolated verification (ADR-0147).

#[path = "support/rac_world.rs"]
mod support;

use futures_util::FutureExt as _;
use prudent_admission::transparency::MemoryContentLog;
use prudent_admission::transparency::{ContentLogSubmitter, PendingLogged44};
use prudent_core::transparency::{AnchorEntropy, CommitmentOpening};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use prudent_admission::disaster::{
    build_batch, DisasterIssuer, DisasterIssuerError, DisasterLog, InMemoryDisasterLog,
};
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_admission::verifier::{TrustedRoot, Verifier, VerifierError};
use prudent_core::capability::ScopeSet;
use prudent_core::clock::{
    DecisionTime, DecisionTimeError, FixedClock, IntervalClock, TimeInterval,
};
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::DidUri;
use prudent_core::crypto::primitives::sign_ed25519;
use prudent_core::disaster::{
    officer_signing_input, verify_log_chain, DisasterAuthorization, DisasterError,
    DisasterLogEntry, DisasterOfficerSet, EntryType, IssuanceTarget, Officer, OfficerSig,
};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle};

const NOW_MS: u64 = 1_700_500_000_000;

fn decision_at(now_ms: u64) -> DecisionTime {
    DecisionTime::new(Arc::new(FixedClock::new(now_ms)))
}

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
    sign_officer_input(&officer_signing_input(auth), officer_signing)
}

fn sign_officer_input(
    signing_input: &[u8],
    officer_signing: &[ed25519_dalek::SigningKey],
) -> Vec<OfficerSig> {
    vec![
        OfficerSig {
            officer_id: "alice".to_string(),
            ed25519_sig: sign_ed25519(&officer_signing[0], signing_input),
        },
        OfficerSig {
            officer_id: "bob".to_string(),
            ed25519_sig: sign_ed25519(&officer_signing[1], signing_input),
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
    let entries = log.snapshot().unwrap();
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
        .record_issuance(
            [0x55; 16],
            target,
            sigs,
            vec![0xCC; 64],
            decision_at(NOW_MS),
        )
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

    assert_eq!(cache.cache_stats().entries, 0);

    let officer_set_env = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    let round_open_env = round_open_envelope(&*log);
    let claim = verifier
        .verify_disaster_issued(
            &auth,
            &officer_set_env,
            &round_open_env,
            decision_at(NOW_MS),
        )
        .expect("verify_disaster_issued");
    assert_eq!(
        claim.subject_pubkey_thumbprint,
        auth.target.subject_pubkey_thumbprint
    );
    assert_eq!(claim.issuer, site_did);

    assert_eq!(cache.cache_stats().entries, 0);

    // Chain verifies end-to-end too — defensive cross-check that the
    // issuer signed every entry correctly.
    let entries: Vec<_> = log
        .snapshot()
        .unwrap()
        .into_iter()
        .map(|(e, _)| e)
        .collect();
    let envelopes: Vec<_> = log
        .snapshot()
        .unwrap()
        .into_iter()
        .map(|(_, env)| env)
        .collect();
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
            vec![],
            decision_at(NOW_MS),
        )
        .unwrap();
    let roster = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    let round_open = round_open_envelope(log.as_ref());
    world
        .verifier
        .verify_disaster_issued(&auth, &roster, &round_open, decision_at(expires))
        .unwrap();
    assert!(matches!(
        ordinary.verify(input(expires)),
        Err(VerifierError::Rekor(RekorError::STHStale))
    ));
    assert!(matches!(
        world.verifier.verify_disaster_issued(
            &auth,
            &roster,
            &round_open,
            decision_at(auth.target.valid_until)
        ),
        Err(VerifierError::DisasterAuthOutOfWindow { .. })
    ));
}

#[test]
fn disaster_issuance_and_verification_enforce_subject_and_quorum_binding() {
    for duplicate_key in [false, true] {
        let SiteSetup {
            site_did,
            site_secrets,
            mut officer_set,
            mut officer_signing,
        } = site_setup();
        let mut target = build_target(NOW_MS);
        if duplicate_key {
            officer_set.officers[1].ed25519_pub = officer_set.officers[0].ed25519_pub;
            officer_signing[1] = officer_signing[0].clone();
        } else {
            target.subject_pubkey_thumbprint[0] ^= 1;
        }

        let log = Arc::new(InMemoryDisasterLog::new());
        let issuer = DisasterIssuer::new(
            site_did.clone(),
            site_secrets.clone(),
            officer_set.clone(),
            log.clone(),
        );
        let mut auth = DisasterAuthorization {
            issuance_id: [0x55; 16],
            target,
            site_did: site_did.clone(),
            round_id: [0xAA; 8],
            officer_signatures: vec![],
            site_root_sig: None,
        };
        issuer
            .open_round(auth.round_id, NOW_MS - 1, vec![])
            .unwrap();
        auth.officer_signatures = officer_sigs_two_of_three(&auth, &officer_signing);

        let expected = |error: &DisasterError| {
            matches!(error, DisasterError::DuplicateOfficerKey) && duplicate_key
                || matches!(error, DisasterError::SubjectThumbprintMismatch) && !duplicate_key
        };
        assert!(matches!(
            issuer.record_issuance(
                auth.issuance_id,
                auth.target.clone(),
                auth.officer_signatures.clone(),
                vec![],
                decision_at(NOW_MS),
            ),
            Err(DisasterIssuerError::QuorumInvalid(error)) if expected(&error)
        ));
        assert_eq!(log.len(), 1, "only the round-open record should be present");

        auth.site_root_sig = Some(prudent_core::crypto::hybrid::sign_hybrid_44(
            &site_secrets.ed25519,
            &site_secrets.mldsa,
            &auth.site_root_signing_input(),
        ));
        let root_pubkeys = KeySetBytes::from(&site_secrets.public_keys());
        auth.verify_site_root_sig(&root_pubkeys).unwrap();
        let auth = DisasterAuthorization::decode_payload(&auth.encode_payload()).unwrap();
        let verifier = Verifier::new(
            vec![TrustedRoot {
                site: site_did,
                root_pubkeys,
            }],
            Arc::new(InMemoryStatusProvider::new()),
            Arc::new(MemorySTHCache::new()),
            LogId::new([0xAA; 32]),
        );
        let roster = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
        let round_open = round_open_envelope(log.as_ref());
        assert!(matches!(
            verifier.verify_disaster_issued(&auth, &roster, &round_open, decision_at(NOW_MS)),
            Err(VerifierError::DisasterQuorumFailed(error)) if expected(&error)
        ));
    }
}

#[derive(Debug)]
struct ScriptedTime(Mutex<VecDeque<Result<TimeInterval, DecisionTimeError>>>);

impl IntervalClock for ScriptedTime {
    fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        let mut samples = self.0.lock().unwrap();
        if samples.len() > 1 {
            return samples.pop_front().unwrap();
        }
        *samples.front().unwrap()
    }
}

fn scripted_decision(
    samples: impl IntoIterator<Item = Result<TimeInterval, DecisionTimeError>>,
) -> DecisionTime {
    DecisionTime::from_interval_clock(Arc::new(ScriptedTime(Mutex::new(
        samples.into_iter().collect(),
    ))))
}

#[test]
fn disaster_authority_checks_uncertainty_and_resamples_at_release() {
    let SiteSetup {
        site_did,
        site_secrets,
        mut officer_set,
        officer_signing,
    } = site_setup();
    let officer_last_ms = NOW_MS + 20;
    officer_set.officers[0].valid_until = officer_last_ms;
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(
        site_did.clone(),
        site_secrets.clone(),
        officer_set.clone(),
        log.clone(),
    );
    let round_id = [0xAA; 8];
    issuer.open_round(round_id, NOW_MS - 100, vec![]).unwrap();
    let auth = DisasterAuthorization {
        issuance_id: [0x56; 16],
        target: build_target(NOW_MS),
        site_did: site_did.clone(),
        round_id,
        officer_signatures: vec![],
        site_root_sig: None,
    };

    let issue = |unsigned: &DisasterAuthorization, time| {
        issuer.record_issuance(
            unsigned.issuance_id,
            unsigned.target.clone(),
            officer_sigs_two_of_three(unsigned, &officer_signing),
            vec![],
            time,
        )
    };
    let uncertain_start = TimeInterval::new(NOW_MS - 1, NOW_MS + 1);
    let exact_officer_end = TimeInterval::new(NOW_MS, officer_last_ms);
    let uncertain_expiry = TimeInterval::new(NOW_MS, officer_last_ms + 1);
    assert!(matches!(
        issue(&auth, scripted_decision([uncertain_start])),
        Err(DisasterIssuerError::AuthorizationNotYetValid)
    ));
    assert!(matches!(
        issue(&auth, scripted_decision([uncertain_expiry])),
        Err(DisasterIssuerError::QuorumInvalid(
            DisasterError::OfficerNotActive { .. }
        ))
    ));

    // Advance time immediately before the append builder receives the log head.
    assert!(matches!(
        issue(
            &auth,
            scripted_decision([
                exact_officer_end,
                exact_officer_end,
                exact_officer_end,
                uncertain_expiry
            ])
        ),
        Err(DisasterIssuerError::Time(DecisionTimeError::Expired { .. }))
    ));
    assert_eq!(log.len(), 1);

    let (signed, _) = issue(&auth, scripted_decision([exact_officer_end])).unwrap();
    assert_eq!(log.snapshot().unwrap()[1].0.timestamp, NOW_MS);
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: site_did,
            root_pubkeys: KeySetBytes::from(&site_secrets.public_keys()),
        }],
        Arc::new(InMemoryStatusProvider::new()),
        Arc::new(MemorySTHCache::new()),
        LogId::new([0xAA; 32]),
    );
    let roster = sign_officer_set_envelope(&officer_set, &site_secrets.ed25519);
    let round_open = round_open_envelope(log.as_ref());
    let verify = |time| verifier.verify_disaster_issued(&signed, &roster, &round_open, time);
    verify(scripted_decision([exact_officer_end])).unwrap();
    assert!(matches!(
        verify(scripted_decision([uncertain_start])),
        Err(VerifierError::DisasterAuthOutOfWindow { .. })
    ));
    assert!(matches!(
        verify(scripted_decision([uncertain_expiry])),
        Err(VerifierError::DisasterQuorumFailed(
            DisasterError::OfficerNotActive { .. }
        ))
    ));
    assert!(matches!(
        verify(scripted_decision([
            exact_officer_end,
            exact_officer_end,
            exact_officer_end,
            exact_officer_end,
            Err(DecisionTimeError::HoldoverUnavailable),
        ])),
        Err(VerifierError::DecisionTime(
            DecisionTimeError::HoldoverUnavailable
        ))
    ));

    // A lost observation after the audit append withholds the authorization.
    let mut second = auth;
    second.issuance_id[0] += 1;
    assert!(matches!(
        issue(
            &second,
            scripted_decision(
                [exact_officer_end; 5]
                    .into_iter()
                    .chain([Err(DecisionTimeError::HoldoverUnavailable)])
            )
        ),
        Err(DisasterIssuerError::IssuanceRecorded {
            sequence: 2,
            source: DecisionTimeError::HoldoverUnavailable,
        })
    ));
    assert_eq!(log.len(), 3, "committed evidence stays available for audit");
    assert!(matches!(
        issue(&second, scripted_decision([exact_officer_end])),
        Err(DisasterIssuerError::IssuanceAlreadyRecorded { sequence: 2 })
    ));
    assert_eq!(log.len(), 3);
    issuer.close_round(NOW_MS + 1, vec![]).unwrap();
    assert!(matches!(
        issuer.open_round([0xBB; 8], NOW_MS + 2, vec![]),
        Err(DisasterIssuerError::RoundAlreadyClosed)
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
        .verify_disaster_issued(
            &placeholder,
            &officer_set_env,
            &round_open_env,
            decision_at(NOW_MS),
        )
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
        .verify_disaster_issued(&auth, &evil_env, &round_open_env, decision_at(NOW_MS))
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
        .verify_disaster_issued(
            &auth,
            &officer_set_env,
            &round_open_env,
            decision_at(too_early),
        )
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
            vec![0xCC; 64],
            decision_at(NOW_MS),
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
        .record_issuance(
            [0x55; 16],
            target,
            sigs,
            vec![0xCC; 64],
            decision_at(NOW_MS),
        )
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
    for (record, (_, original)) in checked.log_entries.iter().zip(log.snapshot().unwrap()) {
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
fn reconciliation_checks_contents_even_with_a_valid_chain_and_receipt() {
    use prudent_admission::disaster::verify_logged_batch;
    use prudent_admission::transparency::SignedCheckpoint;
    use prudent_core::codec::{cose::HybridEnvelope44, CosePurpose};
    use prudent_core::disaster::{chain::sign_entry, DisasterBatch, DisasterLogRecord};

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
    let unsigned = DisasterAuthorization {
        issuance_id: [0x54; 16],
        target: build_target(NOW_MS),
        site_did: site_did.clone(),
        round_id: [0xAA; 8],
        officer_signatures: vec![],
        site_root_sig: None,
    };
    issuer
        .open_round(unsigned.round_id, NOW_MS - 1, vec![])
        .unwrap();
    let (auth, _) = issuer
        .record_issuance(
            unsigned.issuance_id,
            unsigned.target.clone(),
            officer_sigs_two_of_three(&unsigned, &officer_signing),
            vec![],
            decision_at(NOW_MS),
        )
        .unwrap();
    issuer.close_round(NOW_MS + 2, vec![]).unwrap();
    let original = log.snapshot().unwrap();
    let root = TrustedRoot {
        site: site_did.clone(),
        root_pubkeys: KeySetBytes::from(&site_secrets.public_keys()),
    };

    for case in [
        "valid",
        "second open",
        "time regression",
        "foreign Site",
        "unsigned authorization",
        "duplicate ID",
    ] {
        let mut entries: Vec<_> = original.iter().map(|(entry, _)| entry.clone()).collect();
        match case {
            "valid" => {}
            "second open" => {
                entries[1].entry_type = EntryType::RoundOpen;
                entries[1].payload.clear();
            }
            "time regression" => {
                let mut later = entries[1].clone();
                later.timestamp += 1;
                // Keep every authorization and record within the round.
                let mut second = auth.clone();
                second.issuance_id[0] += 1;
                second.officer_signatures = officer_sigs_two_of_three(&second, &officer_signing);
                second.site_root_sig = Some(prudent_core::crypto::hybrid::sign_hybrid_44(
                    &site_secrets.ed25519,
                    &site_secrets.mldsa,
                    &second.site_root_signing_input(),
                ));
                later.payload = second.encode_payload();
                entries.insert(1, later);
            }
            "foreign Site" => {
                let mut foreign = auth.clone();
                foreign.site_did = DidUri::new("did:web:other.example").unwrap();
                foreign.officer_signatures = officer_sigs_two_of_three(&foreign, &officer_signing);
                foreign.site_root_sig = Some(prudent_core::crypto::hybrid::sign_hybrid_44(
                    &site_secrets.ed25519,
                    &site_secrets.mldsa,
                    &foreign.site_root_signing_input(),
                ));
                entries[1].payload = foreign.encode_payload();
            }
            "unsigned authorization" => {
                let mut unsigned = auth.clone();
                unsigned.site_root_sig = None;
                entries[1].payload = unsigned.encode_payload();
            }
            "duplicate ID" => entries.insert(1, entries[1].clone()),
            _ => unreachable!(),
        }
        let mut previous_hash = DisasterLogEntry::genesis_prev_hash();
        let mut records = Vec::new();
        let restored = InMemoryDisasterLog::new();
        for (seq, mut entry) in entries.into_iter().enumerate() {
            entry.seq = seq as u64;
            entry.prev_hash = previous_hash;
            previous_hash = entry.canonical_hash();
            let (entry, envelope) = sign_entry(entry, &site_secrets.ed25519).unwrap();
            records.push(DisasterLogRecord::from_envelope(&envelope).unwrap());
            if case != "duplicate ID" {
                restored
                    .append_with_links(&mut |_, _, _| Ok((entry.clone(), envelope.clone())))
                    .unwrap();
            }
        }
        if case != "duplicate ID" {
            assert_eq!(
                build_batch(&restored, site_did.clone(), &site_secrets).is_ok(),
                case == "valid",
                "{case}"
            );
        }

        let batch = DisasterBatch {
            site_did: site_did.clone(),
            round_id: auth.round_id,
            round_opened_at: original[0].0.timestamp,
            round_closed_at: original[2].0.timestamp,
            log_entries: records,
            log_head_hash: previous_hash,
        };
        let envelope = HybridEnvelope44::sign(
            batch.encode_payload().unwrap(),
            CosePurpose::DisasterBatch,
            &site_secrets.ed25519,
            &site_secrets.mldsa,
        )
        .unwrap();
        let submitter = MemoryContentLog::new(LogId::new([0xAB; 32]));
        let logged = PendingLogged44::prepare(
            envelope,
            CosePurpose::DisasterBatch,
            &root.root_pubkeys,
            submitter.log_id(),
            CommitmentOpening::new([0x31; 32]),
            AnchorEntropy::new([0x32; 32]),
        )
        .unwrap()
        .submit(&submitter, NOW_MS / 1000)
        .now_or_never()
        .unwrap()
        .unwrap();
        let cache = MemorySTHCache::new();
        let checkpoint = &logged.receipt.inclusion.checkpoint;
        cache
            .advance(
                &submitter.log_id(),
                SignedCheckpoint {
                    origin: "synthetic checkpoint".into(),
                    tree_size: checkpoint.tree_size,
                    root_hash: checkpoint.root_hash,
                    note_bytes: vec![],
                    observed_at: NOW_MS / 1000,
                },
            )
            .unwrap();
        let result = verify_logged_batch(&logged, &root, submitter.log_id(), &cache, NOW_MS / 1000);
        match case {
            "valid" => assert_eq!(result.unwrap(), batch),
            "unsigned authorization" => assert!(matches!(
                result,
                Err(DisasterIssuerError::Wire(DisasterError::SiteRootSigMissing))
            )),
            _ => assert!(
                matches!(result, Err(DisasterIssuerError::Audit(_))),
                "{case}: {result:?}"
            ),
        }
    }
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
        .record_issuance(
            [0x55; 16],
            target,
            sigs,
            vec![0xCC; 64],
            decision_at(NOW_MS),
        )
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
        .verify_disaster_issued(&auth, &bad_env, &round_open_env, decision_at(NOW_MS))
        .unwrap_err();
    assert!(
        matches!(err, VerifierError::DisasterOfficerSetSigFailed(_)),
        "expected officer-set sig failure; got {err:?}"
    );
    assert_eq!(cache.cache_stats().entries, 0);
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
        .record_issuance(
            [0x55; 16],
            target,
            sigs,
            vec![0xCC; 64],
            decision_at(NOW_MS),
        )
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
        .verify_disaster_issued(&auth, &officer_set_env, &mismatched, decision_at(NOW_MS))
        .unwrap_err();
    assert!(matches!(
        err,
        VerifierError::DisasterRoundOpenInvalid { .. }
    ));
    assert_eq!(cache.cache_stats().entries, 0);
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
        .verify_disaster_issued(
            &auth,
            &officer_set_env,
            &round_open_env,
            decision_at(NOW_MS),
        )
        .unwrap_err();
    assert!(
        matches!(err, VerifierError::DisasterSiteRootSigFailed(_)),
        "expected site_root_sig failure; got {err:?}"
    );
    assert_eq!(cache.cache_stats().entries, 0);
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
        .record_issuance(
            [0x55; 16],
            target,
            vec![],
            vec![0xCC; 64],
            decision_at(NOW_MS),
        )
        .unwrap_err();
    assert!(matches!(err, DisasterIssuerError::RoundNotOpen));
}

#[cfg(all(feature = "durable-status", unix))]
#[test]
fn durable_round_recovers_with_exact_prefix_and_rejects_replayed_issuance() {
    use prudent_admission::disaster::{DisasterLogFloor, SqliteDisasterLog};

    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        officer_signing,
    } = site_setup();
    let trusted = TrustedRoot {
        site: site_did.clone(),
        root_pubkeys: KeySetBytes::from(&site_secrets.public_keys()),
    };
    let round = [0xAA; 8];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("round.sqlite");
    let old = dir.path().join("older.sqlite");
    let fork = dir.path().join("different.sqlite");
    let open = |path, floor| SqliteDisasterLog::open_existing(path, trusted.clone(), round, floor);

    assert!(open(&path, DisasterLogFloor::EMPTY).is_err());
    SqliteDisasterLog::initialize(&path, trusted.clone(), round).unwrap();
    assert!(SqliteDisasterLog::initialize(&path, trusted.clone(), round).is_err());
    assert!(matches!(
        SqliteDisasterLog::open_existing(
            &path,
            trusted.clone(),
            [0xAB; 8],
            DisasterLogFloor::EMPTY
        ),
        Err(DisasterIssuerError::LogFormat)
    ));
    let issuer_for = |log| {
        DisasterIssuer::new(
            site_did.clone(),
            site_secrets.clone(),
            officer_set.clone(),
            log,
        )
    };
    let open_floor = {
        let log = Arc::new(open(&path, DisasterLogFloor::EMPTY).unwrap());
        let issuer = issuer_for(log.clone());
        issuer.open_round(round, NOW_MS - 2, vec![]).unwrap();
        let floor = log.recovery_floor().unwrap();
        assert_eq!(floor.record_count, 1);
        floor
    };
    // Drop both connections before copying the checkpointed database.
    std::fs::copy(&path, &old).unwrap();

    SqliteDisasterLog::initialize(&fork, trusted.clone(), round).unwrap();
    {
        let different = Arc::new(open(&fork, DisasterLogFloor::EMPTY).unwrap());
        issuer_for(different)
            .open_round(round, NOW_MS - 1, vec![])
            .unwrap();
    }
    assert!(matches!(
        open(&fork, open_floor),
        Err(DisasterIssuerError::LogFloor)
    ));

    let mut auth = DisasterAuthorization {
        issuance_id: [0x73; 16],
        target: build_target(NOW_MS),
        site_did: site_did.clone(),
        round_id: round,
        officer_signatures: vec![],
        site_root_sig: None,
    };
    auth.officer_signatures = officer_sigs_two_of_three(&auth, &officer_signing);
    let issue = |issuer: &DisasterIssuer<SqliteDisasterLog>| {
        issuer.record_issuance(
            auth.issuance_id,
            auth.target.clone(),
            auth.officer_signatures.clone(),
            vec![],
            decision_at(NOW_MS),
        )
    };
    let (issued_floor, issued_record) = {
        let log = Arc::new(open(&path, open_floor).unwrap());
        let other_connection = Arc::new(open(&path, open_floor).unwrap());
        let first = issuer_for(log.clone());
        let second = issuer_for(other_connection.clone());
        let barrier = std::sync::Barrier::new(2);
        let pair = std::thread::scope(|scope| {
            // Both callers use separate SQLite connections and the same ID.
            let first_result = scope.spawn(|| {
                barrier.wait();
                issue(&first)
            });
            barrier.wait();
            let second_result = issue(&second);
            (first_result.join().unwrap(), second_result)
        });
        assert!(matches!(
            pair,
            (
                Ok((_, 1)),
                Err(DisasterIssuerError::IssuanceAlreadyRecorded { sequence: 1 })
            ) | (
                Err(DisasterIssuerError::IssuanceAlreadyRecorded { sequence: 1 }),
                Ok((_, 1))
            )
        ));
        assert_eq!(
            log.snapshot().unwrap(),
            other_connection.snapshot().unwrap()
        );
        let floor = log.recovery_floor().unwrap();
        assert_eq!(floor.record_count, 2);
        (floor, log.snapshot().unwrap().pop().unwrap())
    };
    assert!(matches!(
        open(&old, issued_floor),
        Err(DisasterIssuerError::LogFloor)
    ));

    let log = Arc::new(open(&path, issued_floor).unwrap());
    assert!(matches!(
        issue(&issuer_for(log.clone())),
        Err(DisasterIssuerError::IssuanceAlreadyRecorded { sequence: 1 })
    ));
    issuer_for(log.clone())
        .close_round(NOW_MS + 1, vec![])
        .unwrap();
    let final_floor = log.recovery_floor().unwrap();
    assert_eq!(final_floor.record_count, 3);
    drop(log);

    let restored = open(&path, final_floor).unwrap();
    let (batch, _) = build_batch(&restored, site_did, &site_secrets).unwrap();
    assert_eq!(batch.log_entries[1].envelope(), &issued_record.1);
    assert_eq!(batch.log_entries[1].entry(), &issued_record.0);
}

#[cfg(all(feature = "durable-status", unix, not(madsim)))]
#[test]
fn durable_round_recovers_from_process_exit_at_append_boundaries() {
    use prudent_admission::disaster::{
        log::{BuildLogEntry, SignedLogEntry},
        DisasterLogFloor, SqliteDisasterLog,
    };
    use std::{path::PathBuf, process::Command};

    const CHILD_PATH: &str = "PRUDENT_DISASTER_CRASH_DATABASE";
    const CHILD_BOUNDARY: &str = "PRUDENT_DISASTER_CRASH_BOUNDARY";
    const BEFORE_APPEND: i32 = 81;
    const AFTER_COMMIT: i32 = 82;

    struct CrashLog {
        durable: SqliteDisasterLog,
        boundary: i32,
    }

    impl DisasterLog for CrashLog {
        fn head(&self) -> Result<Option<DisasterLogEntry>, DisasterIssuerError> {
            self.durable.head()
        }

        fn append_with_links(
            &self,
            builder: &mut BuildLogEntry<'_>,
        ) -> Result<u64, DisasterIssuerError> {
            self.durable
                .append_with_links(&mut |seq, previous_hash, previous| {
                    let entry = builder(seq, previous_hash, previous)?;
                    if self.boundary == BEFORE_APPEND {
                        // The issuer has finished signing and the transaction owns the log head.
                        std::process::exit(BEFORE_APPEND);
                    }
                    Ok(entry)
                })?;
            // SQLite committed. The issuer has yet to make its release decision.
            std::process::exit(AFTER_COMMIT);
        }

        fn snapshot(&self) -> Result<Vec<SignedLogEntry>, DisasterIssuerError> {
            self.durable.snapshot()
        }
    }

    let SiteSetup {
        site_did,
        site_secrets,
        officer_set,
        officer_signing,
    } = site_setup();
    let root = TrustedRoot {
        site: site_did.clone(),
        root_pubkeys: KeySetBytes::from(&site_secrets.public_keys()),
    };
    let round = [0xBB; 8];
    let mut authorization = DisasterAuthorization {
        issuance_id: [0x74; 16],
        target: build_target(NOW_MS - 1),
        site_did: site_did.clone(),
        round_id: round,
        officer_signatures: vec![],
        site_root_sig: None,
    };
    authorization.officer_signatures = officer_sigs_two_of_three(&authorization, &officer_signing);

    if let Some(path) = std::env::var_os(CHILD_PATH).map(PathBuf::from) {
        let boundary = std::env::var(CHILD_BOUNDARY).unwrap().parse().unwrap();
        assert!(matches!(boundary, BEFORE_APPEND | AFTER_COMMIT));
        let fingerprint = std::fs::read(path.with_extension("floor")).unwrap();
        let durable = SqliteDisasterLog::open_existing(
            &path,
            root,
            round,
            DisasterLogFloor {
                record_count: 1,
                fingerprint: fingerprint.try_into().unwrap(),
            },
        )
        .unwrap();
        let issuer = DisasterIssuer::new(
            site_did,
            site_secrets,
            officer_set,
            Arc::new(CrashLog { durable, boundary }),
        );
        let result = issuer.record_issuance(
            authorization.issuance_id,
            authorization.target,
            authorization.officer_signatures,
            vec![],
            decision_at(NOW_MS),
        );
        panic!("child did not stop at the append boundary: {result:?}");
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("crash-round.sqlite");
    SqliteDisasterLog::initialize(&path, root.clone(), round).unwrap();
    let open = |floor| {
        Arc::new(SqliteDisasterLog::open_existing(&path, root.clone(), round, floor).unwrap())
    };
    let issuer = |log| {
        DisasterIssuer::new(
            site_did.clone(),
            site_secrets.clone(),
            officer_set.clone(),
            log,
        )
    };
    let floor = {
        let log = open(DisasterLogFloor::EMPTY);
        issuer(log.clone())
            .open_round(round, NOW_MS - 100, vec![])
            .unwrap();
        log.recovery_floor().unwrap()
    };
    std::fs::write(path.with_extension("floor"), floor.fingerprint).unwrap();

    let crash = |boundary: i32| {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "durable_round_recovers_from_process_exit_at_append_boundaries",
            ])
            .env(CHILD_PATH, &path)
            .env(CHILD_BOUNDARY, boundary.to_string())
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(boundary),
            "unexpected child outcome: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    };

    crash(BEFORE_APPEND);
    assert_eq!(open(floor).recovery_floor().unwrap(), floor);

    crash(AFTER_COMMIT);
    let log = open(floor);
    assert_eq!(log.recovery_floor().unwrap().record_count, 2);
    assert!(matches!(
        issuer(log.clone()).record_issuance(
            authorization.issuance_id,
            authorization.target.clone(),
            authorization.officer_signatures.clone(),
            vec![],
            decision_at(NOW_MS),
        ),
        Err(DisasterIssuerError::IssuanceAlreadyRecorded { sequence: 1 })
    ));

    // A fresh decision clock still cannot write an earlier issuance timestamp
    // than the committed record recovered from the interrupted process.
    authorization.issuance_id[0] ^= 1;
    let new_signatures = officer_sigs_two_of_three(&authorization, &officer_signing);
    assert!(matches!(
        issuer(log.clone()).record_issuance(
            authorization.issuance_id,
            authorization.target,
            new_signatures,
            vec![],
            decision_at(NOW_MS - 1),
        ),
        Err(DisasterIssuerError::RoundClockRegression)
    ));
    issuer(log.clone()).close_round(NOW_MS + 1, vec![]).unwrap();
    let (batch, _) = build_batch(log.as_ref(), site_did, &site_secrets).unwrap();
    assert_eq!(batch.log_entries.len(), 3);
    let committed = batch.log_entries[1].entry();
    assert_eq!(committed.timestamp, NOW_MS);
    assert_eq!(committed.decode_issuance().unwrap().issuance_id, [0x74; 16]);
}

#[cfg(all(feature = "durable-status", unix, not(madsim)))]
#[test]
fn recovered_disaster_peer_is_retired_by_authenticated_partition_heal() {
    use prudent_admission::{
        disaster::{
            reconcile_logged_batch, DisasterLogFloor, RetainedDisasterRound, SqliteDisasterLog,
        },
        transparency::{verify_signed_checkpoint, PinnedContentLog},
        verifier::VerifierInput,
    };
    use prudent_core::{
        capability::Scope, disaster::DisasterBatch, transparency::LoggedEnvelope44,
    };

    let roster = Ed25519Envelope::decode(include_bytes!(
        "../../../spec/vectors/disaster-authorization/roster.cbor"
    ))
    .unwrap();
    let wire = include_bytes!("../../../spec/vectors/disaster-authorization/authorization.cbor");
    let logged = LoggedEnvelope44::decode(include_bytes!(
        "../../../spec/vectors/disaster-batch/round.cbor"
    ))
    .unwrap();
    let competing = LoggedEnvelope44::decode(include_bytes!(
        "../../../spec/vectors/disaster-batch/competing-round.cbor"
    ))
    .unwrap();
    let batch = DisasterBatch::decode_from_envelope(&logged.envelope).unwrap();
    let floors = include_str!("../../../spec/vectors/disaster-batch/recovery-floors.txt")
        .lines()
        .map(|line| {
            let (count, digest) = line.split_once(' ').unwrap();
            DisasterLogFloor {
                record_count: count.parse().unwrap(),
                fingerprint: std::array::from_fn(|i| {
                    u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).unwrap()
                }),
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(floors.len(), 4);
    let (keys, _) = derive_keyset_from_seed([0x77; 32]);
    let root = TrustedRoot {
        site: batch.site_did.clone(),
        root_pubkeys: KeySetBytes::from(&keys),
    };
    let note_key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
    let name = signed_note::KeyName::new("conformance.example/disaster-log-key".into()).unwrap();
    let verifier_key =
        signed_note::new_encoded_ed25519_verifier_key(&name, &note_key.verifying_key());
    let origin = "conformance.example/disaster-log";
    let pin = PinnedContentLog::new(origin.into(), verifier_key.clone()).unwrap();
    let checkpoint = verify_signed_checkpoint(
        include_bytes!("../../../spec/vectors/disaster-batch/checkpoint.note"),
        &verifier_key,
        Some(origin),
        NOW_MS / 1_000,
    )
    .unwrap();
    let cache = Arc::new(MemorySTHCache::new());
    cache.advance(&pin.id(), checkpoint).unwrap();
    let verifier = Verifier::new(
        vec![root.clone()],
        Arc::new(InMemoryStatusProvider::new()),
        cache.clone(),
        pin.id(),
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("round.sqlite");
    let backup = dir.path().join("open-backup.sqlite");
    SqliteDisasterLog::initialize(&path, root.clone(), batch.round_id).unwrap();
    let reopen = |path: &std::path::Path, approved| {
        SqliteDisasterLog::open_existing(path, root.clone(), batch.round_id, approved)
    };
    let append = |store: &SqliteDisasterLog, index: usize| {
        let record = &batch.log_entries[index];
        store
            .append_with_links(&mut |_, _, _| {
                Ok((record.entry().clone(), record.envelope().clone()))
            })
            .unwrap();
    };
    let log = reopen(&path, floors[0]).unwrap();
    append(&log, 0);
    assert!(matches!(
        verifier.verify_recovered_disaster_peer(wire, &roster, &log, decision_at(NOW_MS)),
        Err(VerifierError::DisasterRoundLog(DisasterIssuerError::Audit(
            _
        )))
    ));
    append(&log, 1);
    assert_eq!(log.recovery_floor().unwrap(), floors[2]);
    drop(log);
    std::fs::copy(&path, &backup).unwrap();
    let log = reopen(&path, floors[2]).unwrap();
    let allowed = verifier
        .verify_recovered_disaster_peer(wire, &roster, &log, decision_at(NOW_MS))
        .unwrap();
    assert_eq!(allowed.issuer, batch.site_did);
    assert_eq!(
        allowed.effective_capabilities,
        ScopeSet::from_strings(["mesh.peer"]).unwrap()
    );
    let auth = DisasterAuthorization::decode_payload(wire).unwrap();
    assert_eq!(
        allowed.subject_pubkey_thumbprint,
        auth.target.subject_pubkey_thumbprint
    );
    assert!(verifier
        .verify_recovered_disaster_peer(
            wire,
            &roster,
            &log,
            scripted_decision([TimeInterval::new(NOW_MS, NOW_MS + 501)]),
        )
        .is_err());

    let retained = RetainedDisasterRound {
        round_id: batch.round_id,
        floor: floors[2],
    };
    let heal = |candidate: &LoggedEnvelope44, end| {
        reconcile_logged_batch(
            candidate,
            &root,
            retained,
            pin.id(),
            cache.as_ref(),
            scripted_decision([TimeInterval::new(NOW_MS + 100, end)]),
        )
    };
    assert!(matches!(
        heal(&competing, NOW_MS + 101),
        Err(DisasterIssuerError::LogFloor)
    ));
    assert!(heal(&logged, NOW_MS + 86_400_000).is_err());
    let (_, approved) = heal(&logged, NOW_MS + 101).unwrap();
    assert_eq!(approved, floors[3]);
    append(&log, 2);
    assert_eq!(log.recovery_floor().unwrap(), approved);
    drop(log);
    assert!(matches!(
        reopen(&backup, approved),
        Err(DisasterIssuerError::LogFloor)
    ));
    let closed = reopen(&path, approved).unwrap();
    assert!(matches!(
        verifier.verify_recovered_disaster_peer(wire, &roster, &closed, decision_at(NOW_MS + 101)),
        Err(VerifierError::DisasterRoundLog(
            DisasterIssuerError::RoundAlreadyClosed
        ))
    ));

    // The signed receipt and recovered log do not publish an ordinary Member VC.
    assert!(verifier
        .verify(VerifierInput::new(
            logged,
            Scope::admission("mesh.peer").unwrap(),
            decision_at(NOW_MS + 101),
        ))
        .is_err());
}

#[cfg(all(feature = "durable-status", unix))]
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn deployment_bound_disaster_round_survives_restart_and_reconciles_only_locally() {
    use prudent_admission::disaster::{
        build_batch_scoped, reconcile_logged_batch_scoped, DisasterLogFloor, RetainedDisasterRound,
        SqliteDisasterLog,
    };
    use prudent_admission::transparency::SignedCheckpoint;
    use prudent_core::address::NetworkGid;
    use prudent_core::codec::CosePurpose;
    use prudent_core::credentials::AdmissionAudience;
    use prudent_core::disaster::{officer_signing_input_scoped, DisasterDeployment};

    let site = site_setup();
    let keys = site.site_secrets.public_keys();
    let root = TrustedRoot {
        site: site.site_did.clone(),
        root_pubkeys: (&keys).into(),
    };
    let configured = DisasterDeployment {
        audience: AdmissionAudience::new([0xA1; 32]).unwrap(),
        network: NetworkGid::new([0xB1; 5]),
        officer_generation: site.officer_set.generation().unwrap(),
        round: [0xAA; 8],
    };
    let foreign = DisasterDeployment {
        audience: AdmissionAudience::new([0xA2; 32]).unwrap(),
        ..configured
    };
    let other_network = DisasterDeployment {
        network: NetworkGid::new([0xB2; 5]),
        ..configured
    };
    let mut older_roster = site.officer_set.clone();
    older_roster.issued_at -= 1;
    let older_generation = DisasterDeployment {
        officer_generation: older_roster.generation().unwrap(),
        ..configured
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("round.sqlite");
    let round_id = [0xAA; 8];
    SqliteDisasterLog::initialize_scoped(&path, root.clone(), round_id, configured).unwrap();
    let reopen = |floor, deployment| {
        SqliteDisasterLog::open_existing_scoped(&path, root.clone(), round_id, floor, deployment)
    };
    // Even the empty file is pinned to the deployment.
    assert!(reopen(DisasterLogFloor::EMPTY, foreign).is_err());
    let log = Arc::new(reopen(DisasterLogFloor::EMPTY, configured).unwrap());
    let issuer = DisasterIssuer::new_scoped(
        site.site_did.clone(),
        site.site_secrets.clone(),
        site.officer_set.clone(),
        log.clone(),
        configured,
    )
    .unwrap();
    issuer.open_round(round_id, NOW_MS - 10, vec![]).unwrap();

    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: build_target(NOW_MS),
        site_did: site.site_did.clone(),
        round_id,
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let signatures = |auth: &DisasterAuthorization, deployment: DisasterDeployment| {
        let binding = deployment.bind(&site.site_did, keys.thumbprint());
        sign_officer_input(
            &officer_signing_input_scoped(auth, &binding),
            &site.officer_signing,
        )
    };
    let record = |auth: &DisasterAuthorization, signatures| {
        issuer.record_issuance(
            auth.issuance_id,
            auth.target.clone(),
            signatures,
            vec![],
            decision_at(NOW_MS),
        )
    };
    for policy in [foreign, other_network, older_generation] {
        assert!(matches!(
            record(&placeholder, signatures(&placeholder, policy)),
            Err(DisasterIssuerError::QuorumInvalid(
                DisasterError::OfficerSignatureFailed { .. }
            ))
        ));
    }
    let mut privileged = placeholder.clone();
    privileged.target.capabilities = ScopeSet::from_strings(["mesh.peer", "admin.site"]).unwrap();
    assert!(matches!(
        record(&privileged, signatures(&privileged, configured)),
        Err(DisasterIssuerError::QuorumInvalid(
            DisasterError::DeploymentPeerScope
        ))
    ));
    let (auth, seq) = record(&placeholder, signatures(&placeholder, configured)).unwrap();
    assert_eq!(seq, 1);
    assert!(auth.verify_site_root_sig(&root.root_pubkeys).is_err());

    let roster = sign_officer_set_envelope(&site.officer_set, &site.site_secrets.ed25519);
    let stale_roster = sign_officer_set_envelope(&older_roster, &site.site_secrets.ed25519);
    let opening = round_open_envelope(&*log);
    let publisher = MemoryContentLog::new(LogId::new([0xBA; 32]));
    let cache = Arc::new(MemorySTHCache::new());
    let verifier = Verifier::new(
        vec![root.clone()],
        Arc::new(InMemoryStatusProvider::new()),
        cache.clone(),
        publisher.log_id(),
    )
    .with_admission_audience(configured.audience);
    let verify = |policy, roster: &Ed25519Envelope| {
        verifier.verify_disaster_issued_scoped(&auth, roster, &opening, decision_at(NOW_MS), policy)
    };
    assert!(verify(configured, &roster).is_ok());
    let mut successor = root.clone();
    successor.root_pubkeys.x25519[31] ^= 1;
    let successor_verifier = Verifier::new(
        vec![successor],
        Arc::new(InMemoryStatusProvider::new()),
        cache.clone(),
        publisher.log_id(),
    )
    .with_admission_audience(configured.audience);
    assert!(matches!(
        successor_verifier.verify_disaster_issued_scoped(
            &auth,
            &roster,
            &opening,
            decision_at(NOW_MS),
            configured
        ),
        Err(VerifierError::DisasterRoundOpenInvalid { .. })
    ));
    let old_round = DisasterDeployment {
        round: [0xAB; 8],
        ..configured
    };
    assert!(matches!(
        verify(old_round, &roster),
        Err(VerifierError::DisasterQuorumFailed(
            DisasterError::DeploymentRoundMismatch
        ))
    ));
    assert!(matches!(
        verify(configured, &stale_roster),
        Err(VerifierError::DisasterQuorumFailed(
            DisasterError::OfficerGenerationMismatch
        ))
    ));
    assert!(matches!(
        verify(other_network, &roster),
        Err(VerifierError::DisasterRoundOpenInvalid { .. })
    ));
    assert!(matches!(
        verify(foreign, &roster),
        Err(VerifierError::DisasterDeploymentMismatch)
    ));
    let foreign_verifier = verifier.with_admission_audience(foreign.audience);
    assert!(matches!(
        foreign_verifier.verify_disaster_issued_scoped(
            &auth,
            &roster,
            &opening,
            decision_at(NOW_MS),
            foreign
        ),
        Err(VerifierError::DisasterRoundOpenInvalid { .. })
    ));
    assert!(matches!(
        verifier.verify_disaster_issued(&auth, &roster, &opening, decision_at(NOW_MS)),
        Err(VerifierError::DisasterDeploymentMismatch)
    ));

    let floor = log.recovery_floor().unwrap();
    drop(issuer);
    drop(log);
    let recovered = Arc::new(reopen(floor, configured).unwrap());
    assert!(reopen(floor, foreign).is_err());
    let wire = auth.encode_payload();
    let recover = |policy, at| {
        verifier.verify_recovered_disaster_peer_scoped(
            &wire,
            &roster,
            &recovered,
            decision_at(at),
            policy,
        )
    };
    assert_eq!(
        recover(configured, NOW_MS)
            .unwrap()
            .subject_pubkey_thumbprint,
        auth.target.subject_pubkey_thumbprint
    );
    assert!(recover(other_network, NOW_MS).is_err());

    let issuer = DisasterIssuer::new_scoped(
        site.site_did.clone(),
        site.site_secrets.clone(),
        site.officer_set.clone(),
        recovered.clone(),
        configured,
    )
    .unwrap();
    issuer.close_round(NOW_MS + 10, vec![]).unwrap();
    let (_, batch) = build_batch_scoped(
        &*recovered,
        site.site_did.clone(),
        &site.site_secrets,
        configured,
    )
    .unwrap();
    assert!(build_batch_scoped(
        &*recovered,
        site.site_did.clone(),
        &site.site_secrets,
        foreign
    )
    .is_err());
    let binding = configured.bind(&root.site, keys.thumbprint());
    let now_secs = NOW_MS / 1_000;
    let logged = PendingLogged44::prepare(
        batch,
        binding.context(CosePurpose::DisasterBatch),
        &root.root_pubkeys,
        publisher.log_id(),
        CommitmentOpening::new([0xB3; 32]),
        AnchorEntropy::new([0xB4; 32]),
    )
    .unwrap()
    .submit(&publisher, now_secs)
    .await
    .unwrap();
    let checkpoint = &logged.receipt.inclusion.checkpoint;
    cache
        .advance(
            &publisher.log_id(),
            SignedCheckpoint {
                origin: "explicit model trust".into(),
                tree_size: checkpoint.tree_size,
                root_hash: checkpoint.root_hash,
                note_bytes: vec![],
                observed_at: now_secs,
            },
        )
        .unwrap();
    let reconcile = |policy| {
        reconcile_logged_batch_scoped(
            &logged,
            &root,
            RetainedDisasterRound { round_id, floor },
            publisher.log_id(),
            cache.as_ref(),
            decision_at(NOW_MS + 10),
            policy,
        )
    };
    let (_, reconciled_floor) = reconcile(configured).unwrap();
    assert_eq!(reconciled_floor, recovered.recovery_floor().unwrap());
    for policy in [foreign, other_network, older_generation] {
        assert!(reconcile(policy).is_err());
    }
    assert!(matches!(
        recover(configured, NOW_MS + 10),
        Err(VerifierError::DisasterRoundLog(
            DisasterIssuerError::RoundAlreadyClosed
        ))
    ));
}

// ADR-0141, #63. Only the status transport is partitioned. The log cache
// remains an explicit model trust anchor. Reopen the real signed history
// between decisions so a process-local cache cannot satisfy the assertions.
#[cfg(all(feature = "durable-status", unix))]
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn partition_heal_preserves_remote_withdrawal_across_restart() {
    use prudent_admission::verifier::{
        InMemoryRawStatusProvider, RawStatusBucketProvider, SignedStatusProvider,
        StatusBucketProvider, StatusError, StatusHistory, StatusHistoryId, StatusRollback,
        VerifierInput,
    };
    use prudent_core::{capability::Scope, credentials::StatusListRef};
    use std::num::NonZeroU64;

    let w = support::World::scoped(0);
    let site = &w.sites[0];
    let reference = &w.vc.status_list_ref;
    let url = &reference.bucket_url;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("status.sqlite");
    let id = StatusHistoryId::new([0x51; 32]).unwrap();
    StatusHistory::initialize(&path, id).unwrap();
    let local = InMemoryRawStatusProvider::new();
    let status = || {
        let pins = [(site.did.clone(), site.secret.ed25519.verifying_key())].into();
        let history = StatusHistory::open_existing(&path, id, pins).unwrap();
        SignedStatusProvider::new(local.clone(), history)
    };
    let reopen = || {
        Verifier::new(
            vec![site.root()],
            Arc::new(status()),
            w.cache.clone(),
            support::LOG,
        )
        .with_admission_audience(support::rac_audience())
        .with_status_max_age(NonZeroU64::new(1000).unwrap())
    };
    let clock = FixedClock::new(support::NOW);
    let input = || {
        VerifierInput::new(
            w.evidence.envelope.clone(),
            Scope::admission("mesh.peer").unwrap(),
            clock.decision(),
        )
    };
    let original = w.raw.fetch_envelope(url).unwrap();
    local.insert(url, original.clone());
    let claim = reopen().verify_async(input()).await.unwrap();
    let deadline = support::NOW + 1000;
    assert_eq!(claim.valid_until(), deadline);

    local.remove(url).unwrap();
    w.publish_status(
        reference,
        0,
        Some(reference.bucket_index),
        support::NOW + 100,
    );
    // The publisher has already revoked the member, but the transport
    // cannot deliver the signed replacement until this partition heals.
    let (heal, connected) = tokio::sync::oneshot::channel();
    let receiver = local.clone();
    let withdrawn = w.raw.fetch_envelope(url).unwrap();
    let destination = url.clone();
    let delivery = tokio::spawn(async move {
        connected.await.unwrap();
        receiver.insert(destination, withdrawn);
    });
    clock.set(deadline - 1);
    assert!(matches!(
        reopen().verify_async(input()).await,
        Err(VerifierError::StatusFetch(StatusError::NotFound(_)))
    ));
    // A second publication under the same issuer stays reachable.
    let control = StatusListRef::new("https://site0.example/control", 0, 1).unwrap();
    w.publish_status(&control, 0, None, deadline - 1);
    local.insert(
        &control.bucket_url,
        w.raw.fetch_envelope(&control.bucket_url).unwrap(),
    );
    status().fetch(&site.did, &control, deadline - 1).unwrap();
    let offline = reopen()
        .for_disaster_mode()
        .verify_async(input())
        .await
        .unwrap();
    assert_eq!(offline.valid_until(), deadline);
    clock.set(deadline);
    for lease in [claim, offline] {
        assert!(matches!(
            lease.check_time(),
            Err(VerifierError::DecisionTime(
                DecisionTimeError::Expired { .. }
            ))
        ));
    }
    assert!(matches!(
        reopen().for_disaster_mode().verify_async(input()).await,
        Err(VerifierError::DecisionTime(
            DecisionTimeError::Expired { .. }
        ))
    ));

    // Heal, then regress the local clock and replay the previously valid
    // generation. Neither action may erase a learned withdrawal.
    heal.send(()).unwrap();
    delivery.await.unwrap();
    assert!(matches!(
        reopen().verify_async(input()).await,
        Err(VerifierError::Revoked { .. })
    ));
    clock.set(deadline - 1);
    assert!(matches!(
        reopen().for_disaster_mode().verify_async(input()).await,
        Err(VerifierError::StatusFetch(StatusError::Rollback(
            StatusRollback::ObservationTime
        )))
    ));
    clock.set(deadline + 1);
    local.insert(url, original);
    assert!(matches!(
        reopen().verify_async(input()).await,
        Err(VerifierError::StatusFetch(StatusError::Rollback(
            StatusRollback::Generation
        )))
    ));
    local.remove(url).unwrap();
    assert!(matches!(
        reopen().for_disaster_mode().verify_async(input()).await,
        Err(VerifierError::Revoked { .. })
    ));
    status().fetch(&site.did, &control, deadline + 1).unwrap();
}
