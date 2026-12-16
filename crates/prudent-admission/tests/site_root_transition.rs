#[path = "support/content.rs"]
mod content;

use prudent_admission::{
    transparency::{cache::NOMINAL_TTL_SECS, LogId, MemorySTHCache, STHCache, SignedCheckpoint},
    verifier::root_transition::{
        verify_site_root_transition, SiteRootRecoveryApproval, SiteRootRecoveryPolicy,
        SiteRootTransitionError, SiteRootTransitionProofs, SiteRootTransitionState,
        VerifiedSiteRootTransition,
    },
};
use prudent_core::{
    clock::FixedClock,
    codec::{cose::HybridEnvelope44, CoseContext, CosePurpose},
    credentials::{DidUri, SiteRootTransition, SiteRootTransitionKind},
    identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle},
};

const CUTOVER: u64 = 1_700_000_010_000;
const DEADLINE: u64 = CUTOVER + 90_000;

struct Fixture {
    state: SiteRootTransitionState,
    proofs: SiteRootTransitionProofs,
    cache: MemorySTHCache,
    clock: FixedClock,
}

impl Fixture {
    fn verify(&self) -> Result<VerifiedSiteRootTransition, SiteRootTransitionError> {
        verify_site_root_transition(
            &self.state,
            &self.proofs,
            &self.cache,
            self.clock.decision(),
        )
    }
}

fn sign(
    payload: Vec<u8>,
    purpose: CosePurpose,
    scope: &[u8; 32],
    keys: &SecretKeyBundle,
) -> HybridEnvelope44 {
    let context = CoseContext::with_binding(purpose, scope).unwrap();
    HybridEnvelope44::sign(payload, context, &keys.ed25519, &keys.mldsa).unwrap()
}

fn fixture(kind: SiteRootTransitionKind) -> Fixture {
    fixture_observed_at(kind, CUTOVER / 1000)
}

fn fixture_observed_at(kind: SiteRootTransitionKind, observed_at: u64) -> Fixture {
    fixture_with_log(kind, observed_at, LogId([19; 32]))
}

fn fixture_with_log(kind: SiteRootTransitionKind, observed_at: u64, log: LogId) -> Fixture {
    let (prior, prior_secret) = derive_keyset_from_seed([1; 32]);
    let (new, new_secret) = derive_keyset_from_seed([2; 32]);
    let (first, first_secret) = derive_keyset_from_seed([3; 32]);
    let (second, second_secret) = derive_keyset_from_seed([4; 32]);
    let state = SiteRootTransitionState {
        issuer: DidUri::new("did:web:site.example").unwrap(),
        scope: [17; 32],
        epoch: 4,
        event_id: [18; 32],
        root: KeySetBytes::from(&prior),
        recovery: SiteRootRecoveryPolicy::new(
            2,
            vec![KeySetBytes::from(&first), KeySetBytes::from(&second)],
        )
        .unwrap(),
        log,
    };
    let claim = SiteRootTransition {
        issuer: state.issuer.clone(),
        scope: state.scope,
        prior_epoch: state.epoch,
        prior_event: state.event_id,
        successor_epoch: 5,
        successor_keys: KeySetBytes::from(&new),
        recovery_policy: state.recovery.id(),
        kind,
        cutover_ms: CUTOVER,
        valid_until_ms: DEADLINE,
    };
    let event = claim.event_id().unwrap();
    let approval = SiteRootTransition::approval_payload(&event);
    let mut successor = content::logged(
        sign(
            claim.encode_payload().unwrap(),
            CosePurpose::SiteRootSuccessor,
            &state.scope,
            &new_secret,
        ),
        CoseContext::with_binding(CosePurpose::SiteRootSuccessor, &state.scope).unwrap(),
        &claim.successor_keys,
        state.log,
    );
    let checkpoint = content::checkpoint(&mut [&mut successor]);
    let cache = MemorySTHCache::new();
    cache
        .advance(
            &state.log,
            SignedCheckpoint {
                origin: "synthetic-root-review".into(),
                tree_size: checkpoint.tree_size,
                root_hash: checkpoint.root_hash,
                note_bytes: vec![],
                observed_at,
            },
        )
        .unwrap();
    let proofs = SiteRootTransitionProofs {
        successor,
        predecessor: (kind == SiteRootTransitionKind::Scheduled).then(|| {
            sign(
                approval.clone(),
                CosePurpose::SiteRootPredecessor,
                &state.scope,
                &prior_secret,
            )
        }),
        recovery: [first_secret, second_secret]
            .iter()
            .enumerate()
            .map(|(index, keys)| SiteRootRecoveryApproval {
                approver_index: (index + 1) as u8,
                envelope: sign(
                    approval.clone(),
                    CosePurpose::SiteRootRecovery,
                    &state.scope,
                    keys,
                ),
            })
            .collect(),
    };
    Fixture {
        state,
        proofs,
        cache,
        clock: FixedClock::new(CUTOVER),
    }
}

#[test]
fn delivered_bundles_preserve_the_verified_proofs() {
    let cases: [(SiteRootTransitionKind, &[u8]); 2] = [
        (
            SiteRootTransitionKind::Scheduled,
            include_bytes!("../../../spec/vectors/site-root-transition/proofs/scheduled.cbor"),
        ),
        (
            SiteRootTransitionKind::Recovery,
            include_bytes!("../../../spec/vectors/site-root-transition/proofs/recovery.cbor"),
        ),
    ];
    for (kind, wire) in cases {
        let fixture = fixture(kind);
        assert_eq!(fixture.proofs.encode().unwrap(), wire);
        let decoded = SiteRootTransitionProofs::decode(wire).unwrap();
        assert_eq!(decoded.encode().unwrap(), wire);
        let verified = verify_site_root_transition(
            &fixture.state,
            &decoded,
            &fixture.cache,
            fixture.clock.decision(),
        )
        .unwrap();
        assert_eq!(verified.claim().kind, kind);
        assert_eq!(verified.event_id(), fixture.verify().unwrap().event_id());
    }
}

#[test]
fn delivered_bundles_reject_duplicate_recovery_proofs_and_unregistered_fields() {
    use dcbor::{CBORCase, CBOR};
    use prudent_core::credentials::MAX_SITE_ROOT_TRANSITION_BUNDLE_BYTES;

    let fixture = fixture(SiteRootTransitionKind::Scheduled);
    let wire = fixture.proofs.encode().unwrap();
    let CBORCase::Map(mut outer) = CBOR::try_from_data(&wire).unwrap().into_case() else {
        panic!("expected a proof bundle map");
    };
    let approvals = outer.get::<u64, CBOR>(3).unwrap();
    let CBORCase::Array(approvals) = approvals.into_case() else {
        panic!("expected recovery approval array");
    };
    let mut unexpected = outer.clone();
    unexpected.insert(4u64, 1u64);
    assert!(SiteRootTransitionProofs::decode(&CBOR::from(unexpected).to_cbor_data()).is_err());
    outer.insert(
        3u64,
        CBOR::from(vec![approvals[0].clone(), approvals[0].clone()]),
    );
    assert!(SiteRootTransitionProofs::decode(&CBOR::from(outer).to_cbor_data()).is_err());
    assert!(SiteRootTransitionProofs::decode(&wire[..wire.len() - 1]).is_err());
    assert!(
        SiteRootTransitionProofs::decode(&vec![0; MAX_SITE_ROOT_TRANSITION_BUNDLE_BYTES + 1])
            .is_err()
    );
}

fn time_bounds(lower: u64, upper: u64) -> prudent_core::clock::DecisionTime {
    use prudent_core::clock::{DecisionTime, DecisionTimeError, IntervalClock, TimeInterval};
    use std::sync::Arc;

    #[derive(Debug)]
    struct Bounds(TimeInterval);

    impl IntervalClock for Bounds {
        fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
            Ok(self.0)
        }
    }

    DecisionTime::from_interval_clock(Arc::new(Bounds(TimeInterval::new(lower, upper).unwrap())))
}

#[test]
fn scheduled_and_recovery_proofs_verify_only_in_the_cutover_window() {
    for kind in [
        SiteRootTransitionKind::Scheduled,
        SiteRootTransitionKind::Recovery,
    ] {
        let fixture = fixture(kind);
        fixture.clock.set(CUTOVER - 1);
        assert!(matches!(
            fixture.verify(),
            Err(SiteRootTransitionError::BeforeCutover)
        ));
        fixture.clock.set(CUTOVER);
        let verified = fixture.verify().unwrap();
        assert_eq!(verified.claim().kind, kind);
        assert_eq!(verified.claim().successor_epoch, 5);
        assert_eq!(verified.claim().event_id().unwrap(), verified.event_id());
        let verify_at = |lower, upper| {
            verify_site_root_transition(
                &fixture.state,
                &fixture.proofs,
                &fixture.cache,
                time_bounds(lower, upper),
            )
        };
        assert!(matches!(
            verify_at(CUTOVER - 1, CUTOVER + 1),
            Err(SiteRootTransitionError::BeforeCutover)
        ));
        let verified_interval = verify_at(CUTOVER, CUTOVER + 1).unwrap();
        assert_eq!(verified_interval.check_fresh().unwrap(), CUTOVER);
        assert!(matches!(
            verify_at(DEADLINE - 1, DEADLINE),
            Err(SiteRootTransitionError::Time(_))
        ));
        fixture.clock.set(DEADLINE);
        assert!(verified.check_fresh().is_err());
        assert!(matches!(
            fixture.verify(),
            Err(SiteRootTransitionError::Time(_))
        ));
    }
}

#[test]
fn role_and_scope_cannot_be_substituted() {
    let mut scheduled = fixture(SiteRootTransitionKind::Scheduled);
    let original_predecessor = scheduled.proofs.predecessor.take().unwrap();
    assert!(matches!(
        scheduled.verify(),
        Err(SiteRootTransitionError::Predecessor)
    ));
    scheduled.proofs.predecessor = Some(original_predecessor.clone());
    let mut recovery = fixture(SiteRootTransitionKind::Recovery);
    recovery.proofs.predecessor = Some(original_predecessor.clone());
    assert!(matches!(
        recovery.verify(),
        Err(SiteRootTransitionError::Predecessor)
    ));

    let payload = original_predecessor.payload;
    let (_, old_secret) = derive_keyset_from_seed([1; 32]);
    scheduled.proofs.predecessor = Some(sign(
        payload.clone(),
        CosePurpose::SiteRootRecovery,
        &scheduled.state.scope,
        &old_secret,
    ));
    assert!(matches!(
        scheduled.verify(),
        Err(SiteRootTransitionError::Envelope(_))
    ));
    scheduled.proofs.predecessor = Some(sign(
        payload,
        CosePurpose::SiteRootPredecessor,
        &[99; 32],
        &old_secret,
    ));
    assert!(matches!(
        scheduled.verify(),
        Err(SiteRootTransitionError::Envelope(_))
    ));
}

#[test]
fn exact_lineage_quorum_and_authenticated_log_are_required() {
    let mut fixture = fixture(SiteRootTransitionKind::Scheduled);
    fixture.state.event_id[0] ^= 1;
    assert!(matches!(
        fixture.verify(),
        Err(SiteRootTransitionError::PinnedState)
    ));
    fixture.state.event_id[0] ^= 1;
    let second = fixture.proofs.recovery.pop().unwrap();
    assert!(matches!(
        fixture.verify(),
        Err(SiteRootTransitionError::RecoveryApprovals)
    ));
    fixture.proofs.recovery.push(second);
    fixture.proofs.recovery[1].approver_index = 1;
    assert!(matches!(
        fixture.verify(),
        Err(SiteRootTransitionError::RecoveryApprovals)
    ));
    fixture.proofs.recovery[1].approver_index = 2;
    fixture.proofs.recovery[0].envelope.payload[3] ^= 1;
    assert!(matches!(
        fixture.verify(),
        Err(SiteRootTransitionError::ApprovalEvent)
    ));
    fixture.proofs.recovery[0].envelope.payload[3] ^= 1;
    fixture
        .proofs
        .successor
        .receipt
        .inclusion
        .checkpoint
        .root_hash[0] ^= 1;
    assert!(matches!(
        fixture.verify(),
        Err(SiteRootTransitionError::Log(_))
    ));
}

#[test]
fn a_verified_transition_cannot_outlive_its_log_checkpoint() {
    let fixture = fixture_observed_at(
        SiteRootTransitionKind::Recovery,
        CUTOVER / 1000 - NOMINAL_TTL_SECS + 2,
    );
    let verified = fixture.verify().unwrap();
    fixture.clock.set(CUTOVER + 1_999);
    assert!(verified.check_fresh().is_ok());
    fixture.clock.set(CUTOVER + 2_000);
    assert!(verified.check_fresh().is_err());
    assert!(matches!(
        fixture.verify(),
        Err(SiteRootTransitionError::Log(_))
    ));
}

#[test]
fn shared_ed25519_or_ml_dsa_key_cannot_count_as_independent_recovery() {
    let (a, _) = derive_keyset_from_seed([3; 32]);
    let (b, _) = derive_keyset_from_seed([4; 32]);
    let first = KeySetBytes::from(&a);
    let mut second = KeySetBytes::from(&b);
    second.ed25519 = first.ed25519;
    assert!(matches!(
        SiteRootRecoveryPolicy::new(2, vec![first.clone(), second]),
        Err(SiteRootTransitionError::RecoveryPolicy)
    ));
    let mut second = KeySetBytes::from(&b);
    second.mldsa.clone_from(&first.mldsa);
    assert!(matches!(
        SiteRootRecoveryPolicy::new(2, vec![first, second]),
        Err(SiteRootTransitionError::RecoveryPolicy)
    ));
}

#[cfg(all(feature = "durable-status", unix))]
mod durable {
    use super::*;
    use prudent_admission::verifier::root_lineage::{
        SiteRootLineage, SiteRootLineageCommit, SiteRootLineageError, SiteRootLineageFloor,
    };

    fn genesis_floor(state: &SiteRootTransitionState) -> SiteRootLineageFloor {
        SiteRootLineageFloor {
            epoch: state.epoch,
            event_id: state.event_id,
            time_floor_ms: 0,
            conflicting_event: None,
        }
    }

    #[test]
    fn accepted_root_survives_reopen_and_rejects_a_stale_restore() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("authority.sqlite");
        let backup = directory.path().join("old-backup.sqlite");
        let fixture = fixture(SiteRootTransitionKind::Scheduled);
        let baseline = genesis_floor(&fixture.state);
        SiteRootLineage::initialize(&path, &fixture.state).unwrap();
        assert!(SiteRootLineage::initialize(&path, &fixture.state).is_err());
        std::fs::copy(&path, &backup).unwrap();
        let verified = fixture.verify().unwrap();

        let mut store =
            SiteRootLineage::open_existing(&path, fixture.state.clone(), &baseline).unwrap();
        let wire = fixture.proofs.encode().unwrap();
        assert!(matches!(
            store.verify_and_commit_bundle(
                &wire[..wire.len() - 1],
                &fixture.cache,
                fixture.clock.decision(),
            ),
            Err(SiteRootLineageError::Verify(_))
        ));
        assert_eq!(store.floor().unwrap(), baseline);
        assert_eq!(
            store
                .verify_and_commit_bundle(
                    &wire,
                    &fixture.cache,
                    time_bounds(CUTOVER, CUTOVER + 999)
                )
                .unwrap(),
            SiteRootLineageCommit::Accepted
        );
        assert_eq!(
            store.commit(&verified).unwrap(),
            SiteRootLineageCommit::AlreadyAccepted
        );
        let floor = store.floor().unwrap();
        assert_eq!(floor.epoch, 5);
        assert_eq!(floor.event_id, verified.event_id());
        assert_eq!(floor.time_floor_ms, CUTOVER);
        assert!(matches!(
            store.active_state(&baseline),
            Err(SiteRootLineageError::Continuity)
        ));
        drop(store);

        assert!(matches!(
            SiteRootLineage::open_existing(&backup, fixture.state.clone(), &floor),
            Err(SiteRootLineageError::Continuity)
        ));
        assert!(matches!(
            SiteRootLineage::open_existing(&path, fixture.state.clone(), &baseline),
            Err(SiteRootLineageError::Continuity)
        ));
        let mut reopened =
            SiteRootLineage::open_existing(&path, fixture.state.clone(), &floor).unwrap();
        assert_eq!(
            reopened.active_state(&floor).unwrap().root,
            verified.claim().successor_keys
        );
    }

    #[test]
    fn different_valid_successors_quarantine_across_independent_handles() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("authority.sqlite");
        let scheduled = fixture(SiteRootTransitionKind::Scheduled);
        let competing = fixture(SiteRootTransitionKind::Recovery);
        let baseline = genesis_floor(&scheduled.state);
        SiteRootLineage::initialize(&path, &scheduled.state).unwrap();
        let mut first =
            SiteRootLineage::open_existing(&path, scheduled.state.clone(), &baseline).unwrap();
        let mut second =
            SiteRootLineage::open_existing(&path, scheduled.state.clone(), &baseline).unwrap();

        scheduled.clock.set(CUTOVER + 5);
        let accepted = scheduled.verify().unwrap();
        assert_eq!(
            first.commit(&accepted).unwrap(),
            SiteRootLineageCommit::Accepted
        );
        let accepted_floor = first.floor().unwrap();
        let prior = second
            .transition_predecessor(baseline.epoch, baseline.event_id)
            .unwrap();
        let different = verify_site_root_transition(
            &prior,
            &competing.proofs,
            &competing.cache,
            competing.clock.decision(),
        )
        .unwrap();
        assert_ne!(different.event_id(), accepted.event_id());
        assert!(matches!(
            second.commit(&different),
            Err(SiteRootLineageError::ClockRollback)
        ));
        competing.clock.set(CUTOVER + 5);
        assert_eq!(
            second
                .verify_and_commit_bundle(
                    &competing.proofs.encode().unwrap(),
                    &competing.cache,
                    competing.clock.decision(),
                )
                .unwrap(),
            SiteRootLineageCommit::Quarantined
        );
        assert!(matches!(
            first.active_state(&accepted_floor),
            Err(SiteRootLineageError::Quarantined)
        ));
        let quarantined = second.floor().unwrap();
        assert_eq!(quarantined.event_id, accepted_floor.event_id);
        assert_eq!(quarantined.conflicting_event, Some(different.event_id()));
        drop(second);
        drop(first);

        assert!(matches!(
            SiteRootLineage::open_existing(&path, scheduled.state.clone(), &accepted_floor),
            Err(SiteRootLineageError::Continuity)
        ));
        let mut reopened =
            SiteRootLineage::open_existing(&path, scheduled.state, &quarantined).unwrap();
        assert!(matches!(
            reopened.active_state(&quarantined),
            Err(SiteRootLineageError::Quarantined)
        ));
        assert!(matches!(
            reopened.commit(&accepted),
            Err(SiteRootLineageError::Quarantined)
        ));
    }
}

#[cfg(all(feature = "durable-status", unix))]
mod admission_cutover {
    use super::*;
    use std::{
        collections::HashMap,
        fs,
        io::Write,
        path::Path,
        sync::{Arc, Mutex},
    };

    use base64::{engine::general_purpose::STANDARD, Engine};
    use flate2::{write::GzEncoder, Compression};
    use prudent_admission::verifier::{
        root_lineage::{SiteRootLineage, SiteRootLineageCommit, SiteRootLineageFloor},
        ChainLink, InMemoryRawStatusProvider, MembershipEvidence, SignedStatusProvider,
        StatusBucketProvider, StatusHistory, Verifier, VerifierError, VerifierInput,
    };
    use prudent_admission::{
        issuer::rac::{InMemoryChallengeStore, NonceMaterial, RacServer},
        transparency::{CheckpointHistory, PinnedContentLog},
    };
    use prudent_core::{
        capability::{Scope, ScopeSet},
        clock::DecisionTime,
        codec::cose_sign1::Ed25519Envelope,
        credentials::{AdmissionAudience, MemberVC, StatusListRef, XSiteTC},
        identity::KeySetTyped,
        reaffirmation::{ReAffirmProof, ReAffirmRequest},
        status_list::StatusListBucket,
        transparency::LoggedEnvelope44,
    };

    const ORIGIN: &str = "site.example/admission-cutover";
    const LOCAL_STATUS: &str = "https://site.example/status/0";
    const PARTNER_STATUS: &str = "https://partner.example/status/0";

    fn audience() -> AdmissionAudience {
        AdmissionAudience::new([0x31; 32]).unwrap()
    }

    fn peer() -> ScopeSet {
        ScopeSet::from_strings(["mesh.peer"]).unwrap()
    }

    fn logged_claim(
        payload: Vec<u8>,
        purpose: CosePurpose,
        keys: &KeySetTyped,
        secret: &SecretKeyBundle,
        log: LogId,
    ) -> LoggedEnvelope44 {
        let audience = audience();
        let context = audience.context(purpose);
        let envelope =
            HybridEnvelope44::sign(payload, context, &secret.ed25519, &secret.mldsa).unwrap();
        content::logged(envelope, context, &KeySetBytes::from(keys), log)
    }

    fn corpus_file(name: &str, bytes: &[u8]) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/vectors/site-root-transition/active-root")
            .join(name);
        if std::env::var_os("PRUDENT_REGENERATE_ROOT_CUTOVER").is_some() {
            fs::write(&path, bytes).unwrap();
        }
        assert_eq!(fs::read(&path).unwrap(), bytes, "{name}");
    }

    fn status(
        raw: InMemoryRawStatusProvider,
        phase: &str,
        local: (&DidUri, &KeySetTyped, &SecretKeyBundle),
        partner: (&DidUri, &KeySetTyped, &SecretKeyBundle),
    ) -> Arc<SignedStatusProvider<InMemoryRawStatusProvider>> {
        for ((issuer, _, keys), url) in [(local, LOCAL_STATUS), (partner, PARTNER_STATUS)] {
            let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
            gzip.write_all(&[0]).unwrap();
            let bucket = StatusListBucket {
                bucket: 0,
                bucket_url: url.to_owned(),
                issuer_did: issuer.clone(),
                size: 8,
                frozen: false,
                issued_at: CUTOVER - 100,
                valid_until: DEADLINE,
                generation: 1,
                bitstring: gzip.finish().unwrap(),
            };
            let envelope = Ed25519Envelope::sign(
                bucket.encode_payload(),
                CosePurpose::StatusBucket,
                &keys.ed25519,
            )
            .unwrap();
            let name = if url == LOCAL_STATUS {
                format!("status-{phase}.cose")
            } else {
                "status-partner.cose".to_owned()
            };
            corpus_file(&name, &envelope.encode().unwrap());
            raw.insert(url, envelope);
        }
        Arc::new(SignedStatusProvider::new(
            raw,
            StatusHistory::in_memory(HashMap::from([
                (local.0.clone(), local.1.ed25519),
                (partner.0.clone(), partner.1.ed25519),
            ])),
        ))
    }

    fn rac_fixture(
        phase: &str,
        verifier: &Verifier,
        evidence: &MembershipEvidence,
        raw: &InMemoryRawStatusProvider,
        issuer_key: &ed25519_dalek::SigningKey,
        member_key: &ed25519_dalek::SigningKey,
    ) -> Ed25519Envelope {
        let time = FixedClock::new(CUTOVER);
        let member = verifier
            .authenticate_member(evidence, time.decision())
            .unwrap();
        let server = RacServer::new(
            verifier.clone(),
            issuer_key.clone(),
            Arc::new(InMemoryChallengeStore::new()),
        )
        .unwrap();
        let request = ReAffirmRequest {
            vc_id: member.claim().vc_id,
            credential_digest: member.credential_digest(),
            subject_pubkey_thumbprint: member.claim().subject_pubkey_thumbprint,
            member_timestamp: CUTOVER,
            target_site_did: server.site_did().clone(),
        }
        .encode();
        let challenge = server
            .handle_request(
                &request,
                evidence,
                NonceMaterial {
                    nonce: [0x23; 16],
                    challenge_id: [0x24; 16],
                },
                time.decision(),
            )
            .unwrap();
        let proof = ReAffirmProof::from_challenge_for_audience(
            &challenge,
            server.site_did(),
            &issuer_key.verifying_key(),
            &evidence.envelope.envelope,
            member_key,
            CUTOVER,
            &audience(),
        )
        .unwrap()
        .encode();
        let publication = raw.remove(LOCAL_STATUS).unwrap();
        assert!(server
            .handle_proof(&proof, evidence, time.decision(), [0x25; 16])
            .is_err());
        raw.insert(LOCAL_STATUS, publication);
        let rac = server
            .handle_proof(&proof, evidence, time.decision(), [0x25; 16])
            .unwrap()
            .envelope;
        assert!(server
            .handle_proof(&proof, evidence, time.decision(), [0x25; 16])
            .is_err());
        for (artifact, bytes) in [
            ("request", request),
            ("challenge", challenge.encode().unwrap()),
            ("proof", proof),
            ("rac", rac.encode().unwrap()),
        ] {
            corpus_file(&format!("{phase}-{artifact}.cbor"), &bytes);
        }
        rac
    }

    fn bounded(upper: u64) -> DecisionTime {
        time_bounds(CUTOVER, upper)
    }

    #[tokio::test]
    async fn committed_root_replaces_live_membership_and_federation_authority() {
        let name = signed_note::KeyName::new(ORIGIN.into()).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
        let vkey =
            signed_note::new_encoded_ed25519_verifier_key(&name, &signing_key.verifying_key());
        let pin = PinnedContentLog::new(ORIGIN.into(), vkey).unwrap();
        let signer = signed_note::Ed25519NoteSigner::new(name, signing_key);
        let mut fixture =
            fixture_with_log(SiteRootTransitionKind::Scheduled, CUTOVER / 1000, pin.id());
        let (old, old_secret) = derive_keyset_from_seed([1; 32]);
        let (new, new_secret) = derive_keyset_from_seed([2; 32]);
        let (partner, partner_secret) = derive_keyset_from_seed([11; 32]);
        let (device, device_secret) = derive_keyset_from_seed([12; 32]);
        let partner_did = DidUri::new("did:web:partner.example").unwrap();
        let issuer = &fixture.state.issuer;
        let document = format!(r#"{{"id":"{issuer}"}}"#);
        let document = document.as_bytes();
        let revision = <sha2::Sha256 as sha2::Digest>::digest(document).into();
        let old_companion =
            prudent_admission::did_resolver::sign_did_document(document, issuer, &old_secret)
                .unwrap();
        let new_companion =
            prudent_admission::did_resolver::sign_did_document(document, issuer, &new_secret)
                .unwrap();
        let discovery = |verifier: &Verifier, wire: &[u8]| {
            verifier.verify_cached_did_document(
                issuer,
                revision,
                document,
                wire,
                fixture.clock.decision(),
            )
        };
        let issue_member = |id, did: &DidUri, url: &str, keys, secret| {
            logged_claim(
                MemberVC {
                    vc_id: [id; 16],
                    issuer: did.clone(),
                    subject_pubkey_thumbprint: device.thumbprint(),
                    subject_keys: KeySetBytes::from(&device),
                    capabilities: peer(),
                    valid_from: CUTOVER - 100,
                    valid_until: DEADLINE,
                    status_list_ref: StatusListRef::new(url.to_owned(), 0, 0).unwrap(),
                }
                .encode_payload(),
                CosePurpose::MemberVc,
                keys,
                secret,
                fixture.state.log,
            )
        };
        let link_partner = |id, keys, secret| {
            logged_claim(
                XSiteTC {
                    tc_id: [id; 16],
                    issuer: issuer.clone(),
                    subject: partner_did.clone(),
                    subject_root_pubkeys: KeySetBytes::from(&partner),
                    recognised_capabilities: peer(),
                    valid_from: CUTOVER - 100,
                    valid_until: DEADLINE,
                    status_list_ref: StatusListRef::new(LOCAL_STATUS.to_owned(), 0, 1).unwrap(),
                }
                .encode_payload(),
                CosePurpose::XSiteTrust,
                keys,
                secret,
                fixture.state.log,
            )
        };
        let mut old_member = issue_member(20, issuer, LOCAL_STATUS, &old, &old_secret);
        let mut new_member = issue_member(21, issuer, LOCAL_STATUS, &new, &new_secret);
        let mut partner_member =
            issue_member(22, &partner_did, PARTNER_STATUS, &partner, &partner_secret);
        let mut old_link = link_partner(23, &old, &old_secret);
        let mut new_link = link_partner(24, &new, &new_secret);
        let checkpoint = content::checkpoint(&mut [
            &mut old_member,
            &mut new_member,
            &mut partner_member,
            &mut old_link,
            &mut new_link,
            &mut fixture.proofs.successor,
        ]);
        let folder = tempfile::tempdir().unwrap();
        let note = format!(
            "{ORIGIN}\n{}\n{}\n",
            checkpoint.tree_size,
            STANDARD.encode(checkpoint.root_hash)
        );
        let mut signed = signed_note::Note::new(note.as_bytes(), &[]).unwrap();
        signed.add_sigs(&[&signer]).unwrap();
        let signed = signed.to_bytes();
        corpus_file("checkpoint.note", &signed);
        corpus_file("transition.cbor", &fixture.proofs.encode().unwrap());
        for (name, item) in [
            ("member-before.cbor", &old_member),
            ("member-after.cbor", &new_member),
            ("member-partner.cbor", &partner_member),
            ("link-before.cbor", &old_link),
            ("link-after.cbor", &new_link),
        ] {
            corpus_file(name, &item.encode().unwrap());
        }
        let checkpoint_path = folder.path().join("checkpoint.sqlite");
        CheckpointHistory::initialize(&checkpoint_path, &pin, &signed, CUTOVER / 1000).unwrap();
        let cache = Arc::new(CheckpointHistory::open_existing(&checkpoint_path, pin).unwrap());
        let before = SiteRootLineageFloor {
            epoch: fixture.state.epoch,
            event_id: fixture.state.event_id,
            time_floor_ms: 0,
            conflicting_event: None,
        };
        let path = folder.path().join("root.sqlite");
        let backup = folder.path().join("root-before.sqlite");
        SiteRootLineage::initialize(&path, &fixture.state).unwrap();
        fs::copy(&path, &backup).unwrap();
        let lineage = Arc::new(Mutex::new(
            SiteRootLineage::open_existing(&path, fixture.state.clone(), &before).unwrap(),
        ));
        let original_raw = InMemoryRawStatusProvider::new();
        let original_status = status(
            original_raw.clone(),
            "before",
            (issuer, &old, &old_secret),
            (&partner_did, &partner, &partner_secret),
        );
        let verifier = Verifier::from_site_root_lineage(
            lineage.clone(),
            before.clone(),
            original_status.clone(),
            cache.clone(),
        )
        .unwrap()
        .with_admission_audience(audience());
        let fallback = verifier.for_disaster_mode();
        assert!(fallback.preserves_authority_of(&verifier));
        let without_lineage = Verifier::new(
            verifier.trusted_roots().to_vec(),
            original_status.clone(),
            cache.clone(),
            verifier.checkpoint_log_id(),
        )
        .with_admission_audience(audience());
        assert!(!without_lineage.preserves_authority_of(&verifier));
        let direct = |envelope| {
            VerifierInput::new(
                envelope,
                Scope::admission("mesh.peer").unwrap(),
                fixture.clock.decision(),
            )
        };
        let delegated = |link| {
            let mut input = direct(partner_member.clone());
            input.evidence.chain.push(ChainLink::new(link));
            input
        };
        assert!(discovery(&verifier, &old_companion).is_ok());
        assert!(discovery(&verifier, &new_companion).is_err());
        let earlier = verifier
            .verify(direct(old_member.clone()))
            .unwrap()
            .validity()
            .clone();
        assert!(fallback.verify(direct(old_member.clone())).is_ok());
        assert_eq!(earlier.check_time_async().await.unwrap(), CUTOVER);
        let earlier_membership = Arc::new(
            verifier
                .authenticate_member(
                    &MembershipEvidence::new(old_member.clone()),
                    fixture.clock.decision(),
                )
                .unwrap(),
        );
        assert!(verifier.verify(delegated(old_link.clone())).is_ok());
        assert!(verifier.verify(direct(new_member.clone())).is_err());
        assert!(verifier.verify(delegated(new_link.clone())).is_err());

        let original_rac = rac_fixture(
            "before",
            &verifier,
            &MembershipEvidence::new(old_member.clone()),
            &original_raw,
            &old_secret.ed25519,
            &device_secret.ed25519,
        );
        let original_publication = original_raw.remove(LOCAL_STATUS).unwrap();
        let retained = verifier
            .verify_rac_async(
                original_rac.clone(),
                Arc::clone(&earlier_membership),
                issuer.clone(),
                bounded(CUTOVER + 1),
            )
            .await
            .unwrap();
        assert_eq!(retained.valid_until(), DEADLINE);
        assert_eq!(retained.check_time().unwrap(), CUTOVER + 1);
        assert!(verifier
            .verify_rac(
                &original_rac,
                &earlier_membership,
                issuer,
                bounded(DEADLINE),
            )
            .is_err());
        original_raw.insert(LOCAL_STATUS, original_publication);

        let mut withheld =
            SiteRootLineage::open_existing(&path, fixture.state.clone(), &before).unwrap();
        assert!(withheld
            .verify_and_commit_bundle(&[], cache.as_ref(), fixture.clock.decision())
            .is_err());
        assert!(verifier.verify(direct(old_member.clone())).is_ok());
        drop(withheld);

        let mut store =
            SiteRootLineage::open_existing(&path, fixture.state.clone(), &before).unwrap();
        assert_eq!(
            store
                .verify_and_commit_bundle(
                    &fixture.proofs.encode().unwrap(),
                    cache.as_ref(),
                    fixture.clock.decision()
                )
                .unwrap(),
            SiteRootLineageCommit::Accepted,
        );
        let after = store.floor().unwrap();
        drop(store);
        assert!(matches!(
            discovery(&verifier, &old_companion),
            Err(VerifierError::RootLineage(_))
        ));
        assert!(matches!(
            verifier.verify(direct(old_member.clone())),
            Err(VerifierError::RootLineage(_))
        ));
        assert!(matches!(
            fallback.verify(direct(old_member.clone())),
            Err(VerifierError::RootLineage(_))
        ));
        assert!(matches!(
            earlier.check_time_async().await,
            Err(VerifierError::RootLineage(_))
        ));
        assert!(earlier.check_deadline().is_ok());
        assert!(matches!(
            retained.check_time(),
            Err(VerifierError::RootLineage(_))
        ));
        assert!(verifier
            .verify_rac(
                &original_rac,
                &earlier_membership,
                issuer,
                bounded(CUTOVER + 1),
            )
            .is_err());
        assert!(matches!(
            earlier_membership.check_time(),
            Err(VerifierError::RootLineage(_))
        ));
        assert!(matches!(
            Verifier::from_site_root_lineage(
                lineage.clone(),
                after.clone(),
                original_status,
                cache.clone()
            ),
            Err(VerifierError::RootStatusPin)
        ));

        assert!(SiteRootLineage::open_existing(&backup, fixture.state.clone(), &after).is_err());
        let reopened = Arc::new(Mutex::new(
            SiteRootLineage::open_existing(&path, fixture.state.clone(), &after).unwrap(),
        ));
        let replacement_raw = InMemoryRawStatusProvider::new();
        let replacement_status = status(
            replacement_raw.clone(),
            "after",
            (issuer, &new, &new_secret),
            (&partner_did, &partner, &partner_secret),
        );
        let replacement =
            Verifier::from_site_root_lineage(reopened, after, replacement_status.clone(), cache)
                .unwrap()
                .with_admission_audience(audience());
        assert_eq!(
            replacement
                .verify(direct(new_member.clone()))
                .unwrap()
                .valid_until(),
            DEADLINE
        );
        assert_eq!(
            replacement
                .verify(delegated(new_link))
                .unwrap()
                .valid_until(),
            DEADLINE
        );
        assert!(replacement.verify(direct(old_member)).is_err());
        assert!(replacement.verify(delegated(old_link)).is_err());

        assert!(discovery(&replacement, &new_companion).is_ok());
        assert!(discovery(&replacement, &old_companion).is_err());
        let evidence = MembershipEvidence::new(new_member);
        let new_membership = replacement
            .authenticate_member(&evidence, fixture.clock.decision())
            .unwrap();
        let rotated_rac = rac_fixture(
            "after",
            &replacement,
            &evidence,
            &replacement_raw,
            &new_secret.ed25519,
            &device_secret.ed25519,
        );
        assert!(replacement
            .verify_rac(&rotated_rac, &new_membership, issuer, bounded(CUTOVER + 1))
            .is_ok());
        let clear = replacement_raw.remove(LOCAL_STATUS).unwrap();
        let mut bucket = StatusListBucket::decode_payload(&clear.payload).unwrap();
        bucket.generation += 1;
        bucket.issued_at = CUTOVER;
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(&[0x80]).unwrap();
        bucket.bitstring = gzip.finish().unwrap();
        let revoked = Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &new_secret.ed25519,
        )
        .unwrap();
        corpus_file("status-revoked.cose", &revoked.encode().unwrap());
        replacement_raw.insert(LOCAL_STATUS, revoked);
        replacement_status
            .fetch(issuer, &new_membership.claim().status_list_ref, CUTOVER)
            .unwrap();
        replacement_raw.remove(LOCAL_STATUS);
        assert!(matches!(
            replacement.verify_rac(&rotated_rac, &new_membership, issuer, bounded(CUTOVER + 1)),
            Err(VerifierError::KnownStatusRejected(_))
        ));
    }
}
