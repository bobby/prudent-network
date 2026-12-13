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
        log: LogId([19; 32]),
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
                .verify_and_commit_bundle(&wire, &fixture.cache, fixture.clock.decision())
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
