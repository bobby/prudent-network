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
