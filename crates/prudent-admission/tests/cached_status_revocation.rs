//! ADR-0106: cached liveness consults retained local authority status.
#[path = "support/rac_world.rs"]
mod support;

use prudent_admission::{
    issuer::rac::InMemoryChallengeStore,
    verifier::{
        AuthenticatedMembership, KnownStatusCeiling, KnownStatusRef, KnownStatusReferences,
        RawStatusBucketProvider, StatusBucketProvider, StatusError, Verifier, VerifierError,
        VerifierInput, MAX_KNOWN_STATUS_REFERENCES,
    },
};
use prudent_core::{
    capability::{Scope, ScopeSet},
    clock::{DecisionTimeError, FixedClock},
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{CapabilityDelta, DidUri, StatusListRef},
    status_list::StatusListBucket,
};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use support::{World, LOG, NOW};

const DELTA_URL: &str = "https://site2.example/delta-status";

fn world() -> World {
    let mut w = World::scoped(2);
    w.deltas.push(CapabilityDelta {
        delta_id: [0xD6; 16],
        vc_id_ref: w.vc.vc_id,
        issuer: w.vc.issuer.clone(),
        added_capabilities: ScopeSet::new(),
        removed_capabilities: ScopeSet::new(),
        valid_from: NOW - 1,
        valid_until: NOW + 86_400_000,
        status_list_ref: StatusListRef::new(DELTA_URL, 0, 11).unwrap(),
    });
    w.publish_status(&w.deltas[0].status_list_ref, 2, None, NOW);
    w.publish(NOW);
    w
}

fn queries(w: &World) -> Vec<KnownStatusRef> {
    let mut out = vec![KnownStatusRef {
        issuer: w.vc.issuer.clone(),
        reference: w.vc.status_list_ref.clone(),
    }];
    out.extend(w.tcs.iter().map(|tc| KnownStatusRef {
        issuer: tc.issuer.clone(),
        reference: tc.status_list_ref.clone(),
    }));
    out.extend(w.deltas.iter().map(|delta| KnownStatusRef {
        issuer: delta.issuer.clone(),
        reference: delta.status_list_ref.clone(),
    }));
    out.extend(w.groups.iter().map(|group| KnownStatusRef {
        issuer: group.issuer.clone(),
        reference: group.status_list_ref.clone(),
    }));
    out
}

fn cached(
    w: &World,
    verifier: &Verifier,
    clock: &FixedClock,
) -> (Arc<AuthenticatedMembership>, Ed25519Envelope) {
    let server = w.server(Arc::new(InMemoryChallengeStore::new()));
    let challenge = w.challenge(&server, NOW);
    let issued = server
        .handle_proof(
            &w.proof(&challenge, NOW).encode(),
            &w.evidence,
            FixedClock::new(NOW).decision(),
            [0x66; 16],
        )
        .unwrap();
    let member = verifier
        .authenticate_member(&w.evidence, clock.decision())
        .unwrap();
    (Arc::new(member), issued.envelope)
}

fn observe_revoked(w: &World, query: &KnownStatusRef, now: u64) {
    let signer = w
        .sites
        .iter()
        .position(|site| site.did == query.issuer)
        .unwrap();
    w.publish_status(
        &query.reference,
        signer,
        Some(query.reference.bucket_index),
        now,
    );
    w.source
        .signed
        .fetch(&query.issuer, &query.reference, now)
        .unwrap();
}

fn refresh(w: &World, query: &KnownStatusRef, now: u64, until: u64) {
    let env = w.raw.fetch_envelope(&query.reference.bucket_url).unwrap();
    let mut bucket = StatusListBucket::decode_payload(&env.payload).unwrap();
    bucket.generation += 1;
    bucket.issued_at = now;
    bucket.valid_until = until;
    let key = &w
        .sites
        .iter()
        .find(|site| site.did == query.issuer)
        .unwrap()
        .secret
        .ed25519;
    w.raw.insert(
        &query.reference.bucket_url,
        Ed25519Envelope::sign(bucket.encode_payload(), CosePurpose::StatusBucket, key).unwrap(),
    );
    w.source
        .signed
        .fetch(&query.issuer, &query.reference, now)
        .unwrap();
}

#[test]
fn every_cached_authority_reference_blocks_rac_after_a_local_revocation() {
    for index in 0..5 {
        let w = world();
        let clock = FixedClock::new(NOW);
        let (member, rac) = cached(&w, &w.verifier, &clock);
        let query = queries(&w).remove(index);
        clock.set(NOW + 1);
        observe_revoked(&w, &query, NOW + 1);
        w.source.fail.store(true, Ordering::SeqCst);
        let result = w
            .verifier
            .verify_rac(&rac, &member, &w.sites[0].did, clock.decision());
        let Err(VerifierError::KnownStatusRejected(StatusError::KnownRevoked(actual))) = result
        else {
            panic!("reference {index}: {result:?}")
        };
        assert_eq!(actual.issuer, query.issuer);
        assert_eq!(actual.reference.bucket_url, query.reference.bucket_url);
        assert_eq!(actual.reference.bucket, query.reference.bucket);
        assert_eq!(actual.reference.bucket_index, query.reference.bucket_index);
    }
}

#[test]
fn offline_liveness_needs_no_raw_source_and_never_claims_an_unobserved_update() {
    let w = world();
    let clock = FixedClock::new(NOW);
    let (member, rac) = cached(&w, &w.verifier, &clock);
    let refs = queries(&w);
    // A newer remote publication is not yet locally authenticated/observed.
    w.publish_status(
        &refs[0].reference,
        2,
        Some(refs[0].reference.bucket_index),
        NOW + 1,
    );
    w.source.fail.store(true, Ordering::SeqCst);
    clock.set(NOW + 1);
    w.verifier
        .verify_rac(&rac, &member, &w.sites[0].did, clock.decision())
        .unwrap();
    // Even direct RawStatusBucketProvider access would now fail. Retained facts
    // still suffice within the original positive authority/RAC deadlines.
    for query in &refs {
        w.raw.remove(&query.reference.bucket_url);
    }
    w.verifier
        .verify_rac(&rac, &member, &w.sites[0].did, clock.decision())
        .unwrap();
}

#[test]
fn retained_shorter_expiry_tightens_results_and_refresh_never_extends_old_leases() {
    let w = world();
    let clock = FixedClock::new(NOW);
    let (member, rac) = cached(&w, &w.verifier, &clock);
    let delta = queries(&w).remove(3);
    refresh(&w, &delta, NOW + 1, NOW + 20);
    clock.set(NOW + 1);
    let short = w
        .verifier
        .verify_rac(&rac, &member, &w.sites[0].did, clock.decision())
        .unwrap();
    assert_eq!(short.valid_until(), NOW + 20);
    clock.set(NOW + 20);
    assert!(
        matches!(w.verifier.verify_rac(&rac, &member, &w.sites[0].did, clock.decision()),
        Err(VerifierError::DecisionTime(DecisionTimeError::Expired { valid_until, .. })) if valid_until == NOW + 20)
    );
    refresh(&w, &delta, NOW + 21, NOW + 3_600_000 * 3);
    clock.set(NOW + 21);
    assert!(
        short.check_time().is_err(),
        "a new source cannot revive this old result"
    );
    let fresh = w
        .verifier
        .verify_rac(&rac, &member, &w.sites[0].did, clock.decision())
        .unwrap();
    let signed = prudent_core::credentials::Rac::decode_from_envelope(&rac).unwrap();
    assert_eq!(
        fresh.valid_until(),
        signed.valid_until.min(member.authority_valid_until())
    );
}

#[test]
fn expired_retained_revocations_are_not_discarded_or_revalidated_as_fresh() {
    let w = world();
    let clock = FixedClock::new(NOW);
    let (member, rac) = cached(&w, &w.verifier, &clock);
    let query = queries(&w).remove(3);
    refresh(&w, &query, NOW + 1, NOW + 20);
    observe_revoked(&w, &query, NOW + 2);
    // Keep the newly revoked signed publication's short deadline.
    refresh(&w, &query, NOW + 3, NOW + 20);
    clock.set(NOW + 30);
    w.raw.remove(&query.reference.bucket_url);
    w.source.fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.verifier
            .verify_rac(&rac, &member, &w.sites[0].did, clock.decision()),
        Err(VerifierError::KnownStatusRejected(
            StatusError::KnownRevoked(_)
        ))
    ));
}

#[test]
fn validated_reference_lists_enforce_count_and_field_caps_before_storage() {
    assert!(matches!(
        KnownStatusReferences::new(vec![]),
        Err(StatusError::KnownReferenceCount(0))
    ));
    let query = KnownStatusRef {
        issuer: DidUri::new("did:web:test.example").unwrap(),
        reference: StatusListRef::new("https://test.example/status", 0, 0).unwrap(),
    };
    assert!(matches!(
        KnownStatusReferences::new(vec![query.clone(); MAX_KNOWN_STATUS_REFERENCES + 1]),
        Err(StatusError::KnownReferenceCount(_))
    ));
    assert_eq!(
        KnownStatusReferences::new(vec![query.clone(); MAX_KNOWN_STATUS_REFERENCES])
            .unwrap()
            .as_slice()
            .len(),
        MAX_KNOWN_STATUS_REFERENCES
    );
    let mut oversized = query;
    oversized.reference.bucket_url = "x".repeat(prudent_core::credentials::MAX_BUCKET_URL_LEN + 1);
    assert!(matches!(
        KnownStatusReferences::new(vec![oversized]),
        Err(StatusError::ReferenceTooLong(_))
    ));
}

#[test]
fn retained_queries_bind_full_identity_and_query_only_the_selected_bit() {
    let w = world();
    let clock = FixedClock::new(NOW);
    let _cached = cached(&w, &w.verifier, &clock);
    let query = queries(&w).remove(0);
    observe_revoked(&w, &query, NOW);
    let mut other = query.clone();
    other.reference.bucket_index = 8;
    let refs = KnownStatusReferences::new(vec![other]).unwrap();
    assert!(
        w.source
            .signed
            .check_known(&refs, NOW)
            .unwrap()
            .valid_until()
            > NOW
    );
    for field in ["issuer", "url", "bucket", "index"] {
        let mut wrong = query.clone();
        match field {
            "issuer" => wrong.issuer = w.sites[0].did.clone(),
            "url" => wrong.reference.bucket_url.push_str("-other"),
            "bucket" => wrong.reference.bucket += 1,
            _ => wrong.reference.bucket_index = 32,
        }
        let result = w
            .source
            .signed
            .check_known(&KnownStatusReferences::new(vec![wrong]).unwrap(), NOW);
        assert!(matches!(
            (field, result),
            (
                "index",
                Err(StatusError::InvalidBucket(
                    prudent_core::status_list::StatusListBucketError::IndexOutOfRange { .. }
                ))
            ) | (
                "issuer" | "url" | "bucket",
                Err(StatusError::MissingObservation(_))
            )
        ));
    }
}

#[test]
fn new_decision_context_cannot_regress_below_a_retained_observation_floor() {
    let w = world();
    let clock = FixedClock::new(NOW);
    let (member, rac) = cached(&w, &w.verifier, &clock);
    refresh(&w, &queries(&w)[4], NOW + 10, NOW + 3_600_000);
    assert!(matches!(
        w.verifier.verify_rac(
            &rac,
            &member,
            &w.sites[0].did,
            FixedClock::new(NOW + 1).decision()
        ),
        Err(VerifierError::KnownStatusRejected(StatusError::Rollback(
            prudent_admission::verifier::StatusRollback::ObservationTime
        )))
    ));
    w.verifier
        .verify_rac(
            &rac,
            &member,
            &w.sites[0].did,
            FixedClock::new(NOW + 20).decision(),
        )
        .unwrap();
}

#[cfg(all(feature = "durable-status", unix, not(madsim)))]
#[test]
fn cached_rac_reads_a_revocation_committed_by_an_independent_sql_connection() {
    use prudent_admission::verifier::{SignedStatusProvider, StatusHistory, StatusHistoryId};
    let w = world();
    let clock = FixedClock::new(NOW);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("known.sqlite");
    let id = StatusHistoryId::new([0xC6; 32]).unwrap();
    StatusHistory::initialize(&path, id).unwrap();
    let pins = || {
        w.sites
            .iter()
            .map(|s| (s.did.clone(), s.secret.ed25519.verifying_key()))
            .collect()
    };
    let provider = Arc::new(SignedStatusProvider::new(
        w.raw.clone(),
        StatusHistory::open_existing(&path, id, pins()).unwrap(),
    ));
    let verifier = Verifier::new(vec![w.sites[0].root()], provider, w.cache.clone(), LOG)
        .with_admission_audience(support::rac_audience());
    let (member, rac) = cached(&w, &verifier, &clock);
    let disaster = verifier.with_retained_status(w.cache.clone());
    assert!(disaster
        .authenticate_member(&w.evidence, clock.decision())
        .is_ok());
    let writer = SignedStatusProvider::new(
        w.raw.clone(),
        StatusHistory::open_existing(&path, id, pins()).unwrap(),
    );
    let query = queries(&w).remove(3);
    w.publish_status(
        &query.reference,
        2,
        Some(query.reference.bucket_index),
        NOW + 1,
    );
    writer
        .fetch(&query.issuer, &query.reference, NOW + 1)
        .unwrap();
    for entry in queries(&w) {
        w.raw.remove(&entry.reference.bucket_url);
    }
    clock.set(NOW + 1);
    assert!(matches!(
        verifier.verify_rac(&rac, &member, &w.sites[0].did, clock.decision()),
        Err(VerifierError::KnownStatusRejected(
            StatusError::KnownRevoked(_)
        ))
    ));
    assert!(matches!(
        disaster.authenticate_member(&w.evidence, clock.decision()),
        Err(VerifierError::DeltaRevoked { .. })
    ));
    let reopened = Arc::new(SignedStatusProvider::new(
        w.raw.clone(),
        StatusHistory::open_existing(&path, id, pins()).unwrap(),
    ));
    let restored = Verifier::new(vec![w.sites[0].root()], reopened, w.cache.clone(), LOG)
        .with_admission_audience(support::rac_audience())
        .with_retained_status(w.cache.clone());
    assert!(matches!(
        restored.authenticate_member(&w.evidence, clock.decision()),
        Err(VerifierError::DeltaRevoked { .. })
    ));
}

struct ControlledSource {
    inner: Arc<support::Source>,
    fail: AtomicBool,
    advance: AtomicU64,
    clock: FixedClock,
}
impl StatusBucketProvider for ControlledSource {
    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: u64,
    ) -> Result<StatusListBucket, StatusError> {
        self.inner.fetch(issuer, reference, now)
    }
    fn check_known(
        &self,
        refs: &KnownStatusReferences,
        now: u64,
    ) -> Result<KnownStatusCeiling, StatusError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StatusError::HistoryUnavailable);
        }
        let out = self.inner.check_known(refs, now)?;
        let advance = self.advance.swap(0, Ordering::SeqCst);
        if advance != 0 {
            self.clock.set(advance);
        }
        Ok(out)
    }
}

fn controlled(w: &World, clock: &FixedClock) -> (Arc<ControlledSource>, Verifier) {
    let source = Arc::new(ControlledSource {
        inner: w.source.clone(),
        fail: AtomicBool::new(false),
        advance: AtomicU64::new(0),
        clock: clock.clone(),
    });
    let verifier = Verifier::new(
        vec![w.sites[0].root()],
        source.clone(),
        w.cache.clone(),
        LOG,
    )
    .with_admission_audience(support::rac_audience());
    (source, verifier)
}

#[test]
fn failed_local_queries_never_fall_back_to_source_or_cached_success() {
    let w = world();
    let clock = FixedClock::new(NOW);
    let (source, verifier) = controlled(&w, &clock);
    let (member, rac) = cached(&w, &verifier, &clock);
    source.fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        verifier.verify_rac(&rac, &member, &w.sites[0].did, clock.decision()),
        Err(VerifierError::KnownStatusRejected(
            StatusError::HistoryUnavailable
        ))
    ));
    source.fail.store(false, Ordering::SeqCst);
    verifier
        .verify_rac(&rac, &member, &w.sites[0].did, clock.decision())
        .unwrap();
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn sync_and_async_rac_paths_recheck_clock_after_local_history_io() {
    for asynchronous in [false, true] {
        for regression in [false, true] {
            let w = world();
            let clock = FixedClock::new(NOW);
            let (source, verifier) = controlled(&w, &clock);
            let (member, rac) = cached(&w, &verifier, &clock);
            let until = prudent_core::credentials::Rac::decode_from_envelope(&rac)
                .unwrap()
                .valid_until;
            source
                .advance
                .store(if regression { NOW - 1 } else { until }, Ordering::SeqCst);
            let time = clock.decision();
            let result = if asynchronous {
                verifier
                    .verify_rac_async(rac, member, w.sites[0].did.clone(), time)
                    .await
            } else {
                verifier.verify_rac(&rac, &member, &w.sites[0].did, time)
            };
            assert!(matches!(
                (regression, result),
                (
                    true,
                    Err(VerifierError::DecisionTime(
                        DecisionTimeError::Regression { .. }
                    ))
                ) | (
                    false,
                    Err(VerifierError::DecisionTime(
                        DecisionTimeError::Expired { .. }
                    ))
                )
            ));
        }
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn async_rac_success_and_known_revocation_use_the_same_cached_context() {
    let w = world();
    let clock = FixedClock::new(NOW);
    let (member, rac) = cached(&w, &w.verifier, &clock);
    w.verifier
        .verify_rac_async(
            rac.clone(),
            member.clone(),
            w.sites[0].did.clone(),
            clock.decision(),
        )
        .await
        .unwrap();
    let foreign = Verifier::new(
        vec![w.sites[0].root()],
        w.source.clone(),
        w.cache.clone(),
        LOG,
    )
    .with_admission_audience(support::rac_audience());
    assert!(matches!(
        foreign
            .verify_rac_async(
                rac.clone(),
                member.clone(),
                w.sites[0].did.clone(),
                clock.decision()
            )
            .await,
        Err(VerifierError::MembershipContextMismatch)
    ));
    let mut oversized = rac.clone();
    oversized.payload = vec![0; prudent_core::reaffirmation::MAX_REAFFIRM_MESSAGE_BYTES + 1];
    assert!(matches!(
        w.verifier
            .verify_rac_async(
                oversized,
                member.clone(),
                w.sites[0].did.clone(),
                clock.decision()
            )
            .await,
        Err(VerifierError::EvidenceTooLarge("RAC payload"))
    ));
    observe_revoked(&w, &queries(&w)[4], NOW);
    assert!(matches!(
        w.verifier
            .verify_rac_async(rac, member, w.sites[0].did.clone(), clock.decision())
            .await,
        Err(VerifierError::KnownStatusRejected(
            StatusError::KnownRevoked(_)
        ))
    ));
}

struct ObservingSource {
    inner: Arc<support::Source>,
    raw: prudent_admission::verifier::InMemoryRawStatusProvider,
    query: KnownStatusRef,
    revoked: Ed25519Envelope,
    trigger: String,
    armed: AtomicBool,
}
impl StatusBucketProvider for ObservingSource {
    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: u64,
    ) -> Result<StatusListBucket, StatusError> {
        let bucket = self.inner.fetch(issuer, reference, now)?;
        if reference.bucket_url == self.trigger && self.armed.swap(false, Ordering::SeqCst) {
            self.raw
                .insert(&self.query.reference.bucket_url, self.revoked.clone());
            self.inner
                .signed
                .fetch(&self.query.issuer, &self.query.reference, now)?;
        }
        Ok(bucket)
    }
    fn check_known(
        &self,
        refs: &KnownStatusReferences,
        now: u64,
    ) -> Result<KnownStatusCeiling, StatusError> {
        self.inner.check_known(refs, now)
    }
}

#[test]
fn full_authentication_rechecks_an_earlier_reference_after_a_later_fetch() {
    let w = world();
    let query = queries(&w).remove(0);
    let original = w.raw.fetch_envelope(&query.reference.bucket_url).unwrap();
    w.publish_status(&query.reference, 2, Some(query.reference.bucket_index), NOW);
    let revoked = w.raw.fetch_envelope(&query.reference.bucket_url).unwrap();
    w.raw.insert(&query.reference.bucket_url, original);
    let source = Arc::new(ObservingSource {
        inner: w.source.clone(),
        raw: w.raw.clone(),
        query,
        revoked,
        trigger: w.groups[0].status_list_ref.bucket_url.clone(),
        armed: AtomicBool::new(true),
    });
    let verifier = Verifier::new(vec![w.sites[0].root()], source, w.cache.clone(), LOG)
        .with_admission_audience(support::rac_audience());
    let result = verifier.verify(VerifierInput {
        evidence: w.evidence.clone(),
        required_capability: Scope::admission("mesh.peer").unwrap(),
        time: FixedClock::new(NOW).decision(),
    });
    assert!(matches!(
        result,
        Err(VerifierError::KnownStatusRejected(
            StatusError::KnownRevoked(_)
        ))
    ));
}
