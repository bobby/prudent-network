//! ADR-0103: real policy decisions with clocks advanced at source boundaries.
#[path = "support/rac_world.rs"]
mod support;
use prudent_admission::{
    agents::{AgentError, MemberView, PollerConfig, RevocationPoller},
    issuer::rac::{
        CachedChallenge, ChallengeSnapshot, ChallengeStore, ChallengeStoreError,
        InMemoryChallengeStore, NonceMaterial, RacError,
    },
    transparency::{RekorError, STHCache, STHLookup},
    verifier::{StatusBucketProvider, StatusError, Verifier, VerifierError, VerifierInput},
};
use prudent_core::{
    capability::{Scope, ScopeSet},
    clock::{Clock, DecisionTime, DecisionTimeError, FixedClock, IntervalClock, TimeInterval},
    credentials::{CapabilityDelta, DidUri, StatusListRef},
    status_list::StatusListBucket,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use support::{World, LOG, NOW};

// Store callbacks model time spent in a real backend before/after its atomic
// consumption boundary. The production memory store still makes the decision.
struct DelayedStore {
    inner: InMemoryChallengeStore,
    clock: FixedClock,
    target: u64,
    stage: std::sync::atomic::AtomicU8,
}
impl DelayedStore {
    fn delay(&self, stage: u8) {
        if self
            .stage
            .compare_exchange(stage, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.clock.set(self.target);
        }
    }
}
impl ChallengeStore for DelayedStore {
    fn insert(&self, cached: CachedChallenge) -> Result<(), ChallengeStoreError> {
        self.inner.insert(cached)?;
        self.delay(1);
        Ok(())
    }
    fn get(&self, id: &[u8; 16]) -> Result<Option<ChallengeSnapshot>, ChallengeStoreError> {
        let result = self.inner.get(id)?;
        self.delay(2);
        Ok(result)
    }
    fn redeem(
        &self,
        snapshot: &ChallengeSnapshot,
        time: &prudent_core::clock::DecisionTime,
        authority: u64,
    ) -> Result<bool, ChallengeStoreError> {
        self.delay(3);
        let result = self.inner.redeem(snapshot, time, authority)?;
        self.delay(4);
        Ok(result)
    }
    fn evict_expired(&self, now: u64) -> Result<usize, ChallengeStoreError> {
        self.inner.evict_expired(now)
    }
    fn len(&self) -> Result<usize, ChallengeStoreError> {
        self.inner.len()
    }
}

#[test]
fn rac_never_releases_expired_results_and_redemption_rechecks_time_atomically() {
    use prudent_core::reaffirmation::DEFAULT_CHALLENGE_VALIDITY_MS;
    for stage in [1, 2, 3, 4] {
        let w = World::scoped(0);
        let clock = FixedClock::new(NOW);
        let store = Arc::new(DelayedStore {
            inner: InMemoryChallengeStore::new(),
            clock: clock.clone(),
            target: NOW + DEFAULT_CHALLENGE_VALIDITY_MS,
            stage: std::sync::atomic::AtomicU8::new(if stage == 1 { 1 } else { 0 }),
        });
        let server = w.server(store.clone());
        let challenge = server.handle_request(
            &w.request(NOW).encode(),
            &w.evidence,
            NonceMaterial {
                nonce: support::NONCE,
                challenge_id: support::ID,
            },
            clock.decision(),
        );
        if stage == 1 {
            assert!(matches!(
                challenge,
                Err(RacError::DecisionTime(DecisionTimeError::Expired { .. }))
            ));
            continue;
        }
        let challenge = challenge.unwrap();
        let proof = w.proof(&challenge, NOW);
        store.stage.store(stage, Ordering::SeqCst);
        let result =
            server.handle_proof(&proof.encode(), &w.evidence, clock.decision(), [0xC3; 16]);
        assert!(result.is_err(), "stage {stage} released a signed RAC");
        assert_eq!(store.get(&support::ID).unwrap().is_some(), stage != 4,
            "expiry before consumption preserves the challenge; a committed redemption is never resurrected");
    }
}

#[test]
fn regressed_clock_at_redemption_preserves_challenge_for_a_valid_retry() {
    let w = World::scoped(0);
    let clock = FixedClock::new(NOW);
    let store = Arc::new(DelayedStore {
        inner: InMemoryChallengeStore::new(),
        clock: clock.clone(),
        target: NOW - 1,
        stage: std::sync::atomic::AtomicU8::new(0),
    });
    let server = w.server(store.clone());
    let challenge = server
        .handle_request(
            &w.request(NOW).encode(),
            &w.evidence,
            NonceMaterial {
                nonce: support::NONCE,
                challenge_id: support::ID,
            },
            clock.decision(),
        )
        .unwrap();
    let proof = w.proof(&challenge, NOW);
    store.stage.store(3, Ordering::SeqCst);
    assert!(matches!(
        server.handle_proof(&proof.encode(), &w.evidence, clock.decision(), [0xC3; 16]),
        Err(RacError::ChallengeStore(ChallengeStoreError::DecisionTime(
            DecisionTimeError::Regression { .. }
        )))
    ));
    assert!(store.get(&support::ID).unwrap().is_some());
    // Recover the supplied clock after its rejected regressed observation.
    clock.set(NOW + 1);
    let issued = server
        .handle_proof(&proof.encode(), &w.evidence, clock.decision(), [0xC3; 16])
        .unwrap();
    assert_eq!(issued.rac.issued_at, NOW + 1);
    assert!(store.get(&support::ID).unwrap().is_none());
}

#[test]
fn request_store_delay_cannot_release_a_challenge_past_its_original_authority() {
    let mut w = World::scoped(0);
    w.vc.valid_until = NOW + 20;
    w.publish(NOW);
    let clock = FixedClock::new(NOW);
    let store = Arc::new(DelayedStore {
        inner: InMemoryChallengeStore::new(),
        clock: clock.clone(),
        target: NOW + 20,
        stage: std::sync::atomic::AtomicU8::new(1),
    });
    let server = w.server(store.clone());
    // Twenty milliseconds is within request timestamp tolerance; it is the
    // original credential authority, not timestamp skew, that must prevent
    // releasing this now-expired signed challenge after storage returns.
    assert!(
        matches!(server.handle_request(&w.request(NOW).encode(), &w.evidence,
        NonceMaterial { nonce: support::NONCE, challenge_id: support::ID }, clock.decision()),
        Err(RacError::DecisionTime(DecisionTimeError::Expired { valid_until, .. })) if valid_until == NOW + 20)
    );
    assert!(store.get(&support::ID).unwrap().is_some());
}

struct AdvancingSource {
    inner: Arc<dyn StatusBucketProvider>,
    clock: FixedClock,
    target: u64,
    advance_during_known_check: bool,
    armed: AtomicBool,
}
impl StatusBucketProvider for AdvancingSource {
    fn check_known(
        &self,
        references: &prudent_admission::verifier::KnownStatusReferences,
        now: u64,
    ) -> Result<prudent_admission::verifier::KnownStatusCeiling, StatusError> {
        let known = self.inner.check_known(references, now)?;
        if self.advance_during_known_check && self.armed.swap(false, Ordering::SeqCst) {
            self.clock.set(self.target);
        }
        Ok(known)
    }

    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: u64,
    ) -> Result<StatusListBucket, StatusError> {
        let bucket = self.inner.fetch(issuer, reference, now)?;
        if !self.advance_during_known_check && self.armed.swap(false, Ordering::SeqCst) {
            self.clock.set(self.target);
        }
        Ok(bucket)
    }
}
fn source(w: &World, clock: &FixedClock, target: u64) -> Arc<AdvancingSource> {
    Arc::new(AdvancingSource {
        inner: w.source.clone(),
        clock: clock.clone(),
        target,
        advance_during_known_check: false,
        armed: AtomicBool::new(true),
    })
}
fn verifier(w: &World, provider: Arc<dyn StatusBucketProvider>) -> Verifier {
    Verifier::new(vec![w.sites[0].root()], provider, w.cache.clone(), LOG)
}
fn input(w: &World, clock: &FixedClock) -> VerifierInput {
    VerifierInput {
        evidence: w.evidence.clone(),
        required_capability: Scope::admission("mesh.peer").unwrap(),
        time: clock.decision(),
    }
}
fn view(w: &World, valid_until: u64) -> MemberView {
    MemberView {
        vc_id: w.vc.vc_id,
        issuer: w.vc.issuer.clone(),
        subject_pubkey_thumbprint: w.vc.subject_pubkey_thumbprint,
        subject_keys: w.vc.subject_keys.clone(),
        capabilities: w.vc.capabilities.clone(),
        valid_until,
        status_list_ref: w.vc.status_list_ref.clone(),
    }
}

#[test]
fn every_consumed_credential_authority_must_still_cover_the_finished_decision() {
    for kind in ["member", "tc", "group", "delta"] {
        let mut w = World::new(if kind == "tc" {
            1
        } else if kind == "group" {
            2
        } else {
            0
        });
        let deadline = NOW + 20;
        match kind {
            "member" => w.vc.valid_until = deadline,
            "tc" => w.tcs[0].valid_until = deadline,
            "group" => w.groups[0].valid_until = deadline,
            "delta" => w.deltas.push(CapabilityDelta {
                delta_id: [0xD3; 16],
                vc_id_ref: w.vc.vc_id,
                added_capabilities: ScopeSet::default(),
                removed_capabilities: ScopeSet::default(),
                valid_from: NOW - 1,
                valid_until: deadline,
                issuer: w.vc.issuer.clone(),
                status_list_ref: StatusListRef::new(w.vc.status_list_ref.bucket_url.clone(), 0, 11)
                    .unwrap(),
            }),
            _ => unreachable!(),
        }
        w.publish(NOW);
        let clock = FixedClock::new(NOW);
        let verifier = verifier(&w, source(&w, &clock, deadline));
        assert!(
            matches!(verifier.verify(input(&w, &clock)), Err(VerifierError::DecisionTime(DecisionTimeError::Expired { valid_until, .. })) if valid_until == deadline),
            "{kind}"
        );
    }
}

#[derive(Debug)]
struct Bounds {
    earliest: FixedClock,
    latest: FixedClock,
}

impl IntervalClock for Bounds {
    fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        TimeInterval::new(self.earliest.now_ms(), self.latest.now_ms())
    }
}

fn interval_input(w: &World, earliest_ms: u64, latest: FixedClock) -> VerifierInput {
    let mut request = input(w, &latest);
    request.time = DecisionTime::from_interval_clock(Arc::new(Bounds {
        earliest: FixedClock::new(earliest_ms),
        latest,
    }));
    request
}

#[test]
fn membership_checks_both_interval_bounds_for_every_signed_grant() {
    for (hops, grant) in [(0, "member"), (1, "chain"), (2, "group"), (0, "delta")] {
        let mut w = World::new(hops);
        let starts = NOW + 10;
        let expires = NOW + 20;
        match grant {
            "member" => {
                w.vc.valid_from = starts;
                w.vc.valid_until = expires;
            }
            "chain" => {
                w.tcs[0].valid_from = starts;
                w.tcs[0].valid_until = expires;
            }
            "group" => {
                w.groups[0].valid_from = starts;
                w.groups[0].valid_until = expires;
            }
            "delta" => w.deltas.push(CapabilityDelta {
                delta_id: [0xD3; 16],
                vc_id_ref: w.vc.vc_id,
                added_capabilities: ScopeSet::default(),
                removed_capabilities: ScopeSet::default(),
                valid_from: starts,
                valid_until: expires,
                issuer: w.vc.issuer.clone(),
                status_list_ref: StatusListRef::new(w.vc.status_list_ref.bucket_url.clone(), 0, 11)
                    .unwrap(),
            }),
            _ => unreachable!(),
        }
        w.publish(NOW);

        // The time range crosses the start, though its upper endpoint is valid.
        let before = w
            .verifier
            .verify(interval_input(&w, starts - 1, FixedClock::new(starts)));
        // At equality the original authority cannot survive the release boundary.
        let expired = w
            .verifier
            .verify(interval_input(&w, starts, FixedClock::new(expires)));
        assert!(match grant {
            "member" => matches!(before, Err(VerifierError::NotYetValid { .. })),
            "chain" => matches!(before, Err(VerifierError::ChainTemporal { hop: 0 })),
            "group" => matches!(before, Err(VerifierError::FederationGroupTemporal { .. })),
            "delta" => matches!(before, Err(VerifierError::DeltaTemporal { .. })),
            _ => unreachable!(),
        });
        assert!(matches!(
            expired,
            Err(VerifierError::DecisionTime(DecisionTimeError::Expired { valid_until, .. }))
                if valid_until == expires
        ));

        let upper = FixedClock::new(expires - 1);
        let claim = w
            .verifier
            .verify(interval_input(&w, starts, upper.clone()))
            .unwrap();
        assert_eq!(claim.valid_until(), expires);
        assert_eq!(
            claim.check_interval().unwrap(),
            TimeInterval::new(starts, expires - 1).unwrap()
        );
        assert!(matches!(
            claim.check_time(),
            Err(VerifierError::DecisionTime(
                DecisionTimeError::IntervalUnsupported
            ))
        ));
        upper.set(expires);
        assert!(matches!(
            claim.check_interval(),
            Err(VerifierError::DecisionTime(
                DecisionTimeError::Expired { .. }
            ))
        ));
    }
}

#[test]
fn interval_authority_requires_current_status_and_observed_checkpoint() {
    let mut w = World::new(0);
    let read = |w: &World, earliest, latest| {
        w.verifier
            .verify(interval_input(w, earliest, FixedClock::new(latest)))
    };
    assert!(matches!(
        read(&w, NOW - 1, NOW),
        Err(VerifierError::StatusBucket(
            prudent_core::status_list::StatusListBucketError::NotYetValid { .. }
        ))
    ));

    w.seed_checkpoint_observation(NOW / 1000 + 1);
    assert!(matches!(
        read(&w, NOW, NOW + 1000),
        Err(VerifierError::Rekor(RekorError::STHTimeInvalid))
    ));

    age_checkpoint_to_one_second_remaining(&mut w);
    assert!(read(&w, NOW, NOW + 999).is_ok());
    assert!(matches!(
        read(&w, NOW, NOW + 1000),
        Err(VerifierError::DecisionTime(DecisionTimeError::Expired { valid_until, .. }))
            if valid_until == NOW + 1000
    ));
}

#[test]
fn status_expiry_and_clock_regression_during_fetch_do_not_authorize() {
    for end in [
        NOW - 1,
        NOW + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
    ] {
        let w = World::new(0);
        let clock = FixedClock::new(NOW);
        let verifier = verifier(&w, source(&w, &clock, end));
        let result = verifier.verify(input(&w, &clock));
        if end < NOW {
            assert!(matches!(
                result,
                Err(VerifierError::DecisionTime(
                    DecisionTimeError::Regression { .. }
                ))
            ));
        } else {
            assert!(matches!(
                result,
                Err(VerifierError::StatusBucket(
                    prudent_core::status_list::StatusListBucketError::Expired { .. }
                ))
            ));
        }
    }
}

#[test]
fn successful_result_has_the_original_deadline_and_live_clock_lease() {
    let mut w = World::new(0);
    w.vc.valid_until = NOW + 20;
    w.publish(NOW);
    let clock = FixedClock::new(NOW);
    let verifier = verifier(&w, source(&w, &clock, NOW + 10));
    let claim = verifier
        .verify(input(&w, &clock))
        .unwrap()
        .restrict_valid_until(NOW + 500)
        .unwrap();
    assert_eq!(claim.valid_until(), NOW + 20);
    assert_eq!(claim.check_time().unwrap(), NOW + 10);
    clock.set(NOW + 20);
    assert!(matches!(
        claim.check_time(),
        Err(VerifierError::DecisionTime(
            DecisionTimeError::Expired { .. }
        ))
    ));
}

fn age_checkpoint_to_one_second_remaining(w: &mut World) {
    w.seed_checkpoint_observation(
        NOW / 1000 - prudent_admission::transparency::cache::NOMINAL_TTL_SECS + 1,
    );
}

#[test]
fn consumed_checkpoint_expiry_is_checked_after_source_work() {
    let mut w = World::new(1);
    age_checkpoint_to_one_second_remaining(&mut w);
    let clock = FixedClock::new(NOW);
    // Consume the checkpoint through the production verifier, then cross its
    // deadline during the final retained-status lookup.
    let provider = Arc::new(AdvancingSource {
        inner: w.source.clone(),
        clock: clock.clone(),
        target: NOW + 1000,
        advance_during_known_check: true,
        armed: AtomicBool::new(true),
    });
    let verifier = verifier(&w, provider);
    assert!(
        matches!(verifier.verify(input(&w, &clock)), Err(VerifierError::DecisionTime(DecisionTimeError::Expired { valid_until, .. })) if valid_until == NOW + 1000)
    );
}

#[test]
fn a_new_checkpoint_does_not_extend_an_already_verified_result() {
    let mut w = World::new(0);
    age_checkpoint_to_one_second_remaining(&mut w);
    let clock = FixedClock::new(NOW);
    let verifier = verifier(&w, w.source.clone());
    let claim = verifier.verify(input(&w, &clock)).unwrap();
    // A separate observation has a different tree size and root.
    let mut checkpoint = w.cache.latest(&LOG, NOW / 1000).unwrap();
    checkpoint.observed_at = NOW / 1000 + 1;
    checkpoint.tree_size += 1;
    checkpoint.root_hash = [0x71; 32];
    w.cache.advance(&LOG, checkpoint).unwrap();
    clock.set(NOW + 1000);
    assert!(matches!(
        w.cache.lookup(&LOG, (NOW + 1000) / 1000),
        STHLookup::Fresh(..)
    ));
    assert!(claim.check_time().is_err());
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn asynchronous_verification_uses_the_live_decision_clock() {
    let mut w = World::new(0);
    w.vc.valid_until = NOW + 20;
    w.publish(NOW);
    let clock = FixedClock::new(NOW);
    let verifier = verifier(&w, source(&w, &clock, NOW + 20));
    assert!(matches!(
        verifier.verify_async(input(&w, &clock)).await,
        Err(VerifierError::DecisionTime(
            DecisionTimeError::Expired { .. }
        ))
    ));
}

#[test]
fn poll_publication_culls_members_expiring_during_fetch_and_retains_latest_without_receivers() {
    let w = World::new(0);
    let clock = FixedClock::new(NOW);
    let provider = source(&w, &clock, NOW + 20);
    provider.armed.store(false, Ordering::SeqCst);
    let (poller, rx) = RevocationPoller::new(
        provider.clone(),
        PollerConfig::default(),
        Arc::new(clock.clone()),
    );
    poller.register_member(view(&w, NOW + 20)).unwrap();
    let first = poller.tick(clock.decision()).unwrap();
    assert_eq!(first.members.len(), 1);
    provider.armed.store(true, Ordering::SeqCst);
    drop(rx);
    let second = poller.tick(clock.decision()).unwrap();
    assert!(second.members.is_empty());
    assert!(second
        .revoked_thumbprints
        .contains(&w.vc.subject_pubkey_thumbprint));
    assert_eq!(second.now_ms, NOW + 20);
    assert_eq!(poller.subscribe().borrow().generation, 2);
}

#[test]
fn failed_poll_time_check_publishes_nothing_and_keeps_generation() {
    let w = World::new(0);
    let clock = FixedClock::new(NOW);
    let provider = source(&w, &clock, NOW - 1);
    provider.armed.store(false, Ordering::SeqCst);
    let (poller, mut rx) = RevocationPoller::new(
        provider.clone(),
        PollerConfig::default(),
        Arc::new(clock.clone()),
    );
    poller.register_member(view(&w, w.vc.valid_until)).unwrap();
    poller.tick(clock.decision()).unwrap();
    rx.borrow_and_update();
    provider.armed.store(true, Ordering::SeqCst);
    assert!(matches!(
        poller.tick(clock.decision()),
        Err(AgentError::DecisionTime(
            DecisionTimeError::Regression { .. }
        ))
    ));
    assert!(!rx.has_changed().unwrap());
    assert_eq!(rx.borrow().generation, 1);
    assert_eq!(rx.borrow().members.len(), 1);
}

#[test]
fn independent_tick_cannot_publish_before_the_last_committed_observation_time() {
    let w = World::new(0);
    let clock = FixedClock::new(NOW);
    let provider = source(&w, &clock, NOW + 20);
    let (poller, mut rx) =
        RevocationPoller::new(provider, PollerConfig::default(), Arc::new(clock.clone()));
    poller.register_member(view(&w, w.vc.valid_until)).unwrap();
    assert_eq!(poller.tick(clock.decision()).unwrap().now_ms, NOW + 20);
    rx.borrow_and_update();
    // Source history observed NOW; publication observed NOW+20 after that I/O.
    // A new operation at NOW+10 passes source history but must not roll back
    // the independently committed poll publication.
    clock.set(NOW + 10);
    assert!(
        matches!(poller.tick(clock.decision()), Err(AgentError::DecisionTime(DecisionTimeError::Regression { now, last })) if now == NOW + 10 && last == NOW + 20)
    );
    assert!(!rx.has_changed().unwrap());
    assert_eq!(rx.borrow().generation, 1);
    clock.set(NOW + 21);
    assert_eq!(poller.tick(clock.decision()).unwrap().generation, 2);
}

#[cfg(not(madsim))]
#[test]
fn simultaneous_ticks_commit_unique_generations_and_retain_the_latest_state() {
    let w = World::new(0);
    let clock = FixedClock::new(NOW);
    let (poller, rx) = RevocationPoller::new(
        w.source.clone(),
        PollerConfig::default(),
        Arc::new(clock.clone()),
    );
    poller.register_member(view(&w, w.vc.valid_until)).unwrap();
    drop(rx);
    let ready = Arc::new(std::sync::Barrier::new(8));
    let mut workers = Vec::new();
    for _ in 0..8 {
        let (poller, clock, ready) = (poller.clone(), clock.clone(), ready.clone());
        workers.push(std::thread::spawn(move || {
            ready.wait();
            poller.tick(clock.decision()).unwrap().generation
        }));
    }
    let mut generations: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    generations.sort_unstable();
    assert_eq!(generations, (1..=8).collect::<Vec<_>>());
    assert_eq!(poller.subscribe().borrow().generation, 8);
}
