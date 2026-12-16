//! Signed status freshness and monotonic observations through production APIs.
#[path = "support/rac_world.rs"]
mod support;
use prudent_admission::{
    agents::{FixedClock, MemberView, PollerConfig, RevocationPoller},
    issuer::rac::{ChallengeStore, InMemoryChallengeStore},
    verifier::{
        InMemoryRawStatusProvider, RawStatusBucketProvider, SignedStatusProvider,
        StatusBucketProvider, StatusError, StatusRollback, VerifierError,
    },
};
use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, StatusListRef},
    identity::{derive_keyset_from_seed, SecretKeyBundle},
    status_list::{StatusListBucket, StatusListBucketError, MAX_BUCKET_VALIDITY_MS},
};
use std::{collections::HashMap, io::Write as _, sync::Arc};
use support::{World, ID, NOW};
const URL: &str = "https://site.example/status/opaque";
struct Source {
    raw: InMemoryRawStatusProvider,
    signed: SignedStatusProvider<InMemoryRawStatusProvider>,
    key: SecretKeyBundle,
}
fn gzip(bits: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(bits).unwrap();
    gz.finish().unwrap()
}
impl Source {
    fn new() -> Self {
        let (keys, key) = derive_keyset_from_seed([0xA6; 32]);
        let raw = InMemoryRawStatusProvider::new();
        let signed = SignedStatusProvider::new(
            raw.clone(),
            prudent_admission::verifier::StatusHistory::in_memory(HashMap::from([(
                Self::issuer(),
                keys.ed25519,
            )])),
        );
        Self { raw, signed, key }
    }
    fn issuer() -> DidUri {
        DidUri::new("did:web:site.example").unwrap()
    }
    fn bucket(generation: u64, bits: u8) -> StatusListBucket {
        StatusListBucket {
            bucket: 0,
            bucket_url: URL.into(),
            issuer_did: Self::issuer(),
            size: 8,
            frozen: false,
            issued_at: NOW,
            valid_until: NOW + 60_000,
            generation,
            bitstring: gzip(&[bits]),
        }
    }
    fn publish(&self, bucket: &StatusListBucket) {
        self.raw.insert(
            &bucket.bucket_url,
            Ed25519Envelope::sign(
                bucket.encode_payload(),
                CosePurpose::StatusBucket,
                &self.key.ed25519,
            )
            .unwrap(),
        );
    }
    fn fetch(&self, now: u64) -> Result<StatusListBucket, StatusError> {
        self.signed.fetch(
            &Self::issuer(),
            &StatusListRef::new(URL, 0, 0).unwrap(),
            now,
        )
    }
}
#[test]
fn signed_interval_is_half_open_and_cache_reads_do_not_refresh_it() {
    let s = Source::new();
    s.publish(&Source::bucket(0, 0));
    assert!(matches!(
        s.fetch(NOW - 1),
        Err(StatusError::InvalidBucket(
            StatusListBucketError::NotYetValid { .. }
        ))
    ));
    s.fetch(NOW).unwrap();
    s.fetch(NOW + 59_999).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            s.fetch(NOW + 60_000),
            Err(StatusError::InvalidBucket(
                StatusListBucketError::Expired { .. }
            ))
        ));
    }
    let mut fresh = Source::bucket(1, 0);
    fresh.issued_at = NOW + 60_000;
    fresh.valid_until = NOW + 120_000;
    s.publish(&fresh);
    assert_eq!(s.fetch(NOW + 60_000).unwrap().generation, 1);
}
#[test]
fn signed_empty_reversed_and_overlong_intervals_are_not_decodable() {
    let s = Source::new();
    for end in [NOW - 1, NOW, NOW + MAX_BUCKET_VALIDITY_MS + 1] {
        let mut b = Source::bucket(0, 0);
        b.valid_until = end;
        s.publish(&b);
        assert!(matches!(
            StatusListBucket::decode_payload(&b.encode_payload()),
            Err(StatusListBucketError::InvalidValidity)
        ));
        assert!(s.fetch(NOW).is_err());
    }
    let mut b = Source::bucket(0, 0);
    b.valid_until = NOW + MAX_BUCKET_VALIDITY_MS;
    s.publish(&b);
    s.fetch(NOW).unwrap();
}
#[test]
fn accepted_revocation_cannot_be_rolled_back_or_cleared() {
    let s = Source::new();
    s.publish(&Source::bucket(4, 0x80));
    s.fetch(NOW).unwrap();
    s.publish(&Source::bucket(3, 0));
    assert!(matches!(
        s.fetch(NOW),
        Err(StatusError::Rollback(StatusRollback::Generation))
    ));
    s.publish(&Source::bucket(5, 0));
    assert!(matches!(
        s.fetch(NOW),
        Err(StatusError::Rollback(StatusRollback::RevocationCleared))
    ));
    s.publish(&Source::bucket(5, 0xC0));
    assert!(s.fetch(NOW).unwrap().is_revoked(0).unwrap());
}
#[test]
fn same_generation_cannot_change_even_only_the_expiry_or_compression() {
    let s = Source::new();
    let b = Source::bucket(4, 0);
    s.publish(&b);
    s.fetch(NOW).unwrap();
    for change in 0..3 {
        let mut changed = b.clone();
        match change {
            0 => changed.valid_until += 1,
            1 => changed.frozen = true,
            _ => {
                changed.bitstring[4] = 1;
            }
        }
        s.publish(&changed);
        assert!(matches!(
            s.fetch(NOW),
            Err(StatusError::Rollback(StatusRollback::Equivocation))
        ));
    }
    s.publish(&b);
    s.fetch(NOW).unwrap();
}
#[test]
fn publication_observation_size_and_freeze_are_monotonic() {
    for expected in [
        StatusRollback::PublicationTime,
        StatusRollback::ObservationTime,
        StatusRollback::Size,
        StatusRollback::Unfreeze,
    ] {
        let s = Source::new();
        let mut previous = Source::bucket(4, 0);
        previous.frozen = true;
        s.publish(&previous);
        s.fetch(NOW + 1).unwrap();
        let mut changed = previous.clone();
        changed.generation += 1;
        let mut now = NOW + 1;
        match expected {
            StatusRollback::PublicationTime => changed.issued_at -= 1,
            StatusRollback::ObservationTime => now -= 1,
            StatusRollback::Size => {
                changed.size = 16;
                changed.bitstring = gzip(&[0, 0]);
            }
            StatusRollback::Unfreeze => changed.frozen = false,
            _ => unreachable!(),
        }
        s.publish(&changed);
        assert!(matches!(s.fetch(now),Err(StatusError::Rollback(actual)) if actual==expected));
        s.publish(&previous);
        s.fetch(NOW + 2).unwrap();
    }
}
#[test]
fn rejected_future_or_expired_refresh_does_not_advance_history() {
    for future in [false, true] {
        let s = Source::new();
        s.publish(&Source::bucket(4, 0x80));
        s.fetch(NOW).unwrap();
        let mut rejected = Source::bucket(100, 0x80);
        if future {
            rejected.issued_at = NOW + 1;
            rejected.valid_until = NOW + 60_001;
        } else {
            rejected.issued_at = NOW - 60_000;
            rejected.valid_until = NOW;
        }
        s.publish(&rejected);
        assert!(s.fetch(NOW).is_err());
        s.publish(&Source::bucket(5, 0x80));
        assert_eq!(s.fetch(NOW).unwrap().generation, 5);
    }
}
#[test]
fn unrelated_signed_reference_cannot_consume_history() {
    let s = Source::new();
    s.publish(&Source::bucket(4, 0));
    s.fetch(NOW).unwrap();
    let mut candidate = Source::bucket(100, 0x80);
    candidate.bucket = 1;
    s.publish(&candidate);
    assert!(matches!(
        s.fetch(NOW),
        Err(StatusError::BucketMismatch { .. })
    ));
    s.publish(&Source::bucket(5, 0));
    s.fetch(NOW).unwrap();
    // A malformed compressed publication must not consume a generation.
    let mut invalid = Source::bucket(100, 0x80);
    invalid.bitstring = vec![0xFF];
    s.publish(&invalid);
    assert!(s.fetch(NOW).is_err());
    s.publish(&Source::bucket(6, 0));
    s.fetch(NOW).unwrap();
}
#[test]
fn cloned_provider_shares_observations_and_time_floor() {
    let s = Source::new();
    let clone = s.signed.clone();
    s.publish(&Source::bucket(4, 0));
    s.fetch(NOW + 2).unwrap();
    assert!(matches!(
        clone.fetch(
            &Source::issuer(),
            &StatusListRef::new(URL, 0, 0).unwrap(),
            NOW + 1
        ),
        Err(StatusError::Rollback(StatusRollback::ObservationTime))
    ));
    s.publish(&Source::bucket(3, 0));
    assert!(matches!(
        clone.fetch(
            &Source::issuer(),
            &StatusListRef::new(URL, 0, 0).unwrap(),
            NOW + 2
        ),
        Err(StatusError::Rollback(StatusRollback::Generation))
    ));
}
fn change_world_bucket(
    world: &World,
    reference: &StatusListRef,
    issuer: usize,
    change: impl FnOnce(&mut StatusListBucket),
) {
    let env = world.raw.fetch_envelope(&reference.bucket_url).unwrap();
    let mut b = StatusListBucket::decode_payload(&env.payload).unwrap();
    b.generation += 1;
    change(&mut b);
    world.raw.insert(
        &reference.bucket_url,
        Ed25519Envelope::sign(
            b.encode_payload(),
            CosePurpose::StatusBucket,
            &world.sites[issuer].secret.ed25519,
        )
        .unwrap(),
    );
}
#[test]
fn every_member_chain_and_group_status_expiry_is_mandatory() {
    for selected in 0..4 {
        let world = World::new(2);
        world
            .verifier
            .authenticate_member(
                &world.evidence,
                prudent_core::clock::FixedClock::new(NOW).decision(),
            )
            .unwrap();
        let (reference, issuer) = match selected {
            0 => (&world.vc.status_list_ref, 2),
            1 => (&world.tcs[0].status_list_ref, 0),
            2 => (&world.tcs[1].status_list_ref, 1),
            _ => (&world.groups[0].status_list_ref, 0),
        };
        change_world_bucket(&world, reference, issuer, |b| b.valid_until = NOW + 1);
        let error = world
            .verifier
            .authenticate_member(
                &world.evidence,
                prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            )
            .unwrap_err();
        match (selected, error) {
            (0, VerifierError::StatusBucket(StatusListBucketError::Expired { .. })) => (),
            (
                1 | 2,
                VerifierError::ChainStatusBucket {
                    hop,
                    source: StatusListBucketError::Expired { .. },
                },
            ) => assert_eq!(hop, selected - 1),
            (
                3,
                VerifierError::FederationGroupStatusBucket {
                    source: StatusListBucketError::Expired { .. },
                    ..
                },
            ) => (),
            (_, other) => panic!("wrong freshness gate: {other}"),
        }
    }
}
#[test]
fn rac_original_and_current_authority_include_status_expiry() {
    for shorter in [false, true] {
        let world = World::scoped(0);
        change_world_bucket(&world, &world.vc.status_list_ref, 0, |b| {
            b.valid_until = NOW + 10
        });
        let store = Arc::new(InMemoryChallengeStore::new());
        let server = world.server(store.clone());
        let challenge = world.challenge(&server, NOW);
        assert_eq!(
            World::decode_challenge(&challenge).authority_valid_until,
            NOW + 10
        );
        let proof = world.proof(&challenge, NOW);
        change_world_bucket(&world, &world.vc.status_list_ref, 0, |b| {
            b.valid_until = NOW + if shorter { 5 } else { 100 }
        });
        let rac = server
            .handle_proof(
                &proof.encode(),
                &world.evidence,
                prudent_core::clock::FixedClock::new(NOW + 1).decision(),
                [0x74; 16],
            )
            .unwrap();
        assert_eq!(rac.rac.valid_until, NOW + if shorter { 5 } else { 10 });
        assert!(store.get(&ID).unwrap().is_none());
    }
}
#[test]
fn expiry_between_rac_messages_preserves_challenge_for_a_valid_refresh() {
    let world = World::scoped(0);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let challenge = world.challenge(&server, NOW);
    let proof = world.proof(&challenge, NOW);
    change_world_bucket(&world, &world.vc.status_list_ref, 0, |b| {
        b.valid_until = NOW + 1
    });
    assert!(server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16]
        )
        .is_err());
    assert!(store.get(&ID).unwrap().is_some());
    change_world_bucket(&world, &world.vc.status_list_ref, 0, |b| {
        b.valid_until = NOW + 100
    });
    server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
            [0; 16],
        )
        .unwrap();
}
#[test]
fn expired_poller_tick_does_not_publish_and_fresh_generation_recovers() {
    let s = Source::new();
    s.publish(&Source::bucket(0, 0));
    let world = World::new(0);
    let (poller, mut rx) = RevocationPoller::new(
        Arc::new(s.signed.clone()),
        PollerConfig::default(),
        Arc::new(FixedClock::new(NOW)),
    );
    poller
        .register_member(MemberView {
            vc_id: world.vc.vc_id,
            issuer: Source::issuer(),
            subject_pubkey_thumbprint: world.vc.subject_pubkey_thumbprint,
            subject_keys: world.vc.subject_keys.clone(),
            capabilities: world.vc.capabilities.clone(),
            valid_until: NOW + 120_000,
            status_list_ref: StatusListRef::new(URL, 0, 0).unwrap(),
        })
        .unwrap();
    let first = poller
        .tick(prudent_core::clock::FixedClock::new(NOW).decision())
        .unwrap();
    rx.borrow_and_update();
    assert!(poller
        .tick(prudent_core::clock::FixedClock::new(NOW + 60_000).decision())
        .is_err());
    assert!(!rx.has_changed().unwrap());
    assert_eq!(rx.borrow().generation, first.generation);
    let mut b = Source::bucket(1, 0x80);
    b.issued_at = NOW + 60_000;
    b.valid_until = NOW + 120_000;
    s.publish(&b);
    let second = poller
        .tick(prudent_core::clock::FixedClock::new(NOW + 60_000).decision())
        .unwrap();
    assert!(second.members.is_empty());
    assert_eq!(second.revoked_thumbprints.len(), 1);
    assert_eq!(second.generation, first.generation + 1);
}

#[test]
fn history_count_and_byte_caps_fail_without_evicting_known_revocations() {
    use prudent_admission::verifier::status::{
        MAX_STATUS_HISTORY_BYTES, MAX_TRACKED_STATUS_BUCKETS,
    };
    for byte_cap in [false, true] {
        let s = Source::new();
        let mut initial = Source::bucket(4, 0x80);
        if byte_cap {
            initial.size = prudent_core::status_list::MAX_BUCKET_SIZE;
            let mut bits = vec![0; initial.size as usize / 8];
            bits[0] = 0x80;
            initial.bitstring = gzip(&bits);
        }
        let count = if byte_cap {
            MAX_STATUS_HISTORY_BYTES / (initial.size as usize / 8)
        } else {
            MAX_TRACKED_STATUS_BUCKETS
        };
        for n in 0..count {
            let mut b = initial.clone();
            b.bucket_url = format!("{URL}/{n}");
            s.publish(&b);
            s.signed
                .fetch(
                    &Source::issuer(),
                    &StatusListRef::new(&b.bucket_url, 0, 0).unwrap(),
                    NOW,
                )
                .unwrap();
        }
        let mut overflow = initial.clone();
        overflow.bucket_url = format!("{URL}/overflow");
        s.publish(&overflow);
        assert!(matches!(
            s.signed.fetch(
                &Source::issuer(),
                &StatusListRef::new(&overflow.bucket_url, 0, 0).unwrap(),
                NOW
            ),
            Err(StatusError::HistoryFull)
        ));
        // An existing record still updates at capacity; old revocations survive.
        let mut next = initial.clone();
        next.bucket_url = format!("{URL}/0");
        next.generation += 1;
        s.publish(&next);
        s.signed
            .fetch(
                &Source::issuer(),
                &StatusListRef::new(&next.bucket_url, 0, 0).unwrap(),
                NOW,
            )
            .unwrap();
        next.generation -= 1;
        s.publish(&next);
        assert!(matches!(
            s.signed.fetch(
                &Source::issuer(),
                &StatusListRef::new(&next.bucket_url, 0, 0).unwrap(),
                NOW
            ),
            Err(StatusError::Rollback(StatusRollback::Generation))
        ));
    }
}
#[derive(Clone)]
struct QueuedSource(Arc<std::sync::Mutex<std::collections::VecDeque<Ed25519Envelope>>>);
impl RawStatusBucketProvider for QueuedSource {
    fn fetch_envelope(&self, _: &str) -> Result<Ed25519Envelope, StatusError> {
        self.0
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| StatusError::Transport("empty fixture queue".into()))
    }
}
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn concurrent_observations_leave_the_highest_accepted_generation() {
    let s = Source::new();
    let queue = QueuedSource(Arc::new(std::sync::Mutex::new(
        std::collections::VecDeque::new(),
    )));
    let signed = Arc::new(SignedStatusProvider::new(
        queue.clone(),
        prudent_admission::verifier::StatusHistory::in_memory(HashMap::from([(
            Source::issuer(),
            s.key.public_keys().ed25519,
        )])),
    ));
    for n in 0..16 {
        queue.0.lock().unwrap().push_back(
            Ed25519Envelope::sign(
                Source::bucket(n, 0x80).encode_payload(),
                CosePurpose::StatusBucket,
                &s.key.ed25519,
            )
            .unwrap(),
        );
    }
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let provider = signed.clone();
        tasks.push(tokio::spawn(async move {
            provider.fetch(
                &Source::issuer(),
                &StatusListRef::new(URL, 0, 0).unwrap(),
                NOW,
            )
        }));
    }
    let mut highest = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(b) => highest = highest.max(b.generation),
            Err(StatusError::Rollback(StatusRollback::Generation)) => {}
            Err(other) => panic!("unexpected observation result: {other}"),
        }
    }
    assert_eq!(highest, 15);
    for (n, accepted) in [(14, false), (16, true)] {
        queue.0.lock().unwrap().push_back(
            Ed25519Envelope::sign(
                Source::bucket(n, 0x80).encode_payload(),
                CosePurpose::StatusBucket,
                &s.key.ed25519,
            )
            .unwrap(),
        );
        assert_eq!(
            signed
                .fetch(
                    &Source::issuer(),
                    &StatusListRef::new(URL, 0, 0).unwrap(),
                    NOW
                )
                .is_ok(),
            accepted
        );
    }
}
#[cfg(not(madsim))]
#[test]
fn real_concurrent_equivocations_accept_exactly_one_payload() {
    let s = Source::new();
    let queue = QueuedSource(Arc::new(std::sync::Mutex::new(
        std::collections::VecDeque::new(),
    )));
    for bits in 0..8 {
        queue.0.lock().unwrap().push_back(
            Ed25519Envelope::sign(
                Source::bucket(4, bits).encode_payload(),
                CosePurpose::StatusBucket,
                &s.key.ed25519,
            )
            .unwrap(),
        );
    }
    let signed = Arc::new(SignedStatusProvider::new(
        queue,
        prudent_admission::verifier::StatusHistory::in_memory(HashMap::from([(
            Source::issuer(),
            s.key.public_keys().ed25519,
        )])),
    ));
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut workers = Vec::new();
    for _ in 0..8 {
        let p = signed.clone();
        let b = barrier.clone();
        workers.push(std::thread::spawn(move || {
            b.wait();
            p.fetch(
                &Source::issuer(),
                &StatusListRef::new(URL, 0, 0).unwrap(),
                NOW,
            )
        }));
    }
    let mut accepted = 0;
    for worker in workers {
        match worker.join().unwrap() {
            Ok(_) => accepted += 1,
            Err(StatusError::Rollback(StatusRollback::Equivocation)) => {}
            Err(other) => panic!("unexpected result: {other}"),
        }
    }
    assert_eq!(accepted, 1);
}

/// Simulate a custom authenticated cache that mistakenly checks at its own old
/// observation time. The consuming verifier must still check the caller's now.
struct WrongTimeCache {
    inner: SignedStatusProvider<InMemoryRawStatusProvider>,
    checked_at: u64,
}
impl StatusBucketProvider for WrongTimeCache {
    fn check_known(
        &self,
        references: &prudent_admission::verifier::KnownStatusReferences,
        now: u64,
    ) -> Result<prudent_admission::verifier::KnownStatusCeiling, StatusError> {
        self.inner.check_known(references, now)
    }

    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        _: u64,
    ) -> Result<StatusListBucket, StatusError> {
        self.inner.fetch(issuer, reference, self.checked_at)
    }
}
#[test]
fn typed_provider_cannot_omit_consumption_time_checks() {
    for future in [false, true] {
        let w = World::new(0);
        change_world_bucket(&w, &w.vc.status_list_ref, 0, |b| {
            b.issued_at = if future { NOW + 1 } else { NOW - 1000 };
            b.valid_until = if future { NOW + 1000 } else { NOW };
        });
        let provider = Arc::new(WrongTimeCache {
            inner: SignedStatusProvider::new(
                w.raw.clone(),
                prudent_admission::verifier::StatusHistory::in_memory(HashMap::from([(
                    w.sites[0].did.clone(),
                    w.sites[0].secret.public_keys().ed25519,
                )])),
            ),
            checked_at: if future { NOW + 1 } else { NOW - 1 },
        });
        let verifier = prudent_admission::verifier::Verifier::new(
            vec![w.sites[0].root()],
            provider.clone(),
            w.cache.clone(),
            support::LOG,
        );
        let result = verifier.authenticate_member(
            &w.evidence,
            prudent_core::clock::FixedClock::new(NOW).decision(),
        );
        if future {
            assert!(matches!(
                result,
                Err(VerifierError::StatusBucket(
                    StatusListBucketError::NotYetValid { .. }
                ))
            ));
        } else {
            assert!(matches!(
                result,
                Err(VerifierError::StatusBucket(
                    StatusListBucketError::Expired { .. }
                ))
            ));
        }
        let (poller, rx) = RevocationPoller::new(
            provider,
            PollerConfig::default(),
            Arc::new(FixedClock::new(NOW)),
        );
        poller
            .register_member(MemberView {
                vc_id: w.vc.vc_id,
                issuer: w.vc.issuer.clone(),
                subject_pubkey_thumbprint: w.vc.subject_pubkey_thumbprint,
                subject_keys: w.vc.subject_keys.clone(),
                capabilities: w.vc.capabilities.clone(),
                valid_until: w.vc.valid_until,
                status_list_ref: w.vc.status_list_ref.clone(),
            })
            .unwrap();
        assert!(poller
            .tick(prudent_core::clock::FixedClock::new(NOW).decision())
            .is_err());
        assert_eq!(rx.borrow().generation, 0);
    }
}

#[test]
fn locked_signed_vectors_preserve_revocations_through_rejected_and_fresh_updates() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/status-list");
    let read =
        |name: &str| Ed25519Envelope::decode(&std::fs::read(root.join(name)).unwrap()).unwrap();
    let (keys, _) = derive_keyset_from_seed([0x50; 32]);
    let issuer = DidUri::new("did:web:site-a.example").unwrap();
    let reference = StatusListRef::new("https://site-a.example/opaque-status", 7, 0).unwrap();
    let raw = InMemoryRawStatusProvider::new();
    let provider = SignedStatusProvider::new(
        raw.clone(),
        prudent_admission::verifier::StatusHistory::in_memory(HashMap::from([(
            issuer.clone(),
            keys.ed25519,
        )])),
    );
    let at = 1_700_000_000_000;
    raw.insert(&reference.bucket_url, read("positive/bucket-revoked.cbor"));
    assert!(provider
        .fetch(&issuer, &reference, at)
        .unwrap()
        .is_revoked(0)
        .unwrap());
    raw.insert(
        &reference.bucket_url,
        read("negative/bucket-cleared-revocation.cbor"),
    );
    assert!(matches!(
        provider.fetch(&issuer, &reference, at),
        Err(StatusError::Rollback(StatusRollback::RevocationCleared))
    ));
    raw.insert(&reference.bucket_url, read("positive/bucket-valid.cbor"));
    assert!(matches!(
        provider.fetch(&issuer, &reference, at),
        Err(StatusError::Rollback(StatusRollback::Generation))
    ));
    raw.insert(
        &reference.bucket_url,
        read("positive/bucket-refreshed.cbor"),
    );
    let fresh = provider
        .fetch(&issuer, &reference, at + MAX_BUCKET_VALIDITY_MS)
        .unwrap();
    assert_eq!(fresh.generation, 2);
    assert!(fresh.is_revoked(0).unwrap());
}
