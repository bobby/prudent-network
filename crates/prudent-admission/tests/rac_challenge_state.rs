//! ADR-0099: production request/proof APIs and the actual bounded backend.
//! These fixtures isolate challenge state; full membership authorization and
//! signed freshness remain #63/#80 and are not established by this suite.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use prudent_admission::issuer::rac::{
    CachedChallenge, ChallengeSnapshot, ChallengeStore, ChallengeStoreError,
    InMemoryChallengeStore, InMemoryMemberKeyStore, MemberKeyEntry, NonceMaterial, RacError,
    RacServer, MAX_RETAINED_CHALLENGES,
};
use prudent_core::codec::CosePurpose;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::derive_keyset_from_seed;
use prudent_core::reaffirmation::{
    proof_signing_input, ReAffirmChallenge, ReAffirmProof, ReAffirmRequest,
    DEFAULT_CHALLENGE_VALIDITY_MS, DEFAULT_RAC_VALIDITY_MS,
};

const NOW: u64 = 1_700_500_000_000;
const VC_ID: [u8; 16] = [0x11; 16];
const ID: [u8; 16] = [0x22; 16];
const NONCE: [u8; 16] = [0x33; 16];

struct Fixture {
    server: RacServer,
    members: Arc<InMemoryMemberKeyStore>,
    member: SigningKey,
    entry: MemberKeyEntry,
    request: ReAffirmRequest,
}

impl Fixture {
    fn new(store: Arc<dyn ChallengeStore>) -> Self {
        let site_did = DidUri::new("did:web:site.example").unwrap();
        let (keys, secret) = derive_keyset_from_seed([0x44; 32]);
        let entry = MemberKeyEntry {
            member_ed25519_pub: keys.ed25519,
            status_list_ref: StatusListRef::new("https://site.example/status", 0, 0).unwrap(),
            subject_pubkey_thumbprint: keys.thumbprint(),
        };
        let request = ReAffirmRequest {
            vc_id: VC_ID,
            subject_pubkey_thumbprint: keys.thumbprint(),
            member_timestamp: NOW,
            target_site_did: site_did.clone(),
        };
        let members = Arc::new(InMemoryMemberKeyStore::new());
        members.insert(VC_ID, entry.clone());
        let server = RacServer::new(
            site_did,
            SigningKey::from_bytes(&[0x55; 32]),
            store,
            members.clone(),
        );
        Self {
            server,
            members,
            member: secret.ed25519.clone(),
            entry,
            request,
        }
    }

    fn challenge(&self, now: u64) -> ReAffirmChallenge {
        let mut req = self.request.clone();
        req.member_timestamp = now;
        let envelope = self
            .server
            .handle_request(
                &req.encode(),
                NonceMaterial {
                    nonce: NONCE,
                    challenge_id: ID,
                },
                now,
            )
            .unwrap();
        envelope
            .verify(
                CosePurpose::ReaffirmationChallenge,
                &self.server.site_verifying_key(),
            )
            .unwrap();
        ReAffirmChallenge::decode_from_envelope(&envelope).unwrap()
    }

    fn proof(&self, challenge: &ReAffirmChallenge) -> ReAffirmProof {
        let digest = proof_signing_input(
            &challenge.nonce,
            challenge.site_timestamp,
            &VC_ID,
            self.server.site_did(),
        );
        ReAffirmProof {
            challenge_id: challenge.challenge_id,
            nonce_echo: challenge.nonce,
            site_timestamp_echo: challenge.site_timestamp,
            vc_id: VC_ID,
            member_sig: self.member.sign(&digest).to_bytes(),
        }
    }

    fn redeem(&self, proof: &ReAffirmProof, now: u64) {
        let issued = self
            .server
            .handle_proof(&proof.encode(), now, [0x66; 16])
            .unwrap();
        assert_eq!(issued.rac.vc_id_ref, VC_ID);
        assert_eq!(issued.rac.issued_at, now);
        assert_eq!(issued.rac.valid_until, now + DEFAULT_RAC_VALIDITY_MS);
        issued
            .envelope
            .verify(
                CosePurpose::Reaffirmation,
                &self.server.site_verifying_key(),
            )
            .unwrap();
        assert!(matches!(
            self.server.handle_proof(&proof.encode(), now, [0x77; 16]),
            Err(RacError::ChallengeNotFound)
        ));
    }
}

fn cached() -> CachedChallenge {
    CachedChallenge {
        challenge_id: ID,
        nonce: NONCE,
        site_timestamp_ms: NOW,
        valid_until_ms: NOW + DEFAULT_CHALLENGE_VALIDITY_MS,
        vc_id: VC_ID,
    }
}

#[test]
fn invalid_proof_fields_preserve_a_legitimate_challenge() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let f = Fixture::new(store.clone());
    let challenge = f.challenge(NOW);
    let proof = f.proof(&challenge);
    for case in 0..5 {
        let mut bad = proof.clone();
        match case {
            0 => bad.nonce_echo[0] ^= 1,
            1 => bad.site_timestamp_echo += 1,
            2 => bad.vc_id[0] ^= 1,
            3 => bad.member_sig[0] ^= 1,
            _ => bad.challenge_id[0] ^= 1,
        }
        let error = f
            .server
            .handle_proof(&bad.encode(), NOW + 1, [0; 16])
            .unwrap_err();
        assert!(matches!(
            (case, error),
            (0, RacError::NonceEchoMismatch)
                | (1, RacError::SiteTimestampEchoMismatch)
                | (2, RacError::VcIdMismatch)
                | (3, RacError::MemberSignatureFailed)
                | (4, RacError::ChallengeNotFound)
        ));
        assert!(
            store.get(&ID).unwrap().is_some(),
            "case {case} consumed challenge"
        );
        assert_eq!(store.len().unwrap(), 1);
    }
    f.redeem(&proof, NOW + 2);
}

#[test]
fn malformed_and_oversized_proofs_do_not_consume() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let f = Fixture::new(store.clone());
    let proof = f.proof(&f.challenge(NOW));
    for bytes in [vec![0xff], vec![0; 4097]] {
        assert!(matches!(
            f.server.handle_proof(&bytes, NOW, [0; 16]),
            Err(RacError::ProofDecode(_))
        ));
        assert!(store.get(&ID).unwrap().is_some());
    }
    f.redeem(&proof, NOW);
}

#[test]
fn missing_or_changed_member_key_does_not_consume() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let f = Fixture::new(store.clone());
    let proof = f.proof(&f.challenge(NOW));
    f.members.remove(&VC_ID);
    assert!(matches!(
        f.server.handle_proof(&proof.encode(), NOW, [0; 16]),
        Err(RacError::MemberNotKnown)
    ));
    assert!(store.get(&ID).unwrap().is_some());
    let mut changed = f.entry.clone();
    changed.member_ed25519_pub = SigningKey::from_bytes(&[0x88; 32]).verifying_key();
    f.members.insert(VC_ID, changed);
    assert!(matches!(
        f.server.handle_proof(&proof.encode(), NOW, [0; 16]),
        Err(RacError::MemberSignatureFailed)
    ));
    assert!(store.get(&ID).unwrap().is_some());
    f.members.insert(VC_ID, f.entry.clone());
    f.redeem(&proof, NOW);
}

#[test]
fn future_challenge_and_exact_expiry_reject_without_consuming() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let f = Fixture::new(store.clone());
    let challenge = f.challenge(NOW);
    let proof = f.proof(&challenge);
    assert!(matches!(
        f.server.handle_proof(&proof.encode(), NOW - 1, [0; 16]),
        Err(RacError::ClockBeforeChallenge { .. })
    ));
    assert!(store.get(&ID).unwrap().is_some());
    for now in [challenge.valid_until, challenge.valid_until + 1] {
        assert!(matches!(
            f.server.handle_proof(&proof.encode(), now, [0; 16]),
            Err(RacError::ChallengeExpired { .. })
        ));
        assert!(store.get(&ID).unwrap().is_some());
    }
    assert_eq!(f.server.tick_evict(challenge.valid_until).unwrap(), 1);
    assert!(store.get(&ID).unwrap().is_none());
    assert!(matches!(
        f.server
            .handle_proof(&proof.encode(), challenge.valid_until, [0; 16]),
        Err(RacError::ChallengeNotFound)
    ));
}

#[test]
fn final_millisecond_is_valid_and_tombstone_expires_at_the_deadline() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let f = Fixture::new(store.clone());
    let challenge = f.challenge(NOW);
    f.redeem(&f.proof(&challenge), challenge.valid_until - 1);
    assert!(store.get(&ID).unwrap().is_none());
    assert_eq!(
        store.len().unwrap(),
        1,
        "redeemed nonce/ID must remain retained"
    );
    assert_eq!(f.server.tick_evict(challenge.valid_until - 1).unwrap(), 0);
    assert_eq!(f.server.tick_evict(challenge.valid_until).unwrap(), 1);
    assert!(store.is_empty().unwrap());
}

#[test]
fn duplicate_request_ids_and_nonces_never_overwrite_the_original() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let f = Fixture::new(store.clone());
    let proof = f.proof(&f.challenge(NOW));
    for redeemed in [false, true] {
        for (id, nonce, expected) in [
            (ID, [0x99; 16], ChallengeStoreError::DuplicateId),
            ([0x99; 16], NONCE, ChallengeStoreError::DuplicateNonce),
        ] {
            let err = f
                .server
                .handle_request(
                    &f.request.encode(),
                    NonceMaterial {
                        nonce,
                        challenge_id: id,
                    },
                    NOW,
                )
                .unwrap_err();
            assert!(matches!(err, RacError::ChallengeStore(ref error) if *error == expected));
            assert_eq!(store.len().unwrap(), 1);
        }
        if !redeemed {
            f.redeem(&proof, NOW);
        }
    }
}

#[test]
fn capacity_rejection_preserves_active_and_redeemed_records_then_recovers() {
    let store = Arc::new(InMemoryChallengeStore::with_capacity(1).unwrap());
    let f = Fixture::new(store.clone());
    let challenge = f.challenge(NOW);
    let proof = f.proof(&challenge);
    for redeemed in [false, true] {
        assert!(matches!(
            f.server.handle_request(
                &f.request.encode(),
                NonceMaterial {
                    nonce: [1; 16],
                    challenge_id: [2; 16]
                },
                NOW
            ),
            Err(RacError::ChallengeStore(ChallengeStoreError::AtCapacity))
        ));
        assert_eq!(store.len().unwrap(), 1);
        if !redeemed {
            f.redeem(&proof, NOW);
        }
    }
    assert_eq!(f.server.tick_evict(challenge.valid_until).unwrap(), 1);
    let next = f.challenge(challenge.valid_until);
    f.redeem(&f.proof(&next), next.site_timestamp);
}

#[test]
fn challenge_and_rac_deadline_overflow_preserve_state() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let f = Fixture::new(store.clone());
    let mut req = f.request.clone();
    req.member_timestamp = u64::MAX - DEFAULT_CHALLENGE_VALIDITY_MS + 1;
    assert!(matches!(
        f.server.handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: NONCE,
                challenge_id: ID
            },
            req.member_timestamp
        ),
        Err(RacError::DeadlineOverflow)
    ));
    assert!(store.is_empty().unwrap());
    let now = u64::MAX - DEFAULT_RAC_VALIDITY_MS + 1;
    let challenge = f.challenge(now);
    let proof = f.proof(&challenge);
    assert!(matches!(
        f.server.handle_proof(&proof.encode(), now, [0; 16]),
        Err(RacError::DeadlineOverflow)
    ));
    assert!(store.get(&ID).unwrap().is_some());
}

#[test]
fn stale_or_altered_snapshots_cannot_redeem_replacement_records() {
    let store = InMemoryChallengeStore::new();
    store.insert(cached()).unwrap();
    let original = store.get(&ID).unwrap().unwrap();
    for field in 0..6 {
        let mut changed = original.clone();
        match field {
            0 => changed.cached.challenge_id[0] ^= 1,
            1 => changed.cached.nonce[0] ^= 1,
            2 => changed.cached.vc_id[0] ^= 1,
            3 => changed.cached.site_timestamp_ms += 1,
            4 => changed.cached.valid_until_ms += 1,
            _ => changed.revision += 1,
        }
        assert!(!store.redeem(&changed).unwrap());
        assert!(store.get(&ID).unwrap().is_some());
    }
    store.evict_expired(original.cached.valid_until_ms).unwrap();
    store.insert(cached()).unwrap(); // deliberately byte-identical replacement
    let replacement = store.get(&ID).unwrap().unwrap();
    assert_ne!(replacement.revision, original.revision);
    assert!(!store.redeem(&original).unwrap());
    assert!(store.get(&ID).unwrap().is_some());
    assert!(store.redeem(&replacement).unwrap());
    assert!(!store.redeem(&replacement).unwrap());
}

#[test]
fn absolute_resource_bound_rejects_growth_without_losing_existing_state() {
    assert!(matches!(
        InMemoryChallengeStore::with_capacity(0),
        Err(ChallengeStoreError::InvalidCapacity)
    ));
    assert!(matches!(
        InMemoryChallengeStore::with_capacity(MAX_RETAINED_CHALLENGES + 1),
        Err(ChallengeStoreError::InvalidCapacity)
    ));
    let store = InMemoryChallengeStore::new();
    for n in 0..MAX_RETAINED_CHALLENGES {
        let mut c = cached();
        c.challenge_id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        c.nonce[..8].copy_from_slice(&(n as u64).to_be_bytes());
        store.insert(c).unwrap();
    }
    assert_eq!(store.len().unwrap(), MAX_RETAINED_CHALLENGES);
    assert_eq!(store.insert(cached()), Err(ChallengeStoreError::AtCapacity));
    assert_eq!(
        store
            .evict_expired(NOW + DEFAULT_CHALLENGE_VALIDITY_MS - 1)
            .unwrap(),
        0
    );
    assert_eq!(store.len().unwrap(), MAX_RETAINED_CHALLENGES);
    assert_eq!(
        store
            .evict_expired(NOW + DEFAULT_CHALLENGE_VALIDITY_MS)
            .unwrap(),
        MAX_RETAINED_CHALLENGES
    );
    store.insert(cached()).unwrap();
    assert!(store.redeem(&store.get(&ID).unwrap().unwrap()).unwrap());
}

// Inject failures at backend boundaries; the production server must propagate
// them without releasing a response or burning a legitimate challenge.
#[derive(Default)]
struct InjectedStore {
    inner: InMemoryChallengeStore,
    failure: AtomicU8,
    replace_on_redeem: AtomicBool,
}

impl ChallengeStore for InjectedStore {
    fn insert(&self, cached: CachedChallenge) -> Result<(), ChallengeStoreError> {
        if self.failure.load(Ordering::SeqCst) == 1 {
            return Err(ChallengeStoreError::Poisoned);
        }
        self.inner.insert(cached)
    }
    fn get(&self, id: &[u8; 16]) -> Result<Option<ChallengeSnapshot>, ChallengeStoreError> {
        if self.failure.load(Ordering::SeqCst) == 2 {
            return Err(ChallengeStoreError::Poisoned);
        }
        self.inner.get(id)
    }
    fn redeem(&self, snapshot: &ChallengeSnapshot) -> Result<bool, ChallengeStoreError> {
        if self.failure.load(Ordering::SeqCst) == 3 {
            return Err(ChallengeStoreError::Poisoned);
        }
        if self.replace_on_redeem.swap(false, Ordering::SeqCst) {
            self.inner.evict_expired(snapshot.cached.valid_until_ms)?;
            self.inner.insert(snapshot.cached.clone())?;
        }
        self.inner.redeem(snapshot)
    }
    fn evict_expired(&self, now: u64) -> Result<usize, ChallengeStoreError> {
        if self.failure.load(Ordering::SeqCst) == 4 {
            return Err(ChallengeStoreError::Poisoned);
        }
        self.inner.evict_expired(now)
    }
    fn len(&self) -> Result<usize, ChallengeStoreError> {
        self.inner.len()
    }
}

#[test]
fn server_propagates_store_failures_without_losing_challenges() {
    let store = Arc::new(InjectedStore::default());
    let f = Fixture::new(store.clone());
    store.failure.store(1, Ordering::SeqCst);
    assert!(matches!(
        f.server.handle_request(
            &f.request.encode(),
            NonceMaterial {
                nonce: NONCE,
                challenge_id: ID
            },
            NOW
        ),
        Err(RacError::ChallengeStore(ChallengeStoreError::Poisoned))
    ));
    assert!(store.inner.is_empty().unwrap());
    store.failure.store(0, Ordering::SeqCst);
    let proof = f.proof(&f.challenge(NOW));
    for failure in [2, 3] {
        store.failure.store(failure, Ordering::SeqCst);
        assert!(matches!(
            f.server.handle_proof(&proof.encode(), NOW, [0; 16]),
            Err(RacError::ChallengeStore(ChallengeStoreError::Poisoned))
        ));
        assert!(store.inner.get(&ID).unwrap().is_some());
    }
    store.failure.store(4, Ordering::SeqCst);
    assert!(matches!(
        f.server.tick_evict(NOW),
        Err(RacError::ChallengeStore(ChallengeStoreError::Poisoned))
    ));
    assert!(store.inner.get(&ID).unwrap().is_some());
    store.failure.store(0, Ordering::SeqCst);
    f.redeem(&proof, NOW);
}

#[test]
fn server_rejects_a_lost_redemption_without_consuming_the_replacement() {
    let store = Arc::new(InjectedStore::default());
    let f = Fixture::new(store.clone());
    let proof = f.proof(&f.challenge(NOW));
    store.replace_on_redeem.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.server.handle_proof(&proof.encode(), NOW, [0; 16]),
        Err(RacError::ChallengeChanged)
    ));
    assert!(store.inner.get(&ID).unwrap().is_some());
    f.redeem(&proof, NOW);
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn concurrent_snapshot_workers_redeem_at_most_once() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let f = Fixture::new(store.clone());
    f.challenge(NOW); // actual production issuance, not hand-populated state
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let Some(snapshot) = store.get(&ID).unwrap() else {
                return false;
            };
            tokio::task::yield_now().await;
            store.redeem(&snapshot).unwrap()
        }));
    }
    let mut successes = 0;
    for task in tasks {
        successes += usize::from(task.await.unwrap());
    }
    assert_eq!(successes, 1);
    assert!(store.get(&ID).unwrap().is_none());
    assert_eq!(store.len().unwrap(), 1);
}

#[cfg(not(madsim))]
#[test]
fn concurrent_production_proofs_release_exactly_one_signed_rac() {
    // Force all workers past non-consuming lookup before any can redeem.
    use std::sync::Barrier;
    struct BarrierStore {
        inner: InMemoryChallengeStore,
        barrier: Barrier,
    }
    impl ChallengeStore for BarrierStore {
        fn insert(&self, c: CachedChallenge) -> Result<(), ChallengeStoreError> {
            self.inner.insert(c)
        }
        fn get(&self, id: &[u8; 16]) -> Result<Option<ChallengeSnapshot>, ChallengeStoreError> {
            let snapshot = self.inner.get(id)?;
            self.barrier.wait();
            Ok(snapshot)
        }
        fn redeem(&self, s: &ChallengeSnapshot) -> Result<bool, ChallengeStoreError> {
            self.inner.redeem(s)
        }
        fn evict_expired(&self, now: u64) -> Result<usize, ChallengeStoreError> {
            self.inner.evict_expired(now)
        }
        fn len(&self) -> Result<usize, ChallengeStoreError> {
            self.inner.len()
        }
    }
    let store = Arc::new(BarrierStore {
        inner: InMemoryChallengeStore::new(),
        barrier: Barrier::new(8),
    });
    let f = Fixture::new(store.clone());
    let bytes = f.proof(&f.challenge(NOW)).encode();
    let results = std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for n in 0..8 {
            let server = &f.server;
            let bytes = &bytes;
            workers.push(scope.spawn(move || server.handle_proof(bytes, NOW, [n; 16])));
        }
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    for result in results {
        match result {
            Ok(issued) => {
                issued
                    .envelope
                    .verify(CosePurpose::Reaffirmation, &f.server.site_verifying_key())
                    .unwrap();
            }
            Err(error) => assert!(matches!(error, RacError::ChallengeChanged)),
        }
    }
    assert!(store.inner.get(&ID).unwrap().is_none());
    assert_eq!(store.inner.len().unwrap(), 1);
}
