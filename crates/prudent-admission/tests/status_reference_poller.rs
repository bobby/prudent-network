//! Signed status-reference checks through the public common-poller API.
use prudent_admission::{
    agents::{AgentError, FixedClock, MemberView, PollerConfig, RevocationPoller},
    verifier::{
        InMemoryRawStatusProvider, RawStatusBucketProvider, SignedStatusProvider,
        StatusBucketProvider, StatusError,
    },
};
use prudent_core::{
    capability::ScopeSet,
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, StatusListRef, MAX_BUCKET_URL_LEN},
    identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint, SecretKeyBundle},
    status_list::StatusListBucket,
};
use std::{
    collections::HashMap,
    io::Write as _,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
const NOW: u64 = 1_750_000_000_000;
const URL: &str = "https://site.example/opaque-status-resource";
fn did(name: &str) -> DidUri {
    DidUri::new(format!("did:web:{name}.example")).unwrap()
}
struct CountingProvider {
    inner: SignedStatusProvider<InMemoryRawStatusProvider>,
    calls: Arc<AtomicUsize>,
}
impl StatusBucketProvider for CountingProvider {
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
        now_ms: u64,
    ) -> Result<StatusListBucket, StatusError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.fetch(issuer, reference, now_ms)
    }
}
struct World {
    raw: InMemoryRawStatusProvider,
    secret: SecretKeyBundle,
    calls: Arc<AtomicUsize>,
    poller: RevocationPoller,
    rx: tokio::sync::watch::Receiver<prudent_admission::agents::AgentState>,
}
impl World {
    fn new() -> Self {
        let (keys, secret) = derive_keyset_from_seed([0x98; 32]);
        let raw = InMemoryRawStatusProvider::new();
        let calls = Arc::new(AtomicUsize::new(0));
        // Both known Sites deliberately share a key: identity binding must
        // not rely on a federation enforcing global key disjointness.
        let roots = HashMap::from([(did("site"), keys.ed25519), (did("foreign"), keys.ed25519)]);
        let provider = Arc::new(CountingProvider {
            inner: SignedStatusProvider::new(
                raw.clone(),
                prudent_admission::verifier::StatusHistory::in_memory(roots),
            ),
            calls: calls.clone(),
        });
        let (poller, rx) = RevocationPoller::new(
            provider,
            PollerConfig::default(),
            Arc::new(FixedClock::new(NOW)),
        );
        let w = Self {
            raw,
            secret,
            calls,
            poller,
            rx,
        };
        w.replace(did("site"), 0, false);
        w
    }
    fn replace(&self, issuer: DidUri, number: u32, revoked: bool) {
        self.replace_uri(issuer, number, revoked, URL);
    }
    fn replace_uri(&self, issuer: DidUri, number: u32, revoked: bool, canonical_url: &str) {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&[if revoked { 0x80 } else { 0 }]).unwrap();
        let bucket = StatusListBucket {
            bucket: number,
            bucket_url: canonical_url.to_string(),
            issuer_did: issuer,
            size: 8,
            frozen: false,
            issued_at: NOW,
            valid_until: (NOW) + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: self
                .raw
                .fetch_envelope(URL)
                .ok()
                .and_then(|env| StatusListBucket::decode_payload(&env.payload).ok())
                .map_or(0, |previous| previous.generation + 1),
            bitstring: gz.finish().unwrap(),
        };
        let envelope = Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &self.secret.ed25519,
        )
        .unwrap();
        self.raw.insert(URL, envelope);
    }
    fn member(&self, id: u8, number: u32) -> MemberView {
        MemberView {
            vc_id: [id; 16],
            issuer: did("site"),
            subject_pubkey_thumbprint: PubkeyThumbprint([id; 32]),
            subject_keys: KeySetBytes::from(&self.secret.public_keys()),
            capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            valid_until: NOW + 10_000,
            status_list_ref: StatusListRef::new(URL, number, 0).unwrap(),
        }
    }
}
#[test]
fn signed_wrong_issuer_or_number_preserves_last_good_state_and_recovers() {
    for foreign in [false, true] {
        let mut w = World::new();
        let member = w.member(1, 0);
        w.poller.register_member(member.clone()).unwrap();
        let first = w
            .poller
            .tick(prudent_core::clock::FixedClock::new(NOW).decision())
            .unwrap();
        assert_eq!(first.members.len(), 1);
        w.rx.borrow_and_update();
        assert!(!w.rx.has_changed().unwrap());
        w.replace(
            if foreign { did("foreign") } else { did("site") },
            if foreign { 0 } else { 1 },
            false,
        );
        let error = w
            .poller
            .tick(prudent_core::clock::FixedClock::new(NOW + 1).decision())
            .unwrap_err();
        assert!(match error {
            AgentError::StatusFetch(StatusError::IssuerMismatch { .. }) => foreign,
            AgentError::StatusFetch(StatusError::BucketMismatch {
                expected: 0,
                actual: 1,
            }) => !foreign,
            _ => false,
        });
        assert!(!w.rx.has_changed().unwrap());
        assert_eq!(*w.rx.borrow(), first);
        w.replace(did("site"), 0, true);
        let next = w
            .poller
            .tick(prudent_core::clock::FixedClock::new(NOW + 2).decision())
            .unwrap();
        assert_eq!(next.generation, first.generation + 1);
        assert!(next.members.is_empty());
        assert!(next
            .revoked_thumbprints
            .contains(&member.subject_pubkey_thumbprint));
    }
}
#[test]
fn one_locator_cannot_satisfy_mixed_issuer_or_bucket_expectations() {
    for foreign in [false, true] {
        let w = World::new();
        w.poller.register_member(w.member(1, 0)).unwrap();
        let mut other = w.member(2, if foreign { 0 } else { 7 });
        if foreign {
            other.issuer = did("foreign");
        }
        w.poller.register_member(other).unwrap();
        assert!(matches!(
            w.poller
                .tick(prudent_core::clock::FixedClock::new(NOW).decision()),
            Err(AgentError::StatusFetch(
                StatusError::IssuerMismatch { .. } | StatusError::BucketMismatch { .. }
            ))
        ));
        assert_eq!(w.rx.borrow().generation, 0);
        assert!(w.rx.borrow().members.is_empty());
        assert_eq!(w.calls.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn an_opaque_locator_can_carry_an_explicit_nonzero_bucket_once_per_tick() {
    let w = World::new();
    w.replace(did("site"), 7, false);
    for i in 1..=8 {
        w.poller.register_member(w.member(i, 7)).unwrap();
    }
    assert_eq!(
        w.poller
            .tick(prudent_core::clock::FixedClock::new(NOW).decision())
            .unwrap()
            .members
            .len(),
        8
    );
    assert_eq!(w.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        w.poller
            .tick(prudent_core::clock::FixedClock::new(NOW + 1).decision())
            .unwrap()
            .members
            .len(),
        8
    );
    assert_eq!(w.calls.load(Ordering::SeqCst), 2);
}
#[test]
fn typed_reference_url_is_bounded_before_registration_and_snapshot_copying() {
    let w = World::new();
    let mut member = w.member(1, 0);
    member.status_list_ref.bucket_url = "x".repeat(MAX_BUCKET_URL_LEN + 1);
    assert!(matches!(
        w.poller.register_member(member),
        Err(AgentError::StatusFetch(StatusError::ReferenceTooLong(_)))
    ));
    assert!(w.poller.is_empty());
    assert_eq!(w.calls.load(Ordering::SeqCst), 0);
}
#[test]
fn expired_member_keeps_the_prior_fetch_posture_without_querying_its_bit() {
    let w = World::new();
    let mut member = w.member(1, 0);
    member.valid_until = NOW;
    member.status_list_ref.bucket_index = 99;
    w.poller.register_member(member).unwrap();
    assert!(w
        .poller
        .tick(prudent_core::clock::FixedClock::new(NOW).decision())
        .unwrap()
        .members
        .is_empty());
    assert_eq!(w.calls.load(Ordering::SeqCst), 1);
    w.raw.remove(URL);
    assert!(matches!(
        w.poller
            .tick(prudent_core::clock::FixedClock::new(NOW + 1).decision()),
        Err(AgentError::StatusFetch(StatusError::NotFound(_)))
    ));
}

#[test]
fn signed_same_issuer_and_number_at_another_list_uri_cannot_refresh_the_poller() {
    let mut w = World::new();
    let member = w.member(1, 0);
    w.poller.register_member(member.clone()).unwrap();
    let first = w
        .poller
        .tick(prudent_core::clock::FixedClock::new(NOW).decision())
        .unwrap();
    w.rx.borrow_and_update();
    w.replace_uri(did("site"), 0, false, "https://site.example/another-list");
    assert!(matches!(
        w.poller
            .tick(prudent_core::clock::FixedClock::new(NOW + 1).decision()),
        Err(AgentError::StatusFetch(
            StatusError::BucketUrlMismatch { .. }
        ))
    ));
    assert!(!w.rx.has_changed().unwrap());
    assert_eq!(*w.rx.borrow(), first);
    w.replace(did("site"), 0, true);
    let next = w
        .poller
        .tick(prudent_core::clock::FixedClock::new(NOW + 2).decision())
        .unwrap();
    assert!(next
        .revoked_thumbprints
        .contains(&member.subject_pubkey_thumbprint));
    assert_eq!(next.generation, first.generation + 1);
}
