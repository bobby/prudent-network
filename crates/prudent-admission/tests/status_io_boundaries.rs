//! Production async callers must not execute blocking status I/O inline.
#![cfg(not(madsim))]
#[path = "support/rac_world.rs"]
mod support;
use prudent_admission::{
    agents::{AgentError, FixedClock, MemberView, PollerConfig, RevocationPoller},
    verifier::{
        InMemoryRawStatusProvider, SignedStatusProvider, StatusBucketProvider, StatusError,
        StatusHistory, Verifier, VerifierError, VerifierInput,
    },
};
use prudent_core::{
    capability::Scope,
    credentials::{DidUri, StatusListRef},
    status_list::StatusListBucket,
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
struct BlockingSource {
    inner: SignedStatusProvider<InMemoryRawStatusProvider>,
    progress: Arc<AtomicBool>,
    seen: Arc<AtomicBool>,
    panic: bool,
}
impl StatusBucketProvider for BlockingSource {
    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: u64,
    ) -> Result<StatusListBucket, StatusError> {
        assert!(!self.panic, "injected trusted-provider panic");
        std::thread::sleep(Duration::from_millis(100));
        self.seen
            .store(self.progress.load(Ordering::SeqCst), Ordering::SeqCst);
        self.inner.fetch(issuer, reference, now)
    }
}
fn source(
    w: &support::World,
    panic: bool,
) -> (Arc<BlockingSource>, Arc<AtomicBool>, Arc<AtomicBool>) {
    let progress = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicBool::new(false));
    let provider = Arc::new(BlockingSource {
        inner: SignedStatusProvider::new(
            w.raw.clone(),
            StatusHistory::in_memory(HashMap::from([(
                w.sites[0].did.clone(),
                w.sites[0].secret.public_keys().ed25519,
            )])),
        ),
        progress: progress.clone(),
        seen: seen.clone(),
        panic,
    });
    (provider, progress, seen)
}
async fn progress(flag: Arc<AtomicBool>) {
    tokio::time::sleep(Duration::from_millis(10)).await;
    flag.store(true, Ordering::SeqCst);
}
#[tokio::test(flavor = "current_thread")]
async fn verifier_and_poller_leave_the_async_worker_available_during_status_io() {
    let w = support::World::new(0);
    let (provider, flag, seen) = source(&w, false);
    let verifier = Verifier::new(
        vec![w.sites[0].root()],
        provider.clone(),
        w.cache.clone(),
        support::LOG,
    );
    let input = VerifierInput::new(
        w.evidence.envelope.clone(),
        Scope::admission("mesh.peer").unwrap(),
        prudent_core::clock::FixedClock::new(support::NOW).decision(),
    );
    let (result, ()) = tokio::join!(verifier.verify_async(input), progress(flag.clone()));
    result.unwrap();
    assert!(seen.load(Ordering::SeqCst));
    flag.store(false, Ordering::SeqCst);
    seen.store(false, Ordering::SeqCst);
    let (poller, _) = RevocationPoller::new(
        provider,
        PollerConfig::default(),
        Arc::new(FixedClock::new(support::NOW)),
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
    let (result, ()) = tokio::join!(
        poller.tick_async(prudent_core::clock::FixedClock::new(support::NOW).decision()),
        progress(flag)
    );
    result.unwrap();
    assert!(seen.load(Ordering::SeqCst));
}
#[tokio::test(flavor = "current_thread")]
async fn failed_blocking_workers_are_typed_failures_without_admission_or_snapshot() {
    let w = support::World::new(0);
    let (provider, _, _) = source(&w, true);
    let verifier = Verifier::new(
        vec![w.sites[0].root()],
        provider.clone(),
        w.cache.clone(),
        support::LOG,
    );
    let input = VerifierInput::new(
        w.evidence.envelope.clone(),
        Scope::admission("mesh.peer").unwrap(),
        prudent_core::clock::FixedClock::new(support::NOW).decision(),
    );
    assert!(matches!(
        verifier.verify_async(input).await,
        Err(VerifierError::WorkerPanicked)
    ));
    let (poller, rx) = RevocationPoller::new(
        provider,
        PollerConfig::default(),
        Arc::new(FixedClock::new(support::NOW)),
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
    assert!(matches!(
        poller
            .tick_async(prudent_core::clock::FixedClock::new(support::NOW).decision())
            .await,
        Err(AgentError::WorkerPanicked)
    ));
    assert_eq!(rx.borrow().generation, 0);
}
