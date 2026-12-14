#![allow(dead_code)]
//! Test log helpers use the production submitter/model and real canonical
//! Rekor entries. Cached model roots are explicit test trust anchors; pinned
//! signed-checkpoint authentication is exercised by content_transparency.rs.
use futures_util::FutureExt as _;
use prudent_admission::transparency::{
    ContentLogSubmitter, LogId, MemoryContentLog, MemorySTHCache, PendingLogged44, STHCache,
    SignedCheckpoint,
};
use prudent_core::{
    codec::{cose::HybridEnvelope44, CoseContext},
    identity::KeySetBytes,
    transparency::{AnchorEntropy, AnchorRequest, CommitmentOpening, LogBinding, LoggedEnvelope44},
};
use std::cell::RefCell;
thread_local! { static REQUESTS: RefCell<Vec<AnchorRequest>> = const {RefCell::new(Vec::new())}; }

pub fn submit_prepared(pending: PendingLogged44, log: LogId) -> LoggedEnvelope44 {
    let model = MemoryContentLog::new(log);
    let logged = pending
        .submit(&model, 0)
        .now_or_never()
        .expect("model has no I/O")
        .expect("submit prepared credential");
    REQUESTS.with(|r| r.borrow_mut().push(pending.public_request().clone()));
    logged
}

pub fn logged<'a>(
    envelope: HybridEnvelope44,
    context: impl Into<CoseContext<'a>>,
    issuer: &KeySetBytes,
    log: LogId,
) -> LoggedEnvelope44 {
    let opening = CommitmentOpening::new([0x71; 32]);
    let bytes = envelope.encode().expect("fixture artifact");
    let binding = LogBinding::new(&bytes, context, issuer, &log.0, &opening).expect("binding");
    // Public synthetic seed/opening; never use these in a deployment.
    let request = AnchorRequest::prepare(&binding, AnchorEntropy::new([0x72; 32])).expect("anchor");
    let model = MemoryContentLog::new(log);
    let receipt = model
        .submit(&request, 0)
        .now_or_never()
        .expect("model has no I/O")
        .expect("append");
    REQUESTS.with(|r| r.borrow_mut().push(request));
    LoggedEnvelope44 {
        envelope,
        opening,
        receipt,
    }
}

/// Refresh a test presentation's paths to one shared model checkpoint, without
/// re-committing or re-signing presented content. The recorded original request
/// is used, so a changed envelope cannot acquire a valid replacement receipt.
pub fn refresh(
    input: &mut prudent_admission::verifier::VerifierInput,
    cache: &MemorySTHCache,
    now_secs: u64,
) {
    let mut entries: Vec<&mut LoggedEnvelope44> = vec![&mut input.evidence.envelope];
    entries.extend(input.evidence.chain.iter_mut().map(|l| &mut l.envelope));
    entries.extend(input.evidence.active_deltas.iter_mut());
    entries.extend(input.evidence.federation_groups.iter_mut());
    let cp = checkpoint(&mut entries);
    cache
        .advance(
            &LogId(input.evidence.envelope.receipt.inclusion.log_id),
            SignedCheckpoint {
                origin: "test-model".into(),
                tree_size: cp.tree_size,
                root_hash: cp.root_hash,
                note_bytes: vec![],
                observed_at: now_secs,
            },
        )
        .expect("test checkpoint");
}

pub fn checkpoint(
    entries: &mut [&mut LoggedEnvelope44],
) -> prudent_core::transparency::CheckpointRef {
    let model = MemoryContentLog::new(LogId(entries[0].receipt.inclusion.log_id));
    let mut indices = Vec::new();
    for entry in entries.iter() {
        let request = REQUESTS
            .with(|r| {
                r.borrow()
                    .iter()
                    .find(|r| r.anchor() == entry.receipt.anchor)
                    .cloned()
            })
            .expect("recorded request");
        // Anchors intentionally share a public synthetic seed; distinguish by
        // the complete deterministic signature, which covers each commitment.
        let receipt = model
            .submit(&request, 0)
            .now_or_never()
            .expect("ready")
            .expect("append");
        indices.push(receipt.inclusion.log_index);
    }
    for (entry, index) in entries.iter_mut().zip(indices) {
        entry.receipt = model.proof_at_latest(index).expect("latest inclusion");
    }
    entries[0].receipt.inclusion.checkpoint.clone()
}
