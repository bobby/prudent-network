//! [`build_batch`] — assemble a closed disaster log into a
//! [`DisasterBatch`] ready for retroactive Rekor submission.
//!
//! A `BatchSubmitter` trait + in-memory implementation lets tests
//! capture submissions while production deployments swap in a
//! Rekor-backed submitter (Phase 1C / 2 follow-up — the current
//! `prudent_admission::transparency::RekorClient` does not yet expose
//! a submission API; ADR-0015 deferred entry submission to a
//! future ADR).

use std::sync::Mutex;

use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::DidUri;
use prudent_core::disaster::{DisasterBatch, EntryType};
use prudent_core::identity::SecretKeyBundle;

use super::error::DisasterIssuerError;
use super::log::DisasterLog;

/// Assemble the closed disaster log into a hybrid-signed
/// [`DisasterBatch`].
///
/// The supplied `log` MUST be closed (its last entry must be a
/// [`EntryType::RoundClose`]). Returns the canonical batch + the
/// hybrid envelope wrapping it.
pub fn build_batch<L: DisasterLog>(
    log: &L,
    site_did: DidUri,
    site_secrets: &SecretKeyBundle,
) -> Result<(DisasterBatch, HybridEnvelope44), DisasterIssuerError> {
    let entries: Vec<_> = log.snapshot().into_iter().map(|(e, _env)| e).collect();
    if entries.is_empty() {
        return Err(DisasterIssuerError::EmptyLog);
    }
    let last_is_close = matches!(entries.last().unwrap().entry_type, EntryType::RoundClose);
    if !last_is_close {
        return Err(DisasterIssuerError::RoundNotClosed);
    }

    let round_id = entries[0].round_id;
    let round_opened_at = entries[0].timestamp;
    let round_closed_at = entries.last().unwrap().timestamp;
    let log_head_hash = entries.last().unwrap().canonical_hash();

    let batch = DisasterBatch {
        site_did,
        round_id,
        round_opened_at,
        round_closed_at,
        log_entries: entries,
        log_head_hash,
    };

    // Sign the L25 domain-separated signing input (ADR-0038).
    let payload = batch.encode_payload();

    let hybrid = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::DisasterBatch,
        &site_secrets.ed25519,
        &site_secrets.mldsa,
    )
    .map_err(prudent_core::disaster::DisasterError::from)?
    .signature;
    let envelope = HybridEnvelope44 {
        payload,
        signature: hybrid,
    };
    Ok((batch, envelope))
}

/// Receipt returned by [`BatchSubmitter::submit`]. Carries the Rekor
/// log index + the canonical batch bytes the submitter actually saw.
/// In the in-memory test impl, `rekor_log_index` is a sequence number
/// the submitter assigns; a production Rekor-backed impl returns the
/// real `urn:admission:disaster_batch:v1` entry index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchSubmissionReceipt {
    pub rekor_log_index: u64,
    pub batch_bytes: Vec<u8>,
}

/// Trait surface for retroactive Rekor batch submission. Decoupled
/// from the `RekorClient` so tests can capture submissions without
/// running an HTTP fixture.
pub trait BatchSubmitter: Send + Sync {
    fn submit(
        &self,
        envelope: &HybridEnvelope44,
    ) -> Result<BatchSubmissionReceipt, DisasterIssuerError>;
}

/// In-memory submitter. Captures each submitted batch's bytes plus
/// the assigned log index for test inspection.
#[derive(Default)]
pub struct InMemoryBatchSubmitter {
    inner: Mutex<Vec<BatchSubmissionReceipt>>,
}

impl InMemoryBatchSubmitter {
    pub fn new() -> Self {
        Self::default()
    }

    /// All receipts in submission order.
    pub fn receipts(&self) -> Vec<BatchSubmissionReceipt> {
        self.inner.lock().expect("poisoned").clone()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().expect("poisoned").is_empty()
    }
}

impl BatchSubmitter for InMemoryBatchSubmitter {
    fn submit(
        &self,
        envelope: &HybridEnvelope44,
    ) -> Result<BatchSubmissionReceipt, DisasterIssuerError> {
        let mut guard = self.inner.lock().expect("poisoned");
        let receipt = BatchSubmissionReceipt {
            rekor_log_index: guard.len() as u64,
            batch_bytes: envelope.payload.clone(),
        };
        guard.push(receipt.clone());
        Ok(receipt)
    }
}
