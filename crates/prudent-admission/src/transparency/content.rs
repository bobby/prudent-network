//! Content-bound log submission and proof checks (ADR-0091).
//! Only blinded AnchorRequest data reaches a submitter, never raw credentials.
use super::{LogId, ProofError, RekorError, STHCache, SignedCheckpoint};
use prudent_core::transparency::{
    AnchorRequest, BundleError, CheckpointRef, ContentInclusion, TransparencyReceipt,
};
use sigstore_types::Sha256Hash;
use std::{future::Future, pin::Pin, sync::Mutex};
use thiserror::Error;

pub type SubmitFuture<'a> =
    Pin<Box<dyn Future<Output = Result<TransparencyReceipt, ContentLogError>> + Send + 'a>>;
pub trait ContentLogSubmitter: Send + Sync {
    fn log_id(&self) -> LogId;
    fn submit<'a>(&'a self, request: &'a AnchorRequest, now_secs: u64) -> SubmitFuture<'a>;
}
#[derive(Debug, Error)]
pub enum ContentLogError {
    #[error(transparent)]
    Rekor(#[from] super::RekorError),
    #[error(transparent)]
    Envelope(#[from] prudent_core::codec::cose::EnvelopeError),
    #[error(transparent)]
    Sign1(#[from] prudent_core::codec::cose_sign1::CoseSign1Error),
    #[error(transparent)]
    Commitment(#[from] prudent_core::transparency::CommitmentError),
    #[error("in-memory conformance log reached its {MAX_MEMORY_LOG_LEAVES}-entry cap")]
    ModelCapacity,
    #[error("log model state lock was poisoned")]
    StatePoisoned,
    #[error("log entry index {index} is outside tree size {size}")]
    Index { index: u64, size: u64 },
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error(transparent)]
    Proof(#[from] ProofError),
    #[error("log transport rejected request: {0}")]
    Transport(String),
    #[error("log response rejected: {0}")]
    Response(&'static str),
}
/// Independent authenticated checkpoint selection must precede this call.
/// A receipt cannot refresh trust using presenter-controlled times or roots.
pub fn verify_content_inclusion(
    leaf: &[u8; 32],
    proof: &ContentInclusion,
    checkpoint: &SignedCheckpoint,
) -> Result<(), ContentLogError> {
    proof.validate()?;
    super::check_proof_matches_sth(proof, checkpoint)?;
    verify_content_math(leaf, proof)
}

/// Checks Merkle math only; callers must authenticate checkpoint selection.
pub(crate) fn verify_content_math(
    leaf: &[u8; 32],
    proof: &ContentInclusion,
) -> Result<(), ContentLogError> {
    proof.validate()?;
    super::verify_inclusion_proof(leaf, proof, &proof.checkpoint.root_hash)?;
    Ok(())
}

pub const MAX_MEMORY_LOG_LEAVES: usize = 1024;
/// Bounded test/conformance model over real canonical Rekor entries. This is
/// not an authenticated production log or checkpoint provider. Test harnesses
/// explicitly trust its roots; production uses the pinned HTTP/checkpoint path.
pub struct MemoryContentLog {
    log: LogId,
    entries: Mutex<Vec<AnchorRequest>>,
}
impl MemoryContentLog {
    pub fn new(log: LogId) -> Self {
        Self {
            log,
            entries: Mutex::new(Vec::new()),
        }
    }
    pub fn len(&self) -> Result<usize, ContentLogError> {
        Ok(self
            .entries
            .lock()
            .map_err(|_| ContentLogError::StatePoisoned)?
            .len())
    }
    pub fn is_empty(&self) -> Result<bool, ContentLogError> {
        Ok(self.len()? == 0)
    }
    pub fn proof_at_latest(&self, index: u64) -> Result<TransparencyReceipt, ContentLogError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| ContentLogError::StatePoisoned)?;
        Self::receipt(self.log, &entries, index)
    }
    fn receipt(
        log: LogId,
        entries: &[AnchorRequest],
        index: u64,
    ) -> Result<TransparencyReceipt, ContentLogError> {
        if entries.len() > MAX_MEMORY_LOG_LEAVES {
            return Err(ContentLogError::ModelCapacity);
        }
        if index >= entries.len() as u64 {
            return Err(ContentLogError::Index {
                index,
                size: entries.len() as u64,
            });
        }
        let leaves: Vec<[u8; 32]> = entries.iter().map(AnchorRequest::leaf_hash).collect();
        let root = root(&leaves);
        let mut path = Vec::new();
        inclusion_path(&leaves, index as usize, &mut path);
        Ok(TransparencyReceipt {
            anchor: entries[index as usize].anchor(),
            inclusion: ContentInclusion {
                log_id: log.0,
                log_index: index,
                merkle_path: path,
                checkpoint: CheckpointRef {
                    tree_size: leaves.len() as u64,
                    root_hash: root,
                },
            },
        })
    }
}
impl ContentLogSubmitter for MemoryContentLog {
    fn log_id(&self) -> LogId {
        self.log
    }
    fn submit<'a>(&'a self, request: &'a AnchorRequest, _now_secs: u64) -> SubmitFuture<'a> {
        Box::pin(async move {
            if request.log_id() != &self.log.0 {
                return Err(ContentLogError::Response("request log binding mismatch"));
            }
            let mut entries = self
                .entries
                .lock()
                .map_err(|_| ContentLogError::StatePoisoned)?;
            // Identical requests return current proof for the original entry.
            if let Some(index) = entries.iter().position(|entry| entry == request) {
                return Self::receipt(self.log, &entries, index as u64);
            }
            if entries.len() >= MAX_MEMORY_LOG_LEAVES {
                return Err(ContentLogError::ModelCapacity);
            }
            let index = entries.len() as u64;
            entries.push(request.clone());
            Self::receipt(self.log, &entries, index)
        })
    }
}
fn split(n: usize) -> usize {
    1usize << ((usize::BITS - 1) - (n - 1).leading_zeros())
}
fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaves[0];
    }
    // Only called for a validated nonempty <=1024-entry model tree.
    let k = split(leaves.len());
    *sigstore_merkle::tree::hash_children(
        &Sha256Hash::from_bytes(root(&leaves[..k])),
        &Sha256Hash::from_bytes(root(&leaves[k..])),
    )
    .as_bytes()
}
fn inclusion_path(leaves: &[[u8; 32]], index: usize, path: &mut Vec<[u8; 32]>) {
    if leaves.len() == 1 {
        return;
    }
    let k = split(leaves.len());
    if index < k {
        inclusion_path(&leaves[..k], index, path);
        path.push(root(&leaves[k..]));
    } else {
        inclusion_path(&leaves[k..], index - k, path);
        path.push(root(&leaves[..k]));
    }
}

/// Verify both COSE legs and the exact private commitment against locally fresh
/// authenticated checkpoint state. `issuer` must already be authenticated by
/// the calling protocol; this function does not authorize an issuer or claim.
pub fn verify_logged_hybrid44<'a>(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    context: impl Into<prudent_core::codec::CoseContext<'a>>,
    issuer: &prudent_core::identity::KeySetBytes,
    log: LogId,
    cache: &dyn super::STHCache,
    now_secs: u64,
) -> Result<(), ContentLogError> {
    logged_hybrid44_deadline(logged, context, issuer, log, cache, now_secs).map(|_| ())
}

pub(crate) fn logged_hybrid44_deadline<'a>(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    context: impl Into<prudent_core::codec::CoseContext<'a>>,
    issuer: &prudent_core::identity::KeySetBytes,
    log: LogId,
    cache: &dyn super::STHCache,
    now_secs: u64,
) -> Result<u64, ContentLogError> {
    use prudent_core::transparency::{LoggedEnvelope44, MAX_LOGGED_ENVELOPE_BYTES};
    let context = context.into();
    let logged = LoggedEnvelope44::decode_with_limit(&logged.encode()?, MAX_LOGGED_ENVELOPE_BYTES)?;
    logged
        .envelope
        .verify_bytes(context, &issuer.ed25519, &issuer.mldsa)?;
    let leaf = logged.expected_leaf(context, issuer, &log.0)?;
    verify_receipt_at(cache, log, &leaf, &logged.receipt.inclusion, now_secs)
}

/// Authenticate the receipt's checkpoint through the configured cache, then
/// verify the inclusion path. The returned deadline belongs to the head that
/// established authority for this decision.
pub(crate) fn verify_receipt_at(
    cache: &dyn STHCache,
    log: LogId,
    leaf: &[u8; 32],
    proof: &ContentInclusion,
    now_secs: u64,
) -> Result<u64, ContentLogError> {
    verify_receipt_against(
        cache.receipt_deadline(&log, &proof.checkpoint, now_secs),
        leaf,
        proof,
    )
}

pub(crate) fn verify_receipt_against(
    deadline: Result<u64, RekorError>,
    leaf: &[u8; 32],
    proof: &ContentInclusion,
) -> Result<u64, ContentLogError> {
    let deadline = deadline.map_err(|error| match error {
        RekorError::Proof(error) => ContentLogError::Proof(error),
        error => ContentLogError::Rekor(error),
    })?;
    verify_content_math(leaf, proof)?;
    Ok(deadline)
}
