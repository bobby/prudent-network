//! [`RekorSubmitter`] trait + in-memory test impl.
//!
//! After the issuer builds the `MemberVC` envelope, it MUST log the
//! credential to a Rekor v2 instance to obtain the `InclusionProof`
//! that goes into the VC's `transparency_proof` field. The Phase
//! 1A.4 [`crate::transparency::RekorClient`] is the verifier-side
//! consumer; submission is the inverse direction and isn't currently
//! supported by `sigstore-rekor 0.7.0`'s API in the shape we need
//! (it builds requests for the public Sigstore log, not for an
//! admission-deployed log).
//!
//! Phase 1B.2 ships the trait + a test impl. The production HTTP
//! submitter lands with the 1B.5 walt.id interop gate where we'll
//! see the exact Rekor v2 deployment shape an admission Site uses.

use std::sync::{Arc, Mutex};

use prudent_core::credentials::InclusionProof;

use super::error::OID4VCIError;

/// Trait the OID4VCI issuer consumes to log a freshly-built
/// credential to a transparency log. The submitter returns the
/// `InclusionProof` the issuer then stamps into the credential.
///
/// The trait surface is intentionally narrow: the only input needed
/// to produce a verifier-acceptable `InclusionProof` is the canonical
/// leaf-hash input. Per ADR-0016, the leaf is hashed over the
/// credential's `vc_id` (not the envelope) so the envelope bytes are
/// not load-bearing for the inclusion proof. An earlier draft of
/// this trait carried an `envelope_bytes` parameter that callers
/// would have to fill with a placeholder before signing (since the
/// envelope doesn't exist yet) — removed to keep the contract honest.
pub trait RekorSubmitter: Send + Sync {
    /// Submit a credential leaf input and return an `InclusionProof`
    /// the issuer embeds in the credential's `transparency_proof`
    /// field. `now_ms` is the wall-clock the submitter may use for
    /// freshness checks. `leaf_input` is the canonical leaf-hash
    /// input — for Phase 1B Member VCs this is the credential's
    /// `vc_id` per the engine's leaf-hashing convention (see
    /// `verifier::engine` step 7 docs).
    fn submit(&self, leaf_input: &[u8], now_ms: u64) -> Result<InclusionProof, OID4VCIError>;
}

/// In-memory test submitter: returns a canned proof + records every
/// submission so tests can assert that issuance hit the log.
///
/// The returned proof's `log_id` is fixed; `tree_size` increments
/// monotonically per submission; `merkle_path` is empty (one-leaf
/// tree per the Phase 1A.5 leaf-hashing convention). The verifier
/// (`Verifier::verify`) accepts proofs of this shape when the
/// cached STH's `root_hash` equals the leaf hash — tests pre-warm
/// the STH cache to match.
#[derive(Clone, Default)]
pub struct InMemoryRekorSubmitter {
    log_id: [u8; 32],
    submissions: Arc<Mutex<Vec<Submission>>>,
}

/// One recorded submission — tests inspect this to confirm what
/// leaf input the issuer logged.
#[derive(Clone, Debug)]
pub struct Submission {
    pub leaf_input: Vec<u8>,
    pub now_ms: u64,
}

impl InMemoryRekorSubmitter {
    /// Construct with the supplied pinned `log_id` — must match the
    /// `LogId` the verifier was constructed with so issued
    /// credentials verify cleanly.
    pub fn new(log_id: [u8; 32]) -> Self {
        Self {
            log_id,
            submissions: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Snapshot of the recorded submissions — test introspection.
    pub fn submissions(&self) -> Vec<Submission> {
        self.submissions
            .lock()
            .expect("submissions mutex poisoned")
            .clone()
    }
}

impl RekorSubmitter for InMemoryRekorSubmitter {
    fn submit(&self, leaf_input: &[u8], now_ms: u64) -> Result<InclusionProof, OID4VCIError> {
        let mut subs = self.submissions.lock().expect("submissions mutex poisoned");
        let log_index = subs.len() as u64;
        subs.push(Submission {
            leaf_input: leaf_input.to_vec(),
            now_ms,
        });
        // For a one-leaf-per-submission tree the root equals the
        // RFC 6962 leaf hash of the leaf_input — matches the
        // verifier's `verify_inclusion_proof` for tree_size=1.
        let leaf_hash = crate::transparency::leaf_hash(leaf_input);
        Ok(InclusionProof {
            log_id: self.log_id,
            log_index,
            merkle_path: vec![],
            sth_ref: prudent_core::credentials::SthRef {
                tree_size: 1,
                root_hash: leaf_hash,
                timestamp: now_ms,
                sig: vec![],
            },
        })
    }
}
