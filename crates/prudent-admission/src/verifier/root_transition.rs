//! Verify an ADR-0142 Site root transition against previously pinned state.

use prudent_core::{
    clock::{DecisionTime, DecisionTimeError, DecisionValidity},
    codec::{
        cose::{EnvelopeError, HybridEnvelope44},
        cose_context::CoseContextError,
        CoseContext, CosePurpose,
    },
    credentials::{
        CredentialError, DidUri, SiteRootProofBundleError, SiteRootTransition,
        SiteRootTransitionKind,
    },
    identity::KeySetBytes,
    transparency::BundleError,
};
use sha2::{Digest, Sha256};

use crate::transparency::{content::verify_receipt_at, ContentLogError, LogId, STHCache};

pub use prudent_core::credentials::{
    SiteRootRecoveryApproval, SiteRootTransitionProofs, MAX_RECOVERY_APPROVERS,
};

#[derive(Clone)]
pub struct SiteRootRecoveryPolicy {
    threshold: usize,
    approvers: Vec<KeySetBytes>,
    id: [u8; 32],
}

impl SiteRootRecoveryPolicy {
    /// The locally configured order defines the one-based approval indices.
    pub fn new(
        threshold: usize,
        approvers: Vec<KeySetBytes>,
    ) -> Result<Self, SiteRootTransitionError> {
        if threshold == 0 || threshold > approvers.len() || approvers.len() > MAX_RECOVERY_APPROVERS
        {
            return Err(SiteRootTransitionError::RecoveryPolicy);
        }
        let mut hash = Sha256::new();
        hash.update(b"prudent-site-root-recovery-policy-v1\0");
        for value in [threshold as u8, approvers.len() as u8] {
            hash.update(1u64.to_be_bytes());
            hash.update([value]);
        }
        for (index, keys) in approvers.iter().enumerate() {
            if approvers[..index]
                .iter()
                .any(|prior| shares_signing_key(prior, keys))
            {
                return Err(SiteRootTransitionError::RecoveryPolicy);
            }
            let public = keys
                .four_pubkey_ikm()
                .map_err(|_| SiteRootTransitionError::RecoveryPolicy)?;
            hash.update((public.len() as u64).to_be_bytes());
            hash.update(public);
        }
        Ok(Self {
            threshold,
            approvers,
            id: hash.finalize().into(),
        })
    }

    pub fn id(&self) -> [u8; 32] {
        self.id
    }
}

/// State already authenticated and retained by the relying Site.
#[derive(Clone)]
pub struct SiteRootTransitionState {
    pub issuer: DidUri,
    pub scope: [u8; 32],
    pub epoch: u64,
    pub event_id: [u8; 32],
    pub root: KeySetBytes,
    pub recovery: SiteRootRecoveryPolicy,
    pub log: LogId,
}

#[derive(thiserror::Error, Debug)]
pub enum SiteRootTransitionError {
    #[error(transparent)]
    Claim(#[from] CredentialError),
    #[error(transparent)]
    ProofBundle(#[from] SiteRootProofBundleError),
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error(transparent)]
    Context(#[from] CoseContextError),
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error(transparent)]
    Log(#[from] ContentLogError),
    #[error(transparent)]
    Time(#[from] DecisionTimeError),
    #[error("transition does not match the pinned issuer, scope, lineage or policy")]
    PinnedState,
    #[error("transition cutover has not been reached")]
    BeforeCutover,
    #[error("invalid or non-independent recovery policy")]
    RecoveryPolicy,
    #[error("expected new signing keys for both successor signature legs")]
    SuccessorKeys,
    #[error("wrong predecessor approval for the transition kind")]
    Predecessor,
    #[error("recovery proofs must satisfy the threshold and have distinct ordered indices")]
    RecoveryApprovals,
    #[error("approval payload does not name this transition event")]
    ApprovalEvent,
}

pub struct VerifiedSiteRootTransition {
    claim: SiteRootTransition,
    event_id: [u8; 32],
    validity: DecisionValidity,
    #[cfg(feature = "durable-status")]
    predecessor_root: KeySetBytes,
    #[cfg(feature = "durable-status")]
    log: LogId,
}

impl VerifiedSiteRootTransition {
    pub fn claim(&self) -> &SiteRootTransition {
        &self.claim
    }

    pub fn event_id(&self) -> [u8; 32] {
        self.event_id
    }

    #[cfg(feature = "durable-status")]
    pub(super) fn matches_predecessor(&self, root: &KeySetBytes, log: LogId) -> bool {
        self.predecessor_root == *root && self.log == log
    }

    /// Validate both bounds and return the lower bound for the lineage floor.
    pub fn check_fresh(&self) -> Result<u64, DecisionTimeError> {
        self.validity
            .check_interval()
            .map(prudent_core::clock::TimeInterval::earliest_ms)
    }
}

pub fn verify_site_root_transition(
    state: &SiteRootTransitionState,
    proofs: &SiteRootTransitionProofs,
    cache: &dyn STHCache,
    time: DecisionTime,
) -> Result<VerifiedSiteRootTransition, SiteRootTransitionError> {
    let claim = SiteRootTransition::decode_payload(&proofs.successor.envelope.payload)?;
    if claim.issuer != state.issuer
        || claim.scope != state.scope
        || claim.prior_epoch != state.epoch
        || claim.prior_event != state.event_id
        || claim.recovery_policy != state.recovery.id()
    {
        return Err(SiteRootTransitionError::PinnedState);
    }
    if time
        .check_interval_until(claim.valid_until_ms)?
        .earliest_ms()
        < claim.cutover_ms
    {
        return Err(SiteRootTransitionError::BeforeCutover);
    }
    if shares_signing_key(&state.root, &claim.successor_keys) {
        return Err(SiteRootTransitionError::SuccessorKeys);
    }
    if state.recovery.approvers.iter().any(|keys| {
        shares_signing_key(keys, &state.root) || shares_signing_key(keys, &claim.successor_keys)
    }) {
        return Err(SiteRootTransitionError::RecoveryPolicy);
    }

    let count = proofs.recovery.len();
    if count < state.recovery.threshold || count > state.recovery.approvers.len() {
        return Err(SiteRootTransitionError::RecoveryApprovals);
    }
    let event_id = claim.event_id()?;
    let approval_payload = SiteRootTransition::approval_payload(&event_id);
    match (claim.kind, &proofs.predecessor) {
        (SiteRootTransitionKind::Scheduled, Some(proof)) => verify_approval(
            proof,
            &approval_payload,
            CoseContext::with_binding(CosePurpose::SiteRootPredecessor, &state.scope)?,
            &state.root,
        )?,
        (SiteRootTransitionKind::Recovery, None) => {}
        _ => return Err(SiteRootTransitionError::Predecessor),
    }

    let recovery_context = CoseContext::with_binding(CosePurpose::SiteRootRecovery, &state.scope)?;
    let mut previous = 0;
    for approval in &proofs.recovery {
        let index = approval.approver_index;
        if index <= previous || usize::from(index) > state.recovery.approvers.len() {
            return Err(SiteRootTransitionError::RecoveryApprovals);
        }
        let keys = &state.recovery.approvers[usize::from(index) - 1];
        verify_approval(
            &approval.envelope,
            &approval_payload,
            recovery_context,
            keys,
        )?;
        previous = index;
    }

    let successor_context =
        CoseContext::with_binding(CosePurpose::SiteRootSuccessor, &state.scope)?;
    proofs.successor.envelope.verify_bytes(
        successor_context,
        &claim.successor_keys.ed25519,
        &claim.successor_keys.mldsa,
    )?;
    let leaf =
        proofs
            .successor
            .expected_leaf(successor_context, &claim.successor_keys, &state.log.0)?;
    let log_deadline = verify_receipt_at(
        cache,
        state.log,
        &leaf,
        &proofs.successor.receipt.inclusion,
        time.interval()?.earliest_ms() / 1000,
    )?;
    let validity = DecisionValidity::new_interval(time, claim.valid_until_ms.min(log_deadline))?;
    Ok(VerifiedSiteRootTransition {
        claim,
        event_id,
        validity,
        #[cfg(feature = "durable-status")]
        predecessor_root: state.root.clone(),
        #[cfg(feature = "durable-status")]
        log: state.log,
    })
}

fn shares_signing_key(left: &KeySetBytes, right: &KeySetBytes) -> bool {
    left.ed25519 == right.ed25519 || left.mldsa == right.mldsa
}

fn verify_approval(
    envelope: &HybridEnvelope44,
    payload: &[u8],
    context: CoseContext<'_>,
    keys: &KeySetBytes,
) -> Result<(), SiteRootTransitionError> {
    if envelope.payload != payload {
        return Err(SiteRootTransitionError::ApprovalEvent);
    }
    envelope.verify_bytes(context, &keys.ed25519, &keys.mldsa)?;
    Ok(())
}
