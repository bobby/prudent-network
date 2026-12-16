//! Signed, content-logged status events (ADMISSION §3.4–3.5, ADR-0091).
//! Consumers must still enforce per-issuer sequence/gap policy and apply only
//! monotonic revocation. A receipt grants neither issuance authority nor scope.
use crate::transparency::{
    verify_content_inclusion, ContentLogError, LogId, PendingLoggedSign1, STHCache, STHLookup,
};
use prudent_core::{
    codec::cose_sign1::Ed25519Envelope,
    identity::{KeySetBytes, SecretKeyBundle},
    status_list::{StatusCatalogueBinding, StatusCatalogueId, StatusMutation, StatusMutationError},
    transparency::{AnchorEntropy, CommitmentOpening, LoggedEd25519Envelope},
};
use thiserror::Error;

pub const MAX_MUTATION_AGE_MS: u64 = 24 * 60 * 60 * 1000;
#[derive(Debug, Error)]
pub enum MutationLogError {
    #[error(transparent)]
    Content(#[from] ContentLogError),
    #[error(transparent)]
    Decode(#[from] StatusMutationError),
    #[error(transparent)]
    Sign1(#[from] prudent_core::codec::cose_sign1::CoseSign1Error),
    #[error(transparent)]
    Bundle(#[from] prudent_core::transparency::BundleError),
    #[error("status mutation rejected: {0}")]
    Invalid(&'static str),
}
fn validate(mutation: &StatusMutation, now_ms: u64) -> Result<(), MutationLogError> {
    if !mutation.new_value {
        return Err(MutationLogError::Invalid("revocation cannot clear a bit"));
    }
    if mutation.timestamp > now_ms || now_ms - mutation.timestamp > MAX_MUTATION_AGE_MS {
        return Err(MutationLogError::Invalid(
            "outside bounded single-signature validity window",
        ));
    }
    Ok(())
}
pub fn prepare_status_mutation(
    mutation: &StatusMutation,
    issuer: &SecretKeyBundle,
    catalogue: &StatusCatalogueBinding,
    log: LogId,
    opening: CommitmentOpening,
    entropy: AnchorEntropy,
    now_ms: u64,
) -> Result<PendingLoggedSign1, MutationLogError> {
    validate(mutation, now_ms)?;
    let context = catalogue.mutation_context();
    let artifact = Ed25519Envelope::sign(mutation.encode_payload(), context, &issuer.ed25519)?;
    Ok(PendingLoggedSign1::prepare(
        artifact,
        context,
        &KeySetBytes::from(&issuer.public_keys()),
        log,
        opening,
        entropy,
    )?)
}
/// Site DID and keys must be selected from authenticated authority state, never from
/// presenter-controlled keys. The catalogue must come from local policy.
/// `cache` must contain authenticated checkpoints.
pub fn verify_status_mutation(
    logged: &LoggedEd25519Envelope,
    site: &crate::verifier::TrustedRoot,
    catalogue: StatusCatalogueId,
    log: LogId,
    cache: &dyn STHCache,
    now_ms: u64,
) -> Result<StatusMutation, MutationLogError> {
    let issuer = &site.root_pubkeys;
    let binding = catalogue.bind(&site.site);
    let context = binding.mutation_context();
    let logged = LoggedEd25519Envelope::decode(&logged.encode()?)?;
    let mutation = StatusMutation::decode_payload(&logged.envelope.payload)?;
    validate(&mutation, now_ms)?;
    if mutation.encode_payload() != logged.envelope.payload {
        return Err(MutationLogError::Invalid("unexpected claim fields"));
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(&issuer.ed25519)
        .map_err(|_| MutationLogError::Invalid("invalid authenticated issuer key"))?;
    logged.envelope.verify(context, &key)?;
    let leaf = logged.expected_leaf(context, issuer, &log.0)?;
    let checkpoint = match cache.lookup(&log, now_ms / 1000) {
        STHLookup::Fresh(checkpoint, _) => checkpoint,
        STHLookup::InvalidTime => {
            return Err(MutationLogError::Invalid(
                "invalid checkpoint observation time",
            ))
        }
        STHLookup::Missing => {
            return Err(MutationLogError::Invalid(
                "missing authenticated checkpoint",
            ))
        }
        STHLookup::Unavailable => {
            return Err(MutationLogError::Invalid("checkpoint history unavailable"))
        }
        STHLookup::Stale => {
            return Err(MutationLogError::Invalid("stale authenticated checkpoint"))
        }
    };
    verify_content_inclusion(&leaf, &logged.receipt.inclusion, &checkpoint)?;
    Ok(mutation)
}
