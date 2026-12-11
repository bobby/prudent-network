//! [`build_batch`] — assemble a closed disaster log into a
//! [`DisasterBatch`] ready for retroactive Rekor submission.
//!
//! Prepare the returned complete artifact with `PendingLogged44` and submit
//! through the shared blinded `ContentLogSubmitter`/`HttpContentLog` path.
//! Retain its detached bundle for confidential audit. `verify_logged_batch`
//! checks inclusion and retained original entry signatures; issuance authority,
//! officer quorum and trusted time remain separate authorization checks.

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
    let snapshot = log.snapshot();
    if snapshot.len() > prudent_core::disaster::MAX_LOG_ENTRIES_PER_BATCH {
        return Err(prudent_core::credentials::CredentialError::WrongField {
            field: "log entries",
            reason: "too many entries in reconciliation batch",
        }
        .into());
    }
    let (entries, envelopes): (Vec<_>, Vec<_>) = snapshot.into_iter().unzip();
    if entries.is_empty() {
        return Err(DisasterIssuerError::EmptyLog);
    }
    prudent_core::disaster::verify_log_chain(
        &entries,
        &envelopes,
        &site_secrets.ed25519.verifying_key(),
    )?;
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
        log_entries: envelopes
            .iter()
            .map(prudent_core::disaster::DisasterLogRecord::from_envelope)
            .collect::<Result<_, _>>()?,
        log_head_hash,
    };

    // Sign the L25 domain-separated signing input (ADR-0038).
    let payload = batch.encode_payload()?;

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

/// Verify retroactive audit inclusion and preserve original signed log records.
/// This does not renew a credential, validate trusted time/officer quorum, or
/// authorize a new disaster issuance; those policies remain separate checks.
pub fn verify_logged_batch(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    site: &crate::verifier::TrustedRoot,
    log: crate::transparency::LogId,
    cache: &dyn crate::transparency::STHCache,
    now_secs: u64,
) -> Result<DisasterBatch, DisasterIssuerError> {
    crate::transparency::verify_logged_hybrid44(
        logged,
        prudent_core::codec::CosePurpose::DisasterBatch,
        &site.root_pubkeys,
        log,
        cache,
        now_secs,
    )?;
    let batch = DisasterBatch::decode_from_envelope(&logged.envelope)?;
    if batch.site_did != site.site || batch.round_opened_at > batch.round_closed_at {
        return Err(DisasterIssuerError::Audit(
            "site or round metadata mismatch",
        ));
    }
    let entries: Vec<_> = batch
        .log_entries
        .iter()
        .map(|r| r.entry().clone())
        .collect();
    let envelopes: Vec<_> = batch
        .log_entries
        .iter()
        .map(|r| r.envelope().clone())
        .collect();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&site.root_pubkeys.ed25519)
        .map_err(|_| DisasterIssuerError::Audit("invalid authenticated Site key"))?;
    prudent_core::disaster::verify_log_chain(&entries, &envelopes, &key)?;
    let first = entries.first().ok_or(DisasterIssuerError::EmptyLog)?;
    let last = entries.last().ok_or(DisasterIssuerError::EmptyLog)?;
    if first.entry_type != EntryType::RoundOpen
        || last.entry_type != EntryType::RoundClose
        || first.timestamp != batch.round_opened_at
        || last.timestamp != batch.round_closed_at
        || last.canonical_hash() != batch.log_head_hash
        || entries.iter().any(|e| e.round_id != batch.round_id)
    {
        return Err(DisasterIssuerError::Audit(
            "signed batch and original log disagree",
        ));
    }
    Ok(batch)
}
