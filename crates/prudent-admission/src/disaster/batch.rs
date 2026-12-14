//! [`build_batch`] — assemble a closed disaster log into a
//! [`DisasterBatch`] ready for retroactive Rekor submission.
//!
//! Prepare the returned complete artifact with `PendingLogged44` and submit
//! through the shared blinded `ContentLogSubmitter`/`HttpContentLog` path.
//! Retain its detached bundle for confidential audit. `verify_logged_batch`
//! checks inclusion and the authenticated round history. Officer quorum and
//! trusted time remain separate authorization checks.

use std::collections::BTreeSet;

use prudent_core::clock::DecisionTime;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::codec::CosePurpose;
use prudent_core::credentials::DidUri;
use prudent_core::disaster::{
    DisasterBatch, DisasterBinding, DisasterDeployment, DisasterError, DisasterLogRecord,
    EntryType, MAX_DISASTER_AUTH_VALIDITY_MS,
};
use prudent_core::identity::{KeySetBytes, SecretKeyBundle};

use super::error::DisasterIssuerError;
use super::log::DisasterLog;
use super::recovery::{DisasterLogFingerprint, DisasterLogFloor, RetainedDisasterRound};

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
    build_batch_with_binding(log, site_did, site_secrets, None)
}

/// Assemble and sign the original records under the provisioned deployment.
pub fn build_batch_scoped<L: DisasterLog>(
    log: &L,
    site_did: DidUri,
    site_secrets: &SecretKeyBundle,
    deployment: DisasterDeployment,
) -> Result<(DisasterBatch, HybridEnvelope44), DisasterIssuerError> {
    let binding = deployment.bind(&site_did, site_secrets.public_keys().thumbprint());
    build_batch_with_binding(log, site_did, site_secrets, Some(&binding))
}

fn build_batch_with_binding<L: DisasterLog>(
    log: &L,
    site_did: DidUri,
    site_secrets: &SecretKeyBundle,
    binding: Option<&DisasterBinding>,
) -> Result<(DisasterBatch, HybridEnvelope44), DisasterIssuerError> {
    let snapshot = log.snapshot()?;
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
    prudent_core::disaster::chain::verify_log_chain_with_binding(
        &entries,
        &envelopes,
        &site_secrets.ed25519.verifying_key(),
        binding,
    )?;
    let first = entries.first().ok_or(DisasterIssuerError::EmptyLog)?;
    let last = entries.last().ok_or(DisasterIssuerError::EmptyLog)?;
    if last.entry_type != EntryType::RoundClose {
        return Err(DisasterIssuerError::RoundNotClosed);
    }

    let batch = DisasterBatch {
        site_did,
        round_id: first.round_id,
        round_opened_at: first.timestamp,
        round_closed_at: last.timestamp,
        log_entries: envelopes
            .iter()
            .map(DisasterLogRecord::from_envelope)
            .collect::<Result<_, _>>()?,
        log_head_hash: last.canonical_hash(),
    };
    verify_round_contents(
        &batch,
        &KeySetBytes::from(&site_secrets.public_keys()),
        binding,
    )?;

    // Sign the L25 domain-separated signing input (ADR-0038).
    let payload = batch.encode_payload()?;

    let hybrid = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        DisasterBinding::context_for(binding, CosePurpose::DisasterBatch),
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
    verify_logged_batch_with_binding(logged, site, log, cache, now_secs, None)
}

/// Verify audit inclusion and the original records in the selected deployment.
pub fn verify_logged_batch_scoped(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    site: &crate::verifier::TrustedRoot,
    log: crate::transparency::LogId,
    cache: &dyn crate::transparency::STHCache,
    now_secs: u64,
    deployment: DisasterDeployment,
) -> Result<DisasterBatch, DisasterIssuerError> {
    let binding = deployment_binding(site, deployment)?;
    verify_logged_batch_with_binding(logged, site, log, cache, now_secs, Some(&binding))
}

fn verify_logged_batch_with_binding(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    site: &crate::verifier::TrustedRoot,
    log: crate::transparency::LogId,
    cache: &dyn crate::transparency::STHCache,
    now_secs: u64,
    binding: Option<&DisasterBinding>,
) -> Result<DisasterBatch, DisasterIssuerError> {
    crate::transparency::verify_logged_hybrid44(
        logged,
        DisasterBinding::context_for(binding, CosePurpose::DisasterBatch),
        &site.root_pubkeys,
        log,
        cache,
        now_secs,
    )?;
    verify_batch_records(logged, site, binding)
}

/// Reconcile a logged round against the original, independently retained
/// prefix. Return the verified batch and the full history floor to retain.
/// The original checkpoint deadline bounds the entire decision interval.
pub fn reconcile_logged_batch(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    site: &crate::verifier::TrustedRoot,
    retained: RetainedDisasterRound,
    log: crate::transparency::LogId,
    cache: &dyn crate::transparency::STHCache,
    time: DecisionTime,
) -> Result<(DisasterBatch, DisasterLogFloor), DisasterIssuerError> {
    reconcile_logged_batch_with_binding(logged, site, retained, log, cache, time, None)
}

/// Reconcile the independently retained prefix of the selected deployment.
pub fn reconcile_logged_batch_scoped(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    site: &crate::verifier::TrustedRoot,
    retained: RetainedDisasterRound,
    log: crate::transparency::LogId,
    cache: &dyn crate::transparency::STHCache,
    time: DecisionTime,
    deployment: DisasterDeployment,
) -> Result<(DisasterBatch, DisasterLogFloor), DisasterIssuerError> {
    let binding = deployment_binding(site, deployment)?;
    reconcile_logged_batch_with_binding(logged, site, retained, log, cache, time, Some(&binding))
}

fn reconcile_logged_batch_with_binding(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    site: &crate::verifier::TrustedRoot,
    retained: RetainedDisasterRound,
    log: crate::transparency::LogId,
    cache: &dyn crate::transparency::STHCache,
    time: DecisionTime,
    binding: Option<&DisasterBinding>,
) -> Result<(DisasterBatch, DisasterLogFloor), DisasterIssuerError> {
    retained.floor.validate()?;
    if retained.floor.record_count == 0 {
        return Err(DisasterIssuerError::LogFloor);
    }
    let now = time.interval()?;
    let deadline = crate::transparency::content::logged_hybrid44_deadline(
        logged,
        DisasterBinding::context_for(binding, CosePurpose::DisasterBatch),
        &site.root_pubkeys,
        log,
        cache,
        now.earliest_ms() / 1_000,
    )?;
    time.check_interval_until(deadline)?;
    let batch = verify_batch_records(logged, site, binding)?;
    if batch.round_id != retained.round_id || batch.log_entries.len() < retained.floor.record_count
    {
        return Err(DisasterIssuerError::LogFloor);
    }
    let thumbprint = *site
        .root_pubkeys
        .thumbprint()
        .map_err(prudent_core::disaster::DisasterError::SubjectKeyset)?
        .as_bytes();
    let mut fingerprint =
        DisasterLogFingerprint::new(&site.site, thumbprint, batch.round_id, binding);
    for record in &batch.log_entries {
        fingerprint.append(record.as_bytes());
        fingerprint.check_at(retained.floor)?;
    }
    let now = time.check_interval_until(deadline)?;
    if now.earliest_ms() < batch.round_closed_at {
        return Err(DisasterIssuerError::Audit(
            "signed round close is in the future",
        ));
    }
    Ok((batch, fingerprint.floor()))
}

pub(super) fn deployment_binding(
    site: &crate::verifier::TrustedRoot,
    deployment: DisasterDeployment,
) -> Result<DisasterBinding, DisasterError> {
    let root = site
        .root_pubkeys
        .thumbprint()
        .map_err(DisasterError::SubjectKeyset)?;
    Ok(deployment.bind(&site.site, root))
}

fn verify_batch_records(
    logged: &prudent_core::transparency::LoggedEnvelope44,
    site: &crate::verifier::TrustedRoot,
    binding: Option<&DisasterBinding>,
) -> Result<DisasterBatch, DisasterIssuerError> {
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
    prudent_core::disaster::chain::verify_log_chain_with_binding(
        &entries, &envelopes, &key, binding,
    )?;
    verify_round_contents(&batch, &site.root_pubkeys, binding)?;
    Ok(batch)
}

// Call only after checking the bounds and signatures of the underlying chain.
fn verify_round_contents(
    batch: &DisasterBatch,
    site_keys: &KeySetBytes,
    binding: Option<&DisasterBinding>,
) -> Result<(), DisasterIssuerError> {
    if let Some(binding) = binding {
        binding.check_round(batch.round_id)?;
    }
    let Some((first, remaining)) = batch.log_entries.split_first() else {
        return Err(DisasterIssuerError::EmptyLog);
    };
    let Some((last, issuance_records)) = remaining.split_last() else {
        return Err(DisasterIssuerError::RoundNotClosed);
    };
    let first = first.entry();
    let last = last.entry();
    if first.entry_type != EntryType::RoundOpen
        || last.entry_type != EntryType::RoundClose
        || !first.payload.is_empty()
        || !last.payload.is_empty()
        || first.round_id != batch.round_id
        || last.round_id != batch.round_id
        || first.timestamp > last.timestamp
        || first.timestamp != batch.round_opened_at
        || last.timestamp != batch.round_closed_at
        || last.canonical_hash() != batch.log_head_hash
    {
        return Err(DisasterIssuerError::Audit(
            "signed batch and round boundary records disagree",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut previous_time = first.timestamp;
    for record in issuance_records {
        let entry = record.entry();
        if entry.entry_type != EntryType::Issuance
            || entry.round_id != batch.round_id
            || entry.timestamp < previous_time
            || entry.timestamp > last.timestamp
        {
            return Err(DisasterIssuerError::Audit(
                "unexpected issuance record or round chronology",
            ));
        }
        let issuance_id = verify_logged_issuance(entry, &batch.site_did, site_keys, binding)?;
        if !seen.insert(issuance_id) {
            return Err(DisasterIssuerError::Audit(
                "duplicate issuance ID in disaster round",
            ));
        }
        previous_time = entry.timestamp;
    }
    Ok(())
}

pub(super) fn verify_logged_issuance(
    entry: &prudent_core::disaster::DisasterLogEntry,
    site: &DidUri,
    site_keys: &KeySetBytes,
    binding: Option<&DisasterBinding>,
) -> Result<[u8; 16], DisasterIssuerError> {
    let auth = entry.decode_issuance()?;
    if &auth.site_did != site
        || auth.round_id != entry.round_id
        || auth.encode_payload() != entry.payload
        || entry.timestamp < auth.target.valid_from
        || entry.timestamp >= auth.target.valid_until
        || auth
            .target
            .valid_until
            .saturating_sub(auth.target.valid_from)
            > MAX_DISASTER_AUTH_VALIDITY_MS
    {
        return Err(DisasterIssuerError::Audit(
            "logged authorization does not match the issuance record",
        ));
    }
    auth.verify_subject_binding()?;
    auth.verify_site_root_sig_with_binding(site_keys, binding)?;
    Ok(auth.issuance_id)
}
