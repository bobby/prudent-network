//! [`DisasterIssuer`] — the Site-side orchestrator that opens a
//! disaster round, records officer-co-signed issuances, and closes
//! the round.
//!
//! The issuer is a thin state machine over a pluggable
//! [`super::DisasterLog`]. Each call:
//!
//! 1. Determines the next `seq` + `prev_hash` from the log.
//! 2. Builds the appropriate [`prudent_core::disaster::DisasterLogEntry`].
//! 3. Signs the entry's canonical encoding under the Site root
//!    Ed25519 signing key.
//! 4. Appends the `(entry, envelope)` pair to the log.
//!
//! Officer-quorum validation happens inside `record_issuance` —
//! the issuer refuses to log an authorization whose officer signatures
//! don't satisfy `quorum_N` against the configured
//! [`prudent_core::disaster::DisasterOfficerSet`]. This is a
//! belt-and-braces check; the canonical place for quorum validation
//! is the verifier side, but rejecting at issuance time prevents
//! shipping a log with bad authorizations that the relying party
//! will only discover at verify time.
//!
//! # Lifecycle
//!
//! ```text
//! new() → open_round(...) → [record_issuance(...) | ... ] → close_round(...) → build_batch(...)
//! ```
//!
//! `record_issuance` is only valid between `open_round` and
//! `close_round`. `build_batch` is only valid after `close_round`.

use std::sync::Arc;

use prudent_core::clock::DecisionTime;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::codec::{CoseContext, CosePurpose};
use prudent_core::credentials::DidUri;
use prudent_core::disaster::{
    verify_officer_quorum_with_binding, DisasterAuthorization, DisasterBinding, DisasterDeployment,
    DisasterError, DisasterLogEntry, DisasterOfficerSet, EntryType, IssuanceTarget, OfficerSig,
};
use prudent_core::identity::SecretKeyBundle;

use super::error::DisasterIssuerError;
use super::log::{DisasterLog, SignedLogEntry};

/// Issuer orchestrator. Holds the Site root signing key, the current
/// officer set, and the append target log.
pub struct DisasterIssuer<L: DisasterLog> {
    site_did: DidUri,
    site_secrets: Arc<SecretKeyBundle>,
    officer_set: DisasterOfficerSet,
    log: Arc<L>,
    binding: Option<DisasterBinding>,
}

impl<L: DisasterLog> DisasterIssuer<L> {
    /// Construct a new issuer for the given Site + officer set +
    /// backing log.
    pub fn new(
        site_did: DidUri,
        site_secrets: Arc<SecretKeyBundle>,
        officer_set: DisasterOfficerSet,
        log: Arc<L>,
    ) -> Self {
        Self {
            site_did,
            site_secrets,
            officer_set,
            log,
            binding: None,
        }
    }

    /// Open an issuer with independently provisioned deployment and roster policy.
    pub fn new_scoped(
        site_did: DidUri,
        site_secrets: Arc<SecretKeyBundle>,
        officer_set: DisasterOfficerSet,
        log: Arc<L>,
        deployment: DisasterDeployment,
    ) -> Result<Self, DisasterIssuerError> {
        if site_did != officer_set.site_did {
            return Err(DisasterError::OfficerSetSiteMismatch.into());
        }
        if officer_set.generation()? != deployment.officer_generation {
            return Err(DisasterError::OfficerGenerationMismatch.into());
        }
        let binding = deployment.bind(&site_did, site_secrets.public_keys().thumbprint());
        let mut issuer = Self::new(site_did, site_secrets, officer_set, log);
        issuer.binding = Some(binding);
        Ok(issuer)
    }

    pub fn site_did(&self) -> &DidUri {
        &self.site_did
    }

    pub fn officer_set(&self) -> &DisasterOfficerSet {
        &self.officer_set
    }

    /// Open a new disaster round. Appends a `RoundOpen` log entry.
    /// Returns the appended `seq` (always 0 for a fresh log).
    pub fn open_round(
        &self,
        round_id: [u8; 8],
        timestamp_ms: u64,
        roughtime_proof: Vec<u8>,
    ) -> Result<u64, DisasterIssuerError> {
        if let Some(binding) = &self.binding {
            binding.check_round(round_id)?;
        }
        let seq = self
            .log
            .append_with_links(&mut |seq, prev_hash, previous| {
                if let Some((previous, _)) = previous {
                    return Err(if previous.entry_type == EntryType::RoundClose {
                        DisasterIssuerError::RoundAlreadyClosed
                    } else {
                        DisasterIssuerError::RoundAlreadyOpen
                    });
                }
                let entry = DisasterLogEntry {
                    seq,
                    prev_hash,
                    round_id,
                    timestamp: timestamp_ms,
                    roughtime_proof: roughtime_proof.clone(),
                    entry_type: EntryType::RoundOpen,
                    payload: vec![],
                };
                let envelope = self.sign_entry(&entry)?;
                Ok((entry, envelope))
            })?;
        Ok(seq)
    }

    /// Build a [`DisasterAuthorization`] from a target + officer
    /// signatures, validate the quorum against the issuer's configured
    /// officer set, then append an `Issuance` log entry whose payload
    /// is the canonical encoding of the authorization.
    ///
    /// The log entry uses the earliest bound of the injected decision clock.
    /// If time expires during the append, the committed audit record remains
    /// available for reconciliation and the authorization is withheld. The
    /// error reports its committed sequence to distinguish it from a failed
    /// append.
    ///
    /// Returns `(authorization, log_seq)`. The caller can then
    /// independently mint a [`prudent_core::credentials::MemberVC`]
    /// for the subject if a wire-shaped credential artifact is also
    /// required (the disaster path does not produce a Member VC
    /// automatically — the relying-party recognition flow accepts the
    /// authorization itself as the issuance authority).
    pub fn record_issuance(
        &self,
        issuance_id: [u8; 16],
        target: IssuanceTarget,
        officer_signatures: Vec<OfficerSig>,
        roughtime_proof: Vec<u8>,
        time: DecisionTime,
    ) -> Result<(DisasterAuthorization, u64), DisasterIssuerError> {
        let round_id = self
            .log
            .head()?
            .filter(|entry| entry.entry_type != EntryType::RoundClose)
            .ok_or(DisasterIssuerError::RoundNotOpen)?
            .round_id;
        let mut authorization = DisasterAuthorization {
            issuance_id,
            target,
            site_did: self.site_did.clone(),
            round_id,
            officer_signatures,
            site_root_sig: None,
        };
        let now = time.check_interval_until(authorization.target.valid_until)?;
        if now.earliest_ms() < authorization.target.valid_from {
            return Err(DisasterIssuerError::AuthorizationNotYetValid);
        }
        let deadline = verify_officer_quorum_with_binding(
            &authorization,
            &self.officer_set,
            now,
            self.binding.as_ref(),
        )
        .map_err(DisasterIssuerError::QuorumInvalid)?;
        time.check_interval_until(deadline)?;

        // Per ADMISSION.md §8.4 line 429: after the officer quorum
        // attests, the Site root countersigns the authorization. The
        // verifier (`verify_disaster_issued`) requires this inline
        // signature for cryptographic Site authentication — the
        // officer quorum alone is not a substitute (officers are
        // resolved out-of-band; the inline Site root sig binds the
        // issuer Site directly).
        let signing_input =
            authorization.site_root_signing_input_with_binding(self.binding.as_ref());
        let hybrid = prudent_core::crypto::hybrid::sign_hybrid_44(
            &self.site_secrets.ed25519,
            &self.site_secrets.mldsa,
            &signing_input,
        );
        authorization.site_root_sig = Some(hybrid);

        let payload = authorization.encode_payload();
        let seq = self
            .log
            .append_with_links(&mut |seq, prev_hash, previous| {
                let previous = self.authenticated_head(previous)?;
                if previous.round_id != round_id {
                    return Err(DisasterIssuerError::RoundNotOpen);
                }
                let timestamp = time.check_interval_until(deadline)?.earliest_ms();
                if timestamp < previous.timestamp {
                    return Err(DisasterIssuerError::RoundClockRegression);
                }
                let entry = DisasterLogEntry {
                    seq,
                    prev_hash,
                    round_id,
                    timestamp,
                    roughtime_proof: roughtime_proof.clone(),
                    entry_type: EntryType::Issuance,
                    payload: payload.clone(),
                };
                let envelope = self.sign_entry(&entry)?;
                time.check_interval_until(deadline)?;
                Ok((entry, envelope))
            })?;
        time.check_interval_until(deadline).map_err(|source| {
            DisasterIssuerError::IssuanceRecorded {
                sequence: seq,
                source,
            }
        })?;
        Ok((authorization, seq))
    }

    /// Close the current round. Appends a `RoundClose` log entry.
    pub fn close_round(
        &self,
        timestamp_ms: u64,
        roughtime_proof: Vec<u8>,
    ) -> Result<u64, DisasterIssuerError> {
        let seq = self
            .log
            .append_with_links(&mut |seq, prev_hash, previous| {
                let previous = self.authenticated_head(previous)?;
                if timestamp_ms < previous.timestamp {
                    return Err(DisasterIssuerError::RoundClockRegression);
                }
                let entry = DisasterLogEntry {
                    seq,
                    prev_hash,
                    round_id: previous.round_id,
                    timestamp: timestamp_ms,
                    roughtime_proof: roughtime_proof.clone(),
                    entry_type: EntryType::RoundClose,
                    payload: vec![],
                };
                let envelope = self.sign_entry(&entry)?;
                Ok((entry, envelope))
            })?;
        Ok(seq)
    }

    fn entry_context(&self) -> CoseContext<'_> {
        DisasterBinding::context_for(self.binding.as_ref(), CosePurpose::DisasterLogEntry)
    }

    fn sign_entry(&self, entry: &DisasterLogEntry) -> Result<Ed25519Envelope, DisasterError> {
        Ok(Ed25519Envelope::sign(
            entry.encode_payload(),
            self.entry_context(),
            &self.site_secrets.ed25519,
        )?)
    }

    fn authenticated_head<'a>(
        &self,
        previous: Option<&'a SignedLogEntry>,
    ) -> Result<&'a DisasterLogEntry, DisasterIssuerError> {
        let (entry, envelope) = previous
            .filter(|(entry, _)| entry.entry_type != EntryType::RoundClose)
            .ok_or(DisasterIssuerError::RoundNotOpen)?;
        if let Some(binding) = &self.binding {
            binding.check_round(entry.round_id)?;
        }
        if envelope.payload != entry.encode_payload() {
            return Err(DisasterError::LogChainBroken { at_seq: entry.seq }.into());
        }
        envelope
            .verify(
                self.entry_context(),
                &self.site_secrets.ed25519.verifying_key(),
            )
            .map_err(|source| DisasterError::LogEntrySigFailed {
                at_seq: entry.seq,
                source,
            })?;
        Ok(entry)
    }
}
