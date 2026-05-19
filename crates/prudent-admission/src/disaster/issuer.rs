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

use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::DidUri;
use prudent_core::crypto::primitives::sign_ed25519;
use prudent_core::disaster::{
    verify_officer_quorum, DisasterAuthorization, DisasterLogEntry, DisasterOfficerSet, EntryType,
    IssuanceTarget, OfficerSig,
};
use prudent_core::identity::SecretKeyBundle;

use super::error::DisasterIssuerError;
use super::log::DisasterLog;

/// Issuer orchestrator. Holds the Site root signing key, the current
/// officer set, and the append target log.
pub struct DisasterIssuer<L: DisasterLog> {
    site_did: DidUri,
    site_secrets: Arc<SecretKeyBundle>,
    officer_set: DisasterOfficerSet,
    log: Arc<L>,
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
        }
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
        if self.log.is_round_open() {
            return Err(DisasterIssuerError::RoundAlreadyOpen);
        }
        let secrets = self.site_secrets.clone();
        let seq = self.log.append_with_links(&mut |seq, prev_hash| {
            let entry = DisasterLogEntry {
                seq,
                prev_hash,
                round_id,
                timestamp: timestamp_ms,
                roughtime_proof: roughtime_proof.clone(),
                entry_type: EntryType::RoundOpen,
                payload: vec![],
            };
            let envelope = sign_entry_envelope(&entry, &secrets);
            (entry, envelope)
        });
        Ok(seq)
    }

    /// Build a [`DisasterAuthorization`] from a target + officer
    /// signatures, validate the quorum against the issuer's configured
    /// officer set, then append an `Issuance` log entry whose payload
    /// is the canonical encoding of the authorization.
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
        timestamp_ms: u64,
        roughtime_proof: Vec<u8>,
        now_ms: u64,
    ) -> Result<(DisasterAuthorization, u64), DisasterIssuerError> {
        if !self.log.is_round_open() {
            return Err(DisasterIssuerError::RoundNotOpen);
        }
        let round_id = self
            .log
            .current_round_id()
            .ok_or(DisasterIssuerError::RoundNotOpen)?;
        let mut authorization = DisasterAuthorization {
            issuance_id,
            target,
            site_did: self.site_did.clone(),
            round_id,
            officer_signatures,
            site_root_sig: None,
        };
        verify_officer_quorum(&authorization, &self.officer_set, now_ms)
            .map_err(DisasterIssuerError::QuorumInvalid)?;

        // Per ADMISSION.md §8.4 line 429: after the officer quorum
        // attests, the Site root countersigns the authorization. The
        // verifier (`verify_disaster_issued`) requires this inline
        // signature for cryptographic Site authentication — the
        // officer quorum alone is not a substitute (officers are
        // resolved out-of-band; the inline Site root sig binds the
        // issuer Site directly).
        let digest = authorization.site_root_signing_input();
        let hybrid = prudent_core::crypto::hybrid::sign_hybrid_44(
            &self.site_secrets.ed25519,
            &self.site_secrets.mldsa,
            &digest,
        );
        authorization.site_root_sig = Some(hybrid);

        let payload = authorization.encode_payload();
        let secrets = self.site_secrets.clone();
        let seq = self.log.append_with_links(&mut |seq, prev_hash| {
            let entry = DisasterLogEntry {
                seq,
                prev_hash,
                round_id,
                timestamp: timestamp_ms,
                roughtime_proof: roughtime_proof.clone(),
                entry_type: EntryType::Issuance,
                payload: payload.clone(),
            };
            let envelope = sign_entry_envelope(&entry, &secrets);
            (entry, envelope)
        });
        Ok((authorization, seq))
    }

    /// Close the current round. Appends a `RoundClose` log entry.
    pub fn close_round(
        &self,
        timestamp_ms: u64,
        roughtime_proof: Vec<u8>,
    ) -> Result<u64, DisasterIssuerError> {
        if !self.log.is_round_open() {
            return Err(DisasterIssuerError::RoundNotOpen);
        }
        let round_id = self
            .log
            .current_round_id()
            .ok_or(DisasterIssuerError::RoundNotOpen)?;
        let secrets = self.site_secrets.clone();
        let seq = self.log.append_with_links(&mut |seq, prev_hash| {
            let entry = DisasterLogEntry {
                seq,
                prev_hash,
                round_id,
                timestamp: timestamp_ms,
                roughtime_proof: roughtime_proof.clone(),
                entry_type: EntryType::RoundClose,
                payload: vec![],
            };
            let envelope = sign_entry_envelope(&entry, &secrets);
            (entry, envelope)
        });
        Ok(seq)
    }
}

/// Sign a [`DisasterLogEntry`] under the Site root Ed25519 key
/// against its domain-separated [`DisasterLogEntry::signing_input`]
/// (see `DISASTER_LOG_ENTRY_DOMAIN_TAG`).
fn sign_entry_envelope(
    entry: &DisasterLogEntry,
    site_secrets: &prudent_core::identity::SecretKeyBundle,
) -> Ed25519Envelope {
    let payload = entry.encode_payload();
    let signing_input = entry.signing_input();
    let signature = sign_ed25519(&site_secrets.ed25519, &signing_input);
    Ed25519Envelope { payload, signature }
}
