//! Verifier extension methods for disaster-issued credentials
//! (Phase 1B.5 / ADR-0022, with the 1B.5 post-review hardening).
//!
//! Disaster-issued credentials follow a different verification path
//! than the normal eight-step pipeline:
//!
//! 1. The credential is the [`DisasterAuthorization`] itself (no
//!    separate [`prudent_core::credentials::MemberVC`] is issued
//!    during the partition — the auth carries everything a relying
//!    party needs: subject keys, thumbprint, capabilities, validity).
//! 2. Authority comes from a Site root hybrid countersignature AND
//!    an N-of-M officer-co-signature quorum, neither alone is
//!    sufficient (per ADMISSION.md §8.4 line 429).
//! 3. Requiring a signed round-open record binds the claim to the issuing
//!    Site's declared round. Verifying it does not activate disaster mode or
//!    change any checkpoint freshness profile (ADR-0147).
//!
//! The caller supplies the inline-countersigned authorization, the signed
//! officer roster and round-open record, and a decision clock with bounded time.

use prudent_core::capability::ScopeSet;
use prudent_core::clock::DecisionTime;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::codec::{CoseContext, CosePurpose};
use prudent_core::credentials::DidUri;
use prudent_core::disaster::{
    verify_officer_quorum_with_binding, DisasterAuthorization, DisasterBinding, DisasterDeployment,
    DisasterLogEntry, DisasterOfficerSet, EntryType,
};

use crate::verifier::{Verifier, VerifierError};

/// Result of a successful [`Verifier::verify_disaster_issued`]:
/// the subject's identity (thumbprint), the granted capabilities
/// (verbatim from `auth.target.capabilities`), and the issuing
/// Site DID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDisasterClaim {
    pub subject_pubkey_thumbprint: [u8; 32],
    pub effective_capabilities: ScopeSet,
    pub issuer: DidUri,
}

impl Verifier {
    /// Verify a disaster-issued credential per `ADMISSION.md §8.4`
    /// with the 1B.5 follow-up hardening (review C-2, H-1, L-2,
    /// commit message in this PR).
    ///
    /// Steps (each surfaces a discriminated [`VerifierError`]
    /// variant). Cheap structural and pinning checks run first.
    ///
    /// 1. `auth.site_did` MUST match one of the verifier's configured
    ///    trusted roots. → [`VerifierError::IssuerPubkeysUnauthenticated`].
    /// 2. `signed_officer_set`: the envelope's signature MUST verify
    ///    against the trusted-root Ed25519 pubkey for `auth.site_did`.
    ///    Then the decoded set's `site_did` MUST match `auth.site_did`. →
    ///    [`VerifierError::DisasterOfficerSetSigFailed`] /
    ///    [`VerifierError::DisasterOfficerSetSiteMismatch`].
    /// 3. `signed_round_open`: the envelope's signature MUST verify
    ///    against the trusted-root Ed25519 pubkey for `auth.site_did`,
    ///    the decoded entry's `entry_type` MUST be `RoundOpen`, and
    ///    its `round_id` MUST equal `auth.round_id`. → [`VerifierError::DisasterRoundOpenInvalid`].
    /// 4. `auth.site_root_sig` MUST be present AND its hybrid signature
    ///    MUST verify against the trusted-root hybrid pubkeys for
    ///    `auth.site_did`. → [`VerifierError::DisasterSiteRootSigFailed`].
    /// 5. The full decision interval must lie within the authorization window.
    ///    A time bound outside the window yields [`VerifierError::DisasterAuthOutOfWindow`].
    /// 6. Validate the officer quorum over the full interval and recheck its
    ///    original authority deadline before returning the verified claim.
    ///
    /// Success returns the subject, capabilities and issuing Site of this
    /// authorization. Other claims retain their configured checkpoint policy.
    pub fn verify_disaster_issued(
        &self,
        auth: &DisasterAuthorization,
        signed_officer_set: &Ed25519Envelope,
        signed_round_open: &Ed25519Envelope,
        time: DecisionTime,
    ) -> Result<VerifiedDisasterClaim, VerifierError> {
        self.verify_disaster_with_check(
            auth,
            signed_officer_set,
            signed_round_open,
            time,
            None,
            || Ok(()),
        )
    }

    /// Verify an emergency authorization for the explicitly configured deployment.
    pub fn verify_disaster_issued_scoped(
        &self,
        auth: &DisasterAuthorization,
        signed_officer_set: &Ed25519Envelope,
        signed_round_open: &Ed25519Envelope,
        time: DecisionTime,
        deployment: DisasterDeployment,
    ) -> Result<VerifiedDisasterClaim, VerifierError> {
        self.verify_disaster_with_check(
            auth,
            signed_officer_set,
            signed_round_open,
            time,
            Some(deployment),
            || Ok(()),
        )
    }

    /// Reauthorize local peer access against an opened, authenticated recovery
    /// log and the current issuer pin. The caller supplies the independently
    /// retained floor when opening the log. A retained close denies even if
    /// the signed issuance itself still has time left.
    #[cfg(feature = "durable-status")]
    pub fn verify_recovered_disaster_peer(
        &self,
        authorization: &[u8],
        signed_officer_set: &Ed25519Envelope,
        log: &super::SqliteDisasterLog,
        time: DecisionTime,
    ) -> Result<VerifiedDisasterClaim, VerifierError> {
        self.verify_recovered_disaster_peer_with_deployment(
            authorization,
            signed_officer_set,
            log,
            time,
            None,
        )
    }

    /// Reauthorize the exact locally recorded issuance under the selected deployment.
    #[cfg(feature = "durable-status")]
    pub fn verify_recovered_disaster_peer_scoped(
        &self,
        authorization: &[u8],
        signed_officer_set: &Ed25519Envelope,
        log: &super::SqliteDisasterLog,
        time: DecisionTime,
        deployment: DisasterDeployment,
    ) -> Result<VerifiedDisasterClaim, VerifierError> {
        self.verify_recovered_disaster_peer_with_deployment(
            authorization,
            signed_officer_set,
            log,
            time,
            Some(deployment),
        )
    }

    #[cfg(feature = "durable-status")]
    fn verify_recovered_disaster_peer_with_deployment(
        &self,
        authorization: &[u8],
        signed_officer_set: &Ed25519Envelope,
        log: &super::SqliteDisasterLog,
        time: DecisionTime,
        deployment: Option<DisasterDeployment>,
    ) -> Result<VerifiedDisasterClaim, VerifierError> {
        self.check_disaster_audience(deployment)?;
        let auth = DisasterAuthorization::decode_payload(authorization)
            .map_err(|error| VerifierError::DisasterRoundLog(error.into()))?;
        let now = time.interval()?;
        self.check_active_root(now.earliest_ms())?;
        let root = self
            .trusted_roots()
            .iter()
            .find(|root| root.site == auth.site_did)
            .ok_or(VerifierError::IssuerPubkeysUnauthenticated)?;
        let binding = deployment
            .map(|policy| super::batch::deployment_binding(root, policy))
            .transpose()
            .map_err(VerifierError::DisasterQuorumFailed)?;
        let check = || {
            log.recovered_opening(
                root,
                auth.round_id,
                authorization,
                time.interval()?.earliest_ms(),
                binding.as_ref(),
            )
            .map_err(VerifierError::DisasterRoundLog)
        };
        let opening = check()?;
        let mut grant = self.verify_disaster_with_check(
            &auth,
            signed_officer_set,
            &opening,
            time.clone(),
            deployment,
            || check().map(|_| ()),
        )?;
        let peer =
            ScopeSet::from_strings(["mesh.peer"]).map_err(|_| VerifierError::DisasterPeerScope)?;
        grant.effective_capabilities = grant.effective_capabilities.intersect(&peer);
        if grant.effective_capabilities.is_empty() {
            return Err(VerifierError::DisasterPeerScope);
        }
        Ok(grant)
    }

    fn check_disaster_audience(
        &self,
        deployment: Option<DisasterDeployment>,
    ) -> Result<(), VerifierError> {
        let expected = deployment.as_ref().map(|policy| &policy.audience);
        if self.admission_audience() != expected {
            return Err(VerifierError::DisasterDeploymentMismatch);
        }
        Ok(())
    }

    fn verify_disaster_with_check(
        &self,
        auth: &DisasterAuthorization,
        signed_officer_set: &Ed25519Envelope,
        signed_round_open: &Ed25519Envelope,
        time: DecisionTime,
        deployment: Option<DisasterDeployment>,
        check: impl FnOnce() -> Result<(), VerifierError>,
    ) -> Result<VerifiedDisasterClaim, VerifierError> {
        self.check_disaster_audience(deployment)?;
        self.check_active_root(time.interval()?.earliest_ms())?;
        // Step 1: pin the trusted root for the claimed issuing Site.
        let root = self
            .trusted_roots()
            .iter()
            .find(|r| r.site == auth.site_did)
            .ok_or(VerifierError::IssuerPubkeysUnauthenticated)?;

        let binding = deployment
            .map(|policy| super::batch::deployment_binding(root, policy))
            .transpose()
            .map_err(VerifierError::DisasterQuorumFailed)?;
        if let Some(binding) = &binding {
            binding
                .check_round(auth.round_id)
                .map_err(VerifierError::DisasterQuorumFailed)?;
        }
        let entry_context =
            DisasterBinding::context_for(binding.as_ref(), CosePurpose::DisasterLogEntry);

        // Step 2: authenticate the officer set ENVELOPE before we
        // trust any of its decoded fields. The signature is over the
        // L25 domain-separated DisasterOfficerSet signing input
        // (ADR-0038) — the Site publishes this envelope in its DID
        // Document and the per-artifact tag prevents cross-protocol
        // signature replay against any other Site-root-signed artifact.
        let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(&root.root_pubkeys.ed25519)
            .map_err(|_| VerifierError::IssuerPubkeysUnauthenticated)?;

        (signed_officer_set)
            .verify(prudent_core::codec::CosePurpose::DisasterOfficerSet, &ed_pk)
            .map_err(VerifierError::DisasterOfficerSetSigFailed)?;
        let officer_set = DisasterOfficerSet::decode_from_envelope(signed_officer_set)
            .map_err(VerifierError::DisasterQuorumFailed)?;
        if officer_set.site_did != auth.site_did {
            return Err(VerifierError::DisasterOfficerSetSiteMismatch);
        }

        // Step 3: authenticate the round-open evidence envelope and
        // confirm it backs THIS round. Without this evidence the
        // verifier has no proof that the Site has declared a disaster
        // round (the auth alone is insufficient — an attacker
        // attempting to drive a verifier into disaster mode could
        // mint a single auth without ever declaring a round).
        let opened_at =
            verify_round_open_evidence(signed_round_open, &ed_pk, auth.round_id, entry_context)?;

        // Step 4: authenticate the Site root countersignature on the
        // authorization. Per ADMISSION.md §8.4 line 429 this is the
        // direct cryptographic link between the issuing Site and
        // the issuance content; the officer quorum is N-of-M evidence
        // but the Site root sig is non-negotiable.
        auth.verify_site_root_sig_with_binding(&root.root_pubkeys, binding.as_ref())
            .map_err(VerifierError::DisasterSiteRootSigFailed)?;

        let now = time.interval()?;
        if opened_at > now.earliest_ms() {
            return Err(VerifierError::DisasterRoundOpenInvalid {
                reason: "signed round opening is in the future",
            });
        }
        if now.earliest_ms() < auth.target.valid_from || now.latest_ms() >= auth.target.valid_until
        {
            return Err(VerifierError::DisasterAuthOutOfWindow {
                now: if now.earliest_ms() < auth.target.valid_from {
                    now.earliest_ms()
                } else {
                    now.latest_ms()
                },
                valid_from: auth.target.valid_from,
                valid_until: auth.target.valid_until,
            });
        }
        let deadline =
            verify_officer_quorum_with_binding(auth, &officer_set, now, binding.as_ref())
                .map_err(VerifierError::DisasterQuorumFailed)?;

        check()?;
        self.check_active_root(time.check_interval_until(deadline)?.earliest_ms())?;
        time.check_interval_until(deadline)?;
        Ok(VerifiedDisasterClaim {
            subject_pubkey_thumbprint: auth.target.subject_pubkey_thumbprint,
            effective_capabilities: auth.target.capabilities.clone(),
            issuer: auth.site_did.clone(),
        })
    }
}

/// Decode + signature-verify a [`DisasterLogEntry`] envelope and
/// assert it is the round-open evidence for `expected_round_id`.
/// Surfaces a single discriminator,
/// [`VerifierError::DisasterRoundOpenInvalid`], so operators see one
/// signal regardless of which sub-check failed.
fn verify_round_open_evidence(
    envelope: &Ed25519Envelope,
    site_root_ed25519_pk: &ed25519_dalek::VerifyingKey,
    expected_round_id: [u8; 8],
    context: CoseContext<'_>,
) -> Result<u64, VerifierError> {
    // Use the strict RFC COSE signing/verification API with the operation-selected
    // expected purpose/context (PROTOCOLS §3.1 / ADR-0090).
    let entry = DisasterLogEntry::decode_from_envelope(envelope).map_err(|_| {
        VerifierError::DisasterRoundOpenInvalid {
            reason: "round_open envelope did not decode as a DisasterLogEntry",
        }
    })?;

    (envelope)
        .verify(context, site_root_ed25519_pk)
        .map_err(|_| VerifierError::DisasterRoundOpenInvalid {
            reason: "round_open envelope signature did not verify under trusted root",
        })?;
    if entry.entry_type != EntryType::RoundOpen
        || entry.seq != 0
        || entry.prev_hash != DisasterLogEntry::genesis_prev_hash()
        || !entry.payload.is_empty()
        || entry.encode_payload() != envelope.payload
    {
        return Err(VerifierError::DisasterRoundOpenInvalid {
            reason: "log entry is not a canonical round genesis",
        });
    }
    if entry.round_id != expected_round_id {
        return Err(VerifierError::DisasterRoundOpenInvalid {
            reason: "round_open round_id does not match the authorization",
        });
    }
    Ok(entry.timestamp)
}
