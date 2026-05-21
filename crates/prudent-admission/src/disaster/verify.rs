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
//! 3. The verifier flips its [`crate::transparency::STHCache`] into
//!    `disaster_mode` so the 24-hour staleness ceiling extends to
//!    30 days — only after disaster-declaration evidence (a signed
//!    `RoundOpen` log entry) has been verified.
//!
//! # Inputs (all caller-supplied, all authenticated by the verifier)
//!
//! - `auth`: the typed [`DisasterAuthorization`] the relying party
//!   wants to verify. MUST carry an inline `site_root_sig` populated
//!   by the issuing Site (the pre-1B.5-follow-up posture relied on a
//!   typed value without any inline Site root countersignature; the
//!   verifier now refuses to flip disaster mode on the strength of an
//!   officer quorum alone).
//! - `signed_officer_set`: the issuing Site's
//!   [`prudent_core::disaster::DisasterOfficerSet`] presented as a
//!   Site-root-signed [`Ed25519Envelope`]. The verifier decodes +
//!   verifies the envelope signature against the configured
//!   trusted-root pubkey before consuming the typed roster. The
//!   envelope is the one the Site publishes in its DID Document
//!   `#disaster-officers` service entry (ADMISSION.md §9 line 545).
//! - `signed_round_open`: the issuing Site's `RoundOpen`
//!   [`prudent_core::disaster::DisasterLogEntry`] for the
//!   authorization's `round_id`, presented as a Site-root-signed
//!   [`Ed25519Envelope`]. The verifier checks the signature, the
//!   `entry_type`, and the `round_id` match before accepting the
//!   authorization as evidence of a declared disaster round. Without
//!   this evidence the verifier refuses to flip disaster mode.
//! - `now_ms`: current epoch milliseconds.
//!
//! # Why every input is signature-verified inside this function
//!
//! The pre-1B.5-follow-up version accepted `&DisasterOfficerSet` and
//! `&DisasterAuthorization` as typed values with no signature checks
//! at all, then one-way-flipped a process-global disaster-mode flag.
//! An attacker who could spoof both parameters to one relying-party
//! call won: officer keys, site_did, target — all caller-supplied.
//! The follow-up tightens this so every cryptographic input is
//! re-verified against the verifier's pinned trusted roots inside
//! the function, before any mutation of verifier state.

use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::DidUri;
use prudent_core::crypto::primitives::verify_ed25519;
use prudent_core::disaster::{
    verify_officer_quorum, DisasterAuthorization, DisasterLogEntry, DisasterOfficerSet, EntryType,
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
    /// variant). Cheap structural / pinning checks run first; the
    /// disaster-mode flip is the LAST side effect.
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
    /// 5. `now_ms` MUST lie within `auth.target.valid_from..=valid_until`. →
    ///    [`VerifierError::DisasterAuthOutOfWindow`].
    /// 6. The officer quorum on `auth` MUST validate against the
    ///    NOW-AUTHENTICATED `officer_set` at `now_ms` (via
    ///    [`verify_officer_quorum`]). → [`VerifierError::DisasterQuorumFailed`].
    ///
    /// On success: the verifier's STH cache is flipped to
    /// `disaster_mode = true` via the internal helper (one-way;
    /// recovery is a Phase 1C operator concern per ADR-0022). The
    /// returned [`VerifiedDisasterClaim`] carries the subject
    /// thumbprint and the auth's granted capabilities.
    pub fn verify_disaster_issued(
        &self,
        auth: &DisasterAuthorization,
        signed_officer_set: &Ed25519Envelope,
        signed_round_open: &Ed25519Envelope,
        now_ms: u64,
    ) -> Result<VerifiedDisasterClaim, VerifierError> {
        // Step 1: pin the trusted root for the claimed issuing Site.
        let root = self
            .trusted_roots()
            .iter()
            .find(|r| r.site == auth.site_did)
            .ok_or(VerifierError::IssuerPubkeysUnauthenticated)?;

        // Step 2: authenticate the officer set ENVELOPE before we
        // trust any of its decoded fields. The signature is over the
        // L25 domain-separated DisasterOfficerSet signing input
        // (ADR-0038) — the Site publishes this envelope in its DID
        // Document and the per-artifact tag prevents cross-protocol
        // signature replay against any other Site-root-signed artifact.
        let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(&root.root_pubkeys.ed25519)
            .map_err(|_| VerifierError::IssuerPubkeysUnauthenticated)?;
        let officer_set_digest =
            prudent_core::disaster::disaster_officer_set_signing_input(&signed_officer_set.payload);
        verify_ed25519(&ed_pk, &officer_set_digest, &signed_officer_set.signature).map_err(
            |e| {
                VerifierError::DisasterOfficerSetSigFailed(
                    prudent_core::codec::cose_sign1::CoseSign1Error::Verify(e),
                )
            },
        )?;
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
        let round_open = decode_round_open_evidence(signed_round_open, &ed_pk, auth.round_id)?;
        let _ = round_open; // keep the typed value for future round-id chaining

        // Step 4: authenticate the Site root countersignature on the
        // authorization. Per ADMISSION.md §8.4 line 429 this is the
        // direct cryptographic link between the issuing Site and
        // the issuance content; the officer quorum is N-of-M evidence
        // but the Site root sig is non-negotiable.
        auth.verify_site_root_sig(&root.root_pubkeys)
            .map_err(VerifierError::DisasterSiteRootSigFailed)?;

        // Step 5: temporal window.
        if now_ms < auth.target.valid_from || now_ms > auth.target.valid_until {
            return Err(VerifierError::DisasterAuthOutOfWindow {
                now: now_ms,
                valid_from: auth.target.valid_from,
                valid_until: auth.target.valid_until,
            });
        }

        // Step 6: officer quorum, against the now-authenticated set.
        verify_officer_quorum(auth, &officer_set, now_ms)
            .map_err(VerifierError::DisasterQuorumFailed)?;

        // All checks passed. Flip the STH cache into Disaster Mode so
        // the 30-day staleness window applies to non-disaster
        // credentials. One-way: recovery is a Phase 1C operator
        // concern (ADR-0022 §4). This is the ONLY caller of the
        // crate-internal helper; library consumers cannot drive the
        // flip without producing a fully verified disaster credential.
        self.flip_disaster_mode_after_verified_issuance();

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
fn decode_round_open_evidence(
    envelope: &Ed25519Envelope,
    site_root_ed25519_pk: &ed25519_dalek::VerifyingKey,
    expected_round_id: [u8; 8],
) -> Result<DisasterLogEntry, VerifierError> {
    // Signature verifies against the domain-separated signing input
    // (NOT the raw envelope payload — see DisasterLogEntry::signing_input).
    let entry = DisasterLogEntry::decode_from_envelope(envelope).map_err(|_| {
        VerifierError::DisasterRoundOpenInvalid {
            reason: "round_open envelope did not decode as a DisasterLogEntry",
        }
    })?;
    let digest = entry.signing_input();
    verify_ed25519(site_root_ed25519_pk, &digest, &envelope.signature).map_err(|_| {
        VerifierError::DisasterRoundOpenInvalid {
            reason: "round_open envelope signature did not verify under trusted root",
        }
    })?;
    if entry.entry_type != EntryType::RoundOpen {
        return Err(VerifierError::DisasterRoundOpenInvalid {
            reason: "log entry is not of type round_open",
        });
    }
    if entry.round_id != expected_round_id {
        return Err(VerifierError::DisasterRoundOpenInvalid {
            reason: "round_open round_id does not match the authorization",
        });
    }
    Ok(entry)
}
