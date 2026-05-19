//! Verifier extension methods for disaster-issued credentials
//! (Phase 1B.5 / ADR-0022).
//!
//! Disaster-issued credentials follow a different verification path
//! than the normal eight-step pipeline:
//!
//! 1. The credential is the [`DisasterAuthorization`] itself (no
//!    separate [`prudent_core::credentials::MemberVC`] is issued
//!    during the partition — the auth carries everything a relying
//!    party needs: subject keys, thumbprint, capabilities, validity).
//! 2. Authority comes from an N-of-M officer-co-signature quorum
//!    rather than a Rekor inclusion proof (the partition prevents
//!    Rekor submission; the retroactive batch closes the audit gap).
//! 3. The verifier flips its [`crate::transparency::STHCache`] into
//!    `disaster_mode` so the 24-hour staleness ceiling extends to
//!    30 days — necessary so non-disaster credentials with cached
//!    STHs stay verifiable through the partition.
//!
//! The relying party presents a typed [`DisasterAuthorization`]
//! (decoded from the carrier hybrid envelope, OR pulled out of the
//! Site's disaster log via [`super::DisasterLog::snapshot`]), the
//! [`DisasterOfficerSet`] for the issuing Site (resolved via the
//! Site's DID Document `#disaster-officers` service entry), and a
//! `now_ms` timestamp.
//!
//! The verifier ensures the auth's `site_did` matches a trusted
//! root, validates the officer quorum against the supplied set, and
//! confirms `now_ms` is within `auth.target.valid_from..=valid_until`.
//! On success the [`crate::transparency::STHCache`] is flipped to
//! `disaster_mode = true` so subsequent regular-credential
//! verifications honour the 30-day cached-STH window.

use prudent_core::capability::ScopeSet;
use prudent_core::credentials::DidUri;
use prudent_core::disaster::{verify_officer_quorum, DisasterAuthorization, DisasterOfficerSet};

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
    /// Verify a disaster-issued credential per `ADMISSION.md §8.4`.
    ///
    /// Steps (all surface as discriminated `VerifierError` variants):
    ///
    /// 1. The auth's `site_did` MUST match one of the verifier's
    ///    configured trusted roots. → [`VerifierError::IssuerPubkeysUnauthenticated`].
    /// 2. `now_ms` MUST lie within
    ///    `auth.target.valid_from..=valid_until`. →
    ///    [`VerifierError::DisasterAuthOutOfWindow`].
    /// 3. The officer quorum on the auth MUST validate against
    ///    `officer_set` at `now_ms` (via
    ///    [`verify_officer_quorum`]). → [`VerifierError::DisasterQuorumFailed`].
    /// 4. The `officer_set.site_did` MUST match the auth's
    ///    `site_did`. → [`VerifierError::DisasterSubjectMismatch`].
    ///
    /// On success: the verifier's STH cache is flipped to
    /// `disaster_mode = true` (one-way; recovery is an operator
    /// concern handled in Phase 1C). The returned
    /// [`VerifiedDisasterClaim`] carries the subject thumbprint and
    /// the auth's granted capabilities.
    pub fn verify_disaster_issued(
        &self,
        auth: &DisasterAuthorization,
        officer_set: &DisasterOfficerSet,
        now_ms: u64,
    ) -> Result<VerifiedDisasterClaim, VerifierError> {
        // Step 1: issuer must be a trusted root.
        if !self.trusted_roots().iter().any(|r| r.site == auth.site_did) {
            return Err(VerifierError::IssuerPubkeysUnauthenticated);
        }

        // Step 4 (validated alongside 1): officer set must be from
        // the same Site. Surfaced as a distinct discriminator so
        // operators can tell the failure modes apart.
        if officer_set.site_did != auth.site_did {
            return Err(VerifierError::DisasterSubjectMismatch);
        }

        // Step 2: temporal window.
        if now_ms < auth.target.valid_from || now_ms > auth.target.valid_until {
            return Err(VerifierError::DisasterAuthOutOfWindow {
                now: now_ms,
                valid_from: auth.target.valid_from,
                valid_until: auth.target.valid_until,
            });
        }

        // Step 3: officer quorum.
        verify_officer_quorum(auth, officer_set, now_ms)
            .map_err(VerifierError::DisasterQuorumFailed)?;

        // Flip STH cache into Disaster Mode so the 30-day staleness
        // window applies to non-disaster credentials too. One-way:
        // recovery is a Phase 1C operator concern (ADR-0022).
        self.sth_cache().set_disaster_mode(true);

        Ok(VerifiedDisasterClaim {
            subject_pubkey_thumbprint: auth.target.subject_pubkey_thumbprint,
            effective_capabilities: auth.target.capabilities.clone(),
            issuer: auth.site_did.clone(),
        })
    }
}
