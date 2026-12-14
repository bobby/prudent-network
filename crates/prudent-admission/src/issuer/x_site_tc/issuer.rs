//! Issuer-side helper for building a signed [`HybridEnvelope44`]
//! around an [`XSiteTC`] credential.
//!
//! The X-Site TC flow is one-shot — Site A's operator says "I
//! recognise Site B for capabilities {x, y, z}", and this helper
//! emits the signed envelope ready for federation publishing.
//!
//! 1. Caller assembles the issuing Site's parent capability scope
//!    (typically the union of the issuer's own X-Site TC inputs +
//!    its admin-declared root scope) and the requested
//!    `recognised_capabilities` for the subject Site.
//! 2. Caller passes the subject Site's four-key `KeySetBytes` —
//!    snapshotted from the subject's published DID document at
//!    issuance time. The verifier (`verifier::chain`) pins these at
//!    decode-time so a later root rotation on the subject Site
//!    requires re-issuing the X-Site TC. This is the federation-side
//!    analogue of the L15 cross-protocol pubkey binding.
//! 3. Build the signed draft first, then call `prepare_logging` and submit the
//!    retained pending request through the content log. The returned detached
//!    bundle carries noncircular private inclusion evidence (ADR-0091).
//! 4. The function enforces three pre-sign gates:
//!    - **L8 subset**: `recognised_capabilities ⊆ issuer_parent_caps`
//!    - **No self-issued TC**: `issuer != subject`
//!    - **Positive validity window**: `valid_until > valid_from`
//!
//!    Any failure returns a discriminated [`XSiteTCIssueError`] BEFORE
//!    any hybrid signature is computed (so a misconfigured caller
//!    doesn't burn ML-DSA cycles).
//! 5. On success, the function returns the typed [`XSiteTC`] + its
//!    canonical [`HybridEnvelope44`] together so the caller can hand
//!    one to the verifier (cache, gossip) and serialise the other to
//!    bytes (Rekor submission, federation push).
//!
//! # Signing input
//!
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

use prudent_core::capability::ScopeSet;
use prudent_core::codec::{cose::HybridEnvelope44, CoseContext, CosePurpose};
use prudent_core::credentials::{
    AdmissionAudience, CredentialError, DidUri, StatusListRef, XSiteTC, MAX_BUCKET_URL_LEN,
};
use prudent_core::identity::{KeySetBytes, SecretKeyBundle};

use super::error::XSiteTCIssueError;
use crate::transparency::{ContentLogError, LogId, PendingLogged44};
use prudent_core::transparency::{AnchorEntropy, CommitmentOpening};

/// Inputs to [`build_x_site_tc`]. Grouped into a struct because the
/// nine-argument signature would otherwise be a footgun (positional
/// `valid_from` / `valid_until` swap is the easy mistake).
#[derive(Clone, Debug)]
pub struct XSiteTCIssuanceInput {
    /// UUIDv7 identifying this credential. Caller-supplied so the
    /// issuer stays deterministic + no-RNG (L26).
    pub tc_id: [u8; 16],
    /// Issuing Site DID.
    pub issuer_did: DidUri,
    /// Recognised Site DID.
    pub subject_did: DidUri,
    /// Subject Site's four-key snapshot (from its published DID doc
    /// at issuance time).
    pub subject_root_pubkeys: KeySetBytes,
    /// Capability scopes the issuing Site recognises from the subject.
    /// L7: both scope sets are caller-supplied but their cardinality
    /// is already bounded by the [`ScopeSet`] decode-time cap that
    /// applies on the wire-format side, so no additional `MAX_*`
    /// constant is enforced at this entry.
    pub recognised_capabilities: ScopeSet,
    /// Issuing Site's own parent capability scope. L8 gate:
    /// `recognised_capabilities ⊆ issuer_parent_caps`.
    pub issuer_parent_caps: ScopeSet,
    /// Validity window (typically 1–2 years per `ADMISSION.md §5.1`).
    /// Strict inequality is enforced: `valid_until > valid_from`,
    /// i.e. a zero-width window (`valid_until == valid_from`) is
    /// rejected as
    /// [`XSiteTCIssueError::InvalidValidityWindow`].
    pub valid_from: u64,
    pub valid_until: u64,
    /// Pointer to the issuer's TC-status bucket.
    pub status_list_ref: StatusListRef,
}

/// Signed draft awaiting detached transparency logging — the typed [`XSiteTC`] + the canonical
/// [`HybridEnvelope44`] wrapping it.
#[derive(Clone, Debug)]
pub struct SignedXSiteTC {
    signer_keys: prudent_core::identity::KeySetBytes,
    pub tc: XSiteTC,
    pub envelope: HybridEnvelope44,
}

impl SignedXSiteTC {
    /// Prepare a retryable log request. This signed draft is not an admissible
    /// credential until PendingLogged44::submit returns a detached bundle.
    pub fn prepare_logging(
        &self,
        log: LogId,
        opening: CommitmentOpening,
        entropy: AnchorEntropy,
    ) -> Result<PendingLogged44, ContentLogError> {
        PendingLogged44::prepare(
            self.envelope.clone(),
            CosePurpose::XSiteTrust,
            &self.signer_keys,
            log,
            opening,
            entropy,
        )
    }
}

/// Sign an [`XSiteTC`] using the issuing Site's root
/// [`SecretKeyBundle`]. Enforces L8 subset, no-self-issue, and
/// positive-validity-window pre-sign.
///
/// On success, the returned [`SignedXSiteTC`] carries the typed
/// credential (so the caller can immediately feed it to a
/// `verifier::chain` walker for self-test) and the
/// [`HybridEnvelope44`] (so the caller can serialise to bytes for
/// federation publish + Rekor submission).
///
/// **Pre-sign discipline.** Every input validation runs BEFORE the
/// hybrid signature is computed. The ML-DSA-44 signing cost is
/// non-trivial (millions of cycles); a caller bug that passes a bad
/// scope set or an inverted validity window should surface as an
/// error in microseconds, not after a deterministic ML-DSA sign.
pub fn build_x_site_tc(
    input: XSiteTCIssuanceInput,
    issuer_root_secret: &SecretKeyBundle,
) -> Result<SignedXSiteTC, XSiteTCIssueError> {
    sign_x_site_tc(
        input,
        issuer_root_secret,
        CoseContext::new(CosePurpose::XSiteTrust),
    )
}

/// Sign a Cross-Site Trust Credential for the configured audience and prepare its retryable log request.
pub fn prepare_x_site_tc(
    input: XSiteTCIssuanceInput,
    issuer_root_secret: &SecretKeyBundle,
    audience: &AdmissionAudience,
    log: LogId,
    opening: CommitmentOpening,
    entropy: AnchorEntropy,
) -> Result<PendingLogged44, XSiteTCIssueError> {
    let context = audience.context(CosePurpose::XSiteTrust);
    let draft = sign_x_site_tc(input, issuer_root_secret, context)?;
    Ok(PendingLogged44::prepare(
        draft.envelope,
        context,
        &draft.signer_keys,
        log,
        opening,
        entropy,
    )?)
}

fn sign_x_site_tc(
    input: XSiteTCIssuanceInput,
    issuer_root_secret: &SecretKeyBundle,
    context: CoseContext<'_>,
) -> Result<SignedXSiteTC, XSiteTCIssueError> {
    // 1. No self-issued TC.
    if input.issuer_did == input.subject_did {
        return Err(XSiteTCIssueError::SelfIssued {
            did: input.issuer_did.clone(),
        });
    }

    // 2. Positive validity window. `valid_until > valid_from`
    //    (strictly — equal-instant windows admit nothing).
    if input.valid_until <= input.valid_from {
        return Err(XSiteTCIssueError::InvalidValidityWindow {
            valid_from: input.valid_from,
            valid_until: input.valid_until,
        });
    }

    // 3. L8 subset check. `recognised_capabilities ⊆
    //    issuer_parent_caps`. Compute `extra_count` for L11
    //    visibility into how badly the caller overreached.
    if !input
        .recognised_capabilities
        .is_subset_of(&input.issuer_parent_caps)
    {
        let parent_slice = input.issuer_parent_caps.as_slice();
        let extra_count = input
            .recognised_capabilities
            .as_slice()
            .iter()
            .filter(|s| !parent_slice.iter().any(|p| p == *s))
            .count();
        return Err(XSiteTCIssueError::L8SubsetViolation { extra_count });
    }

    if input.status_list_ref.bucket_url.len() > MAX_BUCKET_URL_LEN {
        return Err(
            CredentialError::BucketUrlTooLong(input.status_list_ref.bucket_url.len()).into(),
        );
    }

    // 4. Build the typed credential.
    let tc = XSiteTC {
        tc_id: input.tc_id,
        issuer: input.issuer_did,
        subject: input.subject_did,
        subject_root_pubkeys: input.subject_root_pubkeys,
        recognised_capabilities: input.recognised_capabilities,
        valid_from: input.valid_from,
        valid_until: input.valid_until,
        status_list_ref: input.status_list_ref,
    };

    // 5. Sign with the purpose and binding selected by the issuer.
    let envelope = HybridEnvelope44::sign(
        tc.encode_payload(),
        context,
        &issuer_root_secret.ed25519,
        &issuer_root_secret.mldsa,
    )?;

    Ok(SignedXSiteTC {
        signer_keys: prudent_core::identity::KeySetBytes::from(&issuer_root_secret.public_keys()),
        tc,
        envelope,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use prudent_core::identity::derive_keyset_from_seed;

    const T0: u64 = 1_700_000_000_000;
    const TWO_YEARS_MS: u64 = 2 * 365 * 24 * 60 * 60 * 1000;

    fn issuer_caps() -> ScopeSet {
        ScopeSet::from_strings([
            "mesh.peer",
            "admission.member",
            "transparency.audit",
            "transparency.witness",
        ])
        .unwrap()
    }

    fn make_input(
        recognised: ScopeSet,
        parent: ScopeSet,
        issuer: &str,
        subject: &str,
        valid_from: u64,
        valid_until: u64,
    ) -> XSiteTCIssuanceInput {
        let (subj_ks, _) = derive_keyset_from_seed([0x33; 32]);
        XSiteTCIssuanceInput {
            tc_id: [0xC0; 16],
            issuer_did: DidUri::new(issuer).unwrap(),
            subject_did: DidUri::new(subject).unwrap(),
            subject_root_pubkeys: (&subj_ks).into(),
            recognised_capabilities: recognised,
            issuer_parent_caps: parent,
            valid_from,
            valid_until,
            status_list_ref: StatusListRef::new("https://site-a.example/tc-status/0.cbor", 0, 0)
                .unwrap(),
        }
    }

    fn issuer_secrets() -> (prudent_core::identity::KeySetTyped, SecretKeyBundle) {
        derive_keyset_from_seed([0x11; 32])
    }

    #[test]
    fn happy_path_signs_and_round_trips_through_verifier() {
        let (issuer_ks, secrets) = issuer_secrets();
        let recognised = ScopeSet::from_strings(["mesh.peer", "transparency.audit"]).unwrap();
        let input = make_input(
            recognised.clone(),
            issuer_caps(),
            "did:web:site-a.example",
            "did:web:site-b.example",
            T0,
            T0 + TWO_YEARS_MS,
        );
        let issued = build_x_site_tc(input, &secrets).expect("happy path");
        // Envelope re-encodes byte-identically.
        let bytes = issued.envelope.encode().expect("envelope encode");
        let reparsed = HybridEnvelope44::decode(&bytes).expect("decode envelope");
        assert_eq!(reparsed.encode().unwrap(), bytes);
        // Typed credential decodes back to the same struct.
        let decoded = XSiteTC::decode_from_envelope(&reparsed).expect("XSiteTC decode");
        assert_eq!(decoded, issued.tc);
        // Hybrid signature verifies against the issuer pubkeys —
        // over the L25 domain-separated signing input, not the bare
        // payload (ADR-0033).

        (reparsed)
            .verify(
                prudent_core::codec::CosePurpose::XSiteTrust,
                &issuer_ks.ed25519,
                &issuer_ks.mldsa,
            )
            .expect("hybrid-44 verify");
        // L8: the issued credential's recognised_capabilities are a
        // subset of the issuer's parent caps.
        assert!(decoded.recognised_capabilities.is_subset_of(&issuer_caps()));
    }

    #[test]
    fn l8_subset_violation_rejects_with_extra_count() {
        let (_issuer_ks, secrets) = issuer_secrets();
        // `admission.officer` is NOT in issuer_caps() — overreach.
        let recognised = ScopeSet::from_strings(["mesh.peer", "admission.officer"]).unwrap();
        let input = make_input(
            recognised,
            issuer_caps(),
            "did:web:site-a.example",
            "did:web:site-b.example",
            T0,
            T0 + TWO_YEARS_MS,
        );
        let err = build_x_site_tc(input, &secrets).expect_err("must reject L8 violation");
        assert!(
            matches!(err, XSiteTCIssueError::L8SubsetViolation { extra_count: 1 }),
            "expected L8SubsetViolation{{extra_count:1}}, got {err:?}"
        );
    }

    #[test]
    fn self_issued_rejects() {
        let (_issuer_ks, secrets) = issuer_secrets();
        let recognised = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let input = make_input(
            recognised,
            issuer_caps(),
            "did:web:site-a.example",
            "did:web:site-a.example", // same as issuer
            T0,
            T0 + TWO_YEARS_MS,
        );
        let err = build_x_site_tc(input, &secrets).expect_err("must reject self-issued");
        assert!(
            matches!(err, XSiteTCIssueError::SelfIssued { ref did } if did.as_str() == "did:web:site-a.example"),
            "expected SelfIssued, got {err:?}"
        );
    }

    #[test]
    fn inverted_validity_window_rejects() {
        let (_issuer_ks, secrets) = issuer_secrets();
        let recognised = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let input = make_input(
            recognised,
            issuer_caps(),
            "did:web:site-a.example",
            "did:web:site-b.example",
            T0 + TWO_YEARS_MS,
            T0, // before valid_from
        );
        let err = build_x_site_tc(input, &secrets).expect_err("must reject inverted window");
        assert!(
            matches!(
                err,
                XSiteTCIssueError::InvalidValidityWindow { valid_from, valid_until }
                if valid_from == T0 + TWO_YEARS_MS && valid_until == T0
            ),
            "expected InvalidValidityWindow, got {err:?}"
        );
    }

    #[test]
    fn equal_validity_window_rejects() {
        // valid_until == valid_from is also rejected — the credential
        // is valid for exactly zero milliseconds.
        let (_issuer_ks, secrets) = issuer_secrets();
        let recognised = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let input = make_input(
            recognised,
            issuer_caps(),
            "did:web:site-a.example",
            "did:web:site-b.example",
            T0,
            T0,
        );
        let err = build_x_site_tc(input, &secrets).expect_err("must reject zero-width window");
        assert!(matches!(
            err,
            XSiteTCIssueError::InvalidValidityWindow { .. }
        ));
    }

    #[test]
    fn empty_recognised_scope_is_legal() {
        // An empty recognised_capabilities ScopeSet trivially satisfies
        // the L8 subset rule. A Site declaring "I recognise B exists
        // but grant it nothing" is a degenerate but legal case — the
        // chain walker just continues with an empty scope contribution.
        let (_issuer_ks, secrets) = issuer_secrets();
        let recognised = ScopeSet::new();
        let input = make_input(
            recognised,
            issuer_caps(),
            "did:web:site-a.example",
            "did:web:site-b.example",
            T0,
            T0 + TWO_YEARS_MS,
        );
        let issued = build_x_site_tc(input, &secrets).expect("empty recognised legal");
        assert_eq!(issued.tc.recognised_capabilities.len(), 0);
    }

    #[test]
    fn pre_sign_gates_run_before_signing() {
        // Sanity: passing a tampered ScopeSet that violates L8 must
        // not produce ANY bytes — we must error out before the
        // ML-DSA-44 signing cost is incurred. The Result::Err carries
        // no envelope, so observing the discriminated variant is the
        // assertion: there's no SignedXSiteTC to inspect.
        let (_issuer_ks, secrets) = issuer_secrets();
        let recognised = ScopeSet::from_strings(["mesh.peer", "transparency.witness"]).unwrap();
        // Parent set lacks `transparency.witness`.
        let parent = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let input = make_input(
            recognised,
            parent,
            "did:web:site-a.example",
            "did:web:site-b.example",
            T0,
            T0 + TWO_YEARS_MS,
        );
        let result = build_x_site_tc(input, &secrets);
        assert!(matches!(
            result,
            Err(XSiteTCIssueError::L8SubsetViolation { extra_count: 1 })
        ));
    }
}
