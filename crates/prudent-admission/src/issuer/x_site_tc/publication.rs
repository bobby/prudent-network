//! Prepare the exact credential carriers served by a Site's federation endpoint.

use prudent_core::{
    codec::CosePurpose,
    credentials::{
        x_site_trust_bundle::{MAX_BUNDLE_PAYLOAD, MAX_TCS_PER_BUNDLE, MAX_TC_BYTES},
        AdmissionAudience, CredentialError, DidUri, XSiteTC, XSiteTrustBundle,
    },
    identity::KeySetBytes,
    transparency::{BundleError, LoggedEnvelope44},
};
use thiserror::Error;

use crate::transparency::{verify_logged_hybrid44, ContentLogError, LogId, STHCache};

#[derive(Debug, Error)]
pub enum XSitePublicationError {
    #[error("federation bundle exceeds its publication limits")]
    BundleLimit,
    #[error("federation bundle contains a credential issued by another Site")]
    IssuerMismatch,
    #[error(transparent)]
    Claim(#[from] CredentialError),
    #[error(transparent)]
    Carrier(#[from] BundleError),
    #[error(transparent)]
    Authority(#[from] ContentLogError),
}

/// Encode the current bundle for the configured Site and deployment. Verify each
/// exact carrier against independently trusted checkpoint history before
/// publishing. A consumer still checks validity, status and delegation.
pub fn encode_x_site_publication(
    issuer: &DidUri,
    issuer_keys: &KeySetBytes,
    audience: &AdmissionAudience,
    log: LogId,
    checkpoints: &dyn STHCache,
    published_at_ms: u64,
    carriers: &[Vec<u8>],
) -> Result<Vec<u8>, XSitePublicationError> {
    if carriers.len() > MAX_TCS_PER_BUNDLE
        || carriers.iter().any(|carrier| carrier.len() > MAX_TC_BYTES)
        || carriers.iter().map(Vec::len).sum::<usize>() > MAX_BUNDLE_PAYLOAD
    {
        return Err(XSitePublicationError::BundleLimit);
    }
    let context = audience.context(CosePurpose::XSiteTrust);
    for wire in carriers {
        let logged = LoggedEnvelope44::decode_with_limit(wire, MAX_TC_BYTES)?;
        let claim = XSiteTC::decode_from_envelope(&logged.envelope)?;
        if &claim.issuer != issuer {
            return Err(XSitePublicationError::IssuerMismatch);
        }
        verify_logged_hybrid44(
            &logged,
            context,
            issuer_keys,
            log,
            checkpoints,
            published_at_ms / 1_000,
        )?;
    }
    let bundle = XSiteTrustBundle {
        issuer: issuer.clone(),
        tcs: carriers.to_vec(),
        published_at: published_at_ms,
    }
    .encode_payload();
    if bundle.len() > MAX_BUNDLE_PAYLOAD {
        return Err(XSitePublicationError::BundleLimit);
    }
    Ok(bundle)
}
