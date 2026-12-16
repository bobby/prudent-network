//! Site- and root-bound DID discovery companions (`ADMISSION.md §9`).

use prudent_core::{
    clock::DecisionTime,
    codec::{
        cose_sign1::{CoseSign1Error, Ed25519Envelope},
        CoseContext,
    },
    credentials::DidUri,
    identity::{PubkeyThumbprint, SecretKeyBundle, ThumbprintError},
};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::verifier::{TrustedRoot, Verifier, VerifierError};

use super::{
    document::{DidDocument, DidParseError},
    fetch::did_web_to_url,
};

/// Maximum complete companion size. The enclosed JSON body has a smaller cap.
pub const MAX_DID_SIG_BYTES: usize = 96 * 1024;

#[derive(Debug, Error)]
pub enum DidSigError {
    #[error("did.json.sig exceeds {MAX_DID_SIG_BYTES} bytes: {0} bytes")]
    TooLarge(usize),
    #[error("did.json.sig envelope rejected: {0}")]
    Envelope(#[from] CoseSign1Error),
    #[error("DID Document rejected: {0}")]
    Document(#[from] DidParseError),
    #[error("expected a supported did:web Site")]
    Site,
    #[error("DID Document id does not match the configured Site")]
    SiteMismatch,
    #[error("did.json.sig payload does not match the supplied DID Document body")]
    PayloadMismatch,
    #[error("DID Document body does not match the approved revision")]
    RevisionMismatch,
    #[error("Site root keys cannot form a thumbprint: {0}")]
    Root(#[from] ThumbprintError),
    #[error("Site root Ed25519 key is invalid")]
    RootKey,
}

fn document_binding(site: &DidUri, root: PubkeyThumbprint) -> Result<[u8; 64], DidSigError> {
    did_web_to_url(site.as_str()).map_err(|_| DidSigError::Site)?;
    let mut binding = [0; 64];
    binding[..32].copy_from_slice(&Sha256::digest(site.as_str().as_bytes()));
    binding[32..].copy_from_slice(root.as_bytes());
    Ok(binding)
}

fn parse_site(body: &[u8], site: &DidUri) -> Result<DidDocument, DidSigError> {
    let document = DidDocument::parse(body)?;
    if document.id != site.as_str() {
        return Err(DidSigError::SiteMismatch);
    }
    Ok(document)
}

/// Sign a companion for the Site's exact JSON body using the current root.
pub fn sign_did_document(
    body: &[u8],
    site: &DidUri,
    root: &SecretKeyBundle,
) -> Result<Vec<u8>, DidSigError> {
    let binding = document_binding(site, root.public_keys().thumbprint())?;
    parse_site(body, site)?;
    let context = CoseContext::for_did_document(&binding);
    Ok(Ed25519Envelope::sign(body.to_vec(), context, &root.ed25519)?.encode()?)
}

/// Verify provisioned offline discovery data using the full pinned Site root
/// and the independently retained SHA-256 of the approved JSON revision.
pub fn verify_did_sig(
    sig_bytes: &[u8],
    body: &[u8],
    root: &TrustedRoot,
    approved_revision: [u8; 32],
) -> Result<DidDocument, DidSigError> {
    if sig_bytes.len() > MAX_DID_SIG_BYTES {
        return Err(DidSigError::TooLarge(sig_bytes.len()));
    }
    let max_body = super::document::MAX_DID_DOCUMENT_BYTES;
    if body.len() > max_body {
        return Err(DidParseError::TooLarge(body.len()).into());
    }
    let envelope = Ed25519Envelope::decode_with_limit(sig_bytes, MAX_DID_SIG_BYTES)?;
    if envelope.payload != body {
        return Err(DidSigError::PayloadMismatch);
    }
    if <[u8; 32]>::from(Sha256::digest(body)) != approved_revision {
        return Err(DidSigError::RevisionMismatch);
    }
    let binding = document_binding(&root.site, root.root_pubkeys.thumbprint()?)?;
    let context = CoseContext::for_did_document(&binding);
    let key = ed25519_dalek::VerifyingKey::from_bytes(&root.root_pubkeys.ed25519)
        .map_err(|_| DidSigError::RootKey)?;
    envelope.verify(context, &key)?;
    parse_site(body, &root.site)
}

impl Verifier {
    /// Authenticate an offline discovery document against the current Site pin.
    pub fn verify_cached_did_document(
        &self,
        site: &DidUri,
        approved_revision: [u8; 32],
        body: &[u8],
        companion: &[u8],
        time: DecisionTime,
    ) -> Result<DidDocument, VerifierError> {
        self.check_active_root(time.interval()?.earliest_ms())?;
        let root = self
            .trusted_roots()
            .iter()
            .find(|root| root.site == *site)
            .ok_or(VerifierError::IssuerPubkeysUnauthenticated)?;
        let document = verify_did_sig(companion, body, root, approved_revision)?;
        self.check_active_root(time.interval()?.earliest_ms())?;
        Ok(document)
    }
}
