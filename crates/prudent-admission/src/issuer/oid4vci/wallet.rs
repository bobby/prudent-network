//! Wallet operations for one witnessed device and its selected Site.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use prudent_core::{
    capability::Scope,
    clock::DecisionTime,
    credentials::{AdmissionAudience, CredentialError, DidUri, MemberVC},
    identity::{KeySetBytes, PubkeyThumbprint, SecretKeyBundle, ThumbprintError},
    transparency::{BundleError, LoggedEnvelope44},
};
use thiserror::Error;

use crate::verifier::{VerifiedClaim, Verifier, VerifierError, VerifierInput};
#[cfg(all(feature = "durable-status", not(madsim)))]
use crate::{
    transparency::{
        content::verify_content_math, CheckpointTileError, CheckpointTileSource, LogId, STHCache,
    },
    verifier::TrustedRoot,
};

use super::{
    issuer::{build_proof, build_proof_with_context, deployment_proof_binding},
    types::{
        issuer_base, ProofOfPossession, SubjectKeysWire, MAX_OID4VCI_ENVELOPE_STRING_BYTES,
        SUPPORTED_CREDENTIAL_CONFIGURATION_ID,
    },
    CredentialRequest, CredentialResponse, OID4VCIError,
};

#[derive(Debug, Error)]
pub enum EnrollmentResponseError {
    #[error("unexpected credential response format")]
    Format,
    #[error("invalid or oversized credential response encoding")]
    Encoding,
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error(transparent)]
    Claim(#[from] CredentialError),
    #[error(transparent)]
    Verification(#[from] VerifierError),
    #[error("credential issuer does not match the selected enrollment Site")]
    Issuer,
    #[error("credential subject does not match the enrolled device keys")]
    Device,
}

#[cfg(all(feature = "durable-status", not(madsim)))]
#[derive(Debug, Error)]
pub enum EnrollmentCheckpointError {
    #[error(
        "the pending credential does not authenticate under the configured Site, audience and log"
    )]
    Binding,
    #[error(transparent)]
    Refresh(#[from] CheckpointTileError),
}

/// A response bound to the selected issuer and device that still needs the
/// full admission decision. Keep it while refreshing the wallet's sources.
/// The pending encoding is intended for private retry storage.
pub struct PendingEnrollment {
    credential: LoggedEnvelope44,
}

impl PendingEnrollment {
    /// Encode the original response for device-private retry storage.
    pub fn retry_bytes(&self) -> Result<Vec<u8>, BundleError> {
        self.credential.encode()
    }

    /// Bind the stored response to the configured Site, audience and log without network I/O.
    #[cfg(all(feature = "durable-status", not(madsim)))]
    pub fn check_retry_binding(
        &self,
        issuer: &TrustedRoot,
        log: LogId,
        audience: AdmissionAudience,
    ) -> Result<(), EnrollmentCheckpointError> {
        direct_member_receipt_binding(&self.credential, issuer, log, audience)
    }

    /// Refresh the independently selected log and authenticate the receipt's
    /// checkpoint, even if the log advanced before the wallet observed it.
    /// Check the issuer signature and the receipt's local binding before any
    /// tile requests. The full admission decision still runs in `verify`.
    #[cfg(all(feature = "durable-status", not(madsim)))]
    pub async fn refresh_checkpoint(
        &self,
        source: &CheckpointTileSource,
        issuer: &TrustedRoot,
        log: LogId,
        audience: AdmissionAudience,
        time: DecisionTime,
    ) -> Result<std::sync::Arc<dyn STHCache>, EnrollmentCheckpointError> {
        self.check_retry_binding(issuer, log, audience)?;
        Ok(source
            .refresh_for_receipt(log, &self.credential.receipt.inclusion.checkpoint, time)
            .await?)
    }

    /// Verify against the current status and checkpoint state. A failed
    /// verification leaves the pending response available for another check.
    pub async fn verify(
        &self,
        verifier: &Verifier,
        required_capability: Scope,
        time: DecisionTime,
    ) -> Result<(LoggedEnvelope44, VerifiedClaim), EnrollmentResponseError> {
        let verified = verifier
            .verify_async(VerifierInput::new(
                self.credential.clone(),
                required_capability,
                time,
            ))
            .await?;
        Ok((self.credential.clone(), verified))
    }
}

#[cfg(all(feature = "durable-status", not(madsim)))]
fn direct_member_receipt_binding(
    credential: &LoggedEnvelope44,
    issuer: &TrustedRoot,
    log: LogId,
    audience: AdmissionAudience,
) -> Result<(), EnrollmentCheckpointError> {
    use prudent_core::codec::CosePurpose;

    let member = MemberVC::decode_from_envelope(&credential.envelope)
        .map_err(|_| EnrollmentCheckpointError::Binding)?;
    if member.issuer != issuer.site {
        return Err(EnrollmentCheckpointError::Binding);
    }
    let context = audience.context(CosePurpose::MemberVc);
    credential
        .envelope
        .verify_bytes(
            context,
            &issuer.root_pubkeys.ed25519,
            &issuer.root_pubkeys.mldsa,
        )
        .map_err(|_| EnrollmentCheckpointError::Binding)?;
    let inclusion = &credential.receipt.inclusion;
    let leaf = credential
        .expected_leaf(context, &issuer.root_pubkeys, &log.0)
        .map_err(|_| EnrollmentCheckpointError::Binding)?;
    verify_content_math(&leaf, inclusion).map_err(|_| EnrollmentCheckpointError::Binding)
}

/// Client-side binding for an enrollment. The caller keeps the member keys on
/// the device and selects the issuer using its trusted enrollment configuration.
pub struct DeviceEnrollment<'a> {
    issuer: &'a DidUri,
    keys: &'a SecretKeyBundle,
    public: KeySetBytes,
}

impl<'a> DeviceEnrollment<'a> {
    pub fn new(issuer: &'a DidUri, keys: &'a SecretKeyBundle) -> Self {
        Self {
            issuer,
            keys,
            public: KeySetBytes::from(&keys.public_keys()),
        }
    }

    /// Identifier to share with the enrollment witness before requesting an offer.
    pub fn thumbprint(&self) -> Result<PubkeyThumbprint, ThumbprintError> {
        self.public.thumbprint()
    }

    /// Build a request that presents only the public keys and their proof.
    pub fn credential_request(&self, c_nonce: &str) -> Result<CredentialRequest, OID4VCIError> {
        Ok(self.request_with_proof(build_proof(c_nonce, self.issuer, &self.keys.ed25519)?))
    }

    /// Build the proof for a trusted issuer URL and an approved deployment.
    pub fn credential_request_for_deployment(
        &self,
        c_nonce: &str,
        issuer_url: url::Url,
        audience: &AdmissionAudience,
    ) -> Result<CredentialRequest, OID4VCIError> {
        let issuer_url = issuer_base(issuer_url).ok_or(OID4VCIError::IssuerUrl)?;
        let device = self
            .thumbprint()
            .map_err(|_| OID4VCIError::SubjectKeysDecode("pubkey length invariant violated"))?;
        let binding = deployment_proof_binding(audience, &device, issuer_url.as_str());
        Ok(self.request_with_proof(build_proof_with_context(
            c_nonce,
            self.issuer,
            binding.context(),
            &self.keys.ed25519,
        )?))
    }

    fn request_with_proof(&self, proof: ProofOfPossession) -> CredentialRequest {
        CredentialRequest {
            credential_configuration_id: SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into(),
            proof,
            subject_keys: SubjectKeysWire::from_keyset_bytes(&self.public),
        }
    }

    /// Verify a returned bundle through the configured admission policy and
    /// check its exact issuer and device keys before installation or handoff.
    /// The caller supplies current trusted time and a verifier configured
    /// with the approved issuer, status source and authenticated checkpoint.
    pub async fn verify_credential(
        &self,
        response: &CredentialResponse,
        verifier: &Verifier,
        required_capability: Scope,
        time: DecisionTime,
    ) -> Result<(LoggedEnvelope44, VerifiedClaim), EnrollmentResponseError> {
        self.pending_credential(response)?
            .verify(verifier, required_capability, time)
            .await
    }

    pub(crate) fn pending_credential(
        &self,
        response: &CredentialResponse,
    ) -> Result<PendingEnrollment, EnrollmentResponseError> {
        if response.format != super::types::MEMBER_CREDENTIAL_FORMAT {
            return Err(EnrollmentResponseError::Format);
        }
        if response.credential.len() > MAX_OID4VCI_ENVELOPE_STRING_BYTES {
            return Err(EnrollmentResponseError::Encoding);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(&response.credential)
            .map_err(|_| EnrollmentResponseError::Encoding)?;
        self.restore_pending(&bytes)
    }

    /// Restore the original response from the device's private retry storage.
    /// The pending value still needs the configured admission verification.
    pub fn restore_pending(
        &self,
        bytes: &[u8],
    ) -> Result<PendingEnrollment, EnrollmentResponseError> {
        let credential =
            LoggedEnvelope44::decode_with_limit(bytes, MAX_OID4VCI_ENVELOPE_STRING_BYTES * 3 / 4)?;
        // Reject a response for a different enrollment before looking up
        // status or other authority state. A matching claim still needs the
        // complete verifier; its decoded fields alone establish no authority.
        let claim = MemberVC::decode_from_envelope(&credential.envelope)?;
        if &claim.issuer != self.issuer {
            return Err(EnrollmentResponseError::Issuer);
        }
        if claim.subject_keys != self.public {
            return Err(EnrollmentResponseError::Device);
        }
        Ok(PendingEnrollment { credential })
    }
}
