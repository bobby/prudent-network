//! Device-side proof for Prudent's OID4VCI pre-authorized code flow.

use alloc::vec::Vec;
use ed25519_dalek::SigningKey;
use thiserror::Error;

use crate::{
    codec::{
        cose_sign1::{CoseSign1Error, Ed25519Envelope},
        CoseContext, CosePurpose,
    },
    credentials::{AdmissionAudience, DidUri},
    identity::PubkeyThumbprint,
};

pub const POP_PAYLOAD_TAG: &[u8] = b"prudent-oid4vci-pop-v1\0";
pub const MAX_OID4VCI_TOKEN_STRING_BYTES: usize = 4 * 1024;

/// The deployment, witnessed device, and independently selected issuer base.
pub struct DeploymentProofBinding([u8; 96]);

impl DeploymentProofBinding {
    pub fn new(
        audience: &AdmissionAudience,
        device: &PubkeyThumbprint,
        issuer_base_sha256: [u8; 32],
    ) -> Self {
        let mut binding = [0; 96];
        binding[..32].copy_from_slice(audience.as_bytes());
        binding[32..64].copy_from_slice(&device.0);
        binding[64..].copy_from_slice(&issuer_base_sha256);
        Self(binding)
    }

    pub fn context(&self) -> CoseContext<'_> {
        CoseContext::for_deployment_enrollment(&self.0)
    }
}

#[derive(Debug, Error)]
#[error("proof nonce has {actual} bytes, limit {limit}")]
pub struct ProofNonceTooLarge {
    pub actual: usize,
    pub limit: usize,
}

#[derive(Debug, Error)]
pub enum ProofError {
    #[error(transparent)]
    Nonce(#[from] ProofNonceTooLarge),
    #[error(transparent)]
    Envelope(#[from] CoseSign1Error),
}

/// Compute the bytes signed by the wallet. The payload frames the nonce and
/// issuer DID as two UTF-8 fields with four-byte big-endian length prefixes.
/// The signature authenticates these bytes in the COSE OID4VCI proof context.
pub fn proof_payload(c_nonce: &str, issuer_did: &DidUri) -> Result<Vec<u8>, ProofNonceTooLarge> {
    if c_nonce.len() > MAX_OID4VCI_TOKEN_STRING_BYTES {
        return Err(ProofNonceTooLarge {
            actual: c_nonce.len(),
            limit: MAX_OID4VCI_TOKEN_STRING_BYTES,
        });
    }
    let nonce = c_nonce.as_bytes();
    let issuer = issuer_did.as_str().as_bytes();
    let mut output = Vec::with_capacity(POP_PAYLOAD_TAG.len() + 8 + nonce.len() + issuer.len());
    output.extend_from_slice(POP_PAYLOAD_TAG);
    output.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
    output.extend_from_slice(nonce);
    output.extend_from_slice(&(issuer.len() as u32).to_be_bytes());
    output.extend_from_slice(issuer);
    Ok(output)
}

/// Sign the issuer challenge with the member's device-held Ed25519 key.
/// Supply the issuer DID from the device's trusted enrollment configuration.
/// The issuer separately binds the request to the witnessed four-key thumbprint.
pub fn sign_proof(
    c_nonce: &str,
    issuer_did: &DidUri,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, ProofError> {
    sign_proof_with_context(
        c_nonce,
        issuer_did,
        CosePurpose::Oid4vciProof.into(),
        signing_key,
    )
}

/// Sign the issuer challenge using the expected COSE authentication context.
pub fn sign_proof_with_context(
    c_nonce: &str,
    issuer_did: &DidUri,
    context: CoseContext<'_>,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, ProofError> {
    let payload = proof_payload(c_nonce, issuer_did)?;
    Ok(Ed25519Envelope::sign(payload, context, signing_key)?.encode()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_the_framed_challenge_in_its_cose_context() {
        let issuer = DidUri::new("did:web:example.org").unwrap();
        let key = SigningKey::from_bytes(&[0x51; 32]);
        let wire = sign_proof("nonce", &issuer, &key).unwrap();
        let envelope = Ed25519Envelope::decode(&wire).unwrap();
        assert_eq!(
            envelope.payload,
            b"prudent-oid4vci-pop-v1\0\0\0\0\x05nonce\0\0\0\x13did:web:example.org",
        );
        envelope
            .verify(CosePurpose::Oid4vciProof, &key.verifying_key())
            .unwrap();
    }

    #[test]
    fn caps_the_nonce_in_bytes_before_signing() {
        let issuer = DidUri::new("did:web:example.org").unwrap();
        let key = SigningKey::from_bytes(&[0x51; 32]);
        let nonce = "é".repeat(MAX_OID4VCI_TOKEN_STRING_BYTES / 2);
        assert!(sign_proof(&nonce, &issuer, &key).is_ok());
        let error = sign_proof(&(nonce + "x"), &issuer, &key).unwrap_err();
        assert!(matches!(
            error,
            ProofError::Nonce(ProofNonceTooLarge {
                actual: 4097,
                limit: 4096
            })
        ));
    }
}
