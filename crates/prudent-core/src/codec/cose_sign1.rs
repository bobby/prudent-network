//! Strict RFC 9052 Sign1 profile with operation-selected purpose/context.
use super::cbor::{validate_cose_resources, CodecError, MAX_DECODE_BYTES};
use super::cose::{
    array, bytes, check_payload, empty_map, exact_header, payload, EnvelopeError,
    COSE_CONTENT_TYPE, MAX_COSE_ENVELOPE_BYTES, SIGN1_PROTECTED,
};
use super::cose_context::CoseContext;
use crate::crypto::primitives::{sign_ed25519, verify_ed25519, VerifyError, ED25519_SIG_LEN};
use alloc::{string::ToString, vec::Vec};
use coset::{iana, CborSerializable, CoseSign1, Header, HeaderBuilder, ProtectedHeader};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoseSign1Error {
    #[error(transparent)]
    Profile(#[from] EnvelopeError),
    #[error("COSE_Sign1 signature length must be 64, got {0}")]
    WrongSigLength(usize),
    #[error("COSE_Sign1 serialization failed: {0}")]
    StructuralEncode(alloc::string::String),
    #[error(transparent)]
    Verify(#[from] VerifyError),
    #[error(transparent)]
    Cbor(#[from] CodecError),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ed25519Envelope {
    pub payload: Vec<u8>,
    pub signature: [u8; ED25519_SIG_LEN],
}
fn profile(payload: &[u8]) -> CoseSign1 {
    CoseSign1 {
        protected: ProtectedHeader {
            header: HeaderBuilder::new()
                .algorithm(iana::Algorithm::Ed25519)
                .content_type(COSE_CONTENT_TYPE.into())
                .build(),
            original_data: None,
        },
        unprotected: Header::default(),
        payload: Some(payload.to_vec()),
        signature: Vec::new(),
    }
}
impl Ed25519Envelope {
    pub fn sign<'a>(
        payload: Vec<u8>,
        context: impl Into<CoseContext<'a>>,
        key: &ed25519_dalek::SigningKey,
    ) -> Result<Self, CoseSign1Error> {
        check_payload(&payload)?;
        let input = profile(&payload).tbs_data(&context.into().external_aad());
        Ok(Self {
            payload,
            signature: sign_ed25519(key, &input),
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>, CoseSign1Error> {
        check_payload(&self.payload)?;
        let mut cose = profile(&self.payload);
        cose.signature = self.signature.to_vec();
        cose.to_vec()
            .map_err(|e| CoseSign1Error::StructuralEncode(e.to_string()))
    }
    pub fn decode(data: &[u8]) -> Result<Self, CoseSign1Error> {
        Self::decode_with_limit(data, MAX_DECODE_BYTES)
    }
    pub fn decode_with_limit(data: &[u8], max_bytes: usize) -> Result<Self, CoseSign1Error> {
        let value = validate_cose_resources(data, max_bytes.min(MAX_COSE_ENVELOPE_BYTES), false)?;
        let fields = array(&value, "COSE_Sign1 must be an array")?;
        if fields.len() != 4 {
            return Err(EnvelopeError::Profile("COSE_Sign1 array length").into());
        }
        exact_header(&fields[0], SIGN1_PROTECTED)?;
        empty_map(&fields[1])?;
        let signature = bytes(&fields[3], "signature must be a byte string")?;
        if signature.len() != ED25519_SIG_LEN {
            return Err(CoseSign1Error::WrongSigLength(signature.len()));
        }
        let mut sig = [0; ED25519_SIG_LEN];
        sig.copy_from_slice(signature);
        Ok(Self {
            payload: payload(&fields[2])?,
            signature: sig,
        })
    }
    pub fn verify<'a>(
        &self,
        context: impl Into<CoseContext<'a>>,
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<(), CoseSign1Error> {
        check_payload(&self.payload)?;
        verify_ed25519(
            key,
            &profile(&self.payload).tbs_data(&context.into().external_aad()),
            &self.signature,
        )?;
        Ok(())
    }
}
