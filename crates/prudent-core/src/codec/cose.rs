//! Strict RFC 9052 two-signature COSE profile (PROTOCOLS §3.1 / ADR-0090).
//! Each leg covers its own Sig_structure, including its protected algorithm
//! header, the fixed body header, and operation-selected external AAD.
//! Decoding uses the bounded strict CBOR parser, never a permissive COSE parser.

use alloc::{string::ToString, vec, vec::Vec};
use coset::{
    iana, CborSerializable, CoseSign, CoseSignatureBuilder, Header, HeaderBuilder, ProtectedHeader,
};
use dcbor::{CBORCase, CBOR};
use thiserror::Error;

use super::cbor::{validate_cose_resources, CodecError, MAX_DECODE_BYTES};
pub use super::cose_context::{CoseContext, CosePurpose};
use crate::crypto::hybrid::{
    HybridSigError, HybridSignature44, HybridSignature65, HybridVerifyError,
};
use crate::crypto::primitives::{
    sign_ed25519, sign_mldsa44, sign_mldsa65, verify_ed25519, verify_mldsa44, verify_mldsa65,
    ED25519_SIG_LEN, MLDSA44_SIG_LEN, MLDSA65_SIG_LEN,
};

pub const COSE_ALG_ED25519: i64 = -19;
pub const COSE_ALG_MLDSA44: i64 = -48;
pub const COSE_ALG_MLDSA65: i64 = -49;
pub const COSE_CONTENT_TYPE: &str = "application/octet-stream";
/// Reserve enough framing space for either supported signature pair.
pub const MAX_COSE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_COSE_ENVELOPE_BYTES: usize = MAX_COSE_PAYLOAD_BYTES + 4096;
pub(crate) const BODY_PROTECTED: &[u8] = b"\xa1\x03\x78\x18application/octet-stream";
pub(crate) const ED_PROTECTED: &[u8] = b"\xa1\x01\x32";
pub(crate) const ML44_PROTECTED: &[u8] = b"\xa1\x01\x38\x2f";
pub(crate) const ML65_PROTECTED: &[u8] = b"\xa1\x01\x38\x30";
pub(crate) const SIGN1_PROTECTED: &[u8] = b"\xa2\x01\x32\x03\x78\x18application/octet-stream";

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("COSE profile rejected {0}")]
    Profile(&'static str),
    #[error("COSE_Sign requires exactly two signatures, got {0}")]
    WrongSignatureCount(usize),
    #[error("signature {index} has {actual} bytes, expected {expected}")]
    WrongSigLength {
        index: usize,
        expected: usize,
        actual: usize,
    },
    #[error("detached COSE payload is not supported")]
    DetachedPayloadRejected,
    #[error("COSE serialization failed: {0}")]
    StructuralEncode(alloc::string::String),
    #[error("invalid {algorithm} public key ({actual} bytes, expected {expected})")]
    KeyDecode {
        algorithm: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error(transparent)]
    HybridSig(#[from] HybridSigError),
    #[error(transparent)]
    Verify(#[from] HybridVerifyError),
    #[error(transparent)]
    Cbor(#[from] CodecError),
}

pub(crate) fn check_payload(payload: &[u8]) -> Result<(), CodecError> {
    if payload.len() > MAX_COSE_PAYLOAD_BYTES {
        return Err(CodecError::TooLarge {
            actual: payload.len(),
            limit: MAX_COSE_PAYLOAD_BYTES,
        });
    }
    Ok(())
}
pub(crate) fn bytes<'a>(value: &'a CBOR, field: &'static str) -> Result<&'a [u8], EnvelopeError> {
    match value.as_case() {
        CBORCase::ByteString(value) => Ok(value.data()),
        _ => Err(EnvelopeError::Profile(field)),
    }
}
pub(crate) fn array<'a>(value: &'a CBOR, field: &'static str) -> Result<&'a [CBOR], EnvelopeError> {
    match value.as_case() {
        CBORCase::Array(value) => Ok(value),
        _ => Err(EnvelopeError::Profile(field)),
    }
}
pub(crate) fn empty_map(value: &CBOR) -> Result<(), EnvelopeError> {
    match value.as_case() {
        CBORCase::Map(map) if map.is_empty() => Ok(()),
        _ => Err(EnvelopeError::Profile(
            "nonempty or invalid unprotected header",
        )),
    }
}
pub(crate) fn exact_header(value: &CBOR, expected: &[u8]) -> Result<(), EnvelopeError> {
    if bytes(value, "protected header must be a byte string")? != expected {
        return Err(EnvelopeError::Profile(
            "unsupported or misplaced protected header",
        ));
    }
    Ok(())
}
pub(crate) fn payload(value: &CBOR) -> Result<Vec<u8>, EnvelopeError> {
    if matches!(value.as_case(), CBORCase::Simple(dcbor::Simple::Null)) {
        return Err(EnvelopeError::DetachedPayloadRejected);
    }
    let data = bytes(value, "inline payload must be a byte string")?;
    check_payload(data)?;
    Ok(data.to_vec())
}
fn sig_bytes(
    value: &CBOR,
    header: &[u8],
    index: usize,
    len: usize,
) -> Result<Vec<u8>, EnvelopeError> {
    let fields = array(value, "signature must be an array")?;
    if fields.len() != 3 {
        return Err(EnvelopeError::Profile("signature array length"));
    }
    exact_header(&fields[0], header)?;
    empty_map(&fields[1])?;
    let sig = bytes(&fields[2], "signature must be a byte string")?;
    check_signature_len(sig, index, len)?;
    Ok(sig.to_vec())
}
fn check_signature_len(sig: &[u8], index: usize, expected: usize) -> Result<(), EnvelopeError> {
    if sig.len() != expected {
        return Err(EnvelopeError::WrongSigLength {
            index,
            expected,
            actual: sig.len(),
        });
    }
    Ok(())
}
fn combine(ed: bool, ml: bool) -> Result<(), HybridVerifyError> {
    match (ed, ml) {
        (true, true) => Ok(()),
        (false, true) => Err(HybridVerifyError::Ed25519Failed),
        (true, false) => Err(HybridVerifyError::MlDsaFailed),
        (false, false) => Err(HybridVerifyError::BothFailed),
    }
}
fn profile(payload: &[u8], ml_alg: i64) -> CoseSign {
    let entry = |alg| {
        CoseSignatureBuilder::new()
            .protected(HeaderBuilder::new().algorithm(alg).build())
            .build()
    };
    CoseSign {
        protected: ProtectedHeader {
            header: HeaderBuilder::new()
                .content_type(COSE_CONTENT_TYPE.into())
                .build(),
            original_data: None,
        },
        unprotected: Header::default(),
        payload: Some(payload.to_vec()),
        signatures: vec![
            entry(iana::Algorithm::Ed25519),
            entry(if ml_alg == COSE_ALG_MLDSA44 {
                iana::Algorithm::ML_DSA_44
            } else {
                iana::Algorithm::ML_DSA_65
            }),
        ],
    }
}

macro_rules! envelope {
    ($name:ident, $sig:ident, $params:ty, $alg:ident, $header:ident, $len:ident, $pk_len:expr, $sign:ident, $verify:ident) => {
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub struct $name {
            pub payload: Vec<u8>,
            pub signature: $sig,
        }
        impl $name {
            /// Sign two distinct RFC Sig_structures with the expected context.
            pub fn sign<'a>(
                payload: Vec<u8>,
                context: impl Into<CoseContext<'a>>,
                ed: &ed25519_dalek::SigningKey,
                ml: &ml_dsa::SigningKey<$params>,
            ) -> Result<Self, EnvelopeError> {
                check_payload(&payload)?;
                let cose = profile(&payload, $alg);
                let aad = context.into().external_aad();
                let ed_input = cose.tbs_data(&aad, &cose.signatures[0]);
                let ml_input = cose.tbs_data(&aad, &cose.signatures[1]);
                let signature = $sig::new(sign_ed25519(ed, &ed_input), $sign(ml, &ml_input))?;
                Ok(Self { payload, signature })
            }
            pub fn encode(&self) -> Result<Vec<u8>, EnvelopeError> {
                check_payload(&self.payload)?;
                check_signature_len(&self.signature.mldsa, 1, $len)?;
                let mut cose = profile(&self.payload, $alg);
                cose.signatures[0].signature = self.signature.ed25519.to_vec();
                cose.signatures[1].signature = self.signature.mldsa.clone();
                cose.to_vec()
                    .map_err(|e| EnvelopeError::StructuralEncode(e.to_string()))
            }
            /// Structural acceptance does not authorize the signer. Call verify.
            pub fn decode(data: &[u8]) -> Result<Self, EnvelopeError> {
                Self::decode_with_limit(data, MAX_DECODE_BYTES)
            }
            /// The typed receiver selects its artifact budget, never the sender.
            /// Default decode stays at 1 MiB; explicit larger budgets support
            /// bounded disaster batches without widening ordinary receive paths.
            pub fn decode_with_limit(data: &[u8], max_bytes: usize) -> Result<Self, EnvelopeError> {
                let value =
                    validate_cose_resources(data, max_bytes.min(MAX_COSE_ENVELOPE_BYTES), true)?;
                let fields = array(&value, "COSE_Sign must be an array")?;
                if fields.len() != 4 {
                    return Err(EnvelopeError::Profile("COSE_Sign array length"));
                }
                exact_header(&fields[0], BODY_PROTECTED)?;
                empty_map(&fields[1])?;
                let sigs = array(&fields[3], "signatures must be an array")?;
                if sigs.len() != 2 {
                    return Err(EnvelopeError::WrongSignatureCount(sigs.len()));
                }
                let ed_bytes = sig_bytes(&sigs[0], ED_PROTECTED, 0, ED25519_SIG_LEN)?;
                let ml_bytes = sig_bytes(&sigs[1], $header, 1, $len)?;
                let mut ed = [0; ED25519_SIG_LEN];
                ed.copy_from_slice(&ed_bytes);
                Ok(Self {
                    payload: payload(&fields[2])?,
                    signature: $sig::new(ed, ml_bytes)?,
                })
            }
            pub fn verify<'a>(
                &self,
                context: impl Into<CoseContext<'a>>,
                ed: &ed25519_dalek::VerifyingKey,
                ml: &ml_dsa::VerifyingKey<$params>,
            ) -> Result<(), EnvelopeError> {
                check_payload(&self.payload)?;
                check_signature_len(&self.signature.mldsa, 1, $len)?;
                let cose = profile(&self.payload, $alg);
                let aad = context.into().external_aad();
                let ed_ok = verify_ed25519(
                    ed,
                    &cose.tbs_data(&aad, &cose.signatures[0]),
                    &self.signature.ed25519,
                )
                .is_ok();
                let ml_ok = $verify(
                    ml,
                    &cose.tbs_data(&aad, &cose.signatures[1]),
                    &self.signature.mldsa,
                )
                .is_ok();
                combine(ed_ok, ml_ok).map_err(EnvelopeError::Verify)
            }
            pub fn verify_bytes<'a>(
                &self,
                context: impl Into<CoseContext<'a>>,
                ed: &[u8; 32],
                ml: &[u8],
            ) -> Result<(), EnvelopeError> {
                let ed = ed25519_dalek::VerifyingKey::from_bytes(ed).map_err(|_| {
                    EnvelopeError::KeyDecode {
                        algorithm: "Ed25519",
                        expected: 32,
                        actual: 32,
                    }
                })?;
                let encoded =
                    ml_dsa::EncodedVerifyingKey::<$params>::try_from(ml).map_err(|_| {
                        EnvelopeError::KeyDecode {
                            algorithm: "ML-DSA",
                            expected: $pk_len,
                            actual: ml.len(),
                        }
                    })?;
                let ml = ml_dsa::VerifyingKey::<$params>::decode(&encoded);
                self.verify(context, &ed, &ml)
            }
        }
    };
}
envelope!(
    HybridEnvelope44,
    HybridSignature44,
    ml_dsa::MlDsa44,
    COSE_ALG_MLDSA44,
    ML44_PROTECTED,
    MLDSA44_SIG_LEN,
    1312,
    sign_mldsa44,
    verify_mldsa44
);
envelope!(
    HybridEnvelope65,
    HybridSignature65,
    ml_dsa::MlDsa65,
    COSE_ALG_MLDSA65,
    ML65_PROTECTED,
    MLDSA65_SIG_LEN,
    1952,
    sign_mldsa65,
    verify_mldsa65
);
