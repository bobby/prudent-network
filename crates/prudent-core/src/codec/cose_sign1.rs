//! `COSE_Sign1` Ed25519-only envelope (ADR-0011).
//!
//! Companion to [`super::cose`]'s `COSE_Sign` hybrid envelope. Where
//! the hybrid envelope is the production discipline for credentials
//! with ≥1-year validity, `COSE_Sign1` is acceptable for short-validity
//! artifacts per `PROTOCOLS §3.1`:
//!
//! > Re-Affirmation (1–24 hour): Ed25519 only. PQ resistance bounded
//! > by short validity; size matters at QR scale.
//!
//! Used by:
//!
//! - **Re-Affirmation Credentials** (RAC, `prudent_core::credentials::rac`)
//!   per `ADMISSION.md §7.1` — 1-hour default validity, Ed25519 only.
//! - **Status list bucket signatures** (`ADMISSION.md §3.3`) — the
//!   `site_sig` field on `StatusListBucket`. Ed25519, site root key.
//! - **Status mutation feed signatures** (`ADMISSION.md §3.5`) — same.
//! - **DID Document signatures** (`did.json.sig`, ADMISSION.md §9) —
//!   COSE_Sign1 over canonical-JSON of the DID Document.
//!
//! # Structural rules
//!
//! Per RFC 9052 §4.2, `COSE_Sign1` is a 4-tuple array
//! `[protected, unprotected, payload, signature]`. The Prudent profile
//! constrains:
//!
//! 1. `protected.alg = -8` (Ed25519 / EdDSA). Anything else → reject.
//! 2. `signature.len() == 64`. Anything else → reject.
//! 3. `payload != nil` (detached signatures rejected, same posture as
//!    [`super::cose::EnvelopeError::DetachedPayloadRejected`]).
//!
//! Cryptographic verification (`crate::crypto::primitives::verify_ed25519`)
//! happens *after* the structural rules above.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use coset::{CborSerializable, CoseSign1, HeaderBuilder, ProtectedHeader};
use thiserror::Error;

use super::cbor::{CodecError, MAX_DECODE_BYTES};
use super::cose::{alg_int, alg_label, COSE_ALG_ED25519};
use crate::crypto::primitives::{verify_ed25519, VerifyError, ED25519_SIG_LEN};

/// Errors specific to `COSE_Sign1` envelope structure. These catch
/// structural malformations before cryptographic verification runs.
#[derive(Debug, Error)]
pub enum CoseSign1Error {
    /// The outer `protected.alg` was missing entirely.
    #[error("COSE_Sign1 missing `alg` in protected header")]
    MissingAlg,

    /// The outer `protected.alg` was not `-8` (Ed25519).
    #[error("COSE_Sign1 expected alg=-8 (Ed25519), got {0}")]
    WrongAlg(i64),

    /// Signature length wrong for Ed25519.
    #[error("COSE_Sign1 signature length wrong: expected 64 bytes, got {0}")]
    WrongSigLength(usize),

    /// Payload was `nil` (detached signature). Rejected by the Prudent
    /// profile — every signed artifact carries its payload inline. Same
    /// security posture as [`super::cose::EnvelopeError::DetachedPayloadRejected`].
    #[error("COSE_Sign1 with detached payload (payload = nil) is rejected by the Prudent profile")]
    DetachedPayloadRejected,

    /// `coset` failed to parse the bytes as a `COSE_Sign1` structure.
    #[error("COSE_Sign1 structural parse failed: {0}")]
    StructuralParse(String),

    /// `coset` failed to serialise.
    #[error("COSE_Sign1 serialisation failed: {0}")]
    StructuralEncode(String),

    /// Cryptographic verification failed. Distinct from the structural
    /// variants per L11 — downstream code can distinguish "the bytes
    /// were malformed" from "the signature was wrong."
    #[error("COSE_Sign1 signature verification failed: {0}")]
    Verify(#[from] VerifyError),

    /// A CBOR-level failure wrapping a [`CodecError`].
    #[error("CBOR layer rejected COSE_Sign1 envelope bytes: {0}")]
    Cbor(#[from] CodecError),
}

/// An Ed25519-signed envelope wrapping an inline payload.
///
/// The 64-byte signature field is type-enforced via `[u8; ED25519_SIG_LEN]`
/// so a caller can't accidentally construct an envelope with a
/// wrong-length signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ed25519Envelope {
    /// Bytes being signed (e.g., dCBOR-encoded credential, or canonical-
    /// JSON DID Document). Inline (not detached).
    pub payload: Vec<u8>,
    /// 64-byte Ed25519 signature.
    pub signature: [u8; ED25519_SIG_LEN],
}

impl Ed25519Envelope {
    /// Encode to `COSE_Sign1` canonical bytes.
    pub fn encode(&self) -> Result<Vec<u8>, CoseSign1Error> {
        let protected = ProtectedHeader {
            header: HeaderBuilder::new()
                .algorithm_label(alg_label(COSE_ALG_ED25519))
                .build(),
            original_data: None,
        };
        let cose = CoseSign1 {
            protected,
            unprotected: coset::Header::default(),
            payload: Some(self.payload.clone()),
            signature: self.signature.to_vec(),
        };
        cose.to_vec()
            .map_err(|e| CoseSign1Error::StructuralEncode(format!("{e:?}")))
    }

    /// Decode from `COSE_Sign1` bytes. Applies the three structural
    /// rules (alg, sig length, no detached payload) before returning.
    /// Does NOT verify the signature cryptographically; call
    /// [`Self::verify`] afterwards with the expected public key.
    pub fn decode(bytes: &[u8]) -> Result<Self, CoseSign1Error> {
        if bytes.len() > MAX_DECODE_BYTES {
            return Err(CoseSign1Error::Cbor(CodecError::TooLarge {
                actual: bytes.len(),
                limit: MAX_DECODE_BYTES,
            }));
        }
        let cose = CoseSign1::from_slice(bytes)
            .map_err(|e| CoseSign1Error::StructuralParse(format!("{e:?}")))?;

        // Rule 1: alg must be present and equal to -8.
        let alg = cose
            .protected
            .header
            .alg
            .as_ref()
            .ok_or(CoseSign1Error::MissingAlg)?;
        let alg_int_val = alg_int(alg).ok_or(CoseSign1Error::MissingAlg)?;
        if alg_int_val != COSE_ALG_ED25519 {
            return Err(CoseSign1Error::WrongAlg(alg_int_val));
        }

        // Rule 3 (checked before rule 2 because nil-vs-Some matters
        // for sig parsing too): payload must NOT be nil.
        let payload = cose
            .payload
            .ok_or(CoseSign1Error::DetachedPayloadRejected)?;

        // Rule 2: signature length must be 64.
        if cose.signature.len() != ED25519_SIG_LEN {
            return Err(CoseSign1Error::WrongSigLength(cose.signature.len()));
        }
        let sig: [u8; ED25519_SIG_LEN] = cose
            .signature
            .as_slice()
            .try_into()
            .expect("length-checked above");

        Ok(Self {
            payload,
            signature: sig,
        })
    }

    /// Verify the signature against `pk`. Call after [`Self::decode`]
    /// has accepted the structural shape.
    pub fn verify(&self, pk: &ed25519_dalek::VerifyingKey) -> Result<(), CoseSign1Error> {
        verify_ed25519(pk, &self.payload, &self.signature).map_err(CoseSign1Error::Verify)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::primitives::sign_ed25519;
    use crate::identity::derive_keyset_from_seed;

    fn sample_envelope() -> (Ed25519Envelope, ed25519_dalek::VerifyingKey) {
        let (ks, sks) = derive_keyset_from_seed([88u8; 32]);
        let payload = b"COSE_Sign1 round-trip payload".to_vec();
        let signature = sign_ed25519(&sks.ed25519, &payload);
        (Ed25519Envelope { payload, signature }, ks.ed25519)
    }

    #[test]
    fn encode_decode_round_trip() {
        let (env, _pk) = sample_envelope();
        let bytes = env.encode().expect("encode");
        let decoded = Ed25519Envelope::decode(&bytes).expect("decode");
        assert_eq!(decoded, env);
    }

    #[test]
    fn verify_accepts_valid() {
        let (env, pk) = sample_envelope();
        env.verify(&pk).expect("valid sig must verify");
    }

    #[test]
    fn verify_rejects_tampered_payload() {
        let (mut env, pk) = sample_envelope();
        env.payload[0] ^= 0x01;
        let err = env.verify(&pk).unwrap_err();
        assert!(matches!(err, CoseSign1Error::Verify(_)));
    }

    #[test]
    fn decode_rejects_oversize_input() {
        let huge = vec![0u8; MAX_DECODE_BYTES + 1];
        let err = Ed25519Envelope::decode(&huge).unwrap_err();
        assert!(matches!(
            err,
            CoseSign1Error::Cbor(CodecError::TooLarge { .. })
        ));
    }

    #[test]
    fn decode_rejects_detached_payload() {
        // Build a coset::CoseSign1 with payload=None and serialize it;
        // the decoder must reject.
        let (env, _) = sample_envelope();
        let protected = ProtectedHeader {
            header: HeaderBuilder::new()
                .algorithm_label(alg_label(COSE_ALG_ED25519))
                .build(),
            original_data: None,
        };
        let detached = CoseSign1 {
            protected,
            unprotected: coset::Header::default(),
            payload: None,
            signature: env.signature.to_vec(),
        };
        let bytes = detached.to_vec().expect("encodes");
        let err = Ed25519Envelope::decode(&bytes).unwrap_err();
        assert!(matches!(err, CoseSign1Error::DetachedPayloadRejected));
    }

    #[test]
    fn decode_rejects_wrong_alg() {
        // Build a coset::CoseSign1 with alg = -48 (ML-DSA-44) instead
        // of -8 (Ed25519).
        let (env, _) = sample_envelope();
        let protected = ProtectedHeader {
            header: HeaderBuilder::new().algorithm_label(alg_label(-48)).build(),
            original_data: None,
        };
        let wrong = CoseSign1 {
            protected,
            unprotected: coset::Header::default(),
            payload: Some(env.payload.clone()),
            signature: env.signature.to_vec(),
        };
        let bytes = wrong.to_vec().expect("encodes");
        let err = Ed25519Envelope::decode(&bytes).unwrap_err();
        assert!(matches!(err, CoseSign1Error::WrongAlg(-48)));
    }

    #[test]
    fn decode_rejects_wrong_sig_length() {
        let (env, _) = sample_envelope();
        let protected = ProtectedHeader {
            header: HeaderBuilder::new()
                .algorithm_label(alg_label(COSE_ALG_ED25519))
                .build(),
            original_data: None,
        };
        let truncated = CoseSign1 {
            protected,
            unprotected: coset::Header::default(),
            payload: Some(env.payload.clone()),
            signature: env.signature[..63].to_vec(), // 63 bytes instead of 64
        };
        let bytes = truncated.to_vec().expect("encodes");
        let err = Ed25519Envelope::decode(&bytes).unwrap_err();
        assert!(matches!(err, CoseSign1Error::WrongSigLength(63)));
    }
}
