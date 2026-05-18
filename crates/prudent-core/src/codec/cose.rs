//! COSE_Sign hybrid envelope (ADR-0005).
//!
//! Wraps `coset 0.4.2` with the four envelope-structural rejection
//! rules from `PROTOCOLS §3.1`. The envelope types
//! [`HybridEnvelope44`] / [`HybridEnvelope65`] carry the existing
//! [`crate::crypto::hybrid::HybridSignature44`] /
//! [`crate::crypto::hybrid::HybridSignature65`] payloads — the
//! type-level L4 stripping defence from the crypto layer flows through
//! unchanged into the envelope layer.
//!
//! # Decoder rejection rules (`PROTOCOLS §3.1`)
//!
//! Per the rules enumerated in `PROTOCOLS §3.1`,
//! [`HybridEnvelope44::decode`] and [`HybridEnvelope65::decode`]
//! reject (in order):
//!
//! 1. **Outer `alg` not the hybrid identifier** → [`EnvelopeError::UnknownHybridAlg`].
//! 2. **`signatures` array length not 2** → [`EnvelopeError::WrongSignatureCount`].
//!    This catches the envelope-level stripping attack (single-entry
//!    `COSE_Sign`) and closes the 6th L6 case deferred from the crypto
//!    layer.
//! 3. **Inner-sig `alg` mismatch** (`signatures[0]` not `-8`, or
//!    `signatures[1]` not `-48`/`-49`) → [`EnvelopeError::WrongInnerAlg`].
//! 4. **Inner-sig wrong length** → [`EnvelopeError::WrongSigLength`].
//! 5. **Detached payload (`payload = nil`)** → [`EnvelopeError::DetachedPayloadRejected`].
//!    The COSE spec permits `nil` payloads for detached signatures;
//!    Prudent's profile rejects them at the structural layer. Every
//!    signed Prudent artifact carries its payload inline — a detached
//!    envelope is stripping-adjacent (a relying party that ignores
//!    `nil` and re-attaches the wrong payload trivially forges a
//!    "valid" signature over different content).
//!
//! All rules fire on **structural** properties before any cryptographic
//! verification runs. Crypto verification is performed downstream by
//! calling [`crate::crypto::hybrid::verify_hybrid_44`] /
//! [`crate::crypto::hybrid::verify_hybrid_65`] with the decoded
//! envelope's `payload` and `signature` fields.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use coset::{
    iana, Algorithm, CborSerializable, CoseSign, CoseSignature, CoseSignatureBuilder, Header,
    HeaderBuilder, ProtectedHeader, RegisteredLabelWithPrivate,
};
use thiserror::Error;

use super::cbor::{CodecError, MAX_DECODE_BYTES};
use crate::crypto::hybrid::{HybridSigError, HybridSignature44, HybridSignature65};
use crate::crypto::primitives::{ED25519_SIG_LEN, MLDSA44_SIG_LEN, MLDSA65_SIG_LEN};

// --- COSE algorithm codepoints (PROTOCOLS §3.1) -------------------------

/// COSE `alg` for Ed25519 / EdDSA (IANA-assigned).
pub const COSE_ALG_ED25519: i64 = -8;
/// COSE `alg` for ML-DSA-44 (private-use until IANA allocation; see
/// `PROTOCOLS §3.1` and `draft-ietf-cose-dilithium`).
pub const COSE_ALG_MLDSA44: i64 = -48;
/// COSE `alg` for ML-DSA-65 (private-use until IANA allocation).
pub const COSE_ALG_MLDSA65: i64 = -49;
/// COSE `alg` for the Ed25519 + ML-DSA-44 hybrid (private-use; this
/// spec). Per RFC 9053 §10 the COSE algorithm private-use range is
/// `i < -65536`; earlier `PROTOCOLS §3.1` drafts proposed `-65010`,
/// which sits outside that range. See ADR-0005 §"Codepoint
/// correction" for the rationale.
pub const COSE_ALG_HYBRID_ED25519_MLDSA44: i64 = -65537;
/// COSE `alg` for the Ed25519 + ML-DSA-65 hybrid (private-use; this
/// spec).
pub const COSE_ALG_HYBRID_ED25519_MLDSA65: i64 = -65538;

// --- Envelope-decode error ----------------------------------------------

/// Errors specific to the COSE_Sign hybrid envelope structure. These
/// catch envelope-level malformations *before* cryptographic
/// verification runs.
#[derive(Debug, Error)]
pub enum EnvelopeError {
    /// The outer `protected.alg` was not `-65537` (44) or `-65538` (65).
    #[error("unknown hybrid algorithm in outer protected header: {0}")]
    UnknownHybridAlg(i64),

    /// The outer `protected.alg` was missing entirely.
    #[error("outer protected header missing `alg`")]
    MissingOuterAlg,

    /// `signatures` array did not have exactly 2 entries. **L4 / L6
    /// case 6:** catches single-entry envelope stripping at the
    /// structural layer, before any inner sig verifies.
    #[error("COSE_Sign must carry exactly 2 signatures; got {0}")]
    WrongSignatureCount(usize),

    /// Inner signature `alg` did not match the expected slot. For
    /// hybrid-44: `signatures[0].alg` must be `-8` and
    /// `signatures[1].alg` must be `-48`; for hybrid-65 the second
    /// must be `-49`.
    #[error("inner signature {index} has unexpected alg: expected {expected}, got {actual:?}")]
    WrongInnerAlg {
        index: usize,
        expected: i64,
        actual: Option<i64>,
    },

    /// An inner signature buffer had the wrong byte length for its alg.
    #[error("inner signature {index} has wrong length: expected {expected}, got {actual}")]
    WrongSigLength {
        index: usize,
        expected: usize,
        actual: usize,
    },

    /// `COSE_Sign.payload` was `nil` (detached signature). The Prudent
    /// profile rejects detached signatures: every signed artifact must
    /// carry its payload inline. A relying party that re-attaches the
    /// wrong payload to a `nil`-payload envelope would forge a "valid"
    /// signature over different content — a stripping-adjacent attack.
    /// Note the asymmetry from "empty payload": `Some(vec![])` is a
    /// well-formed zero-byte payload and decodes normally.
    #[error("COSE_Sign with detached payload (payload = nil) is rejected by the Prudent profile")]
    DetachedPayloadRejected,

    /// `coset` failed to parse the bytes as a `COSE_Sign` structure.
    /// Distinct from [`CodecError::Decode`] — that's CBOR-level; this
    /// is COSE-level.
    #[error("COSE_Sign structural parse failed: {0}")]
    StructuralParse(String),

    /// `coset` failed to serialise the envelope (rare).
    #[error("COSE_Sign serialisation failed: {0}")]
    StructuralEncode(String),

    /// The hybrid-signature constructor rejected the inner bytes (e.g.,
    /// the ML-DSA length-check fired). Carries the underlying
    /// [`HybridSigError`] for diagnostic continuity.
    #[error("hybrid signature construction failed: {0}")]
    HybridSig(#[from] HybridSigError),

    /// A CBOR-level failure wrapping a [`CodecError`] — used by the
    /// canonicality check on the input bytes.
    #[error("CBOR layer rejected envelope bytes: {0}")]
    Cbor(#[from] CodecError),
}

// --- Hybrid envelopes ---------------------------------------------------

/// COSE_Sign envelope carrying a [`HybridSignature44`] payload.
///
/// **L4 enforcement at two layers.** The inner [`HybridSignature44`]
/// is itself a two-non-optional-fields struct (single-entry crypto-
/// layer construction is a compile error). The envelope layer
/// additionally enforces:
///
/// - Outer `alg = -65537` (set by the constructor, verified by the
///   decoder).
/// - `signatures` array has exactly 2 entries (envelope-level L6
///   case 6).
/// - `signatures[0].alg = -8` (Ed25519), `signatures[1].alg = -48` (ML-DSA-44).
/// - `payload` is always inline (`Some` at COSE level). Detached
///   signatures (COSE `payload = nil`) are rejected at decode time
///   with [`EnvelopeError::DetachedPayloadRejected`]. An empty
///   payload — `Vec::new()` — is still well-formed and encodes as
///   `Some(bstr "")` on the wire.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridEnvelope44 {
    /// Bytes being signed. dCBOR-encoded credential or wire artifact.
    /// Always inline at the COSE layer; detached envelopes are
    /// rejected at decode (see [`EnvelopeError::DetachedPayloadRejected`]).
    /// `Vec::new()` is permitted and represents a zero-byte payload.
    pub payload: Vec<u8>,
    /// The hybrid signature pair. Type-enforced two-entry shape from
    /// the crypto layer.
    pub signature: HybridSignature44,
}

impl HybridEnvelope44 {
    /// Encode to dCBOR-canonical COSE_Sign bytes. See module docs for
    /// the encode-time canonicality caveat (Phase 0.G will close the
    /// gap via locked vectors + cross-impl byte-equality).
    pub fn encode(&self) -> Result<Vec<u8>, EnvelopeError> {
        let cose_sign = build_cose_sign(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            &self.payload,
            COSE_ALG_ED25519,
            &self.signature.ed25519,
            COSE_ALG_MLDSA44,
            &self.signature.mldsa,
        );
        cose_sign
            .to_vec()
            .map_err(|e| EnvelopeError::StructuralEncode(e.to_string()))
    }

    /// Decode from COSE_Sign bytes. Applies the four structural
    /// rejection rules from `PROTOCOLS §3.1` before returning.
    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        decode_envelope(
            bytes,
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            COSE_ALG_MLDSA44,
            MLDSA44_SIG_LEN,
            |payload, ed_sig, ml_sig| {
                let signature = HybridSignature44::new(ed_sig, ml_sig)?;
                Ok(Self { payload, signature })
            },
        )
    }
}

/// COSE_Sign envelope carrying a [`HybridSignature65`] payload. Used
/// for Site root signatures per `ADMISSION §5.1` (Level 3 long-
/// validity credentials).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridEnvelope65 {
    pub payload: Vec<u8>,
    pub signature: HybridSignature65,
}

impl HybridEnvelope65 {
    pub fn encode(&self) -> Result<Vec<u8>, EnvelopeError> {
        let cose_sign = build_cose_sign(
            COSE_ALG_HYBRID_ED25519_MLDSA65,
            &self.payload,
            COSE_ALG_ED25519,
            &self.signature.ed25519,
            COSE_ALG_MLDSA65,
            &self.signature.mldsa,
        );
        cose_sign
            .to_vec()
            .map_err(|e| EnvelopeError::StructuralEncode(e.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        decode_envelope(
            bytes,
            COSE_ALG_HYBRID_ED25519_MLDSA65,
            COSE_ALG_MLDSA65,
            MLDSA65_SIG_LEN,
            |payload, ed_sig, ml_sig| {
                let signature = HybridSignature65::new(ed_sig, ml_sig)?;
                Ok(Self { payload, signature })
            },
        )
    }
}

// --- Shared encode/decode plumbing --------------------------------------

/// Build a [`CoseSign`] from raw byte components — used by the
/// vector generator (`crates/prudent-core/examples/gen-cose-vectors.rs`)
/// to produce both well-formed positive vectors and the deliberately-
/// malformed negative vectors. **Not** part of the stable public API;
/// the doc-hidden `pub` surface is the standard pattern for "exposed
/// for our test binaries" in the Rust ecosystem.
#[doc(hidden)]
pub fn build_cose_sign_for_tests(
    outer_alg: i64,
    payload: &[u8],
    ed_alg: i64,
    ed_sig: &[u8],
    ml_alg: i64,
    ml_sig: &[u8],
) -> CoseSign {
    build_cose_sign(outer_alg, payload, ed_alg, ed_sig, ml_alg, ml_sig)
}

fn build_cose_sign(
    outer_alg: i64,
    payload: &[u8],
    ed_alg: i64,
    ed_sig: &[u8],
    ml_alg: i64,
    ml_sig: &[u8],
) -> CoseSign {
    let protected = ProtectedHeader {
        header: HeaderBuilder::new()
            .algorithm_label(alg_label(outer_alg))
            .build(),
        original_data: None,
    };
    let ed_sig_entry = CoseSignatureBuilder::new()
        .protected(
            HeaderBuilder::new()
                .algorithm_label(alg_label(ed_alg))
                .build(),
        )
        .signature(ed_sig.to_vec())
        .build();
    let ml_sig_entry = CoseSignatureBuilder::new()
        .protected(
            HeaderBuilder::new()
                .algorithm_label(alg_label(ml_alg))
                .build(),
        )
        .signature(ml_sig.to_vec())
        .build();
    CoseSign {
        protected,
        unprotected: Header::default(),
        payload: Some(payload.to_vec()),
        signatures: vec![ed_sig_entry, ml_sig_entry],
    }
}

fn decode_envelope<E>(
    bytes: &[u8],
    expected_outer_alg: i64,
    expected_inner_mldsa_alg: i64,
    expected_mldsa_len: usize,
    construct: impl FnOnce(Vec<u8>, [u8; ED25519_SIG_LEN], Vec<u8>) -> Result<E, EnvelopeError>,
) -> Result<E, EnvelopeError> {
    if bytes.len() > MAX_DECODE_BYTES {
        return Err(EnvelopeError::Cbor(CodecError::TooLarge {
            actual: bytes.len(),
            limit: MAX_DECODE_BYTES,
        }));
    }
    // Structural parse via coset.
    let cose_sign = CoseSign::from_slice(bytes)
        .map_err(|e| EnvelopeError::StructuralParse(format!("{e:?}")))?;

    // Rule 1: outer alg must match.
    let outer_alg = cose_sign
        .protected
        .header
        .alg
        .as_ref()
        .ok_or(EnvelopeError::MissingOuterAlg)?;
    let outer_alg_int = alg_int(outer_alg).ok_or(EnvelopeError::MissingOuterAlg)?;
    if outer_alg_int != expected_outer_alg {
        return Err(EnvelopeError::UnknownHybridAlg(outer_alg_int));
    }

    // Rule 2: signatures must have exactly 2 entries.
    if cose_sign.signatures.len() != 2 {
        return Err(EnvelopeError::WrongSignatureCount(
            cose_sign.signatures.len(),
        ));
    }

    // Rule 3: inner algs must match the expected pair.
    check_inner_alg(&cose_sign.signatures[0], 0, COSE_ALG_ED25519)?;
    check_inner_alg(&cose_sign.signatures[1], 1, expected_inner_mldsa_alg)?;

    // Rule 4: inner sig lengths must match.
    let ed_sig_bytes = &cose_sign.signatures[0].signature;
    let ml_sig_bytes = &cose_sign.signatures[1].signature;
    if ed_sig_bytes.len() != ED25519_SIG_LEN {
        return Err(EnvelopeError::WrongSigLength {
            index: 0,
            expected: ED25519_SIG_LEN,
            actual: ed_sig_bytes.len(),
        });
    }
    if ml_sig_bytes.len() != expected_mldsa_len {
        return Err(EnvelopeError::WrongSigLength {
            index: 1,
            expected: expected_mldsa_len,
            actual: ml_sig_bytes.len(),
        });
    }

    // Rule 5: detached payload (COSE `payload = nil`) rejected. See
    // EnvelopeError::DetachedPayloadRejected for the rationale. Note
    // `Some(vec![])` (empty inline payload) flows through unchanged.
    let payload = cose_sign
        .payload
        .ok_or(EnvelopeError::DetachedPayloadRejected)?;
    let ed_sig_arr: [u8; ED25519_SIG_LEN] = ed_sig_bytes
        .as_slice()
        .try_into()
        .expect("length-checked above");
    construct(payload, ed_sig_arr, ml_sig_bytes.clone())
}

fn check_inner_alg(sig: &CoseSignature, index: usize, expected: i64) -> Result<(), EnvelopeError> {
    let alg_int_opt = sig.protected.header.alg.as_ref().and_then(alg_int);
    if alg_int_opt != Some(expected) {
        return Err(EnvelopeError::WrongInnerAlg {
            index,
            expected,
            actual: alg_int_opt,
        });
    }
    Ok(())
}

/// Build a `coset::Algorithm` from a raw i64 codepoint. Maps to the
/// `Assigned` variant for IANA-known algs, `PrivateUse` for the
/// private-use range (everything else negative). Positive integers
/// (which are not used by the algs we care about) round-trip as
/// `Assigned` if known, otherwise PrivateUse — coset's encoder
/// handles both.
pub(crate) fn alg_label(alg: i64) -> RegisteredLabelWithPrivate<iana::Algorithm> {
    // -8 is EdDSA; the rest of the hybrid algs are private-use until
    // IANA allocates real codepoints (see PROTOCOLS §3.1).
    match alg {
        -8 => RegisteredLabelWithPrivate::Assigned(iana::Algorithm::EdDSA),
        other => RegisteredLabelWithPrivate::PrivateUse(other),
    }
}

/// Project a `coset::Algorithm` back to a plain i64 codepoint.
pub(crate) fn alg_int(alg: &Algorithm) -> Option<i64> {
    match alg {
        RegisteredLabelWithPrivate::PrivateUse(i) => Some(*i),
        // `iana::Algorithm` is a `#[repr(i32)]` enum of IANA-assigned
        // COSE alg codepoints; the `as i64` widening is lossless and
        // can't overflow.
        RegisteredLabelWithPrivate::Assigned(a) => Some(*a as i64),
        RegisteredLabelWithPrivate::Text(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hybrid::sign_hybrid_44;
    use crate::identity::derive_keyset_from_seed;

    fn sample_envelope_44() -> HybridEnvelope44 {
        let (_ks, sks) = derive_keyset_from_seed([77u8; 32]);
        let payload = b"prudent codec::cose round-trip payload".to_vec();
        let sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &payload);
        HybridEnvelope44 {
            payload,
            signature: sig,
        }
    }

    #[test]
    fn envelope44_encode_decode_round_trip() {
        let env = sample_envelope_44();
        let bytes = env.encode().expect("encodes");
        let decoded = HybridEnvelope44::decode(&bytes).expect("decodes");
        assert_eq!(decoded, env);
    }

    #[test]
    fn envelope44_rejects_oversize_input() {
        let oversize = vec![0u8; MAX_DECODE_BYTES + 1];
        let err = HybridEnvelope44::decode(&oversize).unwrap_err();
        assert!(matches!(
            err,
            EnvelopeError::Cbor(CodecError::TooLarge { .. })
        ));
    }

    /// L6 case 6 — envelope-level stripping. A `COSE_Sign` with a
    /// single signature entry must be rejected at the structural
    /// layer, before any crypto runs.
    #[test]
    fn envelope44_rejects_single_signature_stripping() {
        let env = sample_envelope_44();
        let mut cose_sign = build_cose_sign(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            &env.payload,
            COSE_ALG_ED25519,
            &env.signature.ed25519,
            COSE_ALG_MLDSA44,
            &env.signature.mldsa,
        );
        // Strip the ML-DSA entry, leaving only the Ed25519 inner sig.
        cose_sign.signatures.pop();
        let stripped_bytes = cose_sign.to_vec().expect("encodes");
        let err = HybridEnvelope44::decode(&stripped_bytes).unwrap_err();
        assert!(
            matches!(err, EnvelopeError::WrongSignatureCount(1)),
            "case 6 (L6): single-entry COSE_Sign must reject; got {err:?}"
        );
    }

    #[test]
    fn envelope44_rejects_three_signatures() {
        let env = sample_envelope_44();
        let mut cose_sign = build_cose_sign(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            &env.payload,
            COSE_ALG_ED25519,
            &env.signature.ed25519,
            COSE_ALG_MLDSA44,
            &env.signature.mldsa,
        );
        // Duplicate the second signature to get a 3-entry envelope.
        cose_sign.signatures.push(cose_sign.signatures[1].clone());
        let bytes = cose_sign.to_vec().expect("encodes");
        let err = HybridEnvelope44::decode(&bytes).unwrap_err();
        assert!(
            matches!(err, EnvelopeError::WrongSignatureCount(3)),
            "3-entry COSE_Sign must reject; got {err:?}"
        );
    }

    #[test]
    fn envelope44_rejects_wrong_outer_alg() {
        let env = sample_envelope_44();
        let cose_sign = build_cose_sign(
            COSE_ALG_HYBRID_ED25519_MLDSA65, // wrong! 44 envelope expects -65537
            &env.payload,
            COSE_ALG_ED25519,
            &env.signature.ed25519,
            COSE_ALG_MLDSA44,
            &env.signature.mldsa,
        );
        let bytes = cose_sign.to_vec().expect("encodes");
        let err = HybridEnvelope44::decode(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                EnvelopeError::UnknownHybridAlg(COSE_ALG_HYBRID_ED25519_MLDSA65)
            ),
            "wrong outer alg must reject; got {err:?}"
        );
    }

    #[test]
    fn envelope44_rejects_inner_alg_mismatch() {
        let env = sample_envelope_44();
        // Build a hybrid-44 envelope but with ML-DSA-65 as the inner
        // alg on signatures[1]. Structural mismatch.
        let cose_sign = build_cose_sign(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            &env.payload,
            COSE_ALG_ED25519,
            &env.signature.ed25519,
            COSE_ALG_MLDSA65, // wrong inner alg
            &env.signature.mldsa,
        );
        let bytes = cose_sign.to_vec().expect("encodes");
        let err = HybridEnvelope44::decode(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                EnvelopeError::WrongInnerAlg {
                    index: 1,
                    expected: COSE_ALG_MLDSA44,
                    actual: Some(COSE_ALG_MLDSA65),
                }
            ),
            "inner alg mismatch must reject; got {err:?}"
        );
    }

    #[test]
    fn envelope44_rejects_detached_payload() {
        let env = sample_envelope_44();
        let mut cose_sign = build_cose_sign(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            &env.payload,
            COSE_ALG_ED25519,
            &env.signature.ed25519,
            COSE_ALG_MLDSA44,
            &env.signature.mldsa,
        );
        // Detach the payload — COSE-spec-permitted, Prudent-rejected.
        cose_sign.payload = None;
        let bytes = cose_sign.to_vec().expect("encodes");
        let err = HybridEnvelope44::decode(&bytes).unwrap_err();
        assert!(
            matches!(err, EnvelopeError::DetachedPayloadRejected),
            "detached-payload envelope must reject; got {err:?}"
        );
    }

    #[test]
    fn envelope44_accepts_empty_inline_payload() {
        // The asymmetry from DetachedPayloadRejected: a zero-byte inline
        // payload (`Some(vec![])`) is well-formed and decodes normally.
        let (_ks, sks) = derive_keyset_from_seed([99u8; 32]);
        let payload: Vec<u8> = Vec::new();
        let sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &payload);
        let env = HybridEnvelope44 {
            payload,
            signature: sig,
        };
        let bytes = env.encode().expect("encodes");
        let decoded = HybridEnvelope44::decode(&bytes).expect("empty inline payload decodes");
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn envelope44_rejects_wrong_inner_sig_length() {
        let env = sample_envelope_44();
        let mut truncated_ml = env.signature.mldsa.clone();
        truncated_ml.pop(); // 2419 bytes, not 2420
        let cose_sign = build_cose_sign(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            &env.payload,
            COSE_ALG_ED25519,
            &env.signature.ed25519,
            COSE_ALG_MLDSA44,
            &truncated_ml,
        );
        let bytes = cose_sign.to_vec().expect("encodes");
        let err = HybridEnvelope44::decode(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                EnvelopeError::WrongSigLength {
                    index: 1,
                    expected: MLDSA44_SIG_LEN,
                    actual: 2419,
                }
            ),
            "wrong inner sig length must reject; got {err:?}"
        );
    }

    #[test]
    fn envelope65_round_trip() {
        use crate::crypto::hybrid::sign_hybrid_65;
        use ml_dsa::Keypair as _;
        let (_ks, sks) = derive_keyset_from_seed([78u8; 32]);
        let ml_seed: ml_dsa::B32 = [78u8; 32].into();
        let ml_sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_seed);
        let _ml_pk = ml_sk.verifying_key();
        let payload = b"hybrid-65 round-trip".to_vec();
        let sig = sign_hybrid_65(&sks.ed25519, &ml_sk, &payload);
        let env = HybridEnvelope65 {
            payload,
            signature: sig,
        };
        let bytes = env.encode().expect("encodes");
        let decoded = HybridEnvelope65::decode(&bytes).expect("decodes");
        assert_eq!(decoded, env);
    }

    #[test]
    fn envelope_byte_string_invariant() {
        // L3 reminder: the inner signature bytes survive the encode/
        // decode cycle byte-for-byte. The ed25519 [u8; 64] and ML-DSA
        // Vec<u8> are encoded as CBOR byte-strings (major type 2),
        // not arrays of small ints.
        let env = sample_envelope_44();
        let bytes = env.encode().expect("encodes");
        let decoded = HybridEnvelope44::decode(&bytes).expect("decodes");
        assert_eq!(decoded.signature.ed25519, env.signature.ed25519);
        assert_eq!(decoded.signature.mldsa, env.signature.mldsa);
    }
}
