//! `did.json.sig` validation per `ADMISSION.md §9` "Document signing".
//!
//! The `.sig` companion file is a CBOR `COSE_Sign1` envelope whose
//! payload is the canonical-JSON bytes of the DID Document, signed
//! by the Site root Ed25519 key. Verifies offline / cached state
//! when TLS authenticity is unavailable.

use prudent_core::codec::cose_sign1::{CoseSign1Error, Ed25519Envelope};
use thiserror::Error;

/// Maximum `did.json.sig` envelope size (L7). The envelope is a tiny
/// CBOR shell around a 64-byte signature + the JSON bytes; even with
/// the full 64 KiB MAX_DID_DOCUMENT_BYTES payload, the envelope is
/// bounded by ~64 KiB + framing overhead. We cap at 96 KiB to leave
/// headroom for COSE protected-header growth.
pub const MAX_DID_SIG_BYTES: usize = 96 * 1024;

/// Errors returned when validating `did.json.sig`.
#[derive(Debug, Error)]
pub enum DidSigError {
    /// `.sig` envelope exceeded the L7 size cap.
    #[error("did.json.sig exceeds {MAX_DID_SIG_BYTES} bytes: {0} bytes")]
    TooLarge(usize),

    /// Underlying `COSE_Sign1` envelope rejected the bytes.
    #[error("did.json.sig envelope rejected: {0}")]
    Envelope(#[from] CoseSign1Error),

    /// The signature was structurally valid but the embedded payload
    /// didn't match the DID Document the caller fetched. This catches
    /// the case where an attacker substitutes a stale `.sig` for a
    /// different version of `did.json`.
    #[error("did.json.sig payload does not match the fetched DID Document body")]
    PayloadMismatch,
}

/// Validate a `did.json.sig` envelope against the DID Document body it
/// claims to sign and the expected Site root Ed25519 verifying key.
///
/// The caller (`prudent_admission::verifier`, Phase 1A.5) chooses
/// which `pk` to verify against — typically the cached Site root from
/// a previously-trusted chain. Phase 1A.3 doesn't auto-extract the
/// key from the document's `verificationMethod` (chicken-and-egg
/// problem; see `did_resolver/mod.rs` module docs).
///
/// On success returns `()`; the envelope's payload is byte-equal to
/// `did_json_body` and the signature verifies under `pk`.
pub fn verify_did_sig(
    sig_bytes: &[u8],
    did_json_body: &[u8],
    pk: &ed25519_dalek::VerifyingKey,
) -> Result<(), DidSigError> {
    if sig_bytes.len() > MAX_DID_SIG_BYTES {
        return Err(DidSigError::TooLarge(sig_bytes.len()));
    }
    let envelope = Ed25519Envelope::decode(sig_bytes)?;
    if envelope.payload != did_json_body {
        return Err(DidSigError::PayloadMismatch);
    }
    envelope.verify(prudent_core::codec::CosePurpose::DidDocument, pk)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::derive_keyset_from_seed;

    fn sample_did_body() -> Vec<u8> {
        // Canonical-JSON of a minimal DID Document.
        b"{\"id\":\"did:web:site.example\",\"service\":[]}".to_vec()
    }

    #[test]
    fn valid_sig_verifies() {
        let (ks, sks) = derive_keyset_from_seed([0xD1; 32]);
        let body = sample_did_body();
        let signature = Ed25519Envelope::sign(
            body.clone(),
            prudent_core::codec::CosePurpose::DidDocument,
            &sks.ed25519,
        )
        .expect("sign DID fixture")
        .signature;
        let envelope = Ed25519Envelope {
            payload: body.clone(),
            signature,
        };
        let sig_bytes = envelope.encode().expect("encodes");
        verify_did_sig(&sig_bytes, &body, &ks.ed25519).expect("verifies");
    }

    #[test]
    fn tampered_body_rejects_with_payload_mismatch() {
        let (ks, sks) = derive_keyset_from_seed([0xD2; 32]);
        let body = sample_did_body();
        let signature = Ed25519Envelope::sign(
            body.clone(),
            prudent_core::codec::CosePurpose::DidDocument,
            &sks.ed25519,
        )
        .expect("sign DID fixture")
        .signature;
        let envelope = Ed25519Envelope {
            payload: body.clone(),
            signature,
        };
        let sig_bytes = envelope.encode().expect("encodes");

        let mut tampered = body.clone();
        tampered.push(b' '); // add a trailing space → different bytes
        let err = verify_did_sig(&sig_bytes, &tampered, &ks.ed25519).unwrap_err();
        assert!(matches!(err, DidSigError::PayloadMismatch));
    }

    #[test]
    fn wrong_signing_key_rejects_via_envelope_verify() {
        let (_ks_signer, sks_signer) = derive_keyset_from_seed([0xD3; 32]);
        let (ks_other, _) = derive_keyset_from_seed([0xD4; 32]);
        let body = sample_did_body();
        let signature = Ed25519Envelope::sign(
            body.clone(),
            prudent_core::codec::CosePurpose::DidDocument,
            &sks_signer.ed25519,
        )
        .expect("sign DID fixture")
        .signature;
        let envelope = Ed25519Envelope {
            payload: body.clone(),
            signature,
        };
        let sig_bytes = envelope.encode().expect("encodes");

        // Verifying with the wrong key fails at the envelope's verify
        // step, which surfaces as DidSigError::Envelope wrapping the
        // underlying VerifyError::Ed25519.
        let err = verify_did_sig(&sig_bytes, &body, &ks_other.ed25519).unwrap_err();
        assert!(matches!(err, DidSigError::Envelope(_)));
    }

    #[test]
    fn oversize_sig_rejects() {
        let (ks, _) = derive_keyset_from_seed([0xD5; 32]);
        let huge = vec![0u8; MAX_DID_SIG_BYTES + 1];
        let err = verify_did_sig(&huge, b"", &ks.ed25519).unwrap_err();
        assert!(matches!(err, DidSigError::TooLarge(_)));
    }

    /// `verify_did_sig` does not itself enforce
    /// `MAX_DID_DOCUMENT_BYTES` on the payload — that's the resolver's
    /// job at fetch time. An internally-consistent envelope whose
    /// payload exceeds the document cap but fits under the envelope
    /// cap (64 KiB < payload < 96 KiB) verifies cleanly here. The
    /// test exists to lock that boundary so a future refactor doesn't
    /// silently add (or drop) a redundant payload-size check.
    #[test]
    fn verify_passes_envelope_with_larger_than_document_cap_payload() {
        use super::super::document::MAX_DID_DOCUMENT_BYTES;
        let (ks, sks) = derive_keyset_from_seed([0xD6; 32]);
        let huge_body = vec![b'A'; MAX_DID_DOCUMENT_BYTES + 4096];
        let signature = Ed25519Envelope::sign(
            huge_body.clone(),
            prudent_core::codec::CosePurpose::DidDocument,
            &sks.ed25519,
        )
        .expect("sign DID fixture")
        .signature;
        let envelope = Ed25519Envelope {
            payload: huge_body.clone(),
            signature,
        };
        let sig_bytes = envelope.encode().expect("encodes");
        assert!(sig_bytes.len() < MAX_DID_SIG_BYTES);
        verify_did_sig(&sig_bytes, &huge_body, &ks.ed25519)
            .expect("oversize-document but internally-consistent envelope verifies");
    }
}
