//! Private, content-bound commitments and real Rekor v2 hashedrekord entries.
//!
//! ADR-0091. These primitives do not authorize credentials or verify inclusion.
//! Runtime callers must authenticate the COSE artifact and issuer, select the
//! expected context/log, and check the resulting leaf against a pinned checkpoint.
use alloc::{string::String, vec::Vec};
use core::fmt;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use digest_0_10::Digest as _;
use ed25519_dalek::{Sha512, SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::codec::{cose::MAX_COSE_ENVELOPE_BYTES, CoseContext};
use crate::identity::KeySetBytes;

pub const COMMITMENT_TAG: &[u8] = b"prudent-transparency-v1\0";
pub const MAX_LOG_ARTIFACT_BYTES: usize = MAX_COSE_ENVELOPE_BYTES;
pub const MAX_LOG_CONTEXT_BYTES: usize = 1152;
/// A canonical entry has only fixed-length base64 and ASCII constants.
pub const MAX_REKOR_ENTRY_BYTES: usize = 1024;
const ED25519_SPKI_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

#[derive(Debug, Error)]
pub enum CommitmentError {
    #[error("log artifact has {actual} bytes, permitted range is 1..={MAX_LOG_ARTIFACT_BYTES}")]
    ArtifactSize { actual: usize },
    #[error("COSE context exceeds the log-context byte budget")]
    ContextSize,
    #[error("invalid issuer keyset for log commitment")]
    IssuerKeys,
    #[error("issuer authority key cannot be reused as a public log anchor")]
    AuthorityKeyReuse,
    #[error("log-anchor signing failed")]
    AnchorSigning,
    #[error("invalid log-anchor public key")]
    AnchorKey,
    #[error("log-anchor signature does not authenticate the expected artifact/context")]
    AnchorSignature,
    #[error("log commitment differs from the expected artifact/context")]
    DigestMismatch,
}

/// Private per-artifact 256-bit opening. Caller supplies fresh CSPRNG entropy.
/// Reveal only alongside a credential to its authorized holder/auditor.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CommitmentOpening([u8; 32]);
impl CommitmentOpening {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl PartialEq for CommitmentOpening {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}
impl Eq for CommitmentOpening {}
impl fmt::Debug for CommitmentOpening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CommitmentOpening([REDACTED])")
    }
}

/// Fresh entropy for one unprivileged anchor key, never a root/member key import.
/// Used only as an RFC 8032 key-generation seed, then zeroized. Consumed by prepare.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AnchorEntropy([u8; 32]);
impl AnchorEntropy {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
impl fmt::Debug for AnchorEntropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AnchorEntropy([REDACTED])")
    }
}

/// Verifier-selected binding. It is not inferred from an untrusted receipt.
/// Issuer keys must come from authenticated trust/chain state at verification.
pub struct LogBinding<'a> {
    artifact: &'a [u8],
    context: Vec<u8>,
    issuer: &'a KeySetBytes,
    log_id: &'a [u8; 32],
    opening: &'a CommitmentOpening,
}
impl<'a> LogBinding<'a> {
    pub fn new<'c>(
        artifact: &'a [u8],
        context: impl Into<CoseContext<'c>>,
        issuer: &'a KeySetBytes,
        log_id: &'a [u8; 32],
        opening: &'a CommitmentOpening,
    ) -> Result<Self, CommitmentError> {
        if artifact.is_empty() || artifact.len() > MAX_LOG_ARTIFACT_BYTES {
            return Err(CommitmentError::ArtifactSize {
                actual: artifact.len(),
            });
        }
        issuer
            .thumbprint()
            .map_err(|_| CommitmentError::IssuerKeys)?;
        let context = context.into().external_aad();
        if context.len() > MAX_LOG_CONTEXT_BYTES {
            return Err(CommitmentError::ContextSize);
        }
        Ok(Self {
            artifact,
            context,
            issuer,
            log_id,
            opening,
        })
    }
    fn prehash(&self) -> Result<Sha512, CommitmentError> {
        let context = &self.context;
        if context.len() > MAX_LOG_CONTEXT_BYTES {
            return Err(CommitmentError::ContextSize);
        }
        let issuer = self
            .issuer
            .thumbprint()
            .map_err(|_| CommitmentError::IssuerKeys)?;
        let mut hash = Sha512::new();
        hash.update(COMMITMENT_TAG);
        for field in [
            context.as_slice(),
            issuer.as_bytes(),
            self.log_id.as_slice(),
            self.opening.as_bytes().as_slice(),
            self.artifact,
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        Ok(hash)
    }
    pub fn digest(&self) -> Result<[u8; 64], CommitmentError> {
        Ok(self.prehash()?.finalize().into())
    }
}
impl fmt::Debug for LogBinding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogBinding")
            .field("artifact_bytes", &self.artifact.len())
            .finish_non_exhaustive()
    }
}

/// Public, per-entry anchor metadata. This key has no admission authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogAnchor {
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
}
impl LogAnchor {
    pub fn verify(&self, binding: &LogBinding<'_>) -> Result<(), CommitmentError> {
        if self.public_key == binding.issuer.ed25519 {
            return Err(CommitmentError::AuthorityKeyReuse);
        }
        let key =
            VerifyingKey::from_bytes(&self.public_key).map_err(|_| CommitmentError::AnchorKey)?;
        key.verify_prehashed_strict(
            binding.prehash()?,
            None,
            &ed25519_dalek::Signature::from_bytes(&self.signature),
        )
        .map_err(|_| CommitmentError::AnchorSignature)
    }
}

/// Only public blinded material is serialized to the log. Private artifact and
/// opening never appear in the HTTP request or canonical log entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnchorRequest {
    log_id: [u8; 32],
    digest: [u8; 64],
    anchor: LogAnchor,
}
impl AnchorRequest {
    pub fn prepare(
        binding: &LogBinding<'_>,
        entropy: AnchorEntropy,
    ) -> Result<Self, CommitmentError> {
        let prehash = binding.prehash()?;
        let digest = prehash.clone().finalize().into();
        // dalek SigningKey and the caller-supplied seed both zeroize on drop.
        let key = SigningKey::from_bytes(&entropy.0);
        if key.verifying_key().to_bytes() == binding.issuer.ed25519 {
            return Err(CommitmentError::AuthorityKeyReuse);
        }
        let signature = key
            .sign_prehashed(prehash, None)
            .map_err(|_| CommitmentError::AnchorSigning)?
            .to_bytes();
        Ok(Self {
            log_id: *binding.log_id,
            digest,
            anchor: LogAnchor {
                public_key: key.verifying_key().to_bytes(),
                signature,
            },
        })
    }
    /// Reconstruct only after deriving the expected digest from trusted inputs.
    pub fn from_anchor(
        binding: &LogBinding<'_>,
        anchor: LogAnchor,
    ) -> Result<Self, CommitmentError> {
        anchor.verify(binding)?;
        Ok(Self {
            log_id: *binding.log_id,
            digest: binding.digest()?,
            anchor,
        })
    }
    pub fn log_id(&self) -> &[u8; 32] {
        &self.log_id
    }
    pub fn digest(&self) -> &[u8; 64] {
        &self.digest
    }
    pub fn anchor(&self) -> LogAnchor {
        self.anchor
    }
    pub fn verify_for(&self, binding: &LogBinding<'_>) -> Result<(), CommitmentError> {
        if !bool::from(self.digest.ct_eq(&binding.digest()?)) {
            return Err(CommitmentError::DigestMismatch);
        }
        self.anchor.verify(binding)
    }
    fn append_signature(&self, out: &mut String) {
        out.push_str("{\"content\":\"");
        out.push_str(&STANDARD.encode(self.anchor.signature));
        out.push_str(
            "\",\"verifier\":{\"keyDetails\":\"PKIX_ED25519_PH\",\"publicKey\":{\"rawBytes\":\"",
        );
        let mut spki = Vec::with_capacity(44);
        spki.extend_from_slice(ED25519_SPKI_PREFIX);
        spki.extend_from_slice(&self.anchor.public_key);
        out.push_str(&STANDARD.encode(spki));
        out.push_str("\"}}}");
    }
    /// Exact RFC 8785 entry: all names/values are ASCII constants or base64.
    /// Not the CreateEntry request and not arbitrary caller-provided JSON.
    pub fn canonicalized_body(&self) -> Vec<u8> {
        let mut out=String::from("{\"apiVersion\":\"0.0.2\",\"kind\":\"hashedrekord\",\"spec\":{\"hashedRekordV002\":{\"data\":{\"algorithm\":\"SHA2_512\",\"digest\":\"");
        out.push_str(&STANDARD.encode(self.digest));
        out.push_str("\"},\"signature\":");
        self.append_signature(&mut out);
        out.push_str("}}}");
        out.into_bytes()
    }
    /// Stable POST /api/v2/log/entries JSON. Contains no private claim material.
    pub fn create_entry_request(&self) -> Vec<u8> {
        let mut out = String::from("{\"hashedRekordRequestV002\":{\"digest\":\"");
        out.push_str(&STANDARD.encode(self.digest));
        out.push_str("\",\"signature\":");
        self.append_signature(&mut out);
        out.push_str("}}");
        out.into_bytes()
    }
    /// RFC 6962 hash of the real Rekor entry, never of a UUID/raw commitment.
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update([0]);
        hash.update(self.canonicalized_body());
        hash.finalize().into()
    }
}

pub mod bundle;
pub use bundle::{
    BundleError, CheckpointRef, ContentInclusion, LoggedEd25519Envelope, LoggedEnvelope44,
    LoggedEnvelope65, TransparencyReceipt, MAX_CONTENT_PROOF_HASHES, MAX_LOGGED_ENVELOPE_BYTES,
};
