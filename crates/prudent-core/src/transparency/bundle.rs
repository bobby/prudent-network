//! Detached content receipts. Raw bytes are private credential material.
//! Structural decoding and anchor verification do not authorize a credential.
use super::{AnchorRequest, CommitmentError, CommitmentOpening, LogAnchor, LogBinding};
use crate::{
    codec::{
        cbor::{decode_with_limit, CodecError, MAX_DECODE_BYTES},
        cose::{EnvelopeError, HybridEnvelope44, HybridEnvelope65, MAX_COSE_ENVELOPE_BYTES},
        cose_sign1::{CoseSign1Error, Ed25519Envelope},
        CoseContext,
    },
    identity::KeySetBytes,
};
use alloc::vec::Vec;
use core::fmt;
use dcbor::{ByteString, CBORCase, Map, CBOR};
use thiserror::Error;

pub const MAX_CONTENT_PROOF_HASHES: usize = 32;
pub const MAX_LOGGED_ENVELOPE_BYTES: usize = MAX_COSE_ENVELOPE_BYTES + 2048;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointRef {
    pub tree_size: u64,
    pub root_hash: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentInclusion {
    pub log_id: [u8; 32],
    pub log_index: u64,
    pub merkle_path: Vec<[u8; 32]>,
    pub checkpoint: CheckpointRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransparencyReceipt {
    pub anchor: LogAnchor,
    pub inclusion: ContentInclusion,
}
#[derive(Debug, Error)]
pub enum BundleError {
    #[error("transparency bundle profile rejected {0}")]
    Shape(&'static str),
    #[error("transparency proof exceeds {MAX_CONTENT_PROOF_HASHES} sibling hashes: {0}")]
    ProofTooLong(usize),
    #[error("log index {index} outside tree size {size}")]
    Index { index: u64, size: u64 },
    #[error("receipt does not reference the expected pinned log")]
    LogMismatch,
    #[error(transparent)]
    Cbor(#[from] CodecError),
    #[error(transparent)]
    Cose(#[from] EnvelopeError),
    #[error(transparent)]
    Sign1(#[from] CoseSign1Error),
    #[error(transparent)]
    Commitment(#[from] CommitmentError),
}
impl ContentInclusion {
    pub fn validate(&self) -> Result<(), BundleError> {
        if self.merkle_path.len() > MAX_CONTENT_PROOF_HASHES {
            return Err(BundleError::ProofTooLong(self.merkle_path.len()));
        }
        if self.checkpoint.tree_size == 0 || self.log_index >= self.checkpoint.tree_size {
            return Err(BundleError::Index {
                index: self.log_index,
                size: self.checkpoint.tree_size,
            });
        }
        Ok(())
    }
    pub fn to_cbor(&self) -> Result<CBOR, BundleError> {
        self.validate()?;
        let mut checkpoint = Map::new();
        checkpoint.insert(0u64, 1u64);
        checkpoint.insert(1u64, self.checkpoint.tree_size);
        checkpoint.insert(2u64, bs(&self.checkpoint.root_hash));
        let path: Vec<ByteString> = self.merkle_path.iter().map(|h| bs(h)).collect();
        let mut m = Map::new();
        m.insert(0u64, 1u64);
        m.insert(1u64, bs(&self.log_id));
        m.insert(2u64, self.log_index);
        m.insert(3u64, path);
        m.insert(4u64, checkpoint);
        Ok(m.into())
    }
    pub fn from_cbor(value: &CBOR) -> Result<Self, BundleError> {
        let m = map(value, 5)?;
        version(m)?;
        let path = field(m, 3)?;
        let CBORCase::Array(path) = path.as_case() else {
            return Err(BundleError::Shape("proof path array"));
        };
        if path.len() > MAX_CONTENT_PROOF_HASHES {
            return Err(BundleError::ProofTooLong(path.len()));
        }
        let mut hashes = Vec::with_capacity(path.len());
        for h in path {
            hashes.push(fixed_value(h)?);
        }
        let cp = field(m, 4)?;
        let cp = map(&cp, 3)?;
        version(cp)?;
        let out = Self {
            log_id: fixed(m, 1)?,
            log_index: uint(m, 2)?,
            merkle_path: hashes,
            checkpoint: CheckpointRef {
                tree_size: uint(cp, 1)?,
                root_hash: fixed(cp, 2)?,
            },
        };
        out.validate()?;
        Ok(out)
    }
}
fn bs(data: &[u8]) -> ByteString {
    ByteString::from(data)
}
fn map(value: &CBOR, count: usize) -> Result<&Map, BundleError> {
    match value.as_case() {
        CBORCase::Map(m) if m.len() == count => Ok(m),
        _ => Err(BundleError::Shape("map or field count")),
    }
}
fn field(m: &Map, key: u64) -> Result<CBOR, BundleError> {
    m.get::<u64, CBOR>(key)
        .ok_or(BundleError::Shape("missing numeric field"))
}
fn uint(m: &Map, key: u64) -> Result<u64, BundleError> {
    u64::try_from(field(m, key)?).map_err(|_| BundleError::Shape("unsigned integer"))
}
fn version(m: &Map) -> Result<(), BundleError> {
    if uint(m, 0)? != 1 {
        return Err(BundleError::Shape("version"));
    }
    Ok(())
}
fn fixed_value<const N: usize>(value: &CBOR) -> Result<[u8; N], BundleError> {
    match value.as_case() {
        CBORCase::ByteString(b) => b
            .data()
            .try_into()
            .map_err(|_| BundleError::Shape("fixed byte-string length")),
        _ => Err(BundleError::Shape("byte string")),
    }
}
fn fixed<const N: usize>(m: &Map, key: u64) -> Result<[u8; N], BundleError> {
    fixed_value(&field(m, key)?)
}
impl TransparencyReceipt {
    fn to_cbor(&self) -> Result<CBOR, BundleError> {
        let mut a = Map::new();
        a.insert(0u64, 1u64);
        a.insert(1u64, bs(&self.anchor.public_key));
        a.insert(2u64, bs(&self.anchor.signature));
        let mut m = Map::new();
        m.insert(0u64, 1u64);
        m.insert(1u64, a);
        m.insert(2u64, self.inclusion.to_cbor()?);
        Ok(m.into())
    }
    fn from_cbor(value: &CBOR) -> Result<Self, BundleError> {
        let m = map(value, 3)?;
        version(m)?;
        let anchor = field(m, 1)?;
        let a = map(&anchor, 3)?;
        version(a)?;
        Ok(Self {
            anchor: LogAnchor {
                public_key: fixed(a, 1)?,
                signature: fixed(a, 2)?,
            },
            inclusion: ContentInclusion::from_cbor(&field(m, 2)?)?,
        })
    }
}
fn encode_bundle(
    artifact: Vec<u8>,
    opening: &CommitmentOpening,
    receipt: &TransparencyReceipt,
) -> Result<Vec<u8>, BundleError> {
    let mut m = Map::new();
    m.insert(0u64, 1u64);
    m.insert(1u64, ByteString::from(artifact));
    m.insert(2u64, bs(opening.as_bytes()));
    m.insert(3u64, receipt.to_cbor()?);
    let out = CBOR::from(m).to_cbor_data();
    if out.len() > MAX_LOGGED_ENVELOPE_BYTES {
        return Err(CodecError::TooLarge {
            actual: out.len(),
            limit: MAX_LOGGED_ENVELOPE_BYTES,
        }
        .into());
    }
    Ok(out)
}
fn decode_bundle(
    data: &[u8],
    budget: usize,
) -> Result<(Vec<u8>, CommitmentOpening, TransparencyReceipt), BundleError> {
    let outer = decode_with_limit(data, budget.min(MAX_LOGGED_ENVELOPE_BYTES))?;
    if outer.to_cbor_data() != data {
        return Err(CodecError::NonCanonical.into());
    }
    let m = map(&outer, 4)?;
    version(m)?;
    let artifact = match field(m, 1)?.as_case() {
        CBORCase::ByteString(b) if b.len() <= MAX_COSE_ENVELOPE_BYTES => b.data().to_vec(),
        _ => return Err(BundleError::Shape("bounded encoded artifact")),
    };
    Ok((
        artifact,
        CommitmentOpening::new(fixed(m, 2)?),
        TransparencyReceipt::from_cbor(&field(m, 3)?)?,
    ))
}
macro_rules! bundle {
    ($name:ident,$envelope:ty) => {
        #[derive(Clone, Eq, PartialEq)]
        pub struct $name {
            pub envelope: $envelope,
            pub opening: CommitmentOpening,
            pub receipt: TransparencyReceipt,
        }
        impl $name {
            pub fn encode(&self) -> Result<Vec<u8>, BundleError> {
                encode_bundle(self.envelope.encode()?, &self.opening, &self.receipt)
            }
            pub fn decode(data: &[u8]) -> Result<Self, BundleError> {
                Self::decode_with_limit(data, MAX_DECODE_BYTES)
            }
            pub fn decode_with_limit(data: &[u8], budget: usize) -> Result<Self, BundleError> {
                let (artifact, opening, receipt) = decode_bundle(data, budget)?;
                let envelope =
                    <$envelope>::decode_with_limit(&artifact, budget.min(MAX_COSE_ENVELOPE_BYTES))?;
                Ok(Self {
                    envelope,
                    opening,
                    receipt,
                })
            }
            /// Computes the content-bound real-entry leaf. Does not replace the
            /// artifact's COSE, chain, status, time or capability checks.
            pub fn expected_leaf<'a>(
                &self,
                context: impl Into<CoseContext<'a>>,
                issuer: &KeySetBytes,
                expected_log: &[u8; 32],
            ) -> Result<[u8; 32], BundleError> {
                self.receipt.inclusion.validate()?;
                if self.receipt.inclusion.log_id != *expected_log {
                    return Err(BundleError::LogMismatch);
                }
                let bytes = self.envelope.encode()?;
                let binding =
                    LogBinding::new(&bytes, context, issuer, expected_log, &self.opening)?;
                Ok(AnchorRequest::from_anchor(&binding, self.receipt.anchor)?.leaf_hash())
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("artifact", &"[REDACTED]")
                    .field("opening", &self.opening)
                    .finish_non_exhaustive()
            }
        }
    };
}
bundle!(LoggedEnvelope44, HybridEnvelope44);
bundle!(LoggedEnvelope65, HybridEnvelope65);
bundle!(LoggedEd25519Envelope, Ed25519Envelope);
