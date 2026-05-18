//! Credential wire types (`ADMISSION.md §3.2`, §5.1, §7.1, §11; ADR-0011).
//!
//! Five credential shapes share a common pattern: a CBOR map of typed
//! fields, encoded with deterministic dCBOR, wrapped in a signature
//! envelope (`HybridEnvelope44` for long-validity credentials,
//! `Ed25519Envelope` for short-validity RACs).
//!
//! - [`MemberVC`] (§3.2) — issued by a Site to a member; hybrid-signed.
//! - [`XSiteTC`] (§5.1) — Cross-Site Trust Credential; hybrid-signed
//!   by the recognising Site's root.
//! - [`Rac`] (§7.1) — Re-Affirmation Credential; **Ed25519-only** per
//!   ADR-0004 §"Future ML-DSA-65 keygen path" rationale (short
//!   validity bounds PQ risk; size matters at QR scale).
//! - [`CapabilityDelta`] (§11) — Augments/restricts an existing VC's
//!   scope. Hybrid-signed; verifiers union active deltas with the
//!   base VC scope before evaluating.
//! - [`FederationGroup`] (§5.2) — Explicit transitive-group declaration.
//!   Hybrid-signed by the group admin Site.
//!
//! # Common types
//!
//! Every credential carries some subset of [`DidUri`] (issuer/subject),
//! [`StatusListRef`] (`(bucket_url, bucket_index)` per §3.3), and
//! [`InclusionProof`] (Rekor inclusion + STH ref per §3.4). These live
//! at the module root so each credential file stays focused on its
//! credential-specific fields.
//!
//! # L7 size caps
//!
//! [`MAX_DID_URI_LEN`] (256 B), [`MAX_BUCKET_URL_LEN`] (512 B),
//! [`MAX_MERKLE_PATH_LEN`] (32 entries — log₂(CTL) for a multi-billion-
//! entry log per RFC 6962), all enforced at decode time.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use dcbor::{ByteString, CBORCase, Map, CBOR};
use thiserror::Error;

use crate::capability::{ScopeSet, ScopeSetError};
use crate::codec::cbor::{decode_with_limit, CodecError};

pub mod capability_delta;
pub mod federation_group;
pub mod member_vc;
pub mod rac;
pub mod x_site_tc;

pub use capability_delta::CapabilityDelta;
pub use federation_group::FederationGroup;
pub use member_vc::MemberVC;
pub use rac::Rac;
pub use x_site_tc::XSiteTC;

// --- size caps (L7) ----------------------------------------------------

/// Maximum length of a DID URI string. L7.
pub const MAX_DID_URI_LEN: usize = 256;
/// Maximum length of a status-list bucket URL. L7.
pub const MAX_BUCKET_URL_LEN: usize = 512;
/// Maximum length of the Merkle inclusion path. log₂(2^32) = 32. L7.
pub const MAX_MERKLE_PATH_LEN: usize = 32;
/// Maximum credential-payload size (after envelope unwrap). L7.
pub const MAX_CREDENTIAL_PAYLOAD: usize = 64 * 1024;

// --- DID URI -----------------------------------------------------------

/// A DID URI string (e.g., `did:web:site.example`).
///
/// Validated at construction:
/// - Starts with `did:`
/// - Length ≤ [`MAX_DID_URI_LEN`] (L7)
/// - Method name (`did:<method>:`) non-empty
///
/// We do NOT enforce method-specific lexical rules beyond the prefix
/// — that's the resolver's job (`prudent_admission::did_resolver`,
/// Phase 1A.3).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DidUri(String);

impl DidUri {
    /// Construct from a string, validating the DID prefix + length.
    pub fn new(s: impl Into<String>) -> Result<Self, CredentialError> {
        let s = s.into();
        if s.len() > MAX_DID_URI_LEN {
            return Err(CredentialError::DidUriTooLong(s.len()));
        }
        let Some(after_did) = s.strip_prefix("did:") else {
            return Err(CredentialError::DidUriMissingPrefix);
        };
        if after_did.is_empty() || !after_did.contains(':') {
            return Err(CredentialError::DidUriMissingMethod);
        }
        Ok(Self(s))
    }

    /// Borrow as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for DidUri {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

// --- StatusListRef -----------------------------------------------------

/// `(bucket_url, bucket_index)` pointer into a status list bucket per
/// `ADMISSION.md §3.3`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusListRef {
    /// URL of the bucket file (e.g., `https://site.example/status/0.cbor`).
    pub bucket_url: String,
    /// Bit index inside the bucket.
    pub bucket_index: u32,
}

impl StatusListRef {
    /// Construct + validate URL length (L7).
    pub fn new(bucket_url: impl Into<String>, bucket_index: u32) -> Result<Self, CredentialError> {
        let bucket_url = bucket_url.into();
        if bucket_url.len() > MAX_BUCKET_URL_LEN {
            return Err(CredentialError::BucketUrlTooLong(bucket_url.len()));
        }
        Ok(Self {
            bucket_url,
            bucket_index,
        })
    }
}

// --- InclusionProof (Rekor) --------------------------------------------

/// Signed Tree Head reference embedded in an [`InclusionProof`] per
/// `ADMISSION.md §3.4`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SthRef {
    /// Total entries in the log at the time of the inclusion proof.
    pub tree_size: u64,
    /// Merkle root at that tree_size.
    pub root_hash: [u8; 32],
    /// Timestamp the STH was signed (epoch ms).
    pub timestamp: u64,
    /// Ed25519 signature over the canonical encoding of the STH.
    pub sig: Vec<u8>,
}

/// Rekor inclusion proof embedded in every Site-issued credential per
/// `ADMISSION.md §3.4`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InclusionProof {
    /// SHA-256 of the Rekor log's public key.
    pub log_id: [u8; 32],
    /// Entry index in the log.
    pub log_index: u64,
    /// Inclusion-proof path. Length capped at [`MAX_MERKLE_PATH_LEN`]
    /// per L7.
    pub merkle_path: Vec<[u8; 32]>,
    /// Signed Tree Head at submission.
    pub sth_ref: SthRef,
}

// --- error type --------------------------------------------------------

/// Errors returned when constructing or decoding a credential.
#[derive(Debug, Error)]
pub enum CredentialError {
    // --- DID URI ---
    #[error("DID URI missing `did:` prefix")]
    DidUriMissingPrefix,
    #[error("DID URI missing method (`did:<method>:`)")]
    DidUriMissingMethod,
    #[error("DID URI exceeds {MAX_DID_URI_LEN} bytes: {0} bytes")]
    DidUriTooLong(usize),

    // --- URL ---
    #[error("status-list bucket URL exceeds {MAX_BUCKET_URL_LEN} bytes: {0} bytes")]
    BucketUrlTooLong(usize),

    // --- merkle path ---
    #[error("Merkle inclusion path exceeds {MAX_MERKLE_PATH_LEN} entries: {0} entries")]
    MerklePathTooLong(usize),

    // --- shape ---
    #[error("expected CBOR map at top level, got {0}")]
    NotAMap(&'static str),

    #[error("required field `{0}` missing from credential map")]
    MissingField(&'static str),

    #[error("field `{field}` has wrong type or wrong value: {reason}")]
    WrongField {
        field: &'static str,
        reason: &'static str,
    },

    #[error("unexpected protocol version `v`: expected {expected}, got {actual}")]
    WrongProtocolVersion { expected: u64, actual: u64 },

    #[error("byte field `{field}` has wrong length: expected {expected}, got {actual}")]
    WrongByteLen {
        field: &'static str,
        expected: usize,
        actual: usize,
    },

    // --- forwarding ---
    #[error("CBOR layer rejected credential payload: {0}")]
    Cbor(#[from] CodecError),

    #[error("scope parsing failed: {0}")]
    Scope(#[from] ScopeSetError),

    /// The underlying dcbor map operation failed (key not found, type
    /// mismatch, etc.).
    #[error("dcbor map operation failed: {0}")]
    Dcbor(String),
}

// --- helpers used by credential modules --------------------------------

/// Open a credential's payload bytes into a typed dcbor [`Map`],
/// enforcing the L7 size cap and the top-level map shape.
pub(crate) fn open_map(payload: &[u8]) -> Result<Map, CredentialError> {
    let cbor = decode_with_limit(payload, MAX_CREDENTIAL_PAYLOAD)?;
    match cbor.into_case() {
        CBORCase::Map(m) => Ok(m),
        _ => Err(CredentialError::NotAMap("credential top-level not a map")),
    }
}

/// Extract a `u64` field from a credential map.
pub(crate) fn extract_u64(map: &Map, key: &'static str) -> Result<u64, CredentialError> {
    map.extract::<&str, u64>(key)
        .map_err(|e| match map.get::<&str, CBOR>(key) {
            None => CredentialError::MissingField(key),
            Some(_) => CredentialError::Dcbor(format!("field `{key}`: {e}")),
        })
}

/// Extract a UTF-8 string field.
pub(crate) fn extract_string(map: &Map, key: &'static str) -> Result<String, CredentialError> {
    map.extract::<&str, String>(key)
        .map_err(|e| match map.get::<&str, CBOR>(key) {
            None => CredentialError::MissingField(key),
            Some(_) => CredentialError::Dcbor(format!("field `{key}`: {e}")),
        })
}

/// Extract a byte-string field. Validates length if `expected_len` is
/// given; otherwise returns the full byte vector.
pub(crate) fn extract_bytes(
    map: &Map,
    key: &'static str,
    expected_len: Option<usize>,
) -> Result<Vec<u8>, CredentialError> {
    let bs: ByteString =
        map.extract::<&str, ByteString>(key)
            .map_err(|e| match map.get::<&str, CBOR>(key) {
                None => CredentialError::MissingField(key),
                Some(_) => CredentialError::Dcbor(format!("field `{key}`: {e}")),
            })?;
    let bytes = bs.data().to_vec();
    if let Some(exp) = expected_len {
        if bytes.len() != exp {
            return Err(CredentialError::WrongByteLen {
                field: key,
                expected: exp,
                actual: bytes.len(),
            });
        }
    }
    Ok(bytes)
}

/// Extract a 32-byte byte-string into a `[u8; 32]`.
pub(crate) fn extract_bytes32(map: &Map, key: &'static str) -> Result<[u8; 32], CredentialError> {
    let v = extract_bytes(map, key, Some(32))?;
    let arr: [u8; 32] = v
        .try_into()
        .expect("length-checked above guarantees 32 bytes");
    Ok(arr)
}

/// Extract a 16-byte byte-string into a `[u8; 16]`.
pub(crate) fn extract_bytes16(map: &Map, key: &'static str) -> Result<[u8; 16], CredentialError> {
    let v = extract_bytes(map, key, Some(16))?;
    let arr: [u8; 16] = v
        .try_into()
        .expect("length-checked above guarantees 16 bytes");
    Ok(arr)
}

/// Extract the `v` protocol-version field and assert it equals
/// `expected`. Every credential map's `v` is currently `1`.
pub(crate) fn extract_protocol_version(map: &Map, expected: u64) -> Result<(), CredentialError> {
    let v = extract_u64(map, "v")?;
    if v != expected {
        return Err(CredentialError::WrongProtocolVersion {
            expected,
            actual: v,
        });
    }
    Ok(())
}

/// Insert a `Vec<u8>` byte-string into a dcbor Map under `key`.
/// Uses the `ByteString` wrapper (L3 reminder — bare `Vec<u8>` would
/// encode as `Array<uint>`).
pub(crate) fn insert_bytes(map: &mut Map, key: &str, bytes: &[u8]) {
    map.insert(key, ByteString::from(bytes));
}

/// Extract a [`ScopeSet`] from a map field. The on-wire shape is a
/// CBOR array of text strings.
pub(crate) fn extract_scope_set(map: &Map, key: &'static str) -> Result<ScopeSet, CredentialError> {
    let strings: Vec<String> =
        map.extract::<&str, Vec<String>>(key)
            .map_err(|e| match map.get::<&str, CBOR>(key) {
                None => CredentialError::MissingField(key),
                Some(_) => CredentialError::Dcbor(format!("field `{key}`: {e}")),
            })?;
    ScopeSet::from_strings(strings).map_err(CredentialError::Scope)
}

/// Render a scope set as a `Vec<String>` for CBOR encoding.
pub(crate) fn scope_set_strings(set: &ScopeSet) -> Vec<String> {
    set.as_slice().iter().map(|s| s.as_string()).collect()
}
