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
//! [`StatusListRef`] (`(bucket_url, bucket, bucket_index)` per §3.3), and
//! detached transparency evidence in `crate::transparency` (§3.4). Shared types live
//! at the module root so each credential file stays focused on its
//! credential-specific fields.
//!
//! # L7 size caps
//!
//! [`MAX_DID_URI_LEN`] (256 B) and [`MAX_BUCKET_URL_LEN`] (512 B)
//! are enforced at decode time. Detached bundle proof caps live separately.
//!
//! Per-artifact payload caps live on the artifact module (e.g.,
//! [`MAX_CREDENTIAL_PAYLOAD`] here; the `status_list` module declares
//! its own snapshot / bucket / mutation caps because their natural
//! sizes differ by orders of magnitude). The (crate-internal)
//! `open_map_with_limit` helper is the canonical decode-boundary
//! entry point — each artifact passes its own cap.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use dcbor::{ByteString, CBORCase, Map, CBOR};
use thiserror::Error;

use crate::capability::{ScopeSet, ScopeSetError};
use crate::codec::cbor::{decode_with_limit, CodecError};

pub mod capability_delta;
pub mod device_approval;
pub mod federation_group;
pub mod member_digest;
pub mod member_vc;
pub mod meshcore_psk;
pub mod offline_offer;
pub mod rac;
pub mod site_root_transition;
mod site_root_transition_proofs;
mod x_site_tc;
pub mod x_site_trust_bundle;

pub use capability_delta::CapabilityDelta;
pub use device_approval::{
    DeviceApproval, DeviceApprovalAction, DeviceApprovalError, MAX_DEVICE_APPROVAL_BYTES,
};
pub use federation_group::FederationGroup;
pub use member_digest::MemberCredentialDigest;
pub use member_vc::MemberVC;
pub use meshcore_psk::{
    MeshCorePskBinding, MeshCorePskError, PskDistributionEnvelope, AEAD_NONCE_LEN,
    MAX_AEAD_CIPHERTEXT_BYTES, MAX_KEM_CIPHERTEXT_BYTES, MAX_PSK_VALIDITY_MS,
};
pub use offline_offer::OfflineCredentialOffer;
pub use rac::Rac;
pub use site_root_transition::{SiteRootTransition, SiteRootTransitionKind};
pub use site_root_transition_proofs::{
    SiteRootProofBundleError, SiteRootRecoveryApproval, SiteRootTransitionProofs,
    MAX_RECOVERY_APPROVERS, MAX_SITE_ROOT_TRANSITION_BUNDLE_BYTES,
};
pub use x_site_tc::XSiteTC;
pub use x_site_trust_bundle::XSiteTrustBundle;

/// A relying service's independently configured Admission audience.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AdmissionAudience([u8; 32]);

impl AdmissionAudience {
    pub fn new(bytes: [u8; 32]) -> Result<Self, CredentialError> {
        if bytes == [0; 32] {
            return Err(CredentialError::WrongField {
                field: "admission_audience",
                reason: "must be nonzero",
            });
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Use the same context for the signature and transparency commitment.
    pub const fn context(
        &self,
        purpose: crate::codec::CosePurpose,
    ) -> crate::codec::CoseContext<'_> {
        crate::codec::CoseContext::for_admission_audience(purpose, &self.0)
    }
}

// --- size caps (L7) ----------------------------------------------------

/// Maximum Federation Group bundles in one admission presentation (ADR-0097).
pub const MAX_PRESENTED_GROUPS: usize = 32;
/// Maximum encoded credential bundle in mesh admission/bootstrap carriers.
/// Larger logged artifacts (for example disaster batches) have separate caps.
pub const MAX_PRESENTED_CREDENTIAL_BYTES: usize = 64 * 1024;

/// Maximum length of a DID URI string. L7.
pub const MAX_DID_URI_LEN: usize = 256;
/// Maximum length of a status-list bucket URL. L7.
pub const MAX_BUCKET_URL_LEN: usize = 512;
/// Maximum credential-payload size (after envelope unwrap). L7.
///
/// Sized for the five credential shapes (`MemberVC`, `XSiteTC`,
/// `Rac`, `CapabilityDelta`, `FederationGroup`) at their maximum
/// realistic encoded length: 4 pubkeys (~2.6 KB) + capabilities
/// (~16 KB at MAX_SCOPES_PER_SET × MAX_SCOPE_LEN) + transparency
/// proof (~1 KB) + framing. 64 KiB leaves comfortable headroom.
///
/// Status-list artifacts use their own caps because a populated
/// `StatusSnapshot` near `MAX_BUCKETS_PER_SNAPSHOT` legitimately
/// exceeds this bound.
pub const MAX_CREDENTIAL_PAYLOAD: usize = 64 * 1024;

/// Maximum length of a credential's `type` discriminator field (e.g.,
/// `reaffirmation_credential`, `status_snapshot`). L7. Short by design —
/// the discriminator is a fixed enum of literals, not user data.
pub const MAX_TYPE_DISCRIMINATOR_LEN: usize = 64;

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

/// `(bucket_url, bucket, bucket_index)` pointer into a status list bucket per
/// `ADMISSION.md §3.3`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusListRef {
    /// URL of the bucket file (e.g., `https://site.example/status/0.cbor`).
    pub bucket_url: String,
    /// Authenticated expected bucket number, independent of URL spelling.
    pub bucket: u32,
    /// Bit index inside the selected bucket.
    pub bucket_index: u32,
}

impl StatusListRef {
    /// Construct + validate URL length (L7).
    pub fn new(
        bucket_url: impl Into<String>,
        bucket: u32,
        bucket_index: u32,
    ) -> Result<Self, CredentialError> {
        let bucket_url = bucket_url.into();
        if bucket_url.len() > MAX_BUCKET_URL_LEN {
            return Err(CredentialError::BucketUrlTooLong(bucket_url.len()));
        }
        Ok(Self {
            bucket_url,
            bucket,
            bucket_index,
        })
    }

    /// Canonical shared representation used by every credential kind.
    pub(crate) fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("bucket_url", self.bucket_url.clone());
        map.insert("bucket", self.bucket as u64);
        map.insert("bucket_index", self.bucket_index as u64);
        map
    }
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

    /// String field exceeded the per-field byte cap (L7).
    #[error("string field `{field}` exceeds cap: max {max} bytes, got {actual} bytes")]
    StringTooLong {
        field: &'static str,
        max: usize,
        actual: usize,
    },

    /// Byte field exceeded the per-field byte cap (L7).
    #[error("byte field `{field}` exceeds cap: max {max} bytes, got {actual} bytes")]
    BytesTooLong {
        field: &'static str,
        max: usize,
        actual: usize,
    },

    /// `MemberVC.subject_pubkey_thumbprint` did not equal the SHA-256
    /// over the four concatenated `subject_keys` pubkeys (`PROTOCOLS
    /// §4.1`). This is the L15 cross-protocol identity-binding check —
    /// any drift means a verifier could not derive the same IPv6 IID a
    /// mesh peer derives from the same VC.
    #[error("L15 binding violation: subject_pubkey_thumbprint != SHA-256(four-pubkey concat)")]
    L15ThumbprintMismatch,

    /// `FederationGroup.member_sites` listed more than
    /// [`federation_group::MAX_GROUP_MEMBERS`] members (L7).
    #[error("federation group lists {0} members, exceeds MAX_GROUP_MEMBERS")]
    TooManyGroupMembers(usize),

    /// `FederationGroup.member_sites` contained a duplicate DID. The
    /// verifier (1A.5) treats this as a malformed credential rather
    /// than silently dedup.
    #[error("federation group lists duplicate member `{0}`")]
    DuplicateGroupMember(alloc::string::String),

    /// `XSiteTC.issuer == subject`. A self-issued cross-Site TC is
    /// semantically nonsensical (a Site recognising itself) and the
    /// chain walker (1A.5) would loop on it.
    #[error("X-Site TC is self-issued: issuer == subject == `{0}`")]
    SelfIssuedXSiteTC(alloc::string::String),

    /// `XSiteTrustBundle.tcs` exceeded
    /// [`x_site_trust_bundle::MAX_TCS_PER_BUNDLE`] (L7). Discovery
    /// would otherwise iterate an adversarial bundle past its
    /// memory-safety bound.
    #[error("X-Site trust bundle lists {0} TCs, exceeds MAX_TCS_PER_BUNDLE")]
    TooManyBundleTcs(usize),

    /// One of the TC byte-strings inside an `XSiteTrustBundle`
    /// exceeded [`x_site_trust_bundle::MAX_TC_BYTES`] (L7). Defends
    /// against an adversarial bundle that ships one giant entry.
    #[error(
        "X-Site trust bundle TC at index {index} is {actual} bytes \
         (max {max})"
    )]
    BundleTcTooLarge {
        index: usize,
        max: usize,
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
/// enforcing a caller-supplied L7 size cap and the top-level map shape.
///
/// Each artifact passes its own cap because realistic sizes range from
/// ~1 KiB (`StatusMutation`) to ~1 MiB (`StatusSnapshot` near max
/// buckets). A single shared `MAX_CREDENTIAL_PAYLOAD` would either
/// reject legitimate snapshots or leave mutations far too permissive.
pub(crate) fn open_map_with_limit(
    payload: &[u8],
    max_bytes: usize,
) -> Result<Map, CredentialError> {
    let cbor = decode_with_limit(payload, max_bytes)?;
    match cbor.into_case() {
        CBORCase::Map(m) => Ok(m),
        _ => Err(CredentialError::NotAMap("credential top-level not a map")),
    }
}

/// Open a credential payload with the standard credential cap
/// ([`MAX_CREDENTIAL_PAYLOAD`]). Convenience for the five credential
/// shapes; status-list artifacts call [`open_map_with_limit`] directly
/// with their own per-artifact caps.
pub(crate) fn open_map(payload: &[u8]) -> Result<Map, CredentialError> {
    open_map_with_limit(payload, MAX_CREDENTIAL_PAYLOAD)
}

/// Extract a `u64` field from a credential map.
pub(crate) fn extract_u64(map: &Map, key: &'static str) -> Result<u64, CredentialError> {
    map.extract::<&str, u64>(key)
        .map_err(|e| match map.get::<&str, CBOR>(key) {
            None => CredentialError::MissingField(key),
            Some(_) => CredentialError::Dcbor(format!("field `{key}`: {e}")),
        })
}

/// Extract a `bool` field from a credential map. dCBOR encodes
/// booleans as the major-7 simple values `true` / `false`; anything
/// else (including a `0`/`1` integer) is a discriminated `WrongField`
/// (L11) so a permissive decoder can't smuggle a non-canonical bool.
pub(crate) fn extract_bool(map: &Map, key: &'static str) -> Result<bool, CredentialError> {
    let val: CBOR = map
        .get::<&str, CBOR>(key)
        .ok_or(CredentialError::MissingField(key))?;
    match val.into_case() {
        CBORCase::Simple(dcbor::Simple::True) => Ok(true),
        CBORCase::Simple(dcbor::Simple::False) => Ok(false),
        _ => Err(CredentialError::WrongField {
            field: key,
            reason: "expected boolean",
        }),
    }
}

/// Extract a UTF-8 string field bounded by a per-field byte cap (L7).
///
/// Every call site MUST pass a meaningful `max_len` — the dcbor decoder
/// itself doesn't enforce a string-length bound, so an adversary can
/// pack the per-artifact payload budget into a single field unless the
/// caller draws a tighter line. Use [`MAX_DID_URI_LEN`],
/// [`MAX_BUCKET_URL_LEN`], [`MAX_TYPE_DISCRIMINATOR_LEN`], or a
/// caller-defined constant as appropriate.
pub(crate) fn extract_string_capped(
    map: &Map,
    key: &'static str,
    max_len: usize,
) -> Result<String, CredentialError> {
    let s: String =
        map.extract::<&str, String>(key)
            .map_err(|e| match map.get::<&str, CBOR>(key) {
                None => CredentialError::MissingField(key),
                Some(_) => CredentialError::Dcbor(format!("field `{key}`: {e}")),
            })?;
    if s.len() > max_len {
        return Err(CredentialError::StringTooLong {
            field: key,
            max: max_len,
            actual: s.len(),
        });
    }
    Ok(s)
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

/// Extract a byte-string field bounded by a per-field byte cap (L7).
///
/// Use when the field has variable but bounded length (e.g.,
/// signatures of unknown algorithm, opaque-to-v1 Roughtime proofs).
/// For exact-length fields use [`extract_bytes`] with `Some(len)`.
pub(crate) fn extract_bytes_capped(
    map: &Map,
    key: &'static str,
    max_len: usize,
) -> Result<Vec<u8>, CredentialError> {
    let bs: ByteString =
        map.extract::<&str, ByteString>(key)
            .map_err(|e| match map.get::<&str, CBOR>(key) {
                None => CredentialError::MissingField(key),
                Some(_) => CredentialError::Dcbor(format!("field `{key}`: {e}")),
            })?;
    let bytes = bs.data().to_vec();
    if bytes.len() > max_len {
        return Err(CredentialError::BytesTooLong {
            field: key,
            max: max_len,
            actual: bytes.len(),
        });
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

#[cfg(test)]
mod status_reference_tests {
    use super::*;
    fn decode(reference: Map) -> Result<StatusListRef, CredentialError> {
        let mut outer = Map::new();
        outer.insert("status_list_ref", reference);
        member_vc::decode_status_list_ref(&outer)
    }
    #[test]
    fn status_reference_requires_a_number_independent_of_the_locator() {
        let reference =
            StatusListRef::new("https://site.example/opaque-resource", u32::MAX, u32::MAX).unwrap();
        assert_eq!(decode(reference.to_map()).unwrap(), reference);
        let mut legacy = Map::new();
        legacy.insert("bucket_url", "https://site.example/status/0.cbor");
        legacy.insert("bucket_index", 0u64);
        assert!(decode(legacy).is_err());
    }
    #[test]
    fn status_reference_rejects_unknown_fields_and_non_u32_numbers() {
        for value in [
            CBOR::from(u64::from(u32::MAX) + 1),
            CBOR::from(true),
            CBOR::from("0"),
        ] {
            let mut m = StatusListRef::new("u", 0, 0).unwrap().to_map();
            m.insert("bucket", value);
            assert!(decode(m).is_err());
        }
        let mut extra = StatusListRef::new("u", 0, 0).unwrap().to_map();
        extra.insert("unknown", 0u64);
        assert!(decode(extra).is_err());
        let mut big = StatusListRef::new("u", 0, 0).unwrap().to_map();
        big.insert("bucket_url", "x".repeat(MAX_BUCKET_URL_LEN + 1));
        assert!(decode(big).is_err());
    }
}
