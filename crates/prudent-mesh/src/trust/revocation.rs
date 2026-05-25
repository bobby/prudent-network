//! Revocation propagation for Prudent Mesh (Phase 3B, ADR-0060).
//!
//! `RevocationMutation` is a new inter-peer frame type (tag `0x04`) that
//! carries a status-list mutation from the admission layer. When a node
//! receives a `RevocationMutation`, it:
//!
//! 1. Decodes the dCBOR body and verifies the embedded `mutation_id` matches
//!    the body hash (L25 domain separation).
//! 2. Checks the [`RevocationCache`] for deduplication (LRU-1024).
//! 3. If new, bumps `revocations_received_total`, forwards to all direct peers
//!    except the sender, and bumps `revocations_forwarded_total` per copy.
//!
//! **Verification** (checking the Rekor inclusion proof in `body_cbor` via the
//! admission `Verifier`) is the responsibility of the QUIC receive path, NOT
//! this module's flood handler. The runner handles routing; the QUIC layer
//! handles cryptographic verification before handing the mutation to the runner.
//!
//! # Wire format
//!
//! ```cddl
//! revocation-mutation = {
//!   0 => bstr,   ; body-cbor: opaque CBOR-encoded status-list mutation
//!   1 => bstr,   ; mutation-id: 32-byte SHA-256 dedup key
//! }
//! ```
//!
//! `mutation-id` = `SHA-256(b"prudent-revocation-v1\0" ‖ u64_be(len(body-cbor)) ‖ body-cbor)`
//!
//! # Discipline
//!
//! - **L7** — `MAX_REVOCATION_MUTATION_BYTES` cap at decode time.
//! - **L11** — every rejection path returns a discriminated [`RevocationError`].
//! - **L25** — domain-separation tag on the signing/hash input.
//! - **L26** — no internal `SystemTime` or `getrandom`; `now_ms` is caller-supplied.

use dcbor::{ByteString, CBORCase, Map, CBOR};
use sha2::{Digest, Sha256};
use thiserror::Error;

// --- L7 caps ----------------------------------------------------------------

/// Maximum body size for a `RevocationMutation` frame (L7 cap).
///
/// A single status-list mutation is a COSE_Sign1 envelope with a
/// status-list index, bit-value, and Rekor inclusion proof. 8 KiB is
/// generous for a chain of ≤4 Merkle proof siblings at 32 bytes each
/// plus CBOR framing.
pub const MAX_REVOCATION_MUTATION_BYTES: usize = 8 * 1024;

/// Maximum size of `body_cbor` (the opaque admission-layer payload)
/// within a `RevocationMutation`. Must be < [`MAX_REVOCATION_MUTATION_BYTES`].
pub const MAX_REVOCATION_BODY_BYTES: usize = MAX_REVOCATION_MUTATION_BYTES - 64;

/// LRU capacity of [`RevocationCache`]. Each entry is 32 bytes; 1024
/// entries = 32 KiB maximum heap usage for the dedup table.
pub const REVOCATION_CACHE_CAPACITY: usize = 1024;

// --- Domain separation -------------------------------------------------------

/// L25 domain-separation tag for the `mutation_id` hash preimage.
///
/// `mutation_id = SHA-256(DOMAIN_TAG ‖ u64_be(len(body)) ‖ body)`
///
/// The null byte after the label prevents a label-extension collision
/// (e.g., `b"prudent-revocation-v10"` would collide without it).
const DOMAIN_TAG: &[u8] = b"prudent-revocation-v1\0";

/// Compute the L25-domain-separated signing input for a `body_cbor` slice.
///
/// Returned bytes are the preimage fed to SHA-256 to produce `mutation_id`.
pub fn revocation_mutation_signing_input(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN_TAG.len() + 8 + body.len());
    out.extend_from_slice(DOMAIN_TAG);
    out.extend_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Compute the 32-byte `mutation_id` for a given `body_cbor` slice.
///
/// `mutation_id = SHA-256(revocation_mutation_signing_input(body))`
pub fn mutation_id_for(body: &[u8]) -> [u8; 32] {
    let input = revocation_mutation_signing_input(body);
    Sha256::digest(&input).into()
}

// --- Wire type ---------------------------------------------------------------

/// Inter-peer revocation mutation wire type (Phase 3B, ADR-0060).
///
/// The `body_cbor` is the opaque canonical-CBOR-encoded status-list mutation
/// produced by the admission layer. The mesh treats it as opaque bytes and
/// passes it to the admission `Verifier` only in the QUIC receive path (not
/// in the runner's flood handler).
///
/// The `mutation_id` is the 32-byte SHA-256 dedup key computed via
/// [`mutation_id_for`]. It is verified on decode to prevent a peer from
/// injecting a mutation with a spoofed `mutation_id` that defeats dedup.
#[derive(Clone, Debug)]
pub struct RevocationMutation {
    /// Opaque dCBOR-encoded status-list mutation from the admission layer.
    pub body_cbor: Vec<u8>,
    /// 32-byte SHA-256 dedup key: `SHA-256(domain_tag ‖ len_be8(body) ‖ body)`.
    pub mutation_id: [u8; 32],
}

impl RevocationMutation {
    /// Construct a `RevocationMutation` from a `body_cbor` slice, computing
    /// `mutation_id` automatically via [`mutation_id_for`].
    pub fn new(body_cbor: Vec<u8>) -> Self {
        let mutation_id = mutation_id_for(&body_cbor);
        Self { body_cbor, mutation_id }
    }

    /// dCBOR-encode this mutation into bytes suitable for framing as tag `0x04`.
    pub fn encode_dcbor(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert(0u64, ByteString::from(self.body_cbor.clone()));
        map.insert(1u64, ByteString::from(self.mutation_id.to_vec()));
        let cbor: CBOR = map.into();
        cbor.to_cbor_data()
    }

    /// Decode a `RevocationMutation` from its dCBOR wire form.
    ///
    /// Enforces the [`MAX_REVOCATION_MUTATION_BYTES`] cap and verifies that the
    /// decoded `mutation_id` matches the recomputed hash of `body_cbor` (L11 /
    /// L25: prevents a peer from injecting a spoofed dedup key).
    pub fn decode_dcbor(bytes: &[u8]) -> Result<Self, RevocationError> {
        if bytes.len() > MAX_REVOCATION_MUTATION_BYTES {
            return Err(RevocationError::BodyTooLarge {
                size: bytes.len(),
                max: MAX_REVOCATION_MUTATION_BYTES,
            });
        }
        let cbor = CBOR::try_from_data(bytes)
            .map_err(|e| RevocationError::Codec(e.to_string()))?;
        let map = match cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => {
                return Err(RevocationError::Codec(
                    "RevocationMutation: expected CBOR map".into(),
                ))
            }
        };

        let body_cbor = bstr_from_map(&map, 0u64, "body-cbor")?;
        if body_cbor.len() > MAX_REVOCATION_BODY_BYTES {
            return Err(RevocationError::BodyTooLarge {
                size: body_cbor.len(),
                max: MAX_REVOCATION_BODY_BYTES,
            });
        }
        let id_bytes = bstr_from_map(&map, 1u64, "mutation-id")?;
        if id_bytes.len() != 32 {
            return Err(RevocationError::Codec(format!(
                "mutation-id: expected 32 bytes, got {}",
                id_bytes.len()
            )));
        }
        let mut mutation_id = [0u8; 32];
        mutation_id.copy_from_slice(&id_bytes);

        // L25 + L11: verify the mutation_id matches the body hash so a
        // peer cannot inject a spoofed dedup key to defeat RevocationCache.
        let expected = mutation_id_for(&body_cbor);
        if mutation_id != expected {
            return Err(RevocationError::MutationIdMismatch);
        }

        Ok(Self { body_cbor, mutation_id })
    }
}

// --- dCBOR helper ------------------------------------------------------------

fn bstr_from_map(map: &dcbor::Map, key: u64, field: &str) -> Result<Vec<u8>, RevocationError> {
    match map.get::<u64, CBOR>(key) {
        Some(cbor) => match cbor.into_case() {
            CBORCase::ByteString(b) => Ok(b.to_vec()),
            _ => Err(RevocationError::Codec(format!("{field}: expected bstr"))),
        },
        None => Err(RevocationError::Codec(format!("{field}: missing key {key}"))),
    }
}

// --- RevocationCache ---------------------------------------------------------

/// LRU-backed deduplication cache for [`RevocationMutation`]s.
///
/// Keyed by `mutation_id` (32-byte SHA-256). Capacity
/// [`REVOCATION_CACHE_CAPACITY`] (1024 entries). Entries are never
/// explicitly expired — the LRU eviction naturally retires stale
/// mutation IDs as new ones arrive.
pub struct RevocationCache {
    inner: lru::LruCache<[u8; 32], ()>,
}

impl RevocationCache {
    pub fn new() -> Self {
        Self {
            inner: lru::LruCache::new(
                core::num::NonZeroUsize::new(REVOCATION_CACHE_CAPACITY)
                    .expect("REVOCATION_CACHE_CAPACITY must be non-zero"),
            ),
        }
    }

    /// Check whether `mutation_id` is already in the cache.
    ///
    /// Returns `true` if already seen (duplicate — the caller should drop).
    /// Returns `false` if new, and inserts it into the cache.
    pub fn check_and_insert(&mut self, mutation_id: [u8; 32]) -> bool {
        if self.inner.contains(&mutation_id) {
            return true;
        }
        self.inner.put(mutation_id, ());
        false
    }

    /// Query without mutating the LRU order.
    pub fn contains(&self, mutation_id: &[u8; 32]) -> bool {
        self.inner.contains(mutation_id)
    }
}

impl Default for RevocationCache {
    fn default() -> Self {
        Self::new()
    }
}

// --- Errors ------------------------------------------------------------------

/// Errors from decoding or verifying a [`RevocationMutation`] (L11).
#[derive(Debug, Error)]
pub enum RevocationError {
    /// dCBOR decode failure or structural type mismatch.
    #[error("RevocationMutation codec error: {0}")]
    Codec(String),

    /// Decoded `mutation_id` does not match `SHA-256(domain_tag ‖ len ‖ body)`.
    /// Indicates a peer sent a spoofed dedup key; the frame must be dropped.
    #[error("RevocationMutation: mutation_id does not match body hash (L25 violation)")]
    MutationIdMismatch,

    /// The frame body exceeded [`MAX_REVOCATION_MUTATION_BYTES`] (L7).
    #[error(
        "RevocationMutation body size {size} exceeds L7 cap {max}"
    )]
    BodyTooLarge { size: usize, max: usize },
}

// --- Tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_id_is_deterministic() {
        let body = b"test-body-content".to_vec();
        let id1 = mutation_id_for(&body);
        let id2 = mutation_id_for(&body);
        assert_eq!(id1, id2);
    }

    #[test]
    fn mutation_id_changes_with_body() {
        let id1 = mutation_id_for(b"body-a");
        let id2 = mutation_id_for(b"body-b");
        assert_ne!(id1, id2);
    }

    #[test]
    fn revocation_mutation_round_trips() {
        let body = b"status-list-mutation-cbor-goes-here".to_vec();
        let m = RevocationMutation::new(body.clone());
        let encoded = m.encode_dcbor();
        let decoded = RevocationMutation::decode_dcbor(&encoded).expect("decode must succeed");
        assert_eq!(decoded.body_cbor, body);
        assert_eq!(decoded.mutation_id, m.mutation_id);
    }

    #[test]
    fn revocation_mutation_rejects_spoofed_id() {
        let body = b"legitimate body".to_vec();
        let mut m = RevocationMutation::new(body);
        // Corrupt the mutation_id.
        m.mutation_id[0] ^= 0xFF;
        let encoded = m.encode_dcbor();
        let err = RevocationMutation::decode_dcbor(&encoded).expect_err("must reject spoofed id");
        assert!(
            matches!(err, RevocationError::MutationIdMismatch),
            "expected MutationIdMismatch, got {err:?}",
        );
    }

    #[test]
    fn revocation_mutation_rejects_oversized_body() {
        let huge = vec![0u8; MAX_REVOCATION_MUTATION_BYTES + 1];
        let err = RevocationMutation::decode_dcbor(&huge).expect_err("must reject oversized body");
        assert!(matches!(err, RevocationError::BodyTooLarge { .. }));
    }

    #[test]
    fn cache_deduplicates() {
        let mut cache = RevocationCache::new();
        let id = [0xABu8; 32];
        assert!(!cache.check_and_insert(id), "first insert: not a duplicate");
        assert!(cache.check_and_insert(id), "second insert: duplicate");
        assert!(cache.contains(&id));
    }

    #[test]
    fn cache_distinct_ids_are_independent() {
        let mut cache = RevocationCache::new();
        let id_a = [0x01u8; 32];
        let id_b = [0x02u8; 32];
        assert!(!cache.check_and_insert(id_a));
        assert!(!cache.check_and_insert(id_b));
        assert!(cache.check_and_insert(id_a));
        assert!(cache.check_and_insert(id_b));
    }

    #[test]
    fn signing_input_has_domain_tag() {
        let body = b"hello";
        let input = revocation_mutation_signing_input(body);
        assert!(
            input.starts_with(DOMAIN_TAG),
            "signing input must start with domain tag",
        );
        // Length field is u64_be(5).
        let len_field = &input[DOMAIN_TAG.len()..DOMAIN_TAG.len() + 8];
        assert_eq!(len_field, &5u64.to_be_bytes());
    }
}
