//! Daily-signed status snapshot (`ADMISSION.md §8.1`).
//!
//! Every Site publishes a daily snapshot of every current status list
//! bucket. Verifiers use the snapshot to deterministically route a
//! `(bucket, index)` lookup to the right bucket URL. Admission still
//! checks the authenticated bucket, its signed validity window, and
//! the verifier's current bounded time.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcbor::{CBORCase, Map, CBOR};
use thiserror::Error;

use crate::codec::{
    cbor::CodecError,
    cose_sign1::{CoseSign1Error, Ed25519Envelope},
};
use crate::credentials::{CredentialError, MAX_BUCKET_URL_LEN, MAX_DID_URI_LEN};

/// Maximum number of buckets per snapshot (L7). 1024 buckets ×
/// 131_072 default bucket size = ~134M VCs per snapshot generation.
/// Larger snapshots are out of scope for v1.
pub const MAX_BUCKETS_PER_SNAPSHOT: usize = 1024;

/// Per-artifact L7 cap on a [`StatusSnapshot`] CBOR payload (after
/// envelope unwrap). At [`MAX_BUCKETS_PER_SNAPSHOT`] entries with
/// ~550 B per entry plus framing, a populated snapshot can reach
/// ~600 KiB; 1 MiB leaves comfortable headroom.
pub const MAX_SNAPSHOT_PAYLOAD: usize = 1024 * 1024;
/// Allow the strict COSE envelope around the bounded payload.
pub const MAX_SIGNED_SNAPSHOT_BYTES: usize = MAX_SNAPSHOT_PAYLOAD + 4096;

/// Defensive L7 cap on the opaque `roughtime_proof` field. Verifiers
/// MAY validate the proof externally per ADR-0012; the bytes are
/// transit-only for v1 but still bounded to refuse adversarial bloat.
/// Typical Roughtime responses are a few hundred bytes; 8 KiB
/// accommodates large hybrid signatures or extensions.
pub const MAX_ROUGHTIME_PROOF_LEN: usize = 8 * 1024;

/// Maximum length of the snapshot's `type` discriminator (L7). The
/// only valid value is the literal `"status_snapshot"`.
const MAX_SNAPSHOT_TYPE_LEN: usize = crate::credentials::MAX_TYPE_DISCRIMINATOR_LEN;

/// Errors specific to status snapshot decoding.
#[derive(Debug, Error)]
pub enum StatusSnapshotError {
    #[error("status snapshot has undeclared or missing fields")]
    SnapshotFields,

    #[error("snapshot lists {0} buckets, exceeds MAX_BUCKETS_PER_SNAPSHOT")]
    TooManyBuckets(usize),

    #[error("snapshot bucket entry malformed: {0}")]
    BucketEntry(&'static str),

    #[error("snapshot lists bucket {0} more than once")]
    DuplicateBucket(u32),

    #[error("snapshot type field must be `status_snapshot`, got `{0}`")]
    WrongType(String),

    #[error("credential layer rejected nested field: {0}")]
    Credential(#[from] CredentialError),

    #[error("CBOR layer rejected snapshot bytes: {0}")]
    Cbor(#[from] CodecError),

    #[error("signed snapshot envelope rejected")]
    Envelope(#[from] CoseSign1Error),

    #[error("snapshot issuer does not match the configured Site")]
    IssuerMismatch,
}

/// One entry in the snapshot's bucket index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BucketIndexEntry {
    /// Bucket identifier.
    pub bucket: u32,
    /// True if this bucket is frozen (no new VCs allocated to it).
    pub frozen: bool,
    /// SHA-256 Merkle root of the bucket's contents at snapshot time.
    /// Verifiers use this to detect bucket-tampering between snapshot
    /// generation and fetch.
    pub merkle_root: [u8; 32],
    /// Bucket URL.
    pub url: String,
}

/// Daily-signed status snapshot per `ADMISSION.md §8.1`. Wrapped in
/// `Ed25519Envelope`; the issuing Site signs with its root key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusSnapshot {
    /// Issuing Site's DID.
    pub issuer_did: crate::credentials::DidUri,
    /// Every bucket the issuer currently publishes.
    pub buckets: Vec<BucketIndexEntry>,
    /// Snapshot generation time (epoch ms).
    pub snapshot_at: u64,
    /// Roughtime attestation per §8.2 — opaque bytes for now (the
    /// Roughtime crate ecosystem isn't pinned at workspace level
    /// yet; verifiers MAY validate this externally).
    pub roughtime_proof: Vec<u8>,
}

impl StatusSnapshot {
    /// Look up which bucket carries a given `index`. For verifiers
    /// routing a VC's `status_list_ref` lookup to the right bucket.
    pub fn route(&self, bucket: u32) -> Option<&BucketIndexEntry> {
        self.buckets.iter().find(|e| e.bucket == bucket)
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, StatusSnapshotError> {
        validate_buckets(&self.buckets)?;
        if self.roughtime_proof.len() > MAX_ROUGHTIME_PROOF_LEN {
            return Err(CredentialError::BytesTooLong {
                field: "roughtime_proof",
                max: MAX_ROUGHTIME_PROOF_LEN,
                actual: self.roughtime_proof.len(),
            }
            .into());
        }
        let cbor: CBOR = self.to_map().into();
        Ok(cbor.to_cbor_data())
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, StatusSnapshotError> {
        let map = crate::credentials::open_map_with_limit(payload, MAX_SNAPSHOT_PAYLOAD)?;
        if map.len() != 6 {
            return Err(StatusSnapshotError::SnapshotFields);
        }
        crate::credentials::extract_protocol_version(&map, 1)?;

        let ty = crate::credentials::extract_string_capped(&map, "type", MAX_SNAPSHOT_TYPE_LEN)?;
        if ty != "status_snapshot" {
            return Err(StatusSnapshotError::WrongType(ty));
        }

        let issuer_did = crate::credentials::DidUri::new(
            crate::credentials::extract_string_capped(&map, "issuer_did", MAX_DID_URI_LEN)?,
        )?;

        let buckets_cbor = map
            .get::<&str, CBOR>("buckets")
            .ok_or(CredentialError::MissingField("buckets"))?;
        let buckets_arr = match buckets_cbor.into_case() {
            CBORCase::Array(a) => a,
            _ => {
                return Err(StatusSnapshotError::BucketEntry(
                    "buckets field is not an array",
                ))
            }
        };
        if buckets_arr.len() > MAX_BUCKETS_PER_SNAPSHOT {
            return Err(StatusSnapshotError::TooManyBuckets(buckets_arr.len()));
        }

        let mut buckets = Vec::with_capacity(buckets_arr.len());
        for entry_cbor in buckets_arr {
            let entry_map = match entry_cbor.into_case() {
                CBORCase::Map(m) => m,
                _ => return Err(StatusSnapshotError::BucketEntry("not a map")),
            };
            if entry_map.len() != 4 {
                return Err(StatusSnapshotError::BucketEntry(
                    "expected exactly four fields",
                ));
            }
            let bucket_u64 = crate::credentials::extract_u64(&entry_map, "bucket")?;
            let bucket: u32 = bucket_u64
                .try_into()
                .map_err(|_| CredentialError::WrongField {
                    field: "bucket",
                    reason: "exceeds u32 range",
                })?;
            let frozen = extract_bool(&entry_map, "frozen")?;
            let merkle_root = crate::credentials::extract_bytes32(&entry_map, "merkle_root")?;
            let url =
                crate::credentials::extract_string_capped(&entry_map, "url", MAX_BUCKET_URL_LEN)?;
            buckets.push(BucketIndexEntry {
                bucket,
                frozen,
                merkle_root,
                url,
            });
        }
        validate_buckets(&buckets)?;

        let snapshot_at = crate::credentials::extract_u64(&map, "snapshot_at")?;
        let roughtime_proof = crate::credentials::extract_bytes_capped(
            &map,
            "roughtime_proof",
            MAX_ROUGHTIME_PROOF_LEN,
        )?;

        Ok(Self {
            issuer_did,
            buckets,
            snapshot_at,
            roughtime_proof,
        })
    }

    /// Authenticate the indexed data against the pinned Site and catalogue. The
    /// caller checks the time proof, signed bucket, and applicable authority.
    pub fn verify(
        wire: &[u8],
        issuer: &crate::credentials::DidUri,
        catalogue: super::StatusCatalogueId,
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<Self, StatusSnapshotError> {
        let envelope = Ed25519Envelope::decode_with_limit(wire, MAX_SIGNED_SNAPSHOT_BYTES)?;
        envelope.verify(catalogue.bind(issuer).snapshot_context(), key)?;
        let snapshot = Self::decode_payload(&envelope.payload)?;
        if snapshot.issuer_did != *issuer {
            return Err(StatusSnapshotError::IssuerMismatch);
        }
        Ok(snapshot)
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "status_snapshot".to_string());
        map.insert("issuer_did", self.issuer_did.as_str().to_string());

        // Buckets as an array of nested maps.
        let entries: Vec<CBOR> = self
            .buckets
            .iter()
            .map(|e| {
                let mut em = Map::new();
                em.insert("bucket", e.bucket as u64);
                em.insert("frozen", e.frozen);
                crate::credentials::insert_bytes(&mut em, "merkle_root", &e.merkle_root);
                em.insert("url", e.url.clone());
                CBOR::from(em)
            })
            .collect();
        map.insert("buckets", entries);

        map.insert("snapshot_at", self.snapshot_at);
        crate::credentials::insert_bytes(&mut map, "roughtime_proof", &self.roughtime_proof);
        map
    }
}

fn validate_buckets(buckets: &[BucketIndexEntry]) -> Result<(), StatusSnapshotError> {
    if buckets.len() > MAX_BUCKETS_PER_SNAPSHOT {
        return Err(StatusSnapshotError::TooManyBuckets(buckets.len()));
    }
    let mut seen = BTreeSet::new();
    for entry in buckets {
        if !seen.insert(entry.bucket) {
            return Err(StatusSnapshotError::DuplicateBucket(entry.bucket));
        }
        if entry.url.len() > MAX_BUCKET_URL_LEN {
            return Err(CredentialError::StringTooLong {
                field: "url",
                max: MAX_BUCKET_URL_LEN,
                actual: entry.url.len(),
            }
            .into());
        }
    }
    Ok(())
}

fn extract_bool(map: &Map, key: &'static str) -> Result<bool, CredentialError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_snapshot() -> StatusSnapshot {
        StatusSnapshot {
            issuer_did: crate::credentials::DidUri::new("did:web:site.example").unwrap(),
            buckets: vec![
                BucketIndexEntry {
                    bucket: 0,
                    frozen: true,
                    merkle_root: [0x11; 32],
                    url: "https://site.example/status/0.cbor".into(),
                },
                BucketIndexEntry {
                    bucket: 1,
                    frozen: false,
                    merkle_root: [0x22; 32],
                    url: "https://site.example/status/1.cbor".into(),
                },
            ],
            snapshot_at: 1_700_000_000_000,
            roughtime_proof: vec![0xCC; 96],
        }
    }

    #[test]
    fn round_trip() {
        let s = sample_snapshot();
        let bytes = s.encode_payload().unwrap();
        let decoded = StatusSnapshot::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, s);
    }

    #[test]
    fn route_resolves_known_bucket() {
        let s = sample_snapshot();
        let e = s.route(1).expect("bucket 1 exists");
        assert!(!e.frozen);
        assert_eq!(e.url, "https://site.example/status/1.cbor");
    }

    #[test]
    fn route_returns_none_for_unknown_bucket() {
        let s = sample_snapshot();
        assert!(s.route(99).is_none());
    }

    #[test]
    fn decode_rejects_wrong_type() {
        let mut map = sample_snapshot().to_map();
        map.insert("type", "not_a_snapshot".to_string());
        let bytes = CBOR::from(map).to_cbor_data();
        let err = StatusSnapshot::decode_payload(&bytes).unwrap_err();
        assert!(matches!(err, StatusSnapshotError::WrongType(_)));
    }

    #[test]
    fn decode_rejects_oversize_roughtime_proof() {
        let mut s = sample_snapshot();
        s.roughtime_proof = vec![0u8; MAX_ROUGHTIME_PROOF_LEN + 1];
        let bytes = CBOR::from(s.to_map()).to_cbor_data();
        let err = StatusSnapshot::decode_payload(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                StatusSnapshotError::Credential(CredentialError::BytesTooLong {
                    field: "roughtime_proof",
                    ..
                })
            ),
            "expected BytesTooLong for roughtime_proof, got {err:?}"
        );
    }

    /// Confirms the per-artifact cap is sized for the documented
    /// max-scale snapshot: 1024 buckets × per-entry overhead. The
    /// 64 KiB credential cap that previously powered `open_map` would
    /// silently fail this case.
    #[test]
    fn decodes_at_max_buckets_per_snapshot() {
        let buckets: Vec<BucketIndexEntry> = (0..MAX_BUCKETS_PER_SNAPSHOT as u32)
            .map(|i| BucketIndexEntry {
                bucket: i,
                frozen: i % 2 == 0,
                merkle_root: [i as u8; 32],
                url: alloc::format!("https://site.example/status/{i}.cbor"),
            })
            .collect();
        let s = StatusSnapshot {
            issuer_did: crate::credentials::DidUri::new("did:web:site.example").unwrap(),
            buckets,
            snapshot_at: 1_700_000_000_000,
            roughtime_proof: vec![0xCC; 96],
        };
        let bytes = s.encode_payload().unwrap();
        // Must round-trip — this is the HIGH finding from the review.
        let decoded = StatusSnapshot::decode_payload(&bytes).expect("max-buckets must decode");
        assert_eq!(decoded.buckets.len(), MAX_BUCKETS_PER_SNAPSHOT);
    }
}
