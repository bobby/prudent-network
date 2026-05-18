//! Daily-signed status snapshot (`ADMISSION.md §8.1`).
//!
//! Every Site publishes a daily snapshot of every current status list
//! bucket. Verifiers use the snapshot to deterministically route a
//! `(bucket, index)` lookup to the right bucket URL — no dynamic
//! discovery. Under Disaster Mode, edge devices accept a member iff
//! the cached snapshot indicates the VC's bit is clear AND the
//! snapshot is less than 30 days old.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcbor::{CBORCase, Map, CBOR};
use thiserror::Error;

use crate::codec::cbor::CodecError;
use crate::credentials::CredentialError;
use crate::status_list::bucket::MAX_BUCKET_SIZE;

/// Maximum number of buckets per snapshot (L7). 1024 buckets ×
/// 131_072 default bucket size = ~134M VCs per snapshot generation.
/// Larger snapshots are out of scope for v1.
pub const MAX_BUCKETS_PER_SNAPSHOT: usize = 1024;

/// Errors specific to status snapshot decoding.
#[derive(Debug, Error)]
pub enum StatusSnapshotError {
    #[error("snapshot lists {0} buckets, exceeds MAX_BUCKETS_PER_SNAPSHOT")]
    TooManyBuckets(usize),

    #[error("snapshot bucket entry malformed: {0}")]
    BucketEntry(&'static str),

    #[error("snapshot type field must be `status_snapshot`, got `{0}`")]
    WrongType(String),

    #[error("credential layer rejected nested field: {0}")]
    Credential(#[from] CredentialError),

    #[error("CBOR layer rejected snapshot bytes: {0}")]
    Cbor(#[from] CodecError),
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

    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, StatusSnapshotError> {
        let map = crate::credentials::open_map(payload)?;
        crate::credentials::extract_protocol_version(&map, 1)?;

        let ty = crate::credentials::extract_string(&map, "type")?;
        if ty != "status_snapshot" {
            return Err(StatusSnapshotError::WrongType(ty));
        }

        let issuer_did = crate::credentials::DidUri::new(crate::credentials::extract_string(
            &map,
            "issuer_did",
        )?)?;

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
            let bucket_u64 = crate::credentials::extract_u64(&entry_map, "bucket")?;
            let bucket: u32 = bucket_u64
                .try_into()
                .map_err(|_| CredentialError::WrongField {
                    field: "bucket",
                    reason: "exceeds u32 range",
                })?;
            let frozen = extract_bool(&entry_map, "frozen")?;
            let merkle_root = crate::credentials::extract_bytes32(&entry_map, "merkle_root")?;
            let url = crate::credentials::extract_string(&entry_map, "url")?;
            let _ = MAX_BUCKET_SIZE; // suppress unused import lint outside test cfg
            buckets.push(BucketIndexEntry {
                bucket,
                frozen,
                merkle_root,
                url,
            });
        }

        let snapshot_at = crate::credentials::extract_u64(&map, "snapshot_at")?;
        let roughtime_proof = crate::credentials::extract_bytes(&map, "roughtime_proof", None)?;

        Ok(Self {
            issuer_did,
            buckets,
            snapshot_at,
            roughtime_proof,
        })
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
        let bytes = s.encode_payload();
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
}
