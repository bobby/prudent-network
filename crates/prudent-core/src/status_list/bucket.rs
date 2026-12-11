//! Status list bucket (`ADMISSION.md §3.3`).
//!
//! A signed bitstring at a deterministic URL: bit `index` set to `true`
//! means the credential with `status_list_ref = (this_bucket, index)`
//! is revoked.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::io::Read as _;

use dcbor::{CBORCase, Map, CBOR};
use flate2::read::GzDecoder;
use thiserror::Error;

use crate::codec::cbor::CodecError;
use crate::credentials::CredentialError;

/// Maximum gzip-compressed bitstring size (L7). 32 KiB — twice the
/// uncompressed default-bucket size of 16 KiB, defensively sized to
/// reject decompression bombs.
pub const MAX_BITSTRING_COMPRESSED: usize = 32 * 1024;

/// Maximum uncompressed bucket size in credential slots (L7).
/// 8 × max-compressed-bitstring-bits-per-byte = 1 MiB of slots
/// = 8_388_608 entries. Default bucket size per §3.3 is 131_072
/// entries; this cap is a defensive ceiling on what a verifier will
/// accept from an issuer.
pub const MAX_BUCKET_SIZE: u32 = 8 * 1024 * 1024 / 8;

/// Per-artifact L7 cap on a [`StatusListBucket`] CBOR payload (after
/// envelope unwrap). The bitstring itself is bounded by
/// [`MAX_BITSTRING_COMPRESSED`] (32 KiB); we leave 32 KiB of framing
/// headroom for `issuer_did`, `frozen`, `issued_at`, and CBOR overhead.
pub const MAX_BUCKET_PAYLOAD: usize = 64 * 1024;

/// Maximum signed lifetime for the Ed25519-only status profile (24 hours).
pub const MAX_BUCKET_VALIDITY_MS: u64 = 86_400_000;

/// Errors specific to status list bucket decoding.
#[derive(Debug, Error)]
pub enum StatusListBucketError {
    #[error("status bucket must have a positive signed lifetime of at most 24 hours")]
    InvalidValidity,

    #[error("status bucket is not valid yet: issued at {issued_at}, now {now}")]
    NotYetValid { issued_at: u64, now: u64 },

    #[error("status bucket expired at {valid_until}, now {now}")]
    Expired { valid_until: u64, now: u64 },
    #[error("compressed bitstring exceeds {MAX_BITSTRING_COMPRESSED} bytes: {0} bytes")]
    BitstringTooLarge(usize),

    #[error(
        "decompressed bitstring exceeds bucket size {bucket_size}: decompressed {actual} bytes"
    )]
    DecompressedTooLarge { bucket_size: u32, actual: usize },

    #[error("decompressed bitstring shorter than declared bucket size: declared {bucket_size} entries, decompressed {actual_bytes} bytes ({actual_bits} bits)")]
    DecompressedTooShort {
        bucket_size: u32,
        actual_bits: usize,
        actual_bytes: usize,
    },

    #[error("status bucket URL exceeds the credential reference byte cap: {0}")]
    BucketUrlTooLong(usize),

    #[error("bucket size {0} exceeds MAX_BUCKET_SIZE")]
    BucketSizeTooLarge(u32),

    #[error("gzip decode failed: {0}")]
    GzipDecode(String),

    #[error("status list index {index} exceeds bucket size {size}")]
    IndexOutOfRange { index: u32, size: u32 },

    #[error("credential layer rejected nested field: {0}")]
    Credential(#[from] CredentialError),

    #[error("CBOR layer rejected bucket bytes: {0}")]
    Cbor(#[from] CodecError),
}

/// A status list bucket per `ADMISSION.md §3.3`.
///
/// The wire shape is the credential-map-then-envelope pattern: this
/// struct holds the claim fields; the `site_sig` lives in the
/// surrounding [`crate::codec::cose_sign1::Ed25519Envelope`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusListBucket {
    /// Monotonic bucket identifier within the issuer's logical list. Buckets fill in
    /// issuance order; once a bucket reaches `size`, it freezes and
    /// a new bucket becomes active.
    pub bucket: u32,
    /// Canonical logical list URI, authenticated with the bucket contents.
    /// Match the credential reference exactly; mirrors retain this identifier.
    pub bucket_url: alloc::string::String,
    /// DID of the issuing Site (e.g., `did:web:site.example`).
    pub issuer_did: crate::credentials::DidUri,
    /// Number of credential slots in this bucket (typically 131_072).
    pub size: u32,
    /// Once true, no new credentials are allocated to this bucket.
    /// The bitstring remains mutable — bits can flip 0 → 1 (revocation)
    /// but never 1 → 0.
    pub frozen: bool,
    /// Publication time of this signed generation (epoch ms), not the original
    /// allocation time. Refreshing signed validity requires a new publication.
    pub issued_at: u64,
    /// Exclusive signed expiry; never refreshed by transport/cache timestamps.
    pub valid_until: u64,
    /// Monotonic publication generation, including lifetime-only refreshes.
    /// Never wrap or reset within this issuer/list/bucket identity.
    pub generation: u64,
    /// gzip-compressed bitstring bytes per W3C Bitstring Status
    /// List 2025. Decompression cap: `size / 8` bytes.
    pub bitstring: Vec<u8>,
}

impl StatusListBucket {
    /// Canonical dCBOR payload authenticated by the RFC COSE signing structure.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Decode from raw payload bytes.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, StatusListBucketError> {
        let map = crate::credentials::open_map_with_limit(payload, MAX_BUCKET_PAYLOAD)?;
        crate::credentials::extract_protocol_version(&map, 1)?;
        if map.len() != 10 {
            return Err(CredentialError::WrongField {
                field: "status_list_bucket",
                reason: "expected exactly ten fields",
            }
            .into());
        }

        let bucket_u64 = crate::credentials::extract_u64(&map, "bucket")?;
        let bucket: u32 = bucket_u64
            .try_into()
            .map_err(|_| CredentialError::WrongField {
                field: "bucket",
                reason: "exceeds u32 range",
            })?;
        let issuer_did =
            crate::credentials::DidUri::new(crate::credentials::extract_string_capped(
                &map,
                "issuer_did",
                crate::credentials::MAX_DID_URI_LEN,
            )?)?;
        let size_u64 = crate::credentials::extract_u64(&map, "size")?;
        let size: u32 = size_u64
            .try_into()
            .map_err(|_| CredentialError::WrongField {
                field: "size",
                reason: "exceeds u32 range",
            })?;
        if size > MAX_BUCKET_SIZE {
            return Err(StatusListBucketError::BucketSizeTooLarge(size));
        }
        let bucket_url = crate::credentials::extract_string_capped(
            &map,
            "bucket_url",
            crate::credentials::MAX_BUCKET_URL_LEN,
        )?;
        let frozen = extract_bool(&map, "frozen")?;
        let issued_at = crate::credentials::extract_u64(&map, "issued_at")?;
        let valid_until = crate::credentials::extract_u64(&map, "valid_until")?;
        let generation = crate::credentials::extract_u64(&map, "generation")?;
        let bitstring =
            crate::credentials::extract_bytes_capped(&map, "bitstring", MAX_BITSTRING_COMPRESSED)
                .map_err(|e| match e {
                CredentialError::BytesTooLong { actual, .. } => {
                    StatusListBucketError::BitstringTooLarge(actual)
                }
                other => StatusListBucketError::Credential(other),
            })?;

        let bucket = Self {
            bucket,
            bucket_url,
            issuer_did,
            size,
            frozen,
            issued_at,
            valid_until,
            generation,
            bitstring,
        };
        bucket.validate_interval()?;
        Ok(bucket)
    }

    /// Validate the signed interval even for literal-constructed typed inputs.
    pub fn validate_interval(&self) -> Result<(), StatusListBucketError> {
        match self.valid_until.checked_sub(self.issued_at) {
            Some(1..=MAX_BUCKET_VALIDITY_MS) => Ok(()),
            _ => Err(StatusListBucketError::InvalidValidity),
        }
    }

    /// Enforce nominal freshness at a caller-supplied current time (L18/L26).
    /// Allocation freeze and disaster flags do not extend this signed interval.
    pub fn validate_at(&self, now_ms: u64) -> Result<(), StatusListBucketError> {
        self.validate_interval()?;
        if now_ms < self.issued_at {
            return Err(StatusListBucketError::NotYetValid {
                issued_at: self.issued_at,
                now: now_ms,
            });
        }
        if now_ms >= self.valid_until {
            return Err(StatusListBucketError::Expired {
                valid_until: self.valid_until,
                now: now_ms,
            });
        }
        Ok(())
    }

    /// Query the revocation bit at `index`. Returns true if the
    /// credential at `(this.bucket, index)` is revoked.
    ///
    /// **Footgun warning.** This re-inflates the gzip bitstring on
    /// every call. Verifiers walking a chain of N VCs against the same
    /// bucket MUST call [`Self::decompress`] once and re-use the
    /// resulting [`DecompressedBucket`] handle (O(1) bit lookups).
    pub fn is_revoked(&self, index: u32) -> Result<bool, StatusListBucketError> {
        self.decompress()?.is_revoked(index)
    }

    /// Decompress the gzip bitstring once and return a
    /// [`DecompressedBucket`] handle for O(1) bit lookups. This is the
    /// preferred API for batch revocation checks.
    pub fn decompress(&self) -> Result<DecompressedBucket, StatusListBucketError> {
        let bits = self.decompressed_bits()?;
        Ok(DecompressedBucket {
            bits,
            size: self.size,
        })
    }

    /// Decompress the gzip bitstring once, returning the raw byte
    /// vector. Length is `ceil(size / 8)` bytes.
    ///
    /// Prefer [`Self::decompress`] for use with [`DecompressedBucket`];
    /// this lower-level accessor exists for callers that need to hand
    /// the raw bytes to a Merkle hasher or similar.
    pub fn decompressed_bits(&self) -> Result<Vec<u8>, StatusListBucketError> {
        // Typed providers must respect the same resource limits as decoders.
        if self.bucket_url.len() > crate::credentials::MAX_BUCKET_URL_LEN {
            return Err(StatusListBucketError::BucketUrlTooLong(
                self.bucket_url.len(),
            ));
        }
        if self.size > MAX_BUCKET_SIZE {
            return Err(StatusListBucketError::BucketSizeTooLarge(self.size));
        }
        if self.bitstring.len() > MAX_BITSTRING_COMPRESSED {
            return Err(StatusListBucketError::BitstringTooLarge(
                self.bitstring.len(),
            ));
        }
        let needed_bytes = (self.size as usize).div_ceil(8);
        // `self.size > MAX_BUCKET_SIZE` already rejected at decode
        // (BucketSizeTooLarge), so `needed_bytes` ≤ MAX_BUCKET_SIZE/8.
        let cap_bytes = needed_bytes;
        let mut decoder = GzDecoder::new(&self.bitstring[..]);
        // Read with a bounded buffer + size assertion to prevent
        // decompression bombs.
        let mut out = Vec::with_capacity(needed_bytes);
        let mut chunk = [0u8; 8192];
        loop {
            let n = decoder
                .read(&mut chunk)
                .map_err(|e| StatusListBucketError::GzipDecode(format!("{e}")))?;
            if n == 0 {
                break;
            }
            if out.len() + n > cap_bytes {
                return Err(StatusListBucketError::DecompressedTooLarge {
                    bucket_size: self.size,
                    actual: out.len() + n,
                });
            }
            out.extend_from_slice(&chunk[..n]);
        }
        if out.len() < needed_bytes {
            return Err(StatusListBucketError::DecompressedTooShort {
                bucket_size: self.size,
                actual_bits: out.len() * 8,
                actual_bytes: out.len(),
            });
        }
        // Truncate to exact size (padding bits at the tail are
        // unspecified; ignore them).
        out.truncate(needed_bytes);
        Ok(out)
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("bucket", self.bucket as u64);
        map.insert("bucket_url", self.bucket_url.clone());
        map.insert("issuer_did", self.issuer_did.as_str().to_string());
        map.insert("size", self.size as u64);
        map.insert("frozen", self.frozen);
        map.insert("issued_at", self.issued_at);
        map.insert("valid_until", self.valid_until);
        map.insert("generation", self.generation);
        crate::credentials::insert_bytes(&mut map, "bitstring", &self.bitstring);
        map
    }
}

/// Cached, decompressed view of a [`StatusListBucket`]'s bitstring.
///
/// Produced by [`StatusListBucket::decompress`]. Use for batch
/// revocation queries against the same bucket — `is_revoked` is O(1)
/// against the already-inflated byte buffer rather than re-inflating
/// the gzip stream on each call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecompressedBucket {
    bits: Vec<u8>,
    size: u32,
}

impl DecompressedBucket {
    /// O(1) revocation check at the given bit index.
    pub fn is_revoked(&self, index: u32) -> Result<bool, StatusListBucketError> {
        if index >= self.size {
            return Err(StatusListBucketError::IndexOutOfRange {
                index,
                size: self.size,
            });
        }
        let byte_idx = (index / 8) as usize;
        let bit_offset = (index % 8) as u8;
        Ok(self.bits[byte_idx] & (1u8 << (7 - bit_offset)) != 0)
    }

    /// Declared bucket size (number of credential slots).
    pub fn size(&self) -> u32 {
        self.size
    }

    /// Borrow the underlying byte buffer (length `ceil(size / 8)`).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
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
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write as _;

    /// Construct a gzip-compressed all-zero bitstring of the
    /// requested bit length.
    fn gzip_zeros(bits: usize) -> Vec<u8> {
        let byte_len = bits.div_ceil(8);
        let raw = vec![0u8; byte_len];
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap()
    }

    /// Gzip a specific bitstring (caller-provided bytes).
    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn sample_bucket() -> StatusListBucket {
        StatusListBucket {
            bucket: 0,
            bucket_url: "https://issuer.example/status/0.cbor".into(),
            issuer_did: crate::credentials::DidUri::new("did:web:site.example").unwrap(),
            size: 131_072,
            frozen: false,
            issued_at: 1_700_000_000_000,
            valid_until: (1_700_000_000_000) + crate::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: 0,
            bitstring: gzip_zeros(131_072),
        }
    }

    #[test]
    fn round_trip() {
        let b = sample_bucket();
        let bytes = b.encode_payload();
        let decoded = StatusListBucket::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, b);
    }

    #[test]
    fn is_revoked_returns_false_for_all_zero_bitstring() {
        let b = sample_bucket();
        for i in [0u32, 1, 100, 1000, 131_071] {
            assert!(!b.is_revoked(i).unwrap());
        }
    }

    #[test]
    fn is_revoked_returns_true_for_set_bit() {
        // Set bit at index 42 (byte 5, MSB-first offset 2).
        let mut raw = vec![0u8; 131_072 / 8];
        let idx: u32 = 42;
        let byte_idx = (idx / 8) as usize;
        let bit_offset = (idx % 8) as u8;
        raw[byte_idx] |= 1u8 << (7 - bit_offset);
        let b = StatusListBucket {
            bitstring: gzip_bytes(&raw),
            ..sample_bucket()
        };
        assert!(b.is_revoked(42).unwrap());
        assert!(!b.is_revoked(41).unwrap());
        assert!(!b.is_revoked(43).unwrap());
    }

    #[test]
    fn is_revoked_rejects_out_of_range() {
        let b = sample_bucket();
        let err = b.is_revoked(131_072).unwrap_err();
        assert!(matches!(err, StatusListBucketError::IndexOutOfRange { .. }));
    }

    #[test]
    fn decode_rejects_oversize_bitstring() {
        let mut b = sample_bucket();
        b.bitstring = vec![0xAA; MAX_BITSTRING_COMPRESSED + 1];
        let bytes = b.encode_payload();
        let err = StatusListBucket::decode_payload(&bytes).unwrap_err();
        assert!(matches!(err, StatusListBucketError::BitstringTooLarge(_)));
    }

    #[test]
    fn decode_rejects_oversize_bucket_size_field() {
        let mut b = sample_bucket();
        b.size = MAX_BUCKET_SIZE + 1;
        let bytes = b.encode_payload();
        let err = StatusListBucket::decode_payload(&bytes).unwrap_err();
        assert!(matches!(err, StatusListBucketError::BucketSizeTooLarge(_)));
    }

    #[test]
    fn decompressed_bits_returns_correct_length() {
        let b = sample_bucket();
        let bits = b.decompressed_bits().unwrap();
        assert_eq!(bits.len(), 131_072 / 8);
    }

    /// Exercises bit positions that straddle byte boundaries — the
    /// MSB-first `7 - (idx % 8)` math is exactly where an off-by-one
    /// would only surface here.
    #[test]
    fn is_revoked_handles_byte_boundary_bits() {
        for idx in [0u32, 1, 6, 7, 8, 9, 62, 63, 64, 65, 131_070, 131_071] {
            let mut raw = vec![0u8; 131_072 / 8];
            let byte_idx = (idx / 8) as usize;
            let bit_offset = (idx % 8) as u8;
            raw[byte_idx] |= 1u8 << (7 - bit_offset);
            let b = StatusListBucket {
                bitstring: gzip_bytes(&raw),
                ..sample_bucket()
            };
            assert!(
                b.is_revoked(idx).unwrap(),
                "set bit at idx={idx} should read revoked"
            );
            if idx > 0 {
                assert!(
                    !b.is_revoked(idx - 1).unwrap(),
                    "neighbour idx-1={} should NOT be revoked",
                    idx - 1
                );
            }
            if idx + 1 < 131_072 {
                assert!(
                    !b.is_revoked(idx + 1).unwrap(),
                    "neighbour idx+1={} should NOT be revoked",
                    idx + 1
                );
            }
        }
    }

    #[test]
    fn decompressed_bucket_handle_is_o1_after_first_inflate() {
        // Functional test for DecompressedBucket: repeated queries
        // against the same handle hit the cached bitstring without
        // re-inflating.
        let mut raw = vec![0u8; 131_072 / 8];
        raw[10] |= 0b1000_0000; // index 80 set
        raw[200] |= 0b0000_0001; // index 200*8+7 = 1607 set
        let b = StatusListBucket {
            bitstring: gzip_bytes(&raw),
            ..sample_bucket()
        };
        let handle = b.decompress().expect("decompress");
        assert!(handle.is_revoked(80).unwrap());
        assert!(handle.is_revoked(1607).unwrap());
        assert!(!handle.is_revoked(0).unwrap());
        assert!(!handle.is_revoked(131_071).unwrap());
        assert_eq!(handle.size(), 131_072);
        assert_eq!(handle.as_bytes().len(), 131_072 / 8);
        // Out-of-range index still rejected by the handle.
        let err = handle.is_revoked(131_072).unwrap_err();
        assert!(matches!(err, StatusListBucketError::IndexOutOfRange { .. }));
    }

    #[test]
    fn typed_bucket_limits_are_checked_before_decompression_allocation() {
        let mut bucket = sample_bucket();
        bucket.size = MAX_BUCKET_SIZE + 1;
        assert!(matches!(
            bucket.decompressed_bits(),
            Err(StatusListBucketError::BucketSizeTooLarge(_))
        ));
        let mut bucket = sample_bucket();
        bucket.bitstring = vec![0; MAX_BITSTRING_COMPRESSED + 1];
        assert!(matches!(
            bucket.decompressed_bits(),
            Err(StatusListBucketError::BitstringTooLarge(_))
        ));
        let mut bucket = sample_bucket();
        bucket.bucket_url = "x".repeat(crate::credentials::MAX_BUCKET_URL_LEN + 1);
        assert!(matches!(
            bucket.decompressed_bits(),
            Err(StatusListBucketError::BucketUrlTooLong(_))
        ));
    }

    #[test]
    fn bucket_payload_requires_its_signed_url_and_rejects_unknown_fields() {
        let sample = sample_bucket();
        let mut legacy = Map::new();
        for (k, v) in sample.to_map().iter() {
            if !matches!(k.as_case(), CBORCase::Text(s) if s=="bucket_url") {
                legacy.insert(k.clone(), v.clone());
            }
        }
        assert!(StatusListBucket::decode_payload(&CBOR::from(legacy).to_cbor_data()).is_err());
        let mut extra = sample.to_map();
        extra.insert("unknown", true);
        assert!(StatusListBucket::decode_payload(&CBOR::from(extra).to_cbor_data()).is_err());
    }
}
