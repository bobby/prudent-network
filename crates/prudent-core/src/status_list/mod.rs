//! W3C Bitstring Status List 2025 with Prudent bucket rollover
//! (`ADMISSION.md §3.3`, §3.5, §8.1; ADR-0012).
//!
//! Three wire types:
//!
//! - [`bucket::StatusListBucket`] — a single signed bitstring at a
//!   deterministic URL (§3.3). The bit at `(bucket, index)` is
//!   `true` when the credential is revoked.
//! - [`snapshot::StatusSnapshot`] — daily-signed routing index of
//!   every bucket the issuing Site currently publishes (§8.1).
//!   Verifiers use it to deterministically route a `(bucket, index)`
//!   lookup to the right bucket URL.
//! - [`mutation::StatusMutation`] — monotonically-sequenced revocation
//!   event for the active bucket (§3.5). Verifiers MAY subscribe to
//!   the feed for low-latency revocation; the bucket itself is the
//!   source of truth.
//!
//! # Encoding
//!
//! All three wire types are CBOR maps wrapped in
//! [`crate::codec::cose_sign1::Ed25519Envelope`] — the issuing Site
//! signs each with its root Ed25519 key. (Prudent uses `COSE_Sign1`
//! for status-list artifacts rather than the hybrid `COSE_Sign`
//! because (a) status lists are short-lived signed objects that
//! rotate daily, so PQ risk is bounded by validity window similar to
//! RAC; (b) bucket+snapshot files are fetched many times per
//! verification, so the smaller Ed25519-only signature reduces
//! bandwidth.)
//!
//! # Bucket size
//!
//! Default bucket size is `2^17 = 131_072` entries per `CLAUDE.md
//! "Key Constants"` + `ADMISSION.md §3.3`. The bitstring is gzip-
//! compressed; uncompressed size of a fully-populated bucket is
//! `131072 / 8 = 16384` bytes.
//!
//! # L7 caps
//!
//! - [`bucket::MAX_BITSTRING_COMPRESSED`] — 32 KiB (the compressed
//!   bitstring shouldn't exceed the uncompressed 16 KiB by more than
//!   2× under any sane compression behaviour; rejecting larger
//!   inputs avoids decompression bombs).
//! - [`bucket::MAX_BUCKET_SIZE`] — 1 MiB of credential slots (8 ×
//!   max-bitstring-bits). Defensively large; a porter that wants to
//!   shrink for embedded targets passes a tighter cap to
//!   `decode_with_limit`.
//! - [`snapshot::MAX_BUCKETS_PER_SNAPSHOT`] — 1024 buckets per
//!   issuer snapshot. A Site exceeding this has more than 134M VCs
//!   per snapshot generation, which is out of scope for v1.

pub mod bucket;
pub mod mutation;
pub mod snapshot;

pub use bucket::{
    status_list_bucket_signing_input, DecompressedBucket, StatusListBucket, StatusListBucketError,
    MAX_BITSTRING_COMPRESSED, MAX_BUCKET_PAYLOAD, MAX_BUCKET_SIZE, STATUS_LIST_BUCKET_DOMAIN_TAG,
};
pub use mutation::{StatusMutation, StatusMutationError, MAX_MUTATION_PAYLOAD};
pub use snapshot::{
    status_snapshot_signing_input, BucketIndexEntry, StatusSnapshot, StatusSnapshotError,
    MAX_BUCKETS_PER_SNAPSHOT, MAX_ROUGHTIME_PROOF_LEN, MAX_SNAPSHOT_PAYLOAD,
    STATUS_SNAPSHOT_DOMAIN_TAG,
};
