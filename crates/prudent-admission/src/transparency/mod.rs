//! Rekor v2 transparency-log client (ADR-0015, Phase 1A.4).
//!
//! Submits credential issuance receipts to a Rekor v2 log, fetches
//! inclusion proofs, and verifies them against a cached Signed Tree
//! Head (STH) using the RFC 6962 inclusion-proof algorithm. Phase 1A
//! gate scope per the approved plan:
//!
//! - **Single Rekor instance.** The verifier resolves the log endpoint
//!   from the issuer Site's `did:web` `RekorV2` service entry
//!   (`did_resolver::DidDocument::rekor_endpoint`). Multi-log
//!   federation is Phase 1D.
//! - **No consistency proofs.** The cache trusts monotonic STH advance
//!   (`tree_size` strictly non-decreasing). A misbehaving log that
//!   forks two STHs at the same `tree_size` is detected via the
//!   monotonic-advance guard but not via cryptographic consistency
//!   proof reconstruction. Phase 1D adds the proof check.
//! - **No witness cosignatures.** A single Rekor-issued checkpoint
//!   signature is accepted. Phase 1D adds N-of-M witness cosignature
//!   quorum per `ADMISSION.md §3.4`.
//! - **Direct inclusion proofs from the Rekor API.** Tile-based
//!   on-demand reconstruction (the `tlog_tiles::Tile` /
//!   `TileHashReader` path) is deferred until either (a) a verifier
//!   needs to authenticate against an offline tile mirror, or (b) the
//!   Rekor API's inclusion-proof endpoint becomes a bottleneck.
//!
//! # Module layout
//!
//! - [`proof`] — `InclusionProof` + `SignedCheckpoint` types + verify
//!   wrappers around `sigstore-merkle` and `signed_note`.
//! - [`cache`] — `STHCache` trait + `MemorySTHCache` with 24h nominal
//!   / 30d disaster TTL + monotonic-advance enforcement.
//! - [`client`] — `RekorClient`: HTTP shell over `reqwest`. Submission
//!   + entry fetch + the orchestrating `verify_inclusion` method.
//!
//! # Existing primitives consumed
//!
//! - [`prudent_core::credentials::InclusionProof`] is the credential-
//!   embedded form (with a 32-entry merkle-path cap per L7). The
//!   transparency client takes that type as input to its `verify_*`
//!   methods — same on-the-wire shape, just lifted to a runtime
//!   verification surface here.
//! - [`prudent_core::codec::cose_sign1::Ed25519Envelope`] (Phase 0.F)
//!   is not consumed here; the checkpoint signature format is
//!   `signed_note::Note`, not CBOR-COSE. Different transparency-log
//!   ecosystems use different signature framings; we adopt Rekor v2's
//!   choice rather than wedge CBOR onto it.

pub mod cache;
pub mod client;
pub mod proof;

pub use cache::{
    CacheStats, LogId, MemorySTHCache, STHCache, STHError, STHLookup, SignedCheckpoint,
};
pub use client::{RekorClient, RekorClientBuilder, RekorError};
pub use proof::{
    check_proof_matches_sth, leaf_hash, verify_inclusion_proof, verify_signed_checkpoint,
    ProofError,
};
