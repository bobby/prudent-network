//! Content-bound private transparency (ADR-0091).
//!
//! `content_http` submits blinded, unprivileged-anchor Rekor v2 requests and
//! authenticates returned C2SP checkpoints against a validated full log pin.
//! `pending` retains the exact signed artifact and opening for safe retries.
//! `content` verifies actual canonical-entry Merkle leaves; its bounded memory
//! log is a test/conformance model, not an authenticated production log.
//!
//! `client` refreshes independently pinned signed checkpoints; `cache` enforces
//! monotonic size, equal-size root equality, and nominal/disaster observation
//! windows. Receipt roots and times cannot establish this trust. The durable
//! history verifies append-only consistency on advance. Its C2SP source derives
//! consistency proofs from bounded hash tiles. Trusted freshness and witness
//! policy remain deployment gates.
//! `proof` supplies bounded RFC 6962 math and signed-note validation.
//!
//! Logged artifacts use `prudent_core::transparency` detached bundles. No UUID-
//! only leaf, embedded proof, fake key or unpinned-origin profile is retained.

pub mod cache;
#[cfg(feature = "durable-status")]
mod checkpoint_history;
#[cfg(feature = "durable-status")]
pub use checkpoint_history::{CheckpointHistory, CheckpointHistoryError, MAX_CONSISTENCY_HASHES};
#[cfg(feature = "durable-status")]
mod checkpoint_tiles;
#[cfg(feature = "durable-status")]
pub use checkpoint_tiles::{CheckpointTileError, CheckpointTileSource};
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

pub mod content;
pub use content::{
    verify_content_inclusion, verify_logged_hybrid44, ContentLogError, ContentLogSubmitter,
    MemoryContentLog, SubmitFuture,
};

pub mod content_http;
pub use content_http::{HttpContentLog, PinnedContentLog};

pub mod pending;
pub use pending::{PendingLogged44, PendingLoggedSign1};
