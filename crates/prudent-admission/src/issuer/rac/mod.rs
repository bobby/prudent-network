//! Re-Affirmation Credential challenge-response server (ADR-0018,
//! Phase 1B.1).
//!
//! Implements the three-message flow per `ADMISSION.md §7.1`:
//!
//! 1. Member sends [`prudent_core::reaffirmation::ReAffirmRequest`].
//!    Server validates timestamp ±60s + optional VC liveness +
//!    member-key lookup, generates a 16-byte nonce + 16-byte
//!    challenge_id, builds a [`prudent_core::reaffirmation::ReAffirmChallenge`],
//!    signs it under the site root Ed25519 key, caches the challenge
//!    for 5 minutes, returns the signed envelope.
//! 2. Member verifies the challenge envelope, signs Message 3.
//! 3. Member sends [`prudent_core::reaffirmation::ReAffirmProof`].
//!    Server validates challenge_id (single-use) + temporal +
//!    nonce echo + member sig, then issues a 1-hour-validity
//!    [`prudent_core::credentials::Rac`] signed under the site root.
//!
//! # Replay protection (per `ADMISSION.md §7.2`)
//!
//! - **Timestamp window:** Message 1 rejected if
//!   `|now - member_timestamp| > 60s`.
//! - **Challenge validity:** `site_timestamp <= now < valid_until`.
//! - **Nonce/ID uniqueness:** bounded exact retained set, including redeemed
//!   records until expiry; [`RacServer::tick_evict`] frees expired records.
//! - **Challenge-ID single-use:** non-consuming lookup, full proof
//!   validation, then atomic snapshot redemption (ADR-0099).
//! - **VC liveness:** optional `StatusBucketProvider` injected at
//!   construction; if present, Message 1 is rejected on revoked VCs.
//!
//! # Remaining authorization gates (#63)
//!
//! Any Site holding a non-revoked X-Site TC chain to the member's
//! home Site MAY issue RACs per the specification. This low-level server
//! does not yet validate complete membership evidence, expiry, current
//! TC/Group authorization or proof-time freshness. A signature-only chain
//! walk before registry insertion is insufficient. The optional status
//! provider and separate member registry also remain pilot gates; bounded
//! challenge handling alone does not make this issuer production-ready.

pub mod error;
pub mod server;
pub mod store;

pub use error::RacError;
pub use server::{IssuedRac, MemberKeyEntry, MemberKeyStore, NonceMaterial, RacServer};
pub use store::{
    CachedChallenge, ChallengeSnapshot, ChallengeStore, ChallengeStoreError,
    InMemoryChallengeStore, InMemoryMemberKeyStore, MAX_RETAINED_CHALLENGES,
};
