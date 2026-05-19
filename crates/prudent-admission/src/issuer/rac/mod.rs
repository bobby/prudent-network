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
//! - **Challenge validity:** 5 minutes from issuance; Message 3
//!   rejected past `valid_until`.
//! - **Nonce bloom filter:** 5-min TTL, sized for ~10× peak issuance
//!   rate at 0.1% FPR; rotated on a per-call basis (callers invoke
//!   [`RacServer::tick_evict`] periodically to keep both the bloom
//!   filter and the challenge cache fresh).
//! - **Challenge-ID single-use:** the cache evicts on first lookup
//!   via the [`ChallengeStore::take`] semantic.
//! - **VC liveness:** optional `StatusBucketProvider` injected at
//!   construction; if present, Message 1 is rejected on revoked VCs.
//!
//! # Cross-Site RAC (`ADMISSION.md §7.3`) — supported
//!
//! Any Site holding a non-revoked X-Site TC chain to the member's
//! home Site MAY issue RACs. The cryptographic protocol is identical:
//! the server validates the member's signature against the Ed25519
//! pubkey returned by the [`MemberKeyStore`] for that `vc_id`. The
//! caller is responsible for populating the store with the member's
//! key only after walking the X-Site TC chain to the home Site (the
//! [`crate::verifier::chain::walk_chain`] surface). This
//! separates "is this VC's home Site reachable / trusted?" (caller's
//! concern) from "did the holder of this VC actually sign Message 3?"
//! (the server's cryptographic concern).

pub mod error;
pub mod server;
pub mod store;

pub use error::RacError;
pub use server::{IssuedRac, MemberKeyEntry, MemberKeyStore, NonceMaterial, RacServer};
pub use store::{CachedChallenge, ChallengeStore, InMemoryChallengeStore, InMemoryMemberKeyStore};
