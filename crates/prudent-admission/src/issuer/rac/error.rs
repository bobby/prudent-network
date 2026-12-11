//! Discriminated [`RacError`] enum (L11) — one variant per silent-
//! drop path in the three-message flow.

use prudent_core::reaffirmation::ReAffirmError;
use thiserror::Error;

use crate::verifier::status::StatusError;

/// Top-level error returned by [`super::RacServer`] methods.
#[derive(Debug, Error)]
pub enum RacError {
    #[error("challenge store rejected operation: {0}")]
    ChallengeStore(#[from] super::store::ChallengeStoreError),
    #[error("challenge changed or was redeemed during proof validation")]
    ChallengeChanged,
    #[error("clock precedes challenge issuance: now={now} < issued_at={issued_at}")]
    ClockBeforeChallenge { now: u64, issued_at: u64 },
    #[error("RAC flow deadline overflow")]
    DeadlineOverflow,
    #[error("COSE signing rejected: {0}")]
    Cose(#[from] prudent_core::codec::cose_sign1::CoseSign1Error),
    // --- Message 1 (request) ----------------------------------------
    /// Request decode failed (CBOR, type field, or size cap).
    #[error("re-affirmation request decode failed: {0}")]
    RequestDecode(ReAffirmError),

    /// `|now - member_timestamp| > 60s`. Defends against replay of
    /// a captured Message 1 (the timestamp window bounds the attack
    /// window). The 60s tolerance matches `ADMISSION.md §7.2`.
    #[error("member timestamp out of tolerance: now={now} vs member_timestamp={member_timestamp}")]
    TimestampOutOfTolerance { now: u64, member_timestamp: u64 },

    /// The `target_site_did` in Message 1 didn't match the server's
    /// own DID. A member that wants to be re-affirmed by this Site
    /// must address the request to this Site's DID.
    #[error("target_site_did mismatch: expected {expected}, got {actual}")]
    TargetSiteMismatch { expected: String, actual: String },

    /// The server's `MemberKeyStore` had no entry for the requested
    /// `vc_id`. Either the VC was issued by a different Site (and
    /// the caller didn't pre-populate cross-Site members) or the
    /// VC was never issued.
    #[error("no member key registered for vc_id")]
    MemberNotKnown,

    /// The stored member's `subject_pubkey_thumbprint` doesn't match
    /// the `subject_pubkey_thumbprint` echoed in Message 1. Defends
    /// against a `(vc_id, keys)` swap attack where someone presents
    /// a valid VC ID but their own keys.
    #[error("member pubkey thumbprint mismatch")]
    SubjectThumbprintMismatch,

    /// Status-bucket fetch failed (network, parse, signature, etc.).
    #[error("status bucket lookup failed: {0}")]
    StatusFetch(#[from] StatusError),

    /// Status-bucket bit lookup failed (gzip corruption, index out
    /// of range, etc.).
    #[error("status bucket bit lookup failed: {0}")]
    StatusBucket(#[from] prudent_core::status_list::StatusListBucketError),

    /// The VC's revocation bit was set — the server refuses to
    /// re-affirm a revoked credential per `ADMISSION.md §7.2`.
    #[error("vc is revoked; cannot be re-affirmed")]
    VcRevoked,

    // --- Message 3 (proof) ------------------------------------------
    /// Proof decode failed.
    #[error("re-affirmation proof decode failed: {0}")]
    ProofDecode(ReAffirmError),

    /// No cached challenge for the proof's `challenge_id`. Either
    /// the challenge was never issued, already redeemed, or expired
    /// and evicted. (Single-use challenges live exactly one
    /// successful redemption.)
    #[error("no cached challenge for challenge_id")]
    ChallengeNotFound,

    /// `now >= challenge.valid_until`. The 5-minute redemption
    /// window elapsed before Message 3 arrived.
    #[error("challenge expired: now={now} >= valid_until={valid_until}")]
    ChallengeExpired { now: u64, valid_until: u64 },

    /// The proof's `nonce_echo` didn't match the cached challenge's
    /// nonce. Either the member built the proof against a different
    /// challenge OR is replaying an old Message 3 against a re-issued
    /// challenge (defended by conditional single-use redemption in
    /// the cache — see [`Self::ChallengeNotFound`]).
    #[error("nonce echo mismatch")]
    NonceEchoMismatch,

    /// The proof's `site_timestamp_echo` didn't match the cached
    /// challenge's `site_timestamp`. Same threat model as
    /// [`Self::NonceEchoMismatch`].
    #[error("site_timestamp echo mismatch")]
    SiteTimestampEchoMismatch,

    /// The proof's `vc_id` didn't match the cached challenge's
    /// `vc_id`. The member should be proving against the same VC
    /// they requested re-affirmation for.
    #[error("vc_id mismatch between challenge and proof")]
    VcIdMismatch,

    /// The member's Ed25519 signature didn't verify against the
    /// stored member pubkey.
    #[error("member signature did not verify")]
    MemberSignatureFailed,
}
