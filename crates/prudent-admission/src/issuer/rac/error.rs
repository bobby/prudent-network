//! Typed RAC state-machine failures (L11).
use prudent_core::reaffirmation::ReAffirmError;
use thiserror::Error;
#[derive(Debug, Error)]
pub enum RacError {
    #[error("RAC decision time rejected: {0}")]
    DecisionTime(#[from] prudent_core::clock::DecisionTimeError),
    #[error("RAC issuer requires its own matching root as the only trust anchor")]
    IssuerPolicy,
    #[error("RAC issuer requires an approved deployment audience")]
    DeploymentPolicy,
    #[error("membership authentication failed: {0}")]
    Membership(#[from] crate::verifier::VerifierError),
    #[error("COSE signing rejected: {0}")]
    Cose(#[from] prudent_core::codec::cose_sign1::CoseSign1Error),
    #[error("request decode rejected: {0}")]
    RequestDecode(ReAffirmError),
    #[error("proof decode rejected: {0}")]
    ProofDecode(ReAffirmError),
    #[error("timestamp out of tolerance: now={now} vs member={member_timestamp}")]
    TimestampOutOfTolerance { now: u64, member_timestamp: u64 },
    #[error("request targets a different Site")]
    TargetSiteMismatch,
    #[error("credential ID or full signed content does not match")]
    CredentialMismatch,
    #[error("subject thumbprint does not match")]
    SubjectThumbprintMismatch,
    #[error("authenticated membership key is invalid")]
    MemberKeyInvalid,
    #[error("member signature did not verify")]
    MemberSignatureFailed,
    #[error("challenge not found or already redeemed")]
    ChallengeNotFound,
    #[error("retained challenge belongs to a different Site, key, or deployment")]
    ChallengeScopeMismatch,
    #[error("challenge changed during validation")]
    ChallengeChanged,
    #[error("clock precedes challenge issuance: now={now} < issued_at={issued_at}")]
    ClockBeforeChallenge { now: u64, issued_at: u64 },
    #[error("challenge expired: now={now} >= valid_until={valid_until}")]
    ChallengeExpired { now: u64, valid_until: u64 },
    #[error("credential authority cannot cover a positive validity interval")]
    AuthorityExpired,
    #[error("RAC flow deadline overflow")]
    DeadlineOverflow,
    #[error("challenge store rejected operation: {0}")]
    ChallengeStore(#[from] super::store::ChallengeStoreError),
}
