//! Disaster Mode wire types + verification primitives (`ADMISSION.md §8`).
//!
//! When a Site's Rekor mirror is unreachable for >72 hours, the Site
//! declares Disaster Mode and issues credentials locally under an
//! officer quorum (N-of-M Ed25519 co-signatures) for up to 30 days.
//! Each issuance is appended to a hash-chained local log; the log is
//! retroactively submitted to Rekor as a single
//! `urn:admission:disaster_batch:v1` entry once connectivity recovers.
//!
//! # Module layout
//!
//! - [`officer_set`] — [`officer_set::DisasterOfficerSet`] +
//!   [`officer_set::Officer`]. The signed roster of Site officers
//!   authorised to co-sign disaster issuance; lives as a service
//!   entry on the Site DID Document.
//! - [`authorization`] — [`authorization::DisasterAuthorization`] +
//!   [`authorization::OfficerSig`] + the canonical signing-input
//!   helper [`authorization::officer_signing_input`].
//! - [`log_entry`] — [`log_entry::DisasterLogEntry`] +
//!   [`log_entry::EntryType`]. One step in the local append-only
//!   disaster log.
//! - [`batch`] — [`batch::DisasterBatch`]. The retroactive Rekor
//!   submission envelope.
//! - [`quorum`] — [`quorum::verify_officer_quorum`]. Validates an
//!   authorization's officer signatures meet the threshold.
//! - [`chain`] — [`chain::verify_log_chain`]. Validates a slice of
//!   log entries is correctly hash-chained + site-signed.
//!
//! # Cryptographic disciplines
//!
//! - Officer signatures: raw Ed25519 over
//!   `SHA-256(canonical_cbor(authorization without officer_signatures
//!    and site_root_sig))`. Domain separation is provided by the
//!   `"type": "disaster_authorization"` discriminator inside the
//!   canonical encoding (same posture as
//!   [`crate::credentials::OfflineCredentialOffer`]; see ADR-0021 §4).
//! - Site root sigs on authorizations: hybrid Ed25519 + ML-DSA-44
//!   ([`crate::codec::cose::HybridEnvelope44`]). 30-day validity
//!   warrants hybrid per `PROTOCOLS §3.1`.
//! - Site root sigs on log entries: Ed25519 only
//!   ([`crate::codec::cose_sign1::Ed25519Envelope`]). Log entries are
//!   short-validity operational records; the retroactive batch
//!   provides hybrid integrity over the whole sequence.
//! - Site root sigs on batches: hybrid
//!   ([`crate::codec::cose::HybridEnvelope44`]). Long-validity audit
//!   trail.
//!
//! # L7 size caps (all enforced at decode)
//!
//! - [`MAX_OFFICER_ID_LEN`] = 64 B
//! - [`MAX_OFFICERS_PER_SET`] = 64
//! - [`MAX_OFFICERS_PER_AUTH`] = 64 (officer_signatures list)
//! - [`MAX_ROUGHTIME_PROOF_BYTES`] = 4 KiB (opaque in 1B per ADR-0021)
//! - [`MAX_OFFICER_SET_PAYLOAD`] = 8 KiB
//! - [`MAX_DISASTER_AUTH_PAYLOAD`] = 16 KiB
//! - [`MAX_DISASTER_LOG_ENTRY_PAYLOAD`] = 24 KiB
//! - [`MAX_LOG_ENTRIES_PER_BATCH`] = 160
//! - [`MAX_DISASTER_BATCH_PAYLOAD`] = 4 MiB
//!
//! The pair `(MAX_LOG_ENTRIES_PER_BATCH, MAX_DISASTER_BATCH_PAYLOAD)`
//! is jointly satisfiable: `160 × 24 KiB ≈ 3.84 MiB < 4 MiB`. An
//! adversary cannot pack the worst-case per-element × max-entries
//! product past the outer cap.

use alloc::string::String;

use thiserror::Error;

use crate::codec::cbor::CodecError;
use crate::codec::cose::EnvelopeError;
use crate::codec::cose_sign1::CoseSign1Error;
use crate::credentials::CredentialError;
use crate::crypto::primitives::VerifyError;

pub mod authorization;
pub mod batch;
pub mod chain;
pub mod log_entry;
pub mod officer_set;
pub mod quorum;

pub use authorization::{
    officer_signing_input, DisasterAuthorization, IssuanceTarget, OfficerSig,
    DISASTER_AUTH_DOMAIN_TAG,
};
pub use batch::{disaster_batch_signing_input, DisasterBatch, DISASTER_BATCH_DOMAIN_TAG};
pub use chain::verify_log_chain;
pub use log_entry::{DisasterLogEntry, EntryType};
pub use officer_set::{
    disaster_officer_set_signing_input, DisasterOfficerSet, Officer,
    DISASTER_OFFICER_SET_DOMAIN_TAG,
};
pub use quorum::verify_officer_quorum;

// --- L7 caps ------------------------------------------------------------

/// Maximum byte length of an `officer_id` string. L7.
pub const MAX_OFFICER_ID_LEN: usize = 64;

/// Maximum officers per [`DisasterOfficerSet`]. L7. A real-world Site
/// won't have more than a dozen; 64 leaves headroom.
pub const MAX_OFFICERS_PER_SET: usize = 64;

/// Maximum officer signatures per [`DisasterAuthorization`]. L7.
/// Pinned at the same bound as the set ceiling.
pub const MAX_OFFICERS_PER_AUTH: usize = 64;

/// Maximum byte length of a Roughtime proof field. The proof is
/// opaque to the Phase 1B layer (ADR-0021 defers full validation to
/// Phase 1C); 4 KiB matches the largest realistic Roughtime response.
pub const MAX_ROUGHTIME_PROOF_BYTES: usize = 4 * 1024;

/// Outer payload cap for [`DisasterOfficerSet`] (after envelope unwrap).
pub const MAX_OFFICER_SET_PAYLOAD: usize = 8 * 1024;

/// Outer payload cap for [`DisasterAuthorization`] (after envelope unwrap).
/// Sized for `subject_keys` (~2.6 KiB) + capabilities + officer sigs
/// + framing.
pub const MAX_DISASTER_AUTH_PAYLOAD: usize = 16 * 1024;

/// Outer payload cap for [`DisasterLogEntry`] (after envelope unwrap).
/// Holds a `DisasterAuthorization` payload + log-entry framing.
pub const MAX_DISASTER_LOG_ENTRY_PAYLOAD: usize = 24 * 1024;

/// Maximum [`DisasterLogEntry`] count in a single [`DisasterBatch`].
/// L7 caller-iteration cap (per `feedback_cap_caller_iteration`).
///
/// Pinned at 160 — jointly satisfiable with
/// [`MAX_DISASTER_LOG_ENTRY_PAYLOAD`] (24 KiB) and
/// [`MAX_DISASTER_BATCH_PAYLOAD`] (4 MiB): `160 × 24 KiB = 3.84 MiB
/// < 4 MiB`, so the per-element ceiling × max-entries product cannot
/// exceed the outer-payload cap (pre-1B.5-follow-up, the constants
/// advertised `4096 × 24 KiB = 96 MiB` of capacity while the outer
/// cap bound at 1 MiB — see the 1B.5 follow-up review). 160 entries
/// covers a 30-day disaster round with ~5 issuances/day; rounds with
/// higher issuance velocity need to be split into multiple batches.
pub const MAX_LOG_ENTRIES_PER_BATCH: usize = 160;

/// Outer payload cap for [`DisasterBatch`] (after envelope unwrap).
/// Sized to jointly satisfy the per-element ceiling
/// ([`MAX_DISASTER_LOG_ENTRY_PAYLOAD`] = 24 KiB) ×
/// [`MAX_LOG_ENTRIES_PER_BATCH`] (= 160) with headroom for the
/// batch's framing (site_did, round_id, opened/closed timestamps,
/// log_head_hash): `160 × 24 KiB + 1 KiB framing ≈ 3.85 MiB`.
pub const MAX_DISASTER_BATCH_PAYLOAD: usize = 4 * 1024 * 1024;

/// Maximum [`DisasterAuthorization`] validity window in milliseconds
/// (30 days per `ADMISSION.md §8.4`). Verifiers reject authorizations
/// whose `valid_until - valid_from` exceeds this.
pub const MAX_DISASTER_AUTH_VALIDITY_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Genesis `prev_hash` for a Disaster Mode log per `ADMISSION.md §8.4`.
/// The genesis entry (`seq: 0`) carries `prev_hash =
/// SHA-256("disaster-log-v1-genesis")`. Pre-computed at module load.
pub const DISASTER_LOG_GENESIS_TAG: &[u8] = b"disaster-log-v1-genesis";

/// Domain-separation tag prefixed onto the canonical CBOR before
/// hashing for Site-root signatures on a [`DisasterLogEntry`].
///
/// Even though the entry's canonical encoding carries `"type":
/// "disaster_log_entry"`, the project's crypto-design discipline
/// (CLAUDE.md "Crypto + state-machine design discipline") requires an
/// explicit length-prefixed domain tag whenever a key is shared
/// across protocols. The Site root Ed25519 key signs Member VCs,
/// RACs, status mutations, offline offers, AND disaster log entries
/// (L15 cross-protocol binding); the tag puts the replay defense at
/// the signing-input layer rather than at the decode-and-check-type
/// layer.
pub const DISASTER_LOG_ENTRY_DOMAIN_TAG: &[u8] = b"prudent-disaster-log-v1\0";

// --- error type --------------------------------------------------------

/// Discriminated error surface for Disaster Mode wire-type decode +
/// verification primitives (L11).
#[derive(Debug, Error)]
pub enum DisasterError {
    /// dCBOR-layer / framing rejection.
    #[error("disaster artifact CBOR rejected: {0}")]
    Cbor(#[from] CodecError),

    /// Credential-helper-layer field shape error.
    #[error("disaster artifact field error: {0}")]
    Credential(#[from] CredentialError),

    /// `verify_officer_quorum` failed: too few valid officer signatures
    /// for the configured threshold.
    #[error(
        "officer quorum not met: {valid} valid signatures, need {threshold} from set of {set_size}"
    )]
    QuorumNotMet {
        valid: usize,
        threshold: usize,
        set_size: usize,
    },

    /// `verify_officer_quorum`: an officer signature references an
    /// `officer_id` not present in the supplied [`DisasterOfficerSet`].
    #[error("unknown officer in authorization: `{0}`")]
    UnknownOfficer(String),

    /// `verify_officer_quorum`: the same `officer_id` appeared more
    /// than once in `officer_signatures`. The verifier treats this
    /// as malformed rather than dedup-and-continue (L11 visibility).
    #[error("duplicate officer signature: `{0}`")]
    DuplicateOfficerSignature(String),

    /// `verify_officer_quorum`: an officer's Ed25519 signature failed
    /// cryptographic verification.
    #[error("officer signature failed verification: `{officer_id}`")]
    OfficerSignatureFailed { officer_id: String },

    /// `verify_officer_quorum`: an officer's validity window did not
    /// include the timestamp at which the authorization is being
    /// validated.
    #[error("officer `{officer_id}` not active at now={now}: valid {valid_from}..={valid_until}")]
    OfficerNotActive {
        officer_id: String,
        now: u64,
        valid_from: u64,
        valid_until: u64,
    },

    /// `DisasterAuthorization::valid_until - valid_from` exceeds the
    /// 30-day ceiling per `ADMISSION.md §8.4`.
    #[error("disaster authorization validity exceeds 30-day cap: {duration_ms}ms > {limit_ms}ms")]
    AuthValidityTooLong { duration_ms: u64, limit_ms: u64 },

    /// `DisasterAuthorization` has `valid_until <= valid_from`.
    #[error("disaster authorization has empty/inverted validity window")]
    AuthValidityInverted,

    /// `verify_log_chain`: an entry's `prev_hash` doesn't match the
    /// canonical hash of the previous entry.
    #[error("log chain broken at seq={at_seq}: prev_hash mismatch")]
    LogChainBroken { at_seq: u64 },

    /// `verify_log_chain`: a genesis entry's `prev_hash` is wrong.
    /// Distinct from [`Self::LogChainBroken`] for operator visibility.
    #[error("disaster log genesis prev_hash mismatch")]
    LogGenesisWrong,

    /// `verify_log_chain`: a non-genesis entry has `seq` 0 OR `seq`
    /// not equal to `previous.seq + 1`.
    #[error("log chain seq number wrong at index {idx}: expected {expected}, got {actual}")]
    LogSeqWrong {
        idx: usize,
        expected: u64,
        actual: u64,
    },

    /// `verify_log_chain`: an entry's site-root Ed25519 envelope
    /// signature failed verification.
    #[error("log entry site_root_sig failed at seq={at_seq}: {source}")]
    LogEntrySigFailed { at_seq: u64, source: VerifyError },

    /// Slice supplied to [`verify_log_chain`] was empty.
    #[error("disaster log chain is empty")]
    LogChainEmpty,

    /// Slice supplied to [`verify_log_chain`] exceeds
    /// [`MAX_LOG_ENTRIES_PER_BATCH`].
    #[error("disaster log chain too long: {count} entries (max {max})")]
    LogChainTooLong { count: usize, max: usize },

    /// Ed25519 envelope structural decode failed (used during chain
    /// verification when entry envelopes are re-decoded).
    #[error("disaster log entry envelope decode failed: {0}")]
    EnvelopeCoseSign1(#[from] CoseSign1Error),

    /// HybridEnvelope structural decode failed (authorizations,
    /// batches).
    #[error("disaster artifact hybrid envelope decode failed: {0}")]
    EnvelopeHybrid(#[from] EnvelopeError),

    /// The verifier required an inline Site root signature on the
    /// [`authorization::DisasterAuthorization`] (per ADMISSION.md §8.4)
    /// but `site_root_sig` was `None`. Surfaced separately from
    /// [`Self::SiteRootSigFailed`] so the operator can distinguish
    /// "no signature presented" from "signature presented but failed
    /// crypto verification."
    #[error("disaster authorization missing inline site_root_sig")]
    SiteRootSigMissing,

    /// The inline Site root hybrid signature on a
    /// [`authorization::DisasterAuthorization`] failed verification.
    #[error("disaster authorization site_root_sig failed: {source}")]
    SiteRootSigFailed {
        source: crate::crypto::hybrid::HybridVerifyBytesError,
    },
}
