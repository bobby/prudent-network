//! Discriminated [`VerifierError`] enum.
//!
//! Per L11, every silent-drop path in the 8-step verification
//! pipeline gets its own variant so an operator log line answers
//! "where in the chain did we fail" without re-tracing the
//! verifier's path through code.

use prudent_core::capability::Scope;
use prudent_core::codec::cose::EnvelopeError;
use prudent_core::codec::cose_sign1::CoseSign1Error;
use prudent_core::credentials::CredentialError;
use prudent_core::crypto::hybrid::HybridVerifyError;
use prudent_core::status_list::StatusListBucketError;
use thiserror::Error;

use crate::did_resolver::{DidSigError, ResolverError};
use crate::transparency::{ProofError, RekorError};

use super::status::StatusError;

/// Top-level error returned by [`super::Verifier::verify`].
///
/// Every variant maps 1:1 to a step in the 8-step algorithm
/// documented at [`super::Verifier::verify`]. Discriminators are
/// preserved across the conversion boundary (no `Box<dyn Error>`).
#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("retained local status rejected: {0}")]
    KnownStatusRejected(#[source] StatusError),
    #[error("authorization time rejected: {0}")]
    DecisionTime(#[from] prudent_core::clock::DecisionTimeError),
    #[cfg(feature = "durable-status")]
    #[error("Site root lineage rejected the active authority: {0}")]
    RootLineage(#[from] super::root_lineage::SiteRootLineageError),
    #[cfg(feature = "durable-status")]
    #[error("Site root lineage lock is unavailable")]
    RootLineageUnavailable,
    #[cfg(feature = "durable-status")]
    #[error("the status signing key pin differs from the retained Site root")]
    RootStatusPin,
    #[error("verification worker panicked")]
    WorkerPanicked,
    #[error("verification worker was cancelled")]
    WorkerCancelled,
    #[cfg(all(feature = "durable-status", not(madsim)))]
    #[error("could not authenticate enrollment receipt checkpoints: {0}")]
    ReceiptCheckpointRefresh(#[source] crate::transparency::CheckpointTileError),

    #[cfg(all(feature = "durable-status", not(madsim)))]
    #[error("live status refresh did not cover enrollment authority")]
    EnrollmentStatusNotObserved,

    /// The verifier could not pull a current publication for a chain link.
    #[error("federation link {hop} publication could not be fetched: {source}")]
    ChainPublicationFetch {
        hop: usize,
        #[source]
        source: crate::discovery::DiscoveryError,
    },
    /// The publication cache could not check the complete path.
    #[error("federation path cache could not be checked: {0}")]
    ChainPublicationCache(#[source] crate::discovery::DiscoveryError),
    /// Every publication observation came from cache.
    #[error("federation admission requires at least one live publication")]
    NoLiveChainPublication,
    /// The expected Site did not publish the exact presented carrier.
    #[error("federation link {hop} is absent from its current Site publication")]
    ChainPublicationMismatch { hop: usize },

    #[error("directly trusted issuer must not carry an unused TC path")]
    UnusedDirectTrustChain,

    #[error("membership evidence exceeds limit: {0}")]
    EvidenceTooLarge(&'static str),
    #[error("membership belongs to another verifier policy context")]
    MembershipContextMismatch,
    #[error("RAC does not bind the expected full member credential")]
    RacWrongCredential,
    #[error("RAC use is outside the authenticated authority time window")]
    RacAuthorityTime,

    #[error("detached transparency bundle rejected: {0}")]
    TransparencyBundle(#[from] prudent_core::transparency::BundleError),
    #[error("content-bound transparency verification failed: {0}")]
    ContentLog(#[from] crate::transparency::ContentLogError),
    // --- Step 1: envelope decode -------------------------------------
    /// `HybridEnvelope44::decode` rejected the bytes — typically L4
    /// stripping (single-entry COSE_Sign), non-canonical CBOR,
    /// detached payload, or size cap.
    #[error("envelope decode failed: {0}")]
    EnvelopeDecode(#[from] EnvelopeError),

    // --- Step 2: claim extraction ------------------------------------
    /// `MemberVC::decode_from_envelope` rejected the payload — a
    /// missing/malformed field, size-cap violation, or the L15
    /// thumbprint mismatch fired at decode (per ADR-0014).
    #[error("credential decode failed: {0}")]
    CredentialDecode(#[from] CredentialError),

    // --- Step 3: temporal validity -----------------------------------
    /// `now < valid_from`.
    #[error("credential not yet valid: now={now} < valid_from={valid_from}")]
    NotYetValid { now: u64, valid_from: u64 },

    /// `now > valid_until`.
    #[error("credential expired: now={now} > valid_until={valid_until}")]
    Expired { now: u64, valid_until: u64 },

    // --- Step 4: issuer DID resolution -------------------------------
    /// The did:web resolver failed (HTTP error, parse error, size
    /// cap, etc.).
    #[error("issuer DID resolution failed: {0}")]
    DidResolve(#[from] ResolverError),

    /// The resolved DID Document was missing the service entry the
    /// verifier needs (`RekorV2`, `BitstringStatusList2025`, or
    /// `XSiteTrustBundle` depending on the path).
    #[error("issuer DID document missing service entry: {0}")]
    MissingServiceEntry(&'static str),

    /// The optional `did.json.sig` validation rejected the bytes.
    /// Only fires when the verifier was constructed with a pinned
    /// Site root key; without a pinned root, TLS authenticity is the
    /// sole authentication mechanism per ADMISSION.md §9.
    #[error("did.json.sig rejected: {0}")]
    DidSigInvalid(#[from] DidSigError),

    // --- Step 5: hybrid signature verification -----------------------
    /// Hybrid Ed25519+ML-DSA-44 verification rejected the envelope
    /// signature against the issuer-claimed pubkeys.
    #[error("hybrid signature verification failed: {0}")]
    HybridVerify(#[from] HybridVerifyError),

    /// The envelope's claimed issuer pubkeys couldn't be authenticated
    /// against the issuer DID Document's `verificationMethod` /
    /// X-Site TC chain. Distinct from `HybridVerify` per L11 — this
    /// is "we don't recognise these keys as the issuer's" vs.
    /// "the math didn't add up."
    #[error("issuer pubkeys not authenticated against did:web verificationMethod")]
    IssuerPubkeysUnauthenticated,

    // --- Step 6: status list ----------------------------------------
    /// Status-bucket fetch failed (network, parse, signature,
    /// non-monotonic, etc.).
    #[error("status bucket fetch failed: {0}")]
    StatusFetch(#[from] StatusError),

    /// Decoded status bucket rejected the bit lookup (bucket index
    /// out of range, gzip corruption, size cap, etc.).
    #[error("status bucket bit lookup failed: {0}")]
    StatusBucket(#[from] StatusListBucketError),

    /// The credential's status-list bit is set — credential is
    /// revoked.
    #[error("credential revoked at status-list bucket {bucket_url}#{bucket_index}")]
    Revoked {
        bucket_url: String,
        bucket_index: u32,
    },

    // --- Step 7: Rekor inclusion ------------------------------------
    /// Rekor inclusion-proof rejection (`log_id` mismatch, cache
    /// miss, stale STH, math failure, etc.).
    #[error("Rekor inclusion-proof verification failed: {0}")]
    Rekor(#[from] RekorError),

    /// Bare `ProofError` from `transparency::proof::*` when the
    /// verifier called the primitive directly instead of going
    /// through `RekorClient`.
    #[error("transparency proof verification failed: {0}")]
    Proof(#[from] ProofError),

    // --- Step 8: X-Site TC chain walk -------------------------------
    /// The presented X-Site TC chain didn't terminate at a Site the
    /// verifier trusts.
    #[error("X-Site TC chain does not terminate at a trusted root: {0}")]
    ChainBreak(String),

    /// The presented chain exceeded [`super::chain::MAX_CHAIN_HOPS`].
    /// L7 cap on caller-controlled iteration cost.
    #[error("X-Site TC chain too long: {0} hops")]
    ChainTooLong(usize),

    /// A hop's envelope payload did not decode to a well-formed
    /// `XSiteTC`. The walker decodes each hop's TC from its signed
    /// envelope (see the binding-discipline note in
    /// `verifier::chain`); decode failures surface here with the
    /// underlying [`CredentialError`] preserved per L11.
    #[error("X-Site TC chain hop {hop} envelope did not decode: {source}")]
    ChainDecode {
        hop: usize,
        #[source]
        source: CredentialError,
    },

    /// At some hop in the chain, the recognised capabilities did NOT
    /// form a subset of the next-up issuer's recognised capabilities.
    /// L8 enforcement: a Site cannot widen scope it received.
    #[error(
        "X-Site TC chain L8 violation at hop {hop}: recognised capabilities not a subset of parent's"
    )]
    L8SubsetViolation { hop: usize },

    /// A hop in the chain has its `issuer` not equal to the previous
    /// hop's `subject`. The chain links don't compose.
    #[error("X-Site TC chain discontinuity at hop {hop}: issuer != prior subject")]
    ChainDiscontinuity { hop: usize },

    /// A hop's hybrid signature failed to verify under the
    /// previous hop's claimed `subject_root_pubkeys`.
    #[error("X-Site TC chain signature failed at hop {hop}")]
    ChainSignature { hop: usize },

    /// A hop in the chain is outside its temporal validity window.
    #[error("X-Site TC chain hop {hop} outside temporal validity")]
    ChainTemporal { hop: usize },

    /// Fetch/signature or issuer-binding failure for a particular trust link.
    #[error("X-Site TC chain hop {hop} status rejected: {source}")]
    ChainStatusFetch {
        hop: usize,
        #[source]
        source: StatusError,
    },

    /// A trust link's status bit could not be safely read.
    #[error("X-Site TC chain hop {hop} status bucket rejected: {source}")]
    ChainStatusBucket {
        hop: usize,
        #[source]
        source: StatusListBucketError,
    },

    /// Revocation of any link prevents fresh authorization through the chain.
    #[error("X-Site TC chain hop {hop} revoked at {bucket_url}#{bucket_index}")]
    ChainRevoked {
        hop: usize,
        bucket_url: String,
        bucket_index: u32,
    },

    // --- Step 9: capability check ----------------------------------
    /// The relying party demanded a capability the credential
    /// doesn't grant (neither directly nor via the X-Site TC chain
    /// union).
    #[error("required capability {0:?} not granted by credential or chain")]
    CapabilityNotGranted(Scope),

    // --- Phase 1B.0 Capability Delta ---------------------------------
    /// A presented Capability Delta envelope did not decode.
    #[error("capability delta envelope did not decode: {0}")]
    DeltaDecode(CredentialError),

    /// A presented Capability Delta's `vc_id_ref` did not match the
    /// base credential's `vc_id`. Per the Phase 1B.0 discipline,
    /// Deltas target a single VC by UUID — mismatched ones are an
    /// integration bug, not a security event, but we surface them
    /// for L11 visibility instead of silent skip.
    #[error("capability delta {delta_id:?} vc_id_ref does not match base credential vc_id")]
    DeltaWrongVcId { delta_id: [u8; 16] },

    /// A presented Capability Delta's `issuer` did not match the
    /// base credential's `issuer`. Per the Phase 1B.0 discipline,
    /// only the issuing Site may modify scope it granted. A Delta
    /// from any other Site is rejected.
    #[error("capability delta {delta_id:?} issuer does not match base credential issuer")]
    DeltaIssuerMismatch { delta_id: [u8; 16] },

    /// A presented Capability Delta was outside its temporal
    /// validity window at `now`.
    #[error("capability delta {delta_id:?} outside temporal validity")]
    DeltaTemporal { delta_id: [u8; 16] },

    /// A presented Capability Delta's hybrid signature failed to
    /// verify against the issuer's pubkeys.
    #[error("capability delta {delta_id:?} signature failed to verify")]
    DeltaSignature { delta_id: [u8; 16] },

    #[error("capability delta {delta_id:?} status rejected: {source}")]
    DeltaStatusFetch {
        delta_id: [u8; 16],
        #[source]
        source: StatusError,
    },
    #[error("capability delta {delta_id:?} status bitstring rejected: {source}")]
    DeltaStatusBucket {
        delta_id: [u8; 16],
        #[source]
        source: StatusListBucketError,
    },
    #[error("capability delta {delta_id:?} is revoked")]
    DeltaRevoked { delta_id: [u8; 16] },

    // --- Phase 1B.0 Federation Group ---------------------------------
    /// A presented Federation Group envelope did not decode.
    #[error("federation group envelope did not decode: {0}")]
    FederationGroupDecode(CredentialError),

    /// A presented Federation Group's hybrid signature failed to
    /// verify against the configured group administrator's pubkeys.
    #[error("federation group {group_id:?} signature failed to verify")]
    FederationGroupSignature { group_id: [u8; 16] },

    #[error("federation group {group_id:?} administrator is not a trusted root")]
    FederationGroupUntrusted { group_id: [u8; 16] },

    #[error("federation group {group_id:?} is outside temporal validity")]
    FederationGroupTemporal { group_id: [u8; 16] },

    #[error("federation group {group_id:?} status rejected: {source}")]
    FederationGroupStatusFetch {
        group_id: [u8; 16],
        #[source]
        source: StatusError,
    },

    #[error("federation group {group_id:?} status bucket rejected: {source}")]
    FederationGroupStatusBucket {
        group_id: [u8; 16],
        #[source]
        source: StatusListBucketError,
    },

    #[error("federation group {group_id:?} is revoked")]
    FederationGroupRevoked { group_id: [u8; 16] },

    #[error("transitive path from {anchor} to {issuer} lacks an authorizing federation group")]
    TransitivityNotAuthorized {
        anchor: prudent_core::credentials::DidUri,
        issuer: prudent_core::credentials::DidUri,
    },

    /// The caller presented more than [`super::MAX_PRESENTED_DELTAS`]
    /// active-Delta envelopes or more than [`super::MAX_PRESENTED_GROUPS`]
    /// federation-Group envelopes. L7 cap on caller-controlled
    /// iteration cost; mirrors `MAX_CHAIN_HOPS`.
    #[error("too many presented {kind} envelopes: {count} > cap")]
    TooManyPresented { kind: &'static str, count: usize },

    // --- Phase 1B.1 RAC verification --------------------------------
    /// The COSE_Sign1 envelope wrapping the RAC was malformed, had
    /// a wrong size cap, detached payload, or its Ed25519 signature
    /// didn't verify. Surfaces the underlying `CoseSign1Error` per
    /// L11 so the operator log distinguishes encode/decode failures
    /// from sig math failures.
    #[error("RAC envelope rejected: {0}")]
    CoseSign1(#[from] CoseSign1Error),

    /// The RAC's `vc_id_ref` field did not match the `vc_id` the
    /// caller wanted re-affirmed.
    #[error("RAC vc_id_ref mismatch")]
    RacWrongVcId,

    /// The RAC's `issuer_did` did not match the Site DID the caller
    /// expected to have issued the re-affirmation.
    #[error("RAC issuer mismatch: expected {expected}, got {actual}")]
    RacIssuerMismatch { expected: String, actual: String },

    /// `now > rac.valid_until` — the 1-hour validity window elapsed.
    #[error("RAC expired: now={now} > valid_until={valid_until}")]
    RacExpired { now: u64, valid_until: u64 },

    /// `now < rac.issued_at` — clock skew or a fabricated future
    /// timestamp.
    #[error("RAC not yet valid: now={now} < issued_at={issued_at}")]
    RacNotYetValid { now: u64, issued_at: u64 },

    #[cfg(feature = "durable-status")]
    #[error("recovered disaster round rejected: {0}")]
    DisasterRoundLog(#[source] crate::disaster::DisasterIssuerError),
    #[cfg(feature = "durable-status")]
    #[error("recovered disaster authorization grants no local peer access")]
    DisasterPeerScope,

    #[error("disaster verification requires the configured Admission audience")]
    DisasterDeploymentMismatch,

    // --- Phase 1B.5: Disaster Mode (ADR-0022) ---------------------
    /// Verifying a disaster-issued credential's officer quorum failed
    /// — wrapping the underlying [`prudent_core::disaster::DisasterError`]
    /// with a clear "disaster path" discriminator at the
    /// verifier-engine layer.
    #[error("disaster issuance failed officer quorum: {0}")]
    DisasterQuorumFailed(prudent_core::disaster::DisasterError),

    /// Verifying a disaster-issued credential's containing log chain
    /// failed.
    #[error("disaster log chain validation failed: {0}")]
    DisasterLogChainBroken(prudent_core::disaster::DisasterError),

    /// A decision-time bound is outside the authorization’s half-open validity window.
    /// Same shape as `Expired` / `NotYetValid`, separate discriminator
    /// so operators can distinguish "regular VC expired" from
    /// "disaster authorisation expired" without parsing the message.
    #[error(
        "disaster authorization not within validity window: now={now}, valid_from={valid_from}, valid_until={valid_until}"
    )]
    DisasterAuthOutOfWindow {
        now: u64,
        valid_from: u64,
        valid_until: u64,
    },

    /// Verifier was asked to verify a disaster-issued credential but
    /// the presented authorization's inline `site_root_sig` was
    /// missing OR failed verification against the trusted-root
    /// hybrid keys. Surfaced as its own variant so operators can
    /// distinguish "officer quorum was the failure" (above) from
    /// "Site root countersignature was the failure" (here).
    ///
    /// Per ADMISSION.md §8.4 line 429: a disaster authorization is
    /// authenticated by BOTH an N-of-M officer quorum AND a Site root
    /// hybrid countersignature; the verifier requires both.
    #[error("disaster authorization site_root_sig invalid: {0}")]
    DisasterSiteRootSigFailed(prudent_core::disaster::DisasterError),

    /// The [`prudent_core::disaster::DisasterOfficerSet`] envelope
    /// presented to the verifier failed signature verification
    /// against the issuing Site's trusted-root Ed25519 key. The
    /// officer set is published as a signed CBOR document in the
    /// Site DID Document (`#disaster-officers` service entry, see
    /// ADMISSION.md §9 line 545); the verifier requires the caller
    /// to present that signed envelope and re-verifies it against the
    /// pinned trusted-root pubkey before consuming the typed roster.
    #[error("disaster officer-set envelope signature failed: {0}")]
    DisasterOfficerSetSigFailed(CoseSign1Error),

    /// The decoded [`prudent_core::disaster::DisasterOfficerSet`]
    /// inside the envelope did not name the same Site as the
    /// authorization it backs (`officer_set.site_did !=
    /// auth.site_did`). Defends against an attacker pairing a real
    /// auth with a hostile officer set.
    #[error("disaster officer set is for a different Site than the authorization")]
    DisasterOfficerSetSiteMismatch,

    /// The supplied "round open" log entry (the evidence that the
    /// Site has formally declared a disaster round) failed signature
    /// verification, OR its decoded `entry_type` was not
    /// [`prudent_core::disaster::EntryType::RoundOpen`], OR its
    /// `round_id` did not match the authorization's. Without this
    /// evidence the verifier refuses to flip its STH cache into
    /// disaster mode — a single isolated disaster-issued credential
    /// is not sufficient grounds to extend the staleness ceiling for
    /// every other verification.
    #[error("disaster round_open log entry rejected: {reason}")]
    DisasterRoundOpenInvalid { reason: &'static str },
}

// NOTE: there is no `L15Mismatch` variant. L15 (cross-protocol
// thumbprint binding) is enforced inside
// `prudent_core::credentials::MemberVC::decode_payload` per ADR-0014;
// any mismatch surfaces here as `CredentialDecode(CredentialError::…)`.
// Earlier drafts of this enum carried a reserved `L15Mismatch` arm
// that was unreachable from the engine — removed to match the review
// guidance against shipping dead discriminators (see the post-merge
// review of d6b7bd5).
