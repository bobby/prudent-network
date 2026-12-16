//! `Verifier::verify` orchestrator: an 8-step state machine that
//! turns a presented `LoggedEnvelope44` + optional X-Site TC chain
//! into either an accepted `VerifiedClaim` or a discriminated
//! `VerifierError`.
//!
//! Policy execution is synchronous; status providers may perform blocking I/O
//! and commit authenticated observation history. Production async callers use
//! `verify_async` to dispatch that work to the blocking pool. HTTP-bearing
//! refresh paths (`DidResolver::resolve`, `RekorClient::refresh_sth`) remain the
//! caller's responsibility. Time is caller-supplied through DecisionTime;
//! post-I/O checks bound results but do not authenticate the clock. Memory policy runs directly under
//! madsim, exercising the same verification and transition rules.

use std::{num::NonZeroU64, sync::Arc};

use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::clock::{DecisionTime, DecisionValidity, TimeInterval};
use prudent_core::codec::{CoseContext, CosePurpose};
use prudent_core::credentials::capability_delta::apply_deltas;
use prudent_core::credentials::{
    AdmissionAudience, CapabilityDelta, DidUri, FederationGroup, MemberCredentialDigest, MemberVC,
    XSiteTC,
};
use prudent_core::identity::KeySetBytes;
#[cfg(all(feature = "durable-status", not(madsim)))]
use prudent_core::transparency::CheckpointRef;
use prudent_core::transparency::LoggedEnvelope44;

use super::chain::{walk_chain_interval, ChainLink, ChainOutcome, TrustedRoot};
use super::error::VerifierError;
use super::federation::expand_groups;
use super::known_status::KnownStatusReferences;
#[cfg(feature = "durable-status")]
use super::root_lineage::{SiteRootLineage, SiteRootLineageError, SiteRootLineageFloor};
use super::status::{StatusBucketProvider, StatusCheckError, StatusChecks};
#[cfg(all(feature = "durable-status", not(madsim)))]
use super::{HttpsStatusProvider, ObservedStatusBuckets};
use crate::discovery::{
    publication::bundle_matches, BundleFetcher, DiscoveryError, PublicationCache,
};
use crate::transparency::{
    content::{verify_receipt_against, verify_receipt_at},
    ContentLogError, LogId, STHCache,
};
#[cfg(feature = "durable-status")]
use std::sync::Mutex;

/// Input to a single verification call.
///
/// `envelope` carries the credential to verify. `chain` is the
/// X-Site TC chain rooting the issuer back to one of the verifier's
/// `trusted_roots`; pass an empty vec if the issuer IS a trusted
/// root (no chain needed). `required_capability` is the capability
/// the relying party wants to authorise; verification succeeds only
/// if the credential (with chain) grants it. `time` is a shared
/// decision context over the injected live clock (ADR-0103).
///
/// # Phase 1B.0 fields (ADR-0017)
///
/// `active_deltas` carries Capability Delta envelopes the caller
/// believes apply to the credential — typically pre-fetched from
/// the issuer's Delta feed. The verifier decodes + verifies each
/// envelope against the credential issuer's pubkeys before applying
/// `(base ∪ added) \ removed` semantics. Deltas that don't target
/// THIS VC (wrong `vc_id_ref`) or aren't from the credential's
/// issuer surface as discriminated errors per L11.
///
/// `federation_groups` carries Federation Group envelopes the
/// caller believes apply to the credential's issuer. The verifier
/// decodes + verifies each against the group admin's pubkeys
/// (which must be a trusted root) and intersects the credential's
/// effective scope with the group's `unified_capabilities`. Every presented
/// group must be authenticated, current, unrevoked and logged. A multi-hop
/// chain requires one anchor-issued group covering its entire Site path.
/// Presented evidence is not a global mandatory group policy (ADR-0096).
/// Common signed evidence; carries no application authorization request.
#[derive(Clone)]
pub struct MembershipEvidence {
    pub envelope: LoggedEnvelope44,
    pub chain: Vec<ChainLink>,
    pub active_deltas: Vec<LoggedEnvelope44>,
    pub federation_groups: Vec<LoggedEnvelope44>,
}
impl MembershipEvidence {
    pub fn new(envelope: LoggedEnvelope44) -> Self {
        Self {
            envelope,
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        }
    }
    /// Bound caller-built typed evidence before encoding/cloning/verification.
    pub fn validate_limits(&self) -> Result<(), VerifierError> {
        if self.chain.len() > super::chain::MAX_CHAIN_HOPS {
            return Err(VerifierError::ChainTooLong(self.chain.len()));
        }
        for (kind, count, maximum) in [
            (
                "active_deltas",
                self.active_deltas.len(),
                super::MAX_PRESENTED_DELTAS,
            ),
            (
                "federation_groups",
                self.federation_groups.len(),
                super::MAX_PRESENTED_GROUPS,
            ),
        ] {
            if count > maximum {
                return Err(VerifierError::TooManyPresented { kind, count });
            }
        }
        let mut total = 0;
        for entry in core::iter::once(&self.envelope)
            .chain(self.chain.iter().map(|link| &link.envelope))
            .chain(self.active_deltas.iter())
            .chain(self.federation_groups.iter())
        {
            if entry.envelope.payload.len() > MAX_MEMBERSHIP_ARTIFACT_BYTES {
                return Err(VerifierError::EvidenceTooLarge("artifact payload"));
            }
            // The only variable receipt field has its own cap before allocation.
            entry.receipt.inclusion.validate()?;
            let bytes = entry.encode()?;
            if bytes.len() > MAX_MEMBERSHIP_ARTIFACT_BYTES {
                return Err(VerifierError::EvidenceTooLarge("artifact"));
            }
            total += bytes.len(); // <=97 capped entries; cannot overflow usize.
            if total > MAX_MEMBERSHIP_EVIDENCE_BYTES {
                return Err(VerifierError::EvidenceTooLarge("aggregate evidence"));
            }
        }
        Ok(())
    }
}
impl core::fmt::Debug for MembershipEvidence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MembershipEvidence")
            .field("chain_count", &self.chain.len())
            .field("delta_count", &self.active_deltas.len())
            .field("group_count", &self.federation_groups.len())
            .finish_non_exhaustive()
    }
}
/// Same limits as the production peer admission carrier.
pub const MAX_MEMBERSHIP_ARTIFACT_BYTES: usize = 64 * 1024;
pub const MAX_MEMBERSHIP_EVIDENCE_BYTES: usize = 512 * 1024;

#[derive(Clone)]
pub struct VerifierInput {
    pub evidence: MembershipEvidence,
    pub required_capability: Scope,
    pub time: DecisionTime,
}
impl VerifierInput {
    pub fn new(envelope: LoggedEnvelope44, required_capability: Scope, time: DecisionTime) -> Self {
        Self {
            evidence: MembershipEvidence::new(envelope),
            required_capability,
            time,
        }
    }
}

#[cfg(feature = "durable-status")]
#[derive(Clone)]
struct SiteRootGuard {
    lineage: Arc<Mutex<SiteRootLineage>>,
    floor: SiteRootLineageFloor,
}

#[cfg(feature = "durable-status")]
impl SiteRootGuard {
    fn check(&self, now_ms: u64) -> Result<(), VerifierError> {
        if now_ms < self.floor.time_floor_ms {
            return Err(SiteRootLineageError::ClockRollback.into());
        }
        self.lineage
            .lock()
            .map_err(|_| VerifierError::RootLineageUnavailable)?
            .active_state(&self.floor)?;
        Ok(())
    }
}

/// The local authority of a verified admission decision.
#[derive(Clone)]
pub struct AdmissionValidity {
    time: DecisionValidity,
    #[cfg(feature = "durable-status")]
    root: Option<SiteRootGuard>,
}

impl core::fmt::Debug for AdmissionValidity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.time.fmt(f)
    }
}

impl AdmissionValidity {
    /// Check both time bounds and the local Site root without blocking an
    /// async runtime worker on durable storage. Return the checked upper bound.
    pub async fn check_time_async(&self) -> Result<u64, VerifierError> {
        #[cfg(all(feature = "durable-status", not(madsim)))]
        if self.root.is_some() {
            let validity = self.clone();
            return tokio::task::spawn_blocking(move || {
                validity.check_interval().map(TimeInterval::latest_ms)
            })
            .await
            .map_err(|error| {
                if error.is_panic() {
                    VerifierError::WorkerPanicked
                } else {
                    VerifierError::WorkerCancelled
                }
            })?;
        }
        self.check_interval().map(TimeInterval::latest_ms)
    }

    /// Check the conservative deadline for per-packet dispatch and return the
    /// upper bound. Sessions separately recheck retained authority.
    pub fn check_deadline(&self) -> Result<u64, VerifierError> {
        self.time
            .check_interval()
            .map(TimeInterval::latest_ms)
            .map_err(Into::into)
    }

    fn check(&self) -> Result<u64, VerifierError> {
        let now = self.time.check()?;
        #[cfg(feature = "durable-status")]
        if let Some(root) = &self.root {
            root.check(now)?;
            return Ok(self.time.check()?);
        }
        Ok(now)
    }

    /// Recheck the entire decision interval and its retained local root.
    pub fn check_interval(&self) -> Result<TimeInterval, VerifierError> {
        let interval = self.time.check_interval()?;
        #[cfg(feature = "durable-status")]
        if let Some(root) = &self.root {
            root.check(interval.earliest_ms())?;
            return Ok(self.time.check_interval()?);
        }
        Ok(interval)
    }

    fn restrict(mut self, deadline: u64) -> Result<Self, VerifierError> {
        self.time = self.time.restrict(deadline)?;
        Ok(self)
    }

    /// The exclusive deadline of this authority.
    pub fn valid_until(&self) -> u64 {
        self.time.valid_until()
    }
}

/// Authenticated membership, not an application scope grant. Private fields
/// prevent fabricating one from a raw key/UUID. Cloned verifiers share its policy
/// context; other verifier instances must authenticate their own evidence.
pub struct AuthenticatedMembership {
    claim: MemberVC,
    effective_capabilities: ScopeSet,
    credential_digest: MemberCredentialDigest,
    authority_valid_until: u64,
    authenticated_at: u64,
    validity: AdmissionValidity,
    context: Arc<()>,
    known_status: KnownStatusReferences,
}
impl AuthenticatedMembership {
    pub fn claim(&self) -> &MemberVC {
        &self.claim
    }
    pub fn effective_capabilities(&self) -> &ScopeSet {
        &self.effective_capabilities
    }
    pub fn credential_digest(&self) -> MemberCredentialDigest {
        self.credential_digest
    }
    /// Check the captured deadline/clock floor; this does not refresh remote
    /// revocations or re-run capability policy.
    pub fn check_time(&self) -> Result<u64, VerifierError> {
        self.validity.check()
    }
    pub(crate) fn check_interval(&self) -> Result<TimeInterval, VerifierError> {
        self.validity.check_interval()
    }
    pub fn authority_valid_until(&self) -> u64 {
        self.authority_valid_until
    }
}

/// Liveness evidence with a local authority ceiling, not a capability grant.
pub struct VerifiedRac {
    claim: prudent_core::credentials::Rac,
    validity: AdmissionValidity,
}
impl VerifiedRac {
    /// Check the captured deadline/clock floor; this does not refresh remote
    /// revocations or re-run capability policy.
    pub fn check_time(&self) -> Result<u64, VerifierError> {
        self.validity.check_interval().map(TimeInterval::latest_ms)
    }
    pub fn claim(&self) -> &prudent_core::credentials::Rac {
        &self.claim
    }
    pub fn valid_until(&self) -> u64 {
        self.validity.valid_until()
    }
}

impl core::fmt::Debug for AuthenticatedMembership {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthenticatedMembership")
            .field("authority_valid_until", &self.authority_valid_until)
            .finish_non_exhaustive()
    }
}
impl core::fmt::Debug for VerifiedRac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedRac")
            .field("valid_until", &self.validity.valid_until())
            .finish_non_exhaustive()
    }
}

/// Successful verification result.
#[derive(Debug)]
pub struct VerifiedClaim {
    /// The decoded credential.
    pub claim: MemberVC,
    /// Effective capabilities the verifier accepts as granted —
    /// either the credential's own set (no chain) or the chain's
    /// effective set (last-hop recognised_capabilities). The
    /// required capability has already been confirmed present here.
    pub effective_capabilities: ScopeSet,
    /// Issuer DID — equal to `claim.issuer`.
    pub issuer: DidUri,
    known_status: KnownStatusReferences,
    validity: AdmissionValidity,
}
impl VerifiedClaim {
    /// Tighten authority for an outer policy (for example a cached snapshot).
    pub fn restrict_valid_until(mut self, deadline: u64) -> Result<Self, VerifierError> {
        self.validity = self.validity.restrict(deadline)?;
        Ok(self)
    }
    /// Check the captured deadline/clock floor; this does not refresh remote
    /// revocations or re-run capability policy.
    pub fn check_time(&self) -> Result<u64, VerifierError> {
        self.validity.check()
    }
    /// Recheck the full interval before releasing authority to a consumer.
    pub fn check_interval(&self) -> Result<TimeInterval, VerifierError> {
        self.validity.check_interval()
    }
    /// Capture the local authority checks for an admitted connection.
    pub fn validity(&self) -> &AdmissionValidity {
        &self.validity
    }
    /// Exact status dependencies consumed by this admitted decision.
    pub fn status_references(&self) -> &KnownStatusReferences {
        &self.known_status
    }

    pub fn valid_until(&self) -> u64 {
        self.validity.valid_until()
    }
}

/// State the verifier carries across calls.
#[derive(Clone)]
pub struct Verifier {
    policy_context: Arc<()>,
    audience: Option<AdmissionAudience>,
    trusted_roots: Vec<TrustedRoot>,
    status_provider: Arc<dyn StatusBucketProvider>,
    status_max_age_ms: u64,
    disaster_mode: bool,
    sth_cache: Arc<dyn STHCache>,
    rekor_log_id: LogId,
    #[cfg(feature = "durable-status")]
    root_lineage: Option<SiteRootGuard>,
}

enum ReceiptPolicy<'a> {
    Cached(&'a dyn STHCache),
    Disaster(&'a dyn STHCache),
    #[cfg(all(feature = "durable-status", not(madsim)))]
    Collect(&'a mut Vec<CheckpointRef>),
}

struct ReceiptChecks<'a> {
    policy: ReceiptPolicy<'a>,
    audience: Option<&'a AdmissionAudience>,
    log: LogId,
    time: &'a DecisionTime,
}

fn admission_context(
    purpose: CosePurpose,
    audience: Option<&AdmissionAudience>,
) -> CoseContext<'_> {
    match audience {
        Some(audience) => audience.context(purpose),
        None => purpose.into(),
    }
}

impl ReceiptChecks<'_> {
    fn check(
        &mut self,
        logged: &LoggedEnvelope44,
        purpose: CosePurpose,
        issuer: &KeySetBytes,
    ) -> Result<u64, VerifierError> {
        let leaf = logged.expected_leaf(
            admission_context(purpose, self.audience),
            issuer,
            &self.log.0,
        )?;
        let proof = &logged.receipt.inclusion;
        match &mut self.policy {
            ReceiptPolicy::Cached(cache) => verify_receipt_at(
                *cache,
                self.log,
                &leaf,
                proof,
                self.time.interval()?.earliest_ms() / 1000,
            )
            .map_err(Self::receipt_error),
            ReceiptPolicy::Disaster(cache) => verify_receipt_against(
                cache.disaster_receipt_deadline(
                    &self.log,
                    &proof.checkpoint,
                    self.time.interval()?.earliest_ms() / 1000,
                ),
                &leaf,
                proof,
            )
            .map_err(Self::receipt_error),
            #[cfg(all(feature = "durable-status", not(madsim)))]
            ReceiptPolicy::Collect(refs) => {
                crate::transparency::content::verify_content_math(&leaf, proof)?;
                if !refs.contains(&proof.checkpoint) {
                    refs.push(proof.checkpoint.clone());
                }
                // Only the later real cache checks determine receipt authority.
                Ok(u64::MAX)
            }
        }
    }
    fn receipt_error(error: ContentLogError) -> VerifierError {
        match error {
            ContentLogError::Rekor(error) => VerifierError::Rekor(error),
            error => VerifierError::ContentLog(error),
        }
    }
}

#[cfg(all(feature = "durable-status", not(madsim)))]
fn require_live_status(
    observations: Option<&ObservedStatusBuckets>,
    references: &KnownStatusReferences,
) -> Result<(), VerifierError> {
    if observations.is_some_and(|buckets| !buckets.covers(references)) {
        return Err(VerifierError::EnrollmentStatusNotObserved);
    }
    Ok(())
}

struct SignedMembership {
    logged: LoggedEnvelope44,
    claim: MemberVC,
    issuer_pubkeys: KeySetBytes,
    effective_capabilities: ScopeSet,
    chain: Option<ChainOutcome>,
}

impl Verifier {
    /// Borrow the configured trusted-roots set. Used by Phase 1B.5
    /// disaster-issued verification (`verify_disaster_issued`).
    pub fn trusted_roots(&self) -> &[TrustedRoot] {
        &self.trusted_roots
    }

    /// Refresh the enrollment catalogue after authenticating the member
    /// credential and its issuer chain locally. Full current authority still
    /// requires status, receipts, capability, and publication verification.
    #[cfg(all(feature = "durable-status", not(madsim)))]
    pub async fn refresh_enrollment_status(
        &self,
        input: &VerifierInput,
        source: &HttpsStatusProvider,
    ) -> Result<ObservedStatusBuckets, VerifierError> {
        input.evidence.validate_limits()?;
        let verifier = self.clone();
        let evidence = input.evidence.clone();
        let time = input.time.clone();
        tokio::task::spawn_blocking(move || {
            let signed = verifier.authenticate_signed_membership(&evidence, time.interval()?)?;
            time.check_interval_until(signed.claim.valid_until)?;
            Ok::<_, VerifierError>(())
        })
        .await
        .map_err(|error| {
            if error.is_panic() {
                VerifierError::WorkerPanicked
            } else {
                VerifierError::WorkerCancelled
            }
        })??;
        Ok(source.refresh_observed_buckets().await)
    }

    /// Verify enrollment against one authenticated head, including receipts
    /// whose checkpoints have aged out of the local history. A required live
    /// status sweep must cover the authenticated path before fetching tiles
    /// or checking current federation publications. Source refresh cannot
    /// extend the deadline established by already authenticated evidence.
    #[cfg(all(feature = "durable-status", not(madsim)))]
    pub async fn verify_enrollment_with_sources(
        &self,
        input: VerifierInput,
        observations: Option<&ObservedStatusBuckets>,
        checkpoints: Option<&crate::transparency::CheckpointTileSource>,
        publications: &impl BundleFetcher,
    ) -> Result<VerifiedClaim, VerifierError> {
        let refreshed;
        let (verifier, initial_deadline) = if let Some(source) = checkpoints {
            let (with_receipts, deadline) = self
                .prepare_refreshed_receipts(&input, observations, source)
                .await?;
            refreshed = with_receipts;
            (&refreshed, deadline)
        } else {
            (self, u64::MAX)
        };
        if input.evidence.chain.is_empty() {
            let claim = verifier
                .verify_async(input)
                .await?
                .restrict_valid_until(initial_deadline)?;
            require_live_status(observations, claim.status_references())?;
            return Ok(claim);
        }

        input.evidence.validate_limits()?;
        let initial = verifier
            .verify_async(input.clone())
            .await?
            .restrict_valid_until(initial_deadline)?;
        require_live_status(observations, initial.status_references())?;
        let claim = verifier
            .finish_publications(input, initial.valid_until(), publications, None)
            .await?;
        require_live_status(observations, claim.status_references())?;
        Ok(claim)
    }

    #[cfg(all(feature = "durable-status", not(madsim)))]
    async fn prepare_refreshed_receipts(
        &self,
        input: &VerifierInput,
        observations: Option<&ObservedStatusBuckets>,
        source: &crate::transparency::CheckpointTileSource,
    ) -> Result<(Self, u64), VerifierError> {
        input.evidence.validate_limits()?;
        let verifier = self.clone();
        let evidence = input.evidence.clone();
        let required = input.required_capability.clone();
        let time = input.time.clone();
        let (status, refs, deadline) = tokio::task::spawn_blocking(move || {
            let mut refs = Vec::new();
            let member = verifier.authenticate_member_with_receipts(
                &evidence,
                time,
                ReceiptPolicy::Collect(&mut refs),
            )?;
            if !member.effective_capabilities.contains(&required) {
                return Err(VerifierError::CapabilityNotGranted(required));
            }
            Ok::<_, VerifierError>((member.known_status, refs, member.authority_valid_until))
        })
        .await
        .map_err(|error| {
            if error.is_panic() {
                VerifierError::WorkerPanicked
            } else {
                VerifierError::WorkerCancelled
            }
        })??;
        require_live_status(observations, &status)?;
        input.time.check_interval_until(deadline)?;
        let cache = source
            .refresh_for_receipts(self.rekor_log_id, &refs, input.time.clone())
            .await
            .map_err(VerifierError::ReceiptCheckpointRefresh)?;
        input.time.check_interval_until(deadline)?;
        let mut verifier = self.clone();
        verifier.sth_cache = cache;
        verifier.policy_context = Arc::new(());
        Ok((verifier, deadline))
    }

    /// Construct a verifier.
    ///
    /// - `trusted_roots`: the Sites whose root pubkeys the verifier
    ///   accepts as chain anchors. A credential issued directly by a
    ///   trusted-root Site needs no chain. An empty list is permitted
    ///   only when EVERY accepted credential will arrive with an
    ///   X-Site TC chain — without a trusted-root entry to anchor the
    ///   first hop, `walk_chain` always emits `ChainBreak`. A
    ///   debug-build assertion fires on empty input to catch the
    ///   typical "forgot to seed the roots" caller bug early; in
    ///   release builds the verifier still compiles but every
    ///   `verify()` call will fail until at least one root is added.
    /// - `status_provider`: source of W3C BSL 2025 status buckets.
    ///   Implementations MUST verify the bucket signature against
    ///   the issuer's published status-list verifier key before
    ///   returning (the verifier engine consumes the bucket without
    ///   re-checking the signature here). Fetch requires expected issuer/reference
    ///   and current injected time; the stock signed wrapper also retains bounded
    ///   in-process rollback history (ADR-0101). Restart protection remains #80.
    /// - `sth_cache`: pre-warmed Rekor STH cache for inclusion-proof
    ///   verification.
    /// - `rekor_log_id`: full C2SP ID derived from the pinned log verifier. All credentials presented to this verifier must
    ///   reference this log. (Phase 1A: single-log scope. Federation
    ///   in Phase 1D.)
    pub fn new(
        trusted_roots: Vec<TrustedRoot>,
        status_provider: Arc<dyn StatusBucketProvider>,
        sth_cache: Arc<dyn STHCache>,
        rekor_log_id: LogId,
    ) -> Self {
        debug_assert!(
            !trusted_roots.is_empty(),
            "Verifier::new called with empty trusted_roots: every verify() call will fail \
             ChainBreak until at least one TrustedRoot is added. Disable this assert if you \
             genuinely want a chain-only deployment.",
        );
        Self {
            policy_context: Arc::new(()),
            audience: None,
            trusted_roots,
            status_provider,
            status_max_age_ms: u64::MAX,
            disaster_mode: false,
            sth_cache,
            rekor_log_id,
            #[cfg(feature = "durable-status")]
            root_lineage: None,
        }
    }

    /// Require one independently configured audience for all logged membership
    /// authority. Cached authentication under an earlier policy cannot be reused.
    pub fn with_admission_audience(&self, audience: AdmissionAudience) -> Self {
        let mut verifier = self.clone();
        verifier.audience = Some(audience);
        verifier.policy_context = Arc::new(());
        verifier
    }

    /// The independently configured deployment for membership authority.
    pub fn admission_audience(&self) -> Option<&AdmissionAudience> {
        self.audience.as_ref()
    }

    /// The configured checkpoint identity, independent of supplied receipts.
    pub fn checkpoint_log_id(&self) -> LogId {
        self.rekor_log_id
    }

    /// Retain the configured authority sources and select local Disaster Mode
    /// lookups. Earlier decisions belong to the original verifier instance.
    pub fn for_disaster_mode(&self) -> Self {
        let mut verifier = self.clone();
        verifier.disaster_mode = true;
        verifier.policy_context = Arc::new(());
        verifier
    }

    /// Whether this verifier has been explicitly selected for Disaster Mode.
    pub fn is_disaster_mode(&self) -> bool {
        self.disaster_mode
    }

    /// Check whether a replacement verifier retains the deployment, authority
    /// pins and both evidence sources and enforces the current status age
    /// limit or a stricter limit.
    pub fn preserves_authority_of(&self, current: &Self) -> bool {
        if self.audience != current.audience
            || self.trusted_roots != current.trusted_roots
            || self.rekor_log_id != current.rekor_log_id
            || !Arc::ptr_eq(&self.status_provider, &current.status_provider)
            || !Arc::ptr_eq(&self.sth_cache, &current.sth_cache)
            || self.status_max_age_ms > current.status_max_age_ms
        {
            return false;
        }
        #[cfg(feature = "durable-status")]
        match (&self.root_lineage, &current.root_lineage) {
            (Some(candidate), Some(active)) => {
                Arc::ptr_eq(&candidate.lineage, &active.lineage) && candidate.floor == active.floor
            }
            (None, None) => true,
            _ => false,
        }
        #[cfg(not(feature = "durable-status"))]
        true
    }

    /// Apply a stricter age limit measured from each status bucket's signed
    /// issue time. Previously authenticated membership belongs to the
    /// original policy and cannot be reused under this limit.
    pub fn with_status_max_age(&self, max_age_ms: NonZeroU64) -> Self {
        let mut verifier = self.clone();
        verifier.status_max_age_ms = self.status_max_age_ms.min(max_age_ms.get());
        verifier.policy_context = Arc::new(());
        verifier
    }

    /// Build a Site's admission verifier from its independently retained lineage floor.
    /// The signed status source must pin the same active Site key. Rebuild this
    /// verifier with the updated floor and status source after a cutover.
    #[cfg(feature = "durable-status")]
    pub fn from_site_root_lineage(
        lineage: Arc<Mutex<SiteRootLineage>>,
        floor: SiteRootLineageFloor,
        status_provider: Arc<dyn StatusBucketProvider>,
        sth_cache: Arc<dyn STHCache>,
    ) -> Result<Self, VerifierError> {
        let active = lineage
            .lock()
            .map_err(|_| VerifierError::RootLineageUnavailable)?
            .active_state(&floor)?;
        if status_provider.pinned_signing_key(&active.issuer) != Some(active.root.ed25519) {
            return Err(VerifierError::RootStatusPin);
        }
        let mut verifier = Self::new(
            vec![TrustedRoot {
                site: active.issuer,
                root_pubkeys: active.root,
            }],
            status_provider,
            sth_cache,
            active.log,
        );
        verifier.root_lineage = Some(SiteRootGuard { lineage, floor });
        Ok(verifier)
    }

    pub(crate) fn check_active_root(&self, now_ms: u64) -> Result<(), VerifierError> {
        #[cfg(feature = "durable-status")]
        if let Some(root) = &self.root_lineage {
            return root.check(now_ms);
        }
        #[cfg(not(feature = "durable-status"))]
        let _ = now_ms;
        Ok(())
    }

    fn admitted_validity(
        &self,
        time: DecisionTime,
        deadline: u64,
    ) -> Result<AdmissionValidity, VerifierError> {
        let validity = AdmissionValidity {
            time: DecisionValidity::new_interval(time, deadline)?,
            #[cfg(feature = "durable-status")]
            root: self.root_lineage.clone(),
        };
        #[cfg(feature = "durable-status")]
        if validity.root.is_some() {
            validity.check_interval()?;
        }
        Ok(validity)
    }

    /// Run synchronous crypto/status persistence away from production async
    /// workers. Evidence bounds precede dispatch; madsim uses the same policy
    /// inline with caller-selected memory history and virtual scheduling.
    pub async fn verify_async(&self, input: VerifierInput) -> Result<VerifiedClaim, VerifierError> {
        input.evidence.validate_limits()?;
        #[cfg(not(madsim))]
        {
            let verifier = self.clone();
            tokio::task::spawn_blocking(move || verifier.verify(input))
                .await
                .map_err(|error| {
                    if error.is_panic() {
                        VerifierError::WorkerPanicked
                    } else {
                        VerifierError::WorkerCancelled
                    }
                })?
        }
        #[cfg(madsim)]
        {
            self.verify(input)
        }
    }

    /// Verify a presentation using fresh publication for every presented
    /// federation link. Use `HttpsBundleFetcher` for direct Site pulls.
    /// Check normal authority before network requests and again after them
    /// so an expired or revoked path cannot complete during the pull.
    pub async fn verify_with_live_publication(
        &self,
        input: VerifierInput,
        fetcher: &impl BundleFetcher,
    ) -> Result<VerifiedClaim, VerifierError> {
        self.verify_publications(input, fetcher, None).await
    }

    /// Confirm at least one link live and check the remaining publications
    /// against fresh evidence from the same source. An observed removal or
    /// invalid response prevents authorization.
    pub async fn verify_with_cached_publication<F: BundleFetcher>(
        &self,
        input: VerifierInput,
        cache: &PublicationCache<F>,
    ) -> Result<VerifiedClaim, VerifierError> {
        self.verify_publications(input, cache.source(), Some(cache))
            .await
    }

    async fn verify_publications<F: BundleFetcher>(
        &self,
        input: VerifierInput,
        fetcher: &F,
        cache: Option<&PublicationCache<F>>,
    ) -> Result<VerifiedClaim, VerifierError> {
        if input.evidence.chain.is_empty() {
            return self.verify_async(input).await;
        }
        input.evidence.validate_limits()?;
        let initial = self.verify_async(input.clone()).await?;
        self.finish_publications(input, initial.valid_until(), fetcher, cache)
            .await
    }

    async fn finish_publications<F: BundleFetcher>(
        &self,
        input: VerifierInput,
        initial_deadline: u64,
        fetcher: &F,
        cache: Option<&PublicationCache<F>>,
    ) -> Result<VerifiedClaim, VerifierError> {
        let mut live = false;
        let mut carriers = Vec::with_capacity(input.evidence.chain.len());
        for (hop, link) in input.evidence.chain.iter().enumerate() {
            let now = input.time.check_interval_until(initial_deadline)?;
            let issuer = XSiteTC::decode_from_envelope(&link.envelope.envelope)?.issuer;
            let carrier = link.envelope.encode()?;
            let publication_error = |source| VerifierError::ChainPublicationFetch { hop, source };
            if let Some(cache) = cache {
                let cached = cache
                    .cached_match(&issuer, &carrier, now)
                    .map_err(publication_error)?;
                if !live || !cached {
                    match cache.pull(&issuer, &carrier, now).await {
                        Ok(true) => live = true,
                        Ok(false) => return Err(VerifierError::ChainPublicationMismatch { hop }),
                        Err(DiscoveryError::PublicationUnavailable { .. }) if cached => {}
                        Err(source) => return Err(publication_error(source)),
                    }
                }
                carriers.push((issuer, carrier));
            } else {
                let bundle = fetcher.fetch(&issuer).await.map_err(publication_error)?;
                if !bundle_matches(&bundle, &issuer, &carrier) {
                    return Err(VerifierError::ChainPublicationMismatch { hop });
                }
                live = true;
            }
        }
        if !live {
            return Err(VerifierError::NoLiveChainPublication);
        }

        let result = self
            .verify_async(input)
            .await?
            .restrict_valid_until(initial_deadline)?;
        if let Some(cache) = cache {
            let now = result.check_interval()?;
            if let Some(hop) = cache
                .first_missing(&carriers, now)
                .map_err(VerifierError::ChainPublicationCache)?
            {
                return Err(VerifierError::ChainPublicationMismatch { hop });
            }
        }
        Ok(result)
    }

    /// Verify a credential presentation. Ordered 8-step pipeline;
    /// each step short-circuits with one of ~20 discriminated
    /// `VerifierError` variants per L11:
    ///
    /// 1. **Envelope decode.** `LoggedEnvelope44::decode` enforces L4
    ///    stripping defence + L7 size caps + detached-payload
    ///    rejection. → [`VerifierError::EnvelopeDecode`].
    /// 2. **Claim decode.** `MemberVC::decode_from_envelope` extracts
    ///    typed fields, enforces L7 caps, and (per ADR-0014) checks
    ///    L15 at the decode boundary. → [`VerifierError::CredentialDecode`]
    ///    (a thumbprint mismatch surfaces here as the underlying
    ///    `CredentialError`).
    /// 3. **Temporal validity.** `now ∈ [valid_from, valid_until]`. →
    ///    [`VerifierError::NotYetValid`] /
    ///    [`VerifierError::Expired`].
    /// 4. **Chain walk.** If the issuer is a trusted root, skip;
    ///    otherwise walk the presented X-Site TC chain, enforcing
    ///    composition + signatures + L8 subset + temporal at each
    ///    hop. Each hop's TC is decoded from its signed envelope
    ///    (see `verifier::chain` binding discipline). →
    ///    [`VerifierError::ChainBreak`] /
    ///    [`VerifierError::ChainTooLong`] /
    ///    [`VerifierError::ChainDecode`] /
    ///    [`VerifierError::ChainDiscontinuity`] /
    ///    [`VerifierError::ChainSignature`] /
    ///    [`VerifierError::L8SubsetViolation`] /
    ///    [`VerifierError::ChainTemporal`].
    /// 5. **Issuer pubkey authentication.** The credential's
    ///    `subject_keys` field carries the *subject's* keys; the
    ///    issuer's keys come from either the trusted-root entry (no
    ///    chain) or the chain's final hop's
    ///    `subject_root_pubkeys`. Authenticate the envelope's
    ///    hybrid signature against those keys. →
    ///    [`VerifierError::HybridVerify`] /
    ///    [`VerifierError::IssuerPubkeysUnauthenticated`].
    /// 6. **Status bucket lookup.** Fetch the issuer's status bucket,
    ///    require the expected issuer, and check that
    ///    `claim.status_list_ref.bucket_index` is unset. →
    ///    [`VerifierError::StatusFetch`] /
    ///    [`VerifierError::StatusBucket`] /
    ///    [`VerifierError::Revoked`].
    ///    Every authenticated chain link also requires its own status
    ///    check; failures retain the hop in `ChainStatusFetch`,
    ///    `ChainStatusBucket`, or `ChainRevoked` (ADR-0095).
    /// 7. **Rekor inclusion.** Verify the credential's and every link's
    ///    detached content-bound receipt against the cached checkpoint for the pinned
    ///    log. → [`VerifierError::Rekor`] /
    ///    [`VerifierError::Proof`].
    /// 8. **Capability match.** Confirm `required_capability ∈
    ///    effective_capabilities`. →
    ///    [`VerifierError::CapabilityNotGranted`].
    pub fn verify(&self, input: VerifierInput) -> Result<VerifiedClaim, VerifierError> {
        let member = self.authenticate_member(&input.evidence, input.time)?;
        if !member
            .effective_capabilities
            .contains(&input.required_capability)
        {
            return Err(VerifierError::CapabilityNotGranted(
                input.required_capability,
            ));
        }
        Ok(VerifiedClaim {
            known_status: member.known_status,
            validity: member.validity,
            issuer: member.claim.issuer.clone(),
            claim: member.claim,
            effective_capabilities: member.effective_capabilities,
        })
    }

    /// Full shared authentication pipeline: hybrid signatures, L15 binding,
    /// validity, current configured status, receipts, TC/Group transitivity
    /// and effective capability composition. Does not authorize a scope.
    pub fn authenticate_member(
        &self,
        evidence: &MembershipEvidence,
        time: DecisionTime,
    ) -> Result<AuthenticatedMembership, VerifierError> {
        let cache = self.sth_cache.as_ref();
        let receipts = if self.disaster_mode {
            ReceiptPolicy::Disaster(cache)
        } else {
            ReceiptPolicy::Cached(cache)
        };
        self.authenticate_member_with_receipts(evidence, time, receipts)
    }

    fn authenticate_signed_membership(
        &self,
        evidence: &MembershipEvidence,
        now: TimeInterval,
    ) -> Result<SignedMembership, VerifierError> {
        self.check_active_root(now.earliest_ms())?;
        evidence.validate_limits()?;
        // Step 1 + 2: re-run envelope decode on the caller-provided
        // typed value, then extract the claim. The re-encode-decode
        // round-trip is deliberate: `LoggedEnvelope44` exposes a
        // public `payload: Vec<u8>` field, so a literal-constructed
        // value can bypass the L4 stripping / L7 size-cap /
        // detached-payload rejection that `decode` enforces. The
        // round-trip forces those checks to run on every verify
        // call regardless of how the caller built the value.
        let logged = LoggedEnvelope44::decode(&evidence.envelope.encode()?)?;
        let envelope = &logged.envelope;
        let claim = MemberVC::decode_from_envelope(envelope)?;

        // Step 3: temporal validity.
        if now.earliest_ms() < claim.valid_from {
            return Err(VerifierError::NotYetValid {
                now: now.earliest_ms(),
                valid_from: claim.valid_from,
            });
        }
        if now.latest_ms() > claim.valid_until {
            return Err(VerifierError::Expired {
                now: now.latest_ms(),
                valid_until: claim.valid_until,
            });
        }

        // Cap presented Delta + Group counts (L7). Catch oversize
        // input before any decode work runs.
        if evidence.active_deltas.len() > super::MAX_PRESENTED_DELTAS {
            return Err(VerifierError::TooManyPresented {
                kind: "active_deltas",
                count: evidence.active_deltas.len(),
            });
        }
        if evidence.federation_groups.len() > super::MAX_PRESENTED_GROUPS {
            return Err(VerifierError::TooManyPresented {
                kind: "federation_groups",
                count: evidence.federation_groups.len(),
            });
        }

        // Step 4: identify the issuer's authenticating pubkeys
        // **and** the issuer's authority ceiling — the upper bound
        // on what the issuer is allowed to grant. For a direct-trust
        // issuer, that's `None` (a trusted root has unbounded
        // authority). For a chained issuer, it's the chain-tail
        // `recognised_capabilities` (L8: the chain tail recognises
        // ≤ the chain root's caps; the issuer cannot grant outside).
        //
        // The ceiling is later applied AFTER Delta application so
        // a Delta cannot widen scope past the chain bound.
        let (issuer_pubkeys, effective_caps, chain_outcome): (
            KeySetBytes,
            ScopeSet,
            Option<ChainOutcome>,
        ) = if let Some(root) = self.trusted_roots.iter().find(|r| r.site == claim.issuer) {
            if !evidence.chain.is_empty() {
                return Err(VerifierError::UnusedDirectTrustChain);
            }
            // Direct trust. Capabilities are whatever the credential
            // itself declares; no chain ceiling.
            (root.root_pubkeys.clone(), claim.capabilities.clone(), None)
        } else if evidence.chain.is_empty() {
            // Issuer not directly trusted AND no chain presented.
            return Err(VerifierError::ChainBreak(format!(
                "issuer {} not directly trusted and no chain presented",
                claim.issuer.as_str()
            )));
        } else {
            let outcome: ChainOutcome = walk_chain_interval(
                &evidence.chain,
                &self.trusted_roots,
                now,
                admission_context(CosePurpose::XSiteTrust, self.audience.as_ref()),
            )?;
            if outcome.issuer != claim.issuer {
                return Err(VerifierError::ChainBreak(format!(
                    "chain tail subject {} != credential issuer {}",
                    outcome.issuer.as_str(),
                    claim.issuer.as_str()
                )));
            }
            // Chain-derived effective capabilities are the
            // intersection of (chain's recognised caps) with
            // (credential's declared caps). A credential cannot
            // grant more than the chain recognises.
            let intersected = outcome
                .effective_capabilities
                .intersect(&claim.capabilities);
            // Retain the chain-tail caps as the issuer's authority
            // ceiling so post-Delta widening is bounded by L8.
            (
                outcome.issuer_root_pubkeys.clone(),
                intersected,
                Some(outcome),
            )
        };

        // Step 5: verify the credential's hybrid signature against
        // the identified issuer pubkeys. The signature is over the
        // L25 domain-separated signing input (ADR-0033). Pubkey-decode
        // failures are surfaced as `IssuerPubkeysUnauthenticated` per
        // L11 — "we don't recognise these keys" is structurally
        // distinct from "the math didn't add up."

        (envelope)
            .verify_bytes(
                admission_context(CosePurpose::MemberVc, self.audience.as_ref()),
                &issuer_pubkeys.ed25519,
                &issuer_pubkeys.mldsa,
            )
            .map_err(|e| match e {
                prudent_core::codec::cose::EnvelopeError::KeyDecode { .. } => {
                    VerifierError::IssuerPubkeysUnauthenticated
                }
                prudent_core::codec::cose::EnvelopeError::Verify(v) => {
                    VerifierError::HybridVerify(v)
                }
                e => VerifierError::EnvelopeDecode(e),
            })?;

        Ok(SignedMembership {
            logged,
            claim,
            issuer_pubkeys,
            effective_capabilities: effective_caps,
            chain: chain_outcome,
        })
    }

    fn authenticate_member_with_receipts(
        &self,
        evidence: &MembershipEvidence,
        time: DecisionTime,
        policy: ReceiptPolicy<'_>,
    ) -> Result<AuthenticatedMembership, VerifierError> {
        let now = time.interval()?;
        let mut receipts = ReceiptChecks {
            policy,
            audience: self.audience.as_ref(),
            log: self.rekor_log_id,
            time: &time,
        };
        let SignedMembership {
            logged,
            claim,
            issuer_pubkeys,
            effective_capabilities: effective_caps,
            chain: chain_outcome,
        } = self.authenticate_signed_membership(evidence, now)?;
        let mut authority_valid_until = claim.valid_until;

        // Step 6: status bucket check.
        let mut statuses = StatusChecks::new(self.status_provider.as_ref(), time.clone())
            .with_max_age(self.status_max_age_ms)
            .retained_only(self.disaster_mode);
        let revoked = statuses
            .is_revoked(&claim.issuer, &claim.status_list_ref)
            .map_err(|error| match error {
                StatusCheckError::Time(source) => VerifierError::DecisionTime(source),
                StatusCheckError::Fetch(source) => VerifierError::StatusFetch(source),
                StatusCheckError::Bucket(source) => VerifierError::StatusBucket(source),
            })?;
        if revoked {
            return Err(VerifierError::Revoked {
                bucket_url: claim.status_list_ref.bucket_url.clone(),
                bucket_index: claim.status_list_ref.bucket_index,
            });
        }

        // Detached receipt binds the exact signed artifact and authenticated issuer.
        authority_valid_until = authority_valid_until.min(receipts.check(
            &logged,
            CosePurpose::MemberVc,
            &issuer_pubkeys,
        )?);
        // The chain walk authenticates each hop's signing keys; every hop must
        // also carry a content-bound receipt under those exact keys.
        if let Some(outcome) = &chain_outcome {
            let mut keys = self
                .trusted_roots
                .iter()
                .find(|root| outcome.anchor == root.site)
                .ok_or(VerifierError::IssuerPubkeysUnauthenticated)?
                .root_pubkeys
                .clone();
            for (hop, link) in evidence.chain.iter().enumerate() {
                let tc = XSiteTC::decode_from_envelope(&link.envelope.envelope)
                    .map_err(|source| VerifierError::ChainDecode { hop, source })?;
                authority_valid_until = authority_valid_until.min(tc.valid_until);
                // Signature/continuity/L8 were already verified by walk_chain.
                // Every link's continued recognition is a separate status gate.
                let revoked = statuses
                    .is_revoked(&tc.issuer, &tc.status_list_ref)
                    .map_err(|error| match error {
                        StatusCheckError::Time(source) => VerifierError::DecisionTime(source),
                        StatusCheckError::Fetch(source) => {
                            VerifierError::ChainStatusFetch { hop, source }
                        }
                        StatusCheckError::Bucket(source) => {
                            VerifierError::ChainStatusBucket { hop, source }
                        }
                    })?;
                if revoked {
                    return Err(VerifierError::ChainRevoked {
                        hop,
                        bucket_url: tc.status_list_ref.bucket_url,
                        bucket_index: tc.status_list_ref.bucket_index,
                    });
                }
                authority_valid_until = authority_valid_until.min(receipts.check(
                    &link.envelope,
                    CosePurpose::XSiteTrust,
                    &keys,
                )?);
                keys = tc.subject_root_pubkeys;
            }
        }

        // Step 8a: Capability Delta application (Phase 1B.0).
        // Deltas apply FIRST, against the chain-/issuer-bounded
        // effective set, because Delta semantics are "the issuing
        // Site re-adjusts scope it already granted." `apply_deltas`
        // can re-add scopes via `union(added)` — that's allowed
        // because the Delta is itself signed by the same Site whose
        // capabilities `effective_caps` already reflects.
        //
        // Decode + verify each delta envelope against the credential
        // issuer's pubkeys (must be the same Site that issued the
        // credential per the locked Phase 1B.0 discipline). Apply
        // `(base ∪ added) \ removed` in valid_from order.
        let deltas = self.decode_and_verify_deltas(
            &evidence.active_deltas,
            &claim,
            &issuer_pubkeys,
            &mut statuses,
            &mut receipts,
            &mut authority_valid_until,
        )?;
        let effective_caps = apply_deltas(&effective_caps, &deltas);

        // Step 8b: Re-bound by the chain-tail authority ceiling. A
        // chained issuer cannot grant scopes outside what its chain
        // recognises (L8). `apply_deltas` can re-add scopes via
        // `union(added)`; that's fine relative to the credential's
        // own `claim.capabilities` (Deltas are authoritative for the
        // issuer) but NOT relative to the chain. The intersection
        // here re-asserts L8 over the post-Delta set. Direct-trust
        // issuers have no chain ceiling (unbounded authority).
        let effective_caps = match &chain_outcome {
            Some(outcome) => effective_caps.intersect(&outcome.effective_capabilities),
            None => effective_caps,
        };

        // Step 8c: Federation Group intersection (Phase 1B.0).
        // Applicable presented groups apply LAST as a ceiling for this
        // authorization path. This is not a global restriction on omitted
        // evidence or other independently authorized paths (ADR-0096).
        // Apply AFTER Steps 8a/8b so neither a
        // Delta nor a chain-derived re-bound can re-add scope that a
        // group has restricted.
        //
        // Decode + verify each group envelope against the group
        // admin's pubkeys (which must be a trusted root), then enforce its
        // current status and content receipt. Invalid evidence is an error.
        let groups = self.decode_and_verify_groups(
            &evidence.federation_groups,
            now,
            &mut statuses,
            &mut receipts,
            &mut authority_valid_until,
        )?;
        if let Some(outcome) = &chain_outcome {
            // A single authenticated group must cover this entire path; a union
            // of partial declarations cannot confer transitive authority.
            if outcome.path_sites.len() > 2
                && !groups.iter().any(|group| {
                    group.issuer == outcome.anchor
                        && outcome
                            .path_sites
                            .iter()
                            .all(|site| group.member_sites.contains(site))
                })
            {
                return Err(VerifierError::TransitivityNotAuthorized {
                    anchor: outcome.anchor.clone(),
                    issuer: outcome.issuer.clone(),
                });
            }
        }
        let effective_caps = expand_groups(
            &claim.issuer,
            &effective_caps,
            &groups,
            &self.trusted_roots,
            now.earliest_ms(),
        );

        authority_valid_until = deltas
            .iter()
            .map(|d| d.valid_until)
            .chain(groups.iter().map(|g| g.valid_until))
            .fold(authority_valid_until, u64::min);
        authority_valid_until = authority_valid_until.min(statuses.valid_until());
        let known_status = statuses
            .into_known_references()
            .map_err(VerifierError::KnownStatusRejected)?;
        authority_valid_until =
            self.check_known_authority(&known_status, &time, authority_valid_until)?;
        Ok(AuthenticatedMembership {
            credential_digest: MemberCredentialDigest::from_envelope(&logged.envelope)?,
            claim,
            effective_capabilities: effective_caps,
            authority_valid_until,
            authenticated_at: time
                .check_interval_until(authority_valid_until)?
                .latest_ms(),
            validity: self.admitted_validity(time, authority_valid_until)?,
            context: self.policy_context.clone(),
            known_status,
        })
    }

    fn check_known_authority(
        &self,
        references: &KnownStatusReferences,
        time: &DecisionTime,
        original_deadline: u64,
    ) -> Result<u64, VerifierError> {
        let local = self
            .status_provider
            .check_known(references, time.interval()?.earliest_ms())
            .map_err(VerifierError::KnownStatusRejected)?;
        let deadline = original_deadline.min(local.valid_until());
        time.check_interval_until(deadline)?;
        Ok(deadline)
    }

    /// Verify credential-bound liveness for a member previously authenticated
    /// under this same policy instance (clones share its context). The cached
    /// authentication may predate an outage. Usable expiry is bounded by its
    /// authority ceiling and the signed RAC. Clock regression fails closed.
    ///
    /// Recheck retained local revocations and restrictive status expiry without
    /// a remote fetch. This returns no application scope grant or continuing
    /// session authorization; full outage policy remains #63/#80/#72.
    pub fn verify_rac(
        &self,
        rac_envelope: &prudent_core::codec::cose_sign1::Ed25519Envelope,
        member: &AuthenticatedMembership,
        expected_issuer_did: &DidUri,
        time: DecisionTime,
    ) -> Result<VerifiedRac, VerifierError> {
        let audience = self
            .admission_audience()
            .ok_or(VerifierError::RacDeploymentPolicy)?;
        let now = time.interval()?;
        member.validity.check_interval()?;
        if rac_envelope.payload.len() > prudent_core::reaffirmation::MAX_REAFFIRM_MESSAGE_BYTES {
            return Err(VerifierError::EvidenceTooLarge("RAC payload"));
        }
        // Re-decode for L7 + canonical-form discipline.
        let env = prudent_core::codec::cose_sign1::Ed25519Envelope::decode(
            &rac_envelope.encode().map_err(VerifierError::CoseSign1)?,
        )
        .map_err(VerifierError::CoseSign1)?;
        let rac = prudent_core::credentials::Rac::decode_from_envelope(&env)?;
        // Cross-checks.
        if !Arc::ptr_eq(&member.context, &self.policy_context) {
            return Err(VerifierError::MembershipContextMismatch);
        }
        if now.earliest_ms() < member.authenticated_at
            || now.latest_ms() >= member.authority_valid_until
        {
            return Err(VerifierError::RacAuthorityTime);
        }
        if rac.credential_digest != member.credential_digest {
            return Err(VerifierError::RacWrongCredential);
        }
        if rac.vc_id_ref != member.claim.vc_id {
            return Err(VerifierError::RacWrongVcId);
        }
        if &rac.issuer_did != expected_issuer_did {
            return Err(VerifierError::RacIssuerMismatch {
                expected: expected_issuer_did.as_str().to_string(),
                actual: rac.issuer_did.as_str().to_string(),
            });
        }
        if now.latest_ms() >= rac.valid_until {
            return Err(VerifierError::RacExpired {
                now: now.latest_ms(),
                valid_until: rac.valid_until,
            });
        }
        if now.earliest_ms() < rac.issued_at {
            return Err(VerifierError::RacNotYetValid {
                now: now.earliest_ms(),
                issued_at: rac.issued_at,
            });
        }
        // Look up issuer root key.
        let root = self
            .trusted_roots
            .iter()
            .find(|r| &r.site == expected_issuer_did)
            .ok_or(VerifierError::IssuerPubkeysUnauthenticated)?;
        let pk = ed25519_dalek::VerifyingKey::from_bytes(&root.root_pubkeys.ed25519)
            .map_err(|_| VerifierError::IssuerPubkeysUnauthenticated)?;
        env.verify(audience.context(CosePurpose::Reaffirmation), &pk)
            .map_err(VerifierError::CoseSign1)?;
        let valid_until = self.check_known_authority(
            &member.known_status,
            &time,
            rac.valid_until.min(member.authority_valid_until),
        )?;
        member.validity.check_interval()?;
        let validity = self.admitted_validity(time, valid_until)?;
        validity.check_interval()?;
        Ok(VerifiedRac {
            validity,
            claim: rac,
        })
    }

    /// Dispatch local durable-history reads away from production async workers.
    /// The returned result describes the worker's local snapshot; later status
    /// updates require consumer renewal/withdrawal, not `check_time()` alone.
    pub async fn verify_rac_async(
        &self,
        rac_envelope: prudent_core::codec::cose_sign1::Ed25519Envelope,
        member: Arc<AuthenticatedMembership>,
        expected_issuer_did: DidUri,
        time: DecisionTime,
    ) -> Result<VerifiedRac, VerifierError> {
        if rac_envelope.payload.len() > prudent_core::reaffirmation::MAX_REAFFIRM_MESSAGE_BYTES {
            return Err(VerifierError::EvidenceTooLarge("RAC payload"));
        }
        time.interval()?;
        #[cfg(not(madsim))]
        let result = {
            let verifier = self.clone();
            let cached = member.clone();
            tokio::task::spawn_blocking(move || {
                verifier.verify_rac(&rac_envelope, &cached, &expected_issuer_did, time)
            })
            .await
            .map_err(|error| {
                if error.is_panic() {
                    VerifierError::WorkerPanicked
                } else {
                    VerifierError::WorkerCancelled
                }
            })??
        };
        #[cfg(madsim)]
        let result = self.verify_rac(&rac_envelope, &member, &expected_issuer_did, time)?;
        result.check_time()?;
        member.validity.check_interval()?;
        Ok(result)
    }

    /// Decode + verify the presented FederationGroup envelopes.
    /// Authenticate all presented groups, including validity, status/issuer
    /// binding and private content receipts. Never silently discard failures.
    fn decode_and_verify_groups(
        &self,
        envelopes: &[LoggedEnvelope44],
        now: TimeInterval,
        statuses: &mut StatusChecks<'_>,
        receipts: &mut ReceiptChecks<'_>,
        deadline: &mut u64,
    ) -> Result<Vec<FederationGroup>, VerifierError> {
        let mut out = Vec::with_capacity(envelopes.len());
        for env in envelopes {
            // Re-encode/decode for L4 + L7 discipline (matches the
            // step-1 round-trip in `verify`).
            let logged = LoggedEnvelope44::decode(&env.encode()?)?;
            let env = &logged.envelope;
            let group = FederationGroup::decode_from_envelope(env)
                .map_err(VerifierError::FederationGroupDecode)?;
            // Only configured trusted administrators can authorize a group.
            let Some(admin) = self.trusted_roots.iter().find(|r| r.site == group.issuer) else {
                return Err(VerifierError::FederationGroupUntrusted {
                    group_id: group.group_id,
                });
            };
            // Reject invalid evidence before it can disappear from composition.
            if now.earliest_ms() < group.valid_from || now.latest_ms() > group.valid_until {
                return Err(VerifierError::FederationGroupTemporal {
                    group_id: group.group_id,
                });
            }
            // Signature must verify against the group admin's pubkeys,
            // over the L25 domain-separated signing input (ADR-0033).

            (env)
                .verify_bytes(
                    admission_context(CosePurpose::FederationGroup, self.audience.as_ref()),
                    &admin.root_pubkeys.ed25519,
                    &admin.root_pubkeys.mldsa,
                )
                .map_err(|_| VerifierError::FederationGroupSignature {
                    group_id: group.group_id,
                })?;
            let group_id = group.group_id;
            let revoked = statuses
                .is_revoked(&group.issuer, &group.status_list_ref)
                .map_err(|error| match error {
                    StatusCheckError::Time(source) => VerifierError::DecisionTime(source),
                    StatusCheckError::Fetch(source) => {
                        VerifierError::FederationGroupStatusFetch { group_id, source }
                    }
                    StatusCheckError::Bucket(source) => {
                        VerifierError::FederationGroupStatusBucket { group_id, source }
                    }
                })?;
            if revoked {
                return Err(VerifierError::FederationGroupRevoked { group_id });
            }
            *deadline = (*deadline).min(receipts.check(
                &logged,
                CosePurpose::FederationGroup,
                &admin.root_pubkeys,
            )?);
            out.push(group);
        }
        Ok(out)
    }

    /// Decode + verify the presented Capability Delta envelopes
    /// against the credential's issuer pubkeys. Deltas not targeting
    /// THIS VC (wrong `vc_id_ref`) or issued by a different Site
    /// surface as discriminated errors. Temporally-invalid Deltas
    /// also error so the caller knows their input was stale.
    fn decode_and_verify_deltas(
        &self,
        envelopes: &[LoggedEnvelope44],
        base: &MemberVC,
        issuer_pubkeys: &KeySetBytes,
        statuses: &mut StatusChecks<'_>,
        receipts: &mut ReceiptChecks<'_>,
        deadline: &mut u64,
    ) -> Result<Vec<CapabilityDelta>, VerifierError> {
        let now = receipts.time.interval()?;
        let mut out = Vec::with_capacity(envelopes.len());
        for env in envelopes {
            let logged = LoggedEnvelope44::decode(&env.encode()?)?;
            let env = &logged.envelope;
            let delta =
                CapabilityDelta::decode_from_envelope(env).map_err(VerifierError::DeltaDecode)?;
            if delta.vc_id_ref != base.vc_id {
                return Err(VerifierError::DeltaWrongVcId {
                    delta_id: delta.delta_id,
                });
            }
            if delta.issuer != base.issuer {
                return Err(VerifierError::DeltaIssuerMismatch {
                    delta_id: delta.delta_id,
                });
            }
            if now.earliest_ms() < delta.valid_from || now.latest_ms() > delta.valid_until {
                return Err(VerifierError::DeltaTemporal {
                    delta_id: delta.delta_id,
                });
            }

            (env)
                .verify_bytes(
                    admission_context(CosePurpose::CapabilityDelta, self.audience.as_ref()),
                    &issuer_pubkeys.ed25519,
                    &issuer_pubkeys.mldsa,
                )
                .map_err(|_| VerifierError::DeltaSignature {
                    delta_id: delta.delta_id,
                })?;
            let delta_id = delta.delta_id;
            let revoked = statuses
                .is_revoked(&delta.issuer, &delta.status_list_ref)
                .map_err(|error| match error {
                    StatusCheckError::Time(source) => VerifierError::DecisionTime(source),
                    StatusCheckError::Fetch(source) => {
                        VerifierError::DeltaStatusFetch { delta_id, source }
                    }
                    StatusCheckError::Bucket(source) => {
                        VerifierError::DeltaStatusBucket { delta_id, source }
                    }
                })?;
            if revoked {
                return Err(VerifierError::DeltaRevoked { delta_id });
            }
            *deadline = (*deadline).min(receipts.check(
                &logged,
                CosePurpose::CapabilityDelta,
                issuer_pubkeys,
            )?);
            out.push(delta);
        }
        Ok(out)
    }
}
