//! `Verifier::verify` orchestrator: an 8-step state machine that
//! turns a presented `LoggedEnvelope44` + optional X-Site TC chain
//! into either an accepted `VerifiedClaim` or a discriminated
//! `VerifierError`.
//!
//! The whole pipeline is synchronous + side-effect-free given a
//! pre-warmed `STHCache` and `StatusBucketProvider`. The HTTP-bearing
//! refresh paths (`DidResolver::resolve`, `RekorClient::refresh_sth`,
//! and the production status-bucket fetcher) are the verifier
//! caller's responsibility — typically pre-walked before `verify` is
//! invoked, as in the 1A.5 wiremock surface.

use std::collections::{hash_map::Entry, HashMap};
use std::sync::Arc;

use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::codec::CosePurpose;
use prudent_core::credentials::capability_delta::apply_deltas;
use prudent_core::credentials::{CapabilityDelta, DidUri, FederationGroup, MemberVC, XSiteTC};
use prudent_core::identity::KeySetBytes;
use prudent_core::transparency::LoggedEnvelope44;

use super::chain::{walk_chain, ChainLink, ChainOutcome, TrustedRoot};
use super::error::VerifierError;
use super::federation::expand_groups;
use super::status::{StatusBucketProvider, StatusError};
use crate::transparency::{verify_content_inclusion, LogId, STHCache, STHLookup};

/// Input to a single verification call.
///
/// `envelope` carries the credential to verify. `chain` is the
/// X-Site TC chain rooting the issuer back to one of the verifier's
/// `trusted_roots`; pass an empty vec if the issuer IS a trusted
/// root (no chain needed). `required_capability` is the capability
/// the relying party wants to authorise; verification succeeds only
/// if the credential (with chain) grants it. `now_ms` is the
/// current epoch milliseconds (injectable for testing).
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
/// effective scope with the group's `unified_capabilities`. Groups
/// whose admin is not a trusted root are silently skipped (the
/// verifier cannot authenticate them).
pub struct VerifierInput {
    pub envelope: LoggedEnvelope44,
    pub chain: Vec<ChainLink>,
    pub required_capability: Scope,
    pub now_ms: u64,
    /// Phase 1B.0: Capability Deltas the caller wants applied.
    pub active_deltas: Vec<LoggedEnvelope44>,
    /// Phase 1B.0: Federation Groups the caller wants considered.
    pub federation_groups: Vec<LoggedEnvelope44>,
}

impl VerifierInput {
    /// Convenience constructor for the simple case — no Deltas, no
    /// Federation Groups, no chain. Matches the pre-1B.0 ergonomics.
    pub fn new(envelope: LoggedEnvelope44, required_capability: Scope, now_ms: u64) -> Self {
        Self {
            envelope,
            chain: vec![],
            required_capability,
            now_ms,
            active_deltas: vec![],
            federation_groups: vec![],
        }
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
}

/// State the verifier carries across calls.
#[derive(Clone)]
pub struct Verifier {
    trusted_roots: Vec<TrustedRoot>,
    status_provider: Arc<dyn StatusBucketProvider>,
    sth_cache: Arc<dyn STHCache>,
    rekor_log_id: LogId,
}

impl Verifier {
    /// Borrow the configured trusted-roots set. Used by Phase 1B.5
    /// disaster-issued verification (`verify_disaster_issued`).
    pub fn trusted_roots(&self) -> &[TrustedRoot] {
        &self.trusted_roots
    }

    /// Crate-internal helper: flip the verifier's STH cache into
    /// Disaster Mode after a fully-verified disaster issuance.
    ///
    /// `pub(crate)` not `pub`: pre-1B.5-follow-up the verifier
    /// exposed a `pub fn sth_cache() -> &dyn STHCache` accessor and
    /// the disaster-mode flip happened through it, which meant any
    /// caller holding a `&Verifier` could drive the process-global
    /// flip without ever producing a valid disaster credential. The
    /// follow-up routes the flip through this helper so the only
    /// path is `verify_disaster_issued() → flip(...) → set_disaster_mode(true)`.
    /// External callers that need to read STH cache state for
    /// diagnostics should construct the cache themselves and clone
    /// the `Arc` before handing it to the verifier.
    pub(crate) fn flip_disaster_mode_after_verified_issuance(&self) {
        self.sth_cache.set_disaster_mode(true);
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
    ///   re-checking the signature here).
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
            trusted_roots,
            status_provider,
            sth_cache,
            rekor_log_id,
        }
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
        // Step 1 + 2: re-run envelope decode on the caller-provided
        // typed value, then extract the claim. The re-encode-decode
        // round-trip is deliberate: `LoggedEnvelope44` exposes a
        // public `payload: Vec<u8>` field, so a literal-constructed
        // value can bypass the L4 stripping / L7 size-cap /
        // detached-payload rejection that `decode` enforces. The
        // round-trip forces those checks to run on every verify
        // call regardless of how the caller built the value.
        let logged = LoggedEnvelope44::decode(&input.envelope.encode()?)?;
        let envelope = &logged.envelope;
        let claim = MemberVC::decode_from_envelope(envelope)?;

        // Step 3: temporal validity.
        if input.now_ms < claim.valid_from {
            return Err(VerifierError::NotYetValid {
                now: input.now_ms,
                valid_from: claim.valid_from,
            });
        }
        if input.now_ms > claim.valid_until {
            return Err(VerifierError::Expired {
                now: input.now_ms,
                valid_until: claim.valid_until,
            });
        }

        // Cap presented Delta + Group counts (L7). Catch oversize
        // input before any decode work runs.
        if input.active_deltas.len() > super::MAX_PRESENTED_DELTAS {
            return Err(VerifierError::TooManyPresented {
                kind: "active_deltas",
                count: input.active_deltas.len(),
            });
        }
        if input.federation_groups.len() > super::MAX_PRESENTED_GROUPS {
            return Err(VerifierError::TooManyPresented {
                kind: "federation_groups",
                count: input.federation_groups.len(),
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
        let (issuer_pubkeys, effective_caps, chain_ceiling): (
            KeySetBytes,
            ScopeSet,
            Option<ScopeSet>,
        ) = if let Some(root) = self.trusted_roots.iter().find(|r| r.site == claim.issuer) {
            // Direct trust. Capabilities are whatever the credential
            // itself declares; no chain ceiling.
            (root.root_pubkeys.clone(), claim.capabilities.clone(), None)
        } else if input.chain.is_empty() {
            // Issuer not directly trusted AND no chain presented.
            return Err(VerifierError::ChainBreak(format!(
                "issuer {} not directly trusted and no chain presented",
                claim.issuer.as_str()
            )));
        } else {
            let outcome: ChainOutcome =
                walk_chain(&input.chain, &self.trusted_roots, input.now_ms)?;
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
                outcome.issuer_root_pubkeys,
                intersected,
                Some(outcome.effective_capabilities),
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
                prudent_core::codec::CosePurpose::MemberVc,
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

        // Step 6: status bucket check.
        let bucket = self.fetch_status_bucket(&claim.issuer, &claim.status_list_ref.bucket_url)?;
        let decompressed = bucket.decompress()?;
        if decompressed.is_revoked(claim.status_list_ref.bucket_index)? {
            return Err(VerifierError::Revoked {
                bucket_url: claim.status_list_ref.bucket_url.clone(),
                bucket_index: claim.status_list_ref.bucket_index,
            });
        }

        // Detached receipt binds the exact signed artifact and authenticated issuer.
        self.verify_receipt(
            &logged,
            CosePurpose::MemberVc,
            &issuer_pubkeys,
            input.now_ms,
        )?;
        // The chain walk authenticates each hop's signing keys; every hop must
        // also carry a content-bound receipt under those exact keys.
        if chain_ceiling.is_some() {
            // At most MAX_CHAIN_HOPS + 1 entries. Authenticate/decompress a
            // shared URL once in this call, but bind its issuer at every use.
            let mut statuses = HashMap::from([(
                claim.status_list_ref.bucket_url.clone(),
                (claim.issuer.clone(), decompressed),
            )]);
            let first = XSiteTC::decode_from_envelope(&input.chain[0].envelope.envelope)
                .map_err(|source| VerifierError::ChainDecode { hop: 0, source })?;
            let mut keys = self
                .trusted_roots
                .iter()
                .find(|root| first.issuer == root.site)
                .ok_or(VerifierError::IssuerPubkeysUnauthenticated)?
                .root_pubkeys
                .clone();
            for (hop, link) in input.chain.iter().enumerate() {
                let tc = XSiteTC::decode_from_envelope(&link.envelope.envelope)
                    .map_err(|source| VerifierError::ChainDecode { hop, source })?;
                // Signature/continuity/L8 were already verified by walk_chain.
                // Every link's continued recognition is a separate status gate.
                let (status_issuer, bucket) = match statuses
                    .entry(tc.status_list_ref.bucket_url.clone())
                {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        let bucket = self
                            .fetch_status_bucket(&tc.issuer, &tc.status_list_ref.bucket_url)
                            .map_err(|source| VerifierError::ChainStatusFetch { hop, source })?;
                        let issuer = bucket.issuer_did.clone();
                        let bits = bucket
                            .decompress()
                            .map_err(|source| VerifierError::ChainStatusBucket { hop, source })?;
                        entry.insert((issuer, bits))
                    }
                };
                if *status_issuer != tc.issuer {
                    return Err(VerifierError::ChainStatusFetch {
                        hop,
                        source: StatusError::IssuerMismatch {
                            expected: tc.issuer.clone(),
                            actual: status_issuer.clone(),
                        },
                    });
                }
                let revoked = bucket
                    .is_revoked(tc.status_list_ref.bucket_index)
                    .map_err(|source| VerifierError::ChainStatusBucket { hop, source })?;
                if revoked {
                    return Err(VerifierError::ChainRevoked {
                        hop,
                        bucket_url: tc.status_list_ref.bucket_url,
                        bucket_index: tc.status_list_ref.bucket_index,
                    });
                }
                self.verify_receipt(&link.envelope, CosePurpose::XSiteTrust, &keys, input.now_ms)?;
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
            &input.active_deltas,
            &claim,
            &issuer_pubkeys,
            input.now_ms,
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
        let effective_caps = match &chain_ceiling {
            Some(ceiling) => effective_caps.intersect(ceiling),
            None => effective_caps,
        };

        // Step 8c: Federation Group intersection (Phase 1B.0).
        // Groups apply LAST as a hard ceiling — a group admin's
        // `unified_capabilities` bounds what any member of the group
        // can be authorised for, regardless of what the issuing Site
        // or its Deltas claim. Apply AFTER Steps 8a/8b so neither a
        // Delta nor a chain-derived re-bound can re-add scope that a
        // group has restricted.
        //
        // Decode + verify each group envelope against the group
        // admin's pubkeys (which must be a trusted root). Groups
        // whose admin isn't a trusted root are silently skipped —
        // the verifier can't authenticate them. Per ADR-0017 /
        // locked planning decision.
        let groups = self.decode_and_verify_groups(&input.federation_groups, input.now_ms)?;
        let effective_caps = expand_groups(
            &claim.issuer,
            &effective_caps,
            &groups,
            &self.trusted_roots,
            input.now_ms,
        );

        // Step 9: capability match.
        if !effective_caps.contains(&input.required_capability) {
            return Err(VerifierError::CapabilityNotGranted(
                input.required_capability,
            ));
        }

        let issuer = claim.issuer.clone();
        Ok(VerifiedClaim {
            claim,
            effective_capabilities: effective_caps,
            issuer,
        })
    }

    /// The provider authenticates the bucket; the consumer binds its issuer to
    /// this credential. Freshness/rollback policy is separate work (#80).
    fn fetch_status_bucket(
        &self,
        expected_issuer: &DidUri,
        bucket_url: &str,
    ) -> Result<prudent_core::status_list::StatusListBucket, StatusError> {
        let bucket = self.status_provider.fetch(bucket_url)?;
        if &bucket.issuer_did != expected_issuer {
            return Err(StatusError::IssuerMismatch {
                expected: expected_issuer.clone(),
                actual: bucket.issuer_did,
            });
        }
        Ok(bucket)
    }

    /// Check the private commitment and Merkle path against independently
    /// selected, locally fresh authenticated checkpoint state.
    fn verify_receipt(
        &self,
        logged: &LoggedEnvelope44,
        purpose: CosePurpose,
        issuer: &KeySetBytes,
        now_ms: u64,
    ) -> Result<(), VerifierError> {
        let leaf = logged.expected_leaf(purpose, issuer, &self.rekor_log_id.0)?;
        let checkpoint = match self.sth_cache.lookup(&self.rekor_log_id, now_ms / 1000) {
            STHLookup::Fresh(cp) => cp,
            STHLookup::Stale => return Err(crate::transparency::RekorError::STHStale.into()),
            STHLookup::Missing => return Err(crate::transparency::RekorError::NoCachedSTH.into()),
        };
        verify_content_inclusion(&leaf, &logged.receipt.inclusion, &checkpoint)?;
        Ok(())
    }

    /// Verify a Re-Affirmation Credential as proof-of-liveness for a
    /// previously-issued Member VC (Phase 1B.1 / ADR-0018).
    ///
    /// A relying party uses this when a fresh status-list fetch isn't
    /// available — e.g., a few hours into a partition before Disaster
    /// Mode is formally declared. The RAC's 1-hour validity bounds
    /// the trust window; the site-root signature is the authenticator.
    ///
    /// Pre-conditions:
    /// - `rac_envelope` is an [`prudent_core::codec::cose_sign1::Ed25519Envelope`]
    ///   over a canonical [`prudent_core::credentials::Rac`] payload.
    /// - `expected_vc_id` is the `vc_id` of the Member VC the RP
    ///   wants liveness for.
    /// - `expected_issuer_did` is the Site DID the RP expects to have
    ///   issued the RAC. The RP looks up that Site's root Ed25519 key
    ///   from its trusted-roots set; if absent, returns
    ///   `IssuerPubkeysUnauthenticated`.
    /// - `now_ms` is the current epoch milliseconds.
    pub fn verify_rac(
        &self,
        rac_envelope: &prudent_core::codec::cose_sign1::Ed25519Envelope,
        expected_vc_id: &[u8; 16],
        expected_issuer_did: &DidUri,
        now_ms: u64,
    ) -> Result<prudent_core::credentials::Rac, VerifierError> {
        // Re-decode for L7 + canonical-form discipline (matches the
        // verify() step-1 round-trip).
        let env = prudent_core::codec::cose_sign1::Ed25519Envelope::decode(
            &rac_envelope.encode().map_err(VerifierError::CoseSign1)?,
        )
        .map_err(VerifierError::CoseSign1)?;
        let rac = prudent_core::credentials::Rac::decode_from_envelope(&env)?;
        // Cross-checks.
        if &rac.vc_id_ref != expected_vc_id {
            return Err(VerifierError::RacWrongVcId);
        }
        if &rac.issuer_did != expected_issuer_did {
            return Err(VerifierError::RacIssuerMismatch {
                expected: expected_issuer_did.as_str().to_string(),
                actual: rac.issuer_did.as_str().to_string(),
            });
        }
        if now_ms > rac.valid_until {
            return Err(VerifierError::RacExpired {
                now: now_ms,
                valid_until: rac.valid_until,
            });
        }
        if now_ms < rac.issued_at {
            return Err(VerifierError::RacNotYetValid {
                now: now_ms,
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
        // Verify over the L25 domain-separated signing input (ADR-0038).

        (env)
            .verify(prudent_core::codec::CosePurpose::Reaffirmation, &pk)
            .map_err(VerifierError::CoseSign1)?;
        Ok(rac)
    }

    /// Decode + verify the presented FederationGroup envelopes.
    /// Returns the typed values; groups whose admin isn't a trusted
    /// root are silently dropped because they're authenticated only
    /// by `expand_groups`'s own admin-must-be-trusted check.
    fn decode_and_verify_groups(
        &self,
        envelopes: &[LoggedEnvelope44],
        now_ms: u64,
    ) -> Result<Vec<FederationGroup>, VerifierError> {
        let mut out = Vec::with_capacity(envelopes.len());
        for env in envelopes {
            // Re-encode/decode for L4 + L7 discipline (matches the
            // step-1 round-trip in `verify`).
            let logged = LoggedEnvelope44::decode(&env.encode()?)?;
            let env = &logged.envelope;
            let group = FederationGroup::decode_from_envelope(env)
                .map_err(VerifierError::FederationGroupDecode)?;
            // Skip groups whose admin isn't a trusted root — we
            // can't authenticate them.
            let Some(admin) = self.trusted_roots.iter().find(|r| r.site == group.issuer) else {
                continue;
            };
            // Temporal: groups outside their validity window are
            // skipped (matches expand_groups's own check, but
            // surfacing here lets the verifier reject explicitly if
            // a future strict mode wants that).
            if now_ms < group.valid_from || now_ms > group.valid_until {
                continue;
            }
            // Signature must verify against the group admin's pubkeys,
            // over the L25 domain-separated signing input (ADR-0033).

            (env)
                .verify_bytes(
                    prudent_core::codec::CosePurpose::FederationGroup,
                    &admin.root_pubkeys.ed25519,
                    &admin.root_pubkeys.mldsa,
                )
                .map_err(|_| VerifierError::FederationGroupSignature {
                    group_id: group.group_id,
                })?;
            self.verify_receipt(
                &logged,
                CosePurpose::FederationGroup,
                &admin.root_pubkeys,
                now_ms,
            )?;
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
        now_ms: u64,
    ) -> Result<Vec<CapabilityDelta>, VerifierError> {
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
            if now_ms < delta.valid_from || now_ms > delta.valid_until {
                return Err(VerifierError::DeltaTemporal {
                    delta_id: delta.delta_id,
                });
            }

            (env)
                .verify_bytes(
                    prudent_core::codec::CosePurpose::CapabilityDelta,
                    &issuer_pubkeys.ed25519,
                    &issuer_pubkeys.mldsa,
                )
                .map_err(|_| VerifierError::DeltaSignature {
                    delta_id: delta.delta_id,
                })?;
            self.verify_receipt(
                &logged,
                CosePurpose::CapabilityDelta,
                issuer_pubkeys,
                now_ms,
            )?;
            out.push(delta);
        }
        Ok(out)
    }
}
