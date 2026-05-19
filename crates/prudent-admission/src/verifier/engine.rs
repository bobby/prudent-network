//! `Verifier::verify` orchestrator: an 8-step state machine that
//! turns a presented `HybridEnvelope44` + optional X-Site TC chain
//! into either an accepted `VerifiedClaim` or a discriminated
//! `VerifierError`.
//!
//! The whole pipeline is synchronous + side-effect-free given a
//! pre-warmed `STHCache` and `StatusBucketProvider`. The HTTP-bearing
//! refresh paths (`DidResolver::resolve`, `RekorClient::refresh_sth`,
//! and the production status-bucket fetcher) are the verifier
//! caller's responsibility — typically pre-walked before `verify` is
//! invoked, as in the 1A.5 wiremock surface.

use std::sync::Arc;

use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{DidUri, MemberVC};
use prudent_core::crypto::hybrid::{verify_hybrid_44_bytes, HybridVerifyBytesError};
use prudent_core::identity::KeySetBytes;

use super::chain::{walk_chain, ChainLink, ChainOutcome, TrustedRoot};
use super::error::VerifierError;
use super::status::StatusBucketProvider;
use crate::transparency::{
    check_proof_matches_sth, verify_inclusion_proof, LogId, STHCache, STHLookup,
};

/// Input to a single verification call.
///
/// `envelope` carries the credential to verify. `chain` is the
/// X-Site TC chain rooting the issuer back to one of the verifier's
/// `trusted_roots`; pass an empty vec if the issuer IS a trusted
/// root (no chain needed). `required_capability` is the capability
/// the relying party wants to authorise; verification succeeds only
/// if the credential (with chain) grants it. `now_ms` is the
/// current epoch milliseconds (injectable for testing).
pub struct VerifierInput {
    pub envelope: HybridEnvelope44,
    pub chain: Vec<ChainLink>,
    pub required_capability: Scope,
    pub now_ms: u64,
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
    /// - `rekor_log_id`: SHA-256 over the pinned Rekor log's public
    ///   key. All credentials presented to this verifier must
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
    /// 1. **Envelope decode.** `HybridEnvelope44::decode` enforces L4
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
    /// 6. **Status bucket lookup.** Fetch the issuer's status bucket
    ///    via the provider and check that
    ///    `claim.status_list_ref.bucket_index` is unset. →
    ///    [`VerifierError::StatusFetch`] /
    ///    [`VerifierError::StatusBucket`] /
    ///    [`VerifierError::Revoked`].
    /// 7. **Rekor inclusion.** Verify the credential's
    ///    `transparency_proof` against the cached STH for the pinned
    ///    log. → [`VerifierError::Rekor`] /
    ///    [`VerifierError::Proof`].
    /// 8. **Capability match.** Confirm `required_capability ∈
    ///    effective_capabilities`. →
    ///    [`VerifierError::CapabilityNotGranted`].
    pub fn verify(&self, input: VerifierInput) -> Result<VerifiedClaim, VerifierError> {
        // Step 1 + 2: re-run envelope decode on the caller-provided
        // typed value, then extract the claim. The re-encode-decode
        // round-trip is deliberate: `HybridEnvelope44` exposes a
        // public `payload: Vec<u8>` field, so a literal-constructed
        // value can bypass the L4 stripping / L7 size-cap /
        // detached-payload rejection that `decode` enforces. The
        // round-trip forces those checks to run on every verify
        // call regardless of how the caller built the value.
        let envelope = HybridEnvelope44::decode(&input.envelope.encode()?)?;
        let claim = MemberVC::decode_from_envelope(&envelope)?;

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

        // Step 4: identify the issuer's authenticating pubkeys.
        // Either (a) the credential's `issuer` is a trusted root, or
        // (b) the X-Site TC chain ends with `subject == claim.issuer`
        // and the chain walk succeeds.
        let (issuer_pubkeys, effective_caps): (KeySetBytes, ScopeSet) =
            if let Some(root) = self.trusted_roots.iter().find(|r| r.site == claim.issuer) {
                // Direct trust. Capabilities are whatever the credential
                // itself declares.
                (root.root_pubkeys.clone(), claim.capabilities.clone())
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
                (outcome.issuer_root_pubkeys, intersected)
            };

        // Step 5: verify the credential's hybrid signature against
        // the identified issuer pubkeys. Pubkey-decode failures are
        // surfaced as `IssuerPubkeysUnauthenticated` per L11 —
        // "we don't recognise these keys" is structurally distinct
        // from "the math didn't add up."
        verify_hybrid_44_bytes(
            &issuer_pubkeys.ed25519,
            &issuer_pubkeys.mldsa,
            &envelope.payload,
            &envelope.signature,
        )
        .map_err(|e| match e {
            HybridVerifyBytesError::Ed25519PubkeyDecode
            | HybridVerifyBytesError::MlDsaPubkeyDecode { .. } => {
                VerifierError::IssuerPubkeysUnauthenticated
            }
            HybridVerifyBytesError::Verify(v) => VerifierError::HybridVerify(v),
        })?;

        // Step 6: status bucket check.
        let bucket = self
            .status_provider
            .fetch(&claim.status_list_ref.bucket_url)?;
        let decompressed = bucket.decompress()?;
        if decompressed.is_revoked(claim.status_list_ref.bucket_index)? {
            return Err(VerifierError::Revoked {
                bucket_url: claim.status_list_ref.bucket_url.clone(),
                bucket_index: claim.status_list_ref.bucket_index,
            });
        }

        // Step 7: Rekor inclusion proof. The pinned `rekor_log_id`
        // must match the credential's `transparency_proof.log_id`.
        let proof = &claim.transparency_proof;
        if proof.log_id != self.rekor_log_id.0 {
            // Surface the log-id mismatch via the transparency error
            // type so operators see a single discriminator family for
            // "the proof points at a log this verifier doesn't trust."
            return Err(VerifierError::Rekor(
                crate::transparency::RekorError::LogIdMismatch {
                    client: self.rekor_log_id.0,
                    proof: proof.log_id,
                },
            ));
        }
        // Cache lookup using seconds (the STH cache TTL is in
        // seconds). The credential's `now_ms` divides by 1000.
        let now_secs = input.now_ms / 1000;
        let sth = match self.sth_cache.lookup(&self.rekor_log_id, now_secs) {
            STHLookup::Fresh(s) => s,
            STHLookup::Stale => {
                return Err(VerifierError::Rekor(
                    crate::transparency::RekorError::STHStale,
                ))
            }
            STHLookup::Missing => {
                return Err(VerifierError::Rekor(
                    crate::transparency::RekorError::NoCachedSTH,
                ))
            }
        };
        check_proof_matches_sth(proof, &sth)?;
        // Leaf-hash convention (Phase 1A minimum). The Rekor entry
        // body for a credential issuance receipt is the credential's
        // `vc_id` (the 16-byte UUIDv7). Hashing the full envelope
        // would be circular — the envelope encodes the
        // `transparency_proof.sth_ref.root_hash`, which itself is the
        // tree root that the leaf must reconstruct to. Using `vc_id`
        // gives a stable, proof-independent leaf input that survives
        // re-stamping. Phase 1D may swap in a richer Rekor body
        // (e.g., a HashedRekordV2 over a vc_payload digest) once the
        // issuer's submission flow is in place; the verifier surface
        // changes accordingly at that point.
        let leaf = crate::transparency::leaf_hash(&claim.vc_id);
        verify_inclusion_proof(&leaf, proof, &sth.root_hash)?;

        // Step 8: capability match.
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
}
