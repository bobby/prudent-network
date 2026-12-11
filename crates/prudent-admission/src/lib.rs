//! `prudent-admission` — control-plane runtime for the Prudent
//! admission protocol.
//!
//! Per `ROADMAP §3` and ADR-0003, this is one of the two deployable
//! artifacts in the Prudent family (the other is `prudent-mesh`,
//! Phase 2). The crate hosts:
//!
//! - The credential **verifier** state machine (Phase 1A.5).
//! - The **transparency** client (Rekor v2, Phase 1A.4).
//! - The **did:web resolver** with `did.json.sig` validation (Phase 1A.3).
//! - The **issuer** surface (OID4VCI + Disaster Mode; Phase 1B).
//! - The **disaster** wire-types + local-quorum issuance (Phase 1B).
//! - The four consumer **agents** (Nebula / Yggdrasil / MeshCore / Tor),
//!   each feature-gated, Phase 1C.
//!
//! # Phase 1A scope (this crate's current surface)
//!
//! Phase 1A (ADR-0010 through ADR-0015) lands the verifier core: a
//! relying party can present a Member VC and the verifier validates
//! every aspect — envelope structure, hybrid signature, temporal
//! validity, status-list revocation, Rekor transparency-log inclusion,
//! cross-Site Trust Credential chain with capability subsetting (L8),
//! and the L15 cross-protocol identity binding.
//!
//! The submodules below are placeholders until their respective
//! sub-batches fill them. Compile-clean from 1A.0; functional after
//! 1A.5.
//!
//! # Existing Phase-0 primitives consumed
//!
//! Per the cross-binding contract:
//!
//! - [`prudent_core::codec::cose::HybridEnvelope44`] / `HybridEnvelope65`
//!   — structural envelope decode (L4 stripping defence type-level).
//! - [`prudent_core::crypto::hybrid::verify_hybrid_44`] / `verify_hybrid_65`
//!   — both-must-pass hybrid verification.
//! - [`prudent_core::crypto::primitives::verify_ed25519`] — `COSE_Sign1`
//!   verification (RAC, status-bucket signatures, `did.json.sig`).
//! - [`prudent_core::identity::PubkeyThumbprint`] — the L15 anchor.
//! - [`prudent_core::codec::cbor::decode_with_limit`] — L7 size caps at
//!   the decode boundary.
//!
//! Do NOT re-derive any of the above. The cross-binding discipline
//! lives in `prudent-core`; this crate orchestrates.

#[cfg(test)]
extern crate self as prudent_admission;

#[cfg(test)]
#[path = "../tests/support/content.rs"]
pub(crate) mod content_test;

#[doc(hidden)]
pub mod _phase_1a_scaffold_marker {
    //! Placeholder marker so doc-tests on this crate aren't empty
    //! during the 1A.0 → 1A.5 build-up. Removed in 1A.5 when the
    //! verifier surface is the real public API.
}

// Module declarations. Each gets an empty mod for now; sub-batches
// 1A.3 → 1A.5 + Phase 1B/1C fill them in.

pub mod did_resolver;
pub mod transparency;
pub mod verifier;

/// Disaster Mode local-quorum issuance + verifier acceptance
/// (Phase 1B.5 / ADR-0022). The wire types and verification
/// primitives live in [`prudent_core::disaster`]; this module
/// provides the issuer state machine, the local append-only log,
/// and the retroactive Rekor batch submitter.
pub mod disaster;

pub mod issuer;

/// Consumer-agent drivers, each feature-gated (Phase 1C / ADR-0024).
pub mod agents;

/// Push/pull X-Site TC chain discovery (Phase 1D.3 / ADR-0034). BFS
/// through the federation graph by following each Site's published
/// `XSiteTrustBundle`, producing a chain ready for
/// [`verifier::chain::walk_chain`].
pub mod discovery;

/// Operational helpers — daily snapshot signing (Phase 1D.4 / ADR-0035)
/// and operator metrics (Phase 1D.5).
pub mod operations;
