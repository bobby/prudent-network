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

#[doc(hidden)]
pub mod _phase_1a_scaffold_marker {
    //! Placeholder marker so doc-tests on this crate aren't empty
    //! during the 1A.0 → 1A.5 build-up. Removed in 1A.5 when the
    //! verifier surface is the real public API.
}

// Module declarations. Each gets an empty mod for now; sub-batches
// 1A.3 → 1A.5 + Phase 1B/1C fill them in.

/// `did:web` resolver with `did.json.sig` validation (Phase 1A.3).
pub mod did_resolver {
    // TODO(Phase 1A.3 / ADR-0013): fetch over reqwest; verify .sig as
    // COSE_Sign1 over canonical JSON; expose typed service-entry
    // accessors per ADMISSION.md §9; LRU cache with 24h/30d TTL.
}

/// Rekor v2 transparency-log client (Phase 1A.4).
pub mod transparency {
    // TODO(Phase 1A.4 / ADR-0014): submit via sigstore-rekor; fetch
    // tiles via tlog_tiles; reconstruct inclusion proofs and verify
    // via sigstore-merkle (RFC 6962); STH cache with 24h/30d
    // freshness. Phase-1A-gate-minimum scope: single Rekor, no
    // federation, no consistency proofs, no witness cosignatures.
    // Those go to Phase 1D.
}

/// Credential verifier state machine (Phase 1A.5).
pub mod verifier {
    // TODO(Phase 1A.5 / ADR-0015): 8-step orchestration per
    // ADMISSION.md §3.2/§3.4/§5.2. Decode envelope → verify hybrid
    // sigs → temporal → status → Rekor inclusion → resolve issuer
    // DID → walk X-Site TC chain (L8) → identity binding (L15) →
    // capability match. Discriminated VerifierError per step (L11).
}

/// Disaster Mode local-quorum issuance + wire-types (Phase 1B).
pub mod disaster {
    // TODO(Phase 1B): wire-types here in 1A.5 stub form so the
    // verifier can recognise disaster-issued credentials and honour
    // the 30d extended cache window. Full issuance lands in 1B.
}

/// OID4VCI Pre-Authorized Code Flow issuer + offline-offer + RAC
/// challenge-response server (Phase 1B).
pub mod issuer {
    // TODO(Phase 1B): OID4VCI per ADMISSION.md §6; offline offer
    // per §7; RAC 3-message flow per §7.1.
}

/// Consumer-agent drivers, each feature-gated (Phase 1C).
pub mod agents {
    // TODO(Phase 1C / ADR-0003 §"Decision" / §"Grouping rationale"):
    // each agent is a module under here, gated by its own feature:
    // - `agents::nebula` (feature `agent-nebula`) — Nebula CA driver
    // - `agents::yggdrasil` (feature `agent-yggdrasil`) — allowlist
    // - `agents::meshcore` (feature `agent-meshcore`) — LoRa PSK rotation
    // - `agents::tor` (feature `agent-tor`) — v3 client auth keys
}
