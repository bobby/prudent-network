//! Admission-integrated trust modes for Prudent Mesh (Phase 3, ADR-0059–ADR-0062).
//!
//! This module owns the [`TrustMode`] enum (moved from `tls::verifier` in Phase 3A)
//! and all the admission-integration logic: post-handshake VC presentation,
//! revocation propagation, and Disaster Mode acceptance.
//!
//! # Module layout
//!
//! | Submodule | Role | Phase |
//! |-----------|------|-------|
//! | [`vc_present`] | `VcPresentation` wire type + symmetric `negotiate_vc` protocol | 3A |
//! | [`revocation`] | `RevocationMutation` frame + `RevocationCache` + `verify_and_forward` | 3B |
//! | [`disaster`] | `DisasterModeConfig`, `CachedSnapshot`, retroactive ingestion | 3D |
//!
//! # Feature gate
//!
//! `TrustMode::AdmissionGated` and `TrustMode::Disaster` require the
//! `admission-trust` Cargo feature, which pulls `prudent-admission` as a
//! dependency. `TrustMode::TofuOpen` and all module declarations are
//! unconditional.
//!
//! # Discipline
//!
//! - **L4** — the TLS cert check (`HybridCertVerifier`) precedes this module;
//!   all peers reaching `negotiate_vc` have already passed the L15 + hybrid
//!   delegation check.
//! - **L9** — VC subjects are full `PubkeyThumbprint`s; no truncated IDs are
//!   used for security decisions.
//! - **L11** — every rejection path is a discriminated [`TrustError`] variant.
//! - **L15** — the `PubkeyThumbprint` in the admitted VC must match the peer's
//!   TLS cert L15 identity; the admission `Verifier` enforces this binding.
//! - **L18** / **L26** — `now_ms: u64` is caller-supplied throughout; no
//!   internal `SystemTime` or `getrandom`.

#[cfg(feature = "admission-trust")]
use std::sync::Arc;

#[cfg(feature = "admission-trust")]
use prudent_admission::verifier::Verifier;
#[cfg(feature = "admission-trust")]
use prudent_core::capability::Scope;

use thiserror::Error;

#[cfg(feature = "admission-trust")]
pub mod admission_snapshot;
pub mod disaster;
pub mod revocation;
pub mod site_root;
pub mod vc_present;

pub use site_root::{
    SiteRootError, SiteRootPubkey, MAX_SITE_ROOT_PUBKEY_BYTES, SITE_ROOT_PUBKEY_VERSION,
};

#[cfg(feature = "admission-trust")]
pub use admission_snapshot::{
    build_file_status_provider, build_file_sth_cache, AdmissionSnapshot, AdmissionSnapshotError,
    SnapshotBucket, SnapshotFileStatusSource, SnapshotFileSthCache, SnapshotSth,
    ADMISSION_SNAPSHOT_VERSION, MAX_ADMISSION_SNAPSHOT_BYTES, MAX_SNAPSHOT_BUCKETS,
};

#[cfg(feature = "admission-trust")]
use self::disaster::CachedSnapshot;

// Re-export the negotiate_vc surface under the trust namespace so callers
// don't need to reach into the submodule.
#[cfg(feature = "admission-trust")]
pub use vc_present::{negotiate_vc, VcPresentation, VcResult};

/// The admission scope a Member-VC must carry to be authorized to advertise
/// itself as an internet gateway (ADR-0077). Single source of truth for both
/// the runner admit path ([`crate::routing::runner`]) and the daemon
/// `vc_negotiate` chokepoint ([`crate::daemon::runtime`]) — keeping the string
/// in one place stops the two admission paths from silently diverging on the
/// scope name.
#[cfg(feature = "admission-trust")]
pub const GATEWAY_SCOPE_NAME: &str = "mesh.gateway";

/// Whether a VC's `effective_capabilities` authorize it to act as an internet
/// gateway (the [`GATEWAY_SCOPE_NAME`] admission scope, ADR-0077). L15: a peer's
/// signed `is_gateway` advert flag is authentic to its keyset, but the
/// *authorization* is this VC-scoped property — so the advert-ingest path
/// downgrades an unauthorized `is_gateway` claim using this predicate.
#[cfg(feature = "admission-trust")]
pub fn vc_authorizes_gateway(caps: &prudent_core::capability::ScopeSet) -> bool {
    caps.contains(&Scope::Admission(GATEWAY_SCOPE_NAME.into()))
}

/// The admission scope a Member-VC must carry to be authorized to advertise
/// `federated_prefixes` (M5, scoped federation adverts) — i.e. to act as a
/// federation carrier toward a peer network. Distinct from
/// [`GATEWAY_SCOPE_NAME`]: the internet-gateway role and the federation-carrier
/// role are separately granted (a federation-only node holds `mesh.federation`
/// without `mesh.gateway`, and vice versa). Single source of truth for the
/// runner ingest gate and the daemon `vc_negotiate` chokepoint, mirroring the
/// gateway scope above.
///
/// The scope gates the *role* (may this node advertise federated reach at
/// all), not the individual prefixes: which peer networks a carrier may bridge
/// is governed by the Cross-Site Trust policy at the federation bridge, where
/// the cross-Site chain is actually walked — not at advert ingest.
#[cfg(feature = "admission-trust")]
pub const FEDERATION_SCOPE_NAME: &str = "mesh.federation";

/// Whether a VC's `effective_capabilities` authorize it to advertise
/// federated-prefix reach (the [`FEDERATION_SCOPE_NAME`] admission scope, M5).
/// L15: a peer's signed `federated_prefixes` advert field is authentic to its
/// keyset, but the *authorization* is this VC-scoped property — the
/// advert-ingest path clears an unauthorized claim using this predicate.
#[cfg(feature = "admission-trust")]
pub fn vc_authorizes_federation(caps: &prudent_core::capability::ScopeSet) -> bool {
    caps.contains(&Scope::Admission(FEDERATION_SCOPE_NAME.into()))
}

/// Trust mode for a [`crate::quic::endpoint::PeerEndpoint`] /
/// [`crate::quic::transport::PeerConnection`].
///
/// Moved from `tls::verifier::TrustMode` in Phase 3A (ADR-0059).
/// `crate::tls::TrustMode` is now a re-export of this type.
#[derive(Clone)]
pub enum TrustMode {
    /// **Trust-on-first-use (TOFU) open mode.**
    ///
    /// Accept any peer whose TLS cert passes the L15 hybrid binding check.
    /// No post-handshake VC exchange. Used during Phase 2 (routing-only) and
    /// during rollout before admission-layer state has converged.
    TofuOpen,

    /// **Admission-gated mode.**
    ///
    /// After the TLS 1.3 handshake, both peers run the symmetric
    /// [`vc_present::negotiate_vc`] protocol on QUIC bidi stream 0. A
    /// connection is admitted to `PeerTable` only when both sides have
    /// verified each other's VC grants `required_scope`.
    ///
    /// Requires the `admission-trust` Cargo feature.
    #[cfg(feature = "admission-trust")]
    AdmissionGated {
        /// The admission verifier. Runs the 8-step synchronous pipeline
        /// (envelope → claim → temporal → chain walk → hybrid sig →
        /// status list → Rekor → capability match) against the peer's
        /// presented VC.
        verifier: Arc<Verifier>,
        /// The capability scope the peer's VC must grant. Typically
        /// `prudent_core::capability::Scope::mesh_peer()` for normal peer
        /// connections; a narrower scope for root-election candidates in
        /// `ElectionMode::V2AdmissionAttested` (Phase 3C).
        required_scope: Scope,
    },

    /// **Disaster Mode.**
    ///
    /// Like `AdmissionGated`, but the verifier is pre-configured with a
    /// cached status-list snapshot (≤ 30 days old) and accepts VCs whose
    /// revocation check falls within the snapshot window
    /// (`ADMISSION.md §14`).
    ///
    /// Requires the `admission-trust` Cargo feature.
    #[cfg(feature = "admission-trust")]
    Disaster {
        /// The admission verifier pre-configured with a cached snapshot.
        verifier: Arc<Verifier>,
        /// The cached status-list + Rekor-STH snapshot used in place of
        /// live queries when the transparency log is unreachable.
        cached_snapshot: CachedSnapshot,
    },
}

impl TrustMode {
    /// Returns `true` if this mode requires a post-handshake VC
    /// presentation exchange. `TofuOpen` skips the exchange.
    pub fn requires_vc_exchange(&self) -> bool {
        match self {
            TrustMode::TofuOpen => false,
            #[cfg(feature = "admission-trust")]
            TrustMode::AdmissionGated { .. } | TrustMode::Disaster { .. } => true,
        }
    }
}

impl std::fmt::Debug for TrustMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrustMode::TofuOpen => write!(f, "TrustMode::TofuOpen"),
            #[cfg(feature = "admission-trust")]
            TrustMode::AdmissionGated { required_scope, .. } => f
                .debug_struct("TrustMode::AdmissionGated")
                .field("required_scope", required_scope)
                .finish_non_exhaustive(),
            #[cfg(feature = "admission-trust")]
            TrustMode::Disaster {
                cached_snapshot, ..
            } => f
                .debug_struct("TrustMode::Disaster")
                .field("captured_at_ms", &cached_snapshot.captured_at_ms)
                .finish_non_exhaustive(),
        }
    }
}

/// Discriminated errors from the post-handshake VC trust protocol (L11).
///
/// Every path that rejects a peer connection or fails VC negotiation has
/// one variant. The runner logs the specific cause and bumps a metric counter.
#[derive(Debug, Error)]
pub enum TrustError {
    /// The remote peer sent `VcResult { accepted: false }` in response to our
    /// presentation. The peer has rejected our credential.
    #[error("peer rejected our VC presentation: {reason}")]
    PeerRejected { reason: String },

    /// Our local verification of the peer's presented VC failed. The peer's VC
    /// may be expired, revoked, or structurally invalid for the required scope.
    ///
    /// Note: the `PeerVcInvalid` variant covers OUR rejection of the peer;
    /// `PeerRejected` covers the peer's rejection of us.
    #[error("peer VC failed admission verification")]
    PeerVcInvalid,

    /// QUIC stream 0 I/O error during VC negotiation (open, write, or read).
    #[error("VC negotiation stream error: {0}")]
    Stream(String),

    /// dCBOR encode/decode error for [`vc_present::VcPresentation`] or
    /// [`vc_present::VcResult`] wire types, including L7-cap violations.
    #[error("VC presentation codec error: {0}")]
    Codec(String),

    /// The VC negotiation did not complete within the allotted time window
    /// ([`vc_present::VC_NEGOTIATION_TIMEOUT_MS`]).
    #[error("VC negotiation timed out")]
    Timeout,

    /// The QUIC connection was closed before both sides completed VC
    /// negotiation.
    #[error("connection closed during VC negotiation")]
    ConnectionClosed,

    /// `vc_negotiate` was called on a [`TrustMode::TofuOpen`] connection.
    /// Callers must check [`TrustMode::requires_vc_exchange`] first and
    /// route TofuOpen peers through `admit_direct_peer` instead.
    ///
    /// Returned (rather than panicked) so a runner logic bug surfaces as
    /// a normal rejected-connection metric rather than crashing the QUIC
    /// engine thread.
    #[error("vc_negotiate called in TofuOpen mode (no VC exchange applicable)")]
    NotApplicable,

    /// VC negotiation succeeded but the runner's `direct_peers` table was
    /// already at [`crate::routing::runner::MAX_DIRECT_PEERS`] (L7). The
    /// caller MUST close the QUIC connection — the peer is not in
    /// `PeerTable` and will never receive frames.
    #[error("direct-peer cap (L7) reached; peer not added despite valid VC")]
    DirectPeerCapReached,
}
