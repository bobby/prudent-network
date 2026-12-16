//! Disaster Mode trust configuration for Prudent Mesh (Phase 3D, ADR-0062).
//!
//! Admission during a declared outage uses the retained authenticated status
//! and checkpoint histories. The ordinary verifier keeps its freshness policy.
//!
//! 1. The operator authorizes entry under the local outage policy.
//! 2. The operator builds the fallback from the live verifier via
//!    [`DisasterWindow::build_verifier`] and passes it to the runner via
//!    [`crate::routing::runner::TreeRunner::enter_disaster_mode_with_config`].
//! 3. The runner flips `disaster_mode_active` to `1` in `/metrics`.
//!    New QUIC connections are accepted against the retained-evidence verifier
//!    (by switching the `PeerEndpoint`'s trust mode — Phase 3D.1 hook).
//! 4. On Rekor recovery, the admission layer assembles a
//!    [`prudent_admission::disaster::build_batch`] envelope and the
//!    operator calls
//!    [`crate::routing::runner::TreeRunner::exit_disaster_mode_with_batch`],
//!    passing the signed envelope. The runner calls
//!    `ContentLogSubmitter::submit(envelope)`, bumps
//!    `retroactive_ingestions_completed`, and resets `disaster_mode_active`.
//!
//! # Lessons applied
//!
//! - **L11**: `enter_disaster_mode` / `exit_disaster_mode` each bump a
//!   discriminated metric; re-entry is rejected (not silently re-stamped);
//!   `ContentLogSubmitter::submit` errors bump
//!   `retroactive_ingestion_failures_total` (not just the absence of a
//!   success increment).
//! - **L26**: `now_ms` is always caller-supplied; no `SystemTime::now()`.

use thiserror::Error;

#[cfg(feature = "admission-trust")]
use prudent_admission::transparency::ContentLogSubmitter;
#[cfg(feature = "admission-trust")]
use prudent_admission::verifier::Verifier;
#[cfg(feature = "admission-trust")]
use std::sync::{Arc, LazyLock};

/// ADR-0065 selects the ordinary mesh peer scope during Disaster Mode.
#[cfg(feature = "admission-trust")]
pub(crate) static DISASTER_REQUIRED_SCOPE: LazyLock<prudent_core::capability::Scope> =
    LazyLock::new(|| {
        prudent_core::capability::Scope::admission("mesh.peer")
            .expect("mesh.peer is a valid admission scope")
    });

/// Operator-visible failures during Disaster Mode entry.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum DisasterModeError {
    /// The fallback must have a deployment and preserve the live policy.
    #[error("disaster verifier requires the approved deployment and current authority policy")]
    AuthorityPolicyMismatch,
    /// The current time is outside the approved half-open outage window.
    #[error(
        "disaster window age {age_ms} ms is outside its allowed range (maximum {max_age_ms} ms)"
    )]
    WindowExpired {
        /// Elapsed time since opening at the supplied `now_ms`.
        age_ms: u64,
        /// Configured maximum age ([`DisasterWindow::MAX_AGE_MS`]).
        max_age_ms: u64,
    },

    /// `enter_disaster_mode*` was called while the runner is already in
    /// disaster mode. The caller must `exit_disaster_mode*` first; the
    /// runner refuses to silently overwrite `entered_at_ms` or the stored
    /// `ContentLogSubmitter`.
    #[error(
        "already in disaster mode (entered at {entered_at_ms} ms); exit first before re-entering"
    )]
    AlreadyInDisasterMode {
        /// `disaster_entered_at_ms` value on the runner at the time of the
        /// rejected re-entry.
        entered_at_ms: u64,
    },

    /// `attach_endpoint_trust_mode` was called with a different handle (or
    /// `None`) while the runner is mid-disaster *and* has already captured
    /// a `pre_disaster_trust_mode` for the currently-attached handle.
    ///
    /// Allowing the swap would either:
    /// - on a subsequent `exit_disaster_mode_with_batch`, write the captured
    ///   prior mode to a **different** endpoint (corrupting that endpoint's
    ///   trust state), or
    /// - on detach, strand the original endpoint in `Disaster` forever
    ///   because the runner can no longer reach it to restore.
    ///
    /// The caller must `exit_disaster_mode*` first, then re-attach.
    ///
    /// Phase 3E (ADR-0063) review follow-up.
    #[error(
        "cannot change/detach endpoint trust-mode handle while disaster mode is active with a captured prior; exit disaster mode first"
    )]
    EndpointHandleChangeForbidden,
}

/// The locally approved time window for mesh Disaster Mode.
#[derive(Clone, Copy, Debug)]
pub struct DisasterWindow {
    /// Inclusive opening instant in Unix milliseconds.
    pub opened_at_ms: u64,
}

impl DisasterWindow {
    /// Maximum duration of a `DisasterWindow` in milliseconds (30 days).
    pub const MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

    /// Returns `true` between opening and the exclusive deadline.
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        self.opened_at_ms
            .checked_add(Self::MAX_AGE_MS)
            .is_some_and(|end| self.opened_at_ms <= now_ms && now_ms < end)
    }

    /// Returns the elapsed time since opening at `now_ms` in milliseconds.
    pub fn age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.opened_at_ms)
    }

    /// Select local retained admission on the live verifier. The runner
    /// checks that the approved window still applies before activation.
    #[cfg(feature = "admission-trust")]
    pub fn build_verifier(&self, live: &Verifier) -> Result<Arc<Verifier>, DisasterModeError> {
        if live.admission_audience().is_none() {
            return Err(DisasterModeError::AuthorityPolicyMismatch);
        }
        Ok(Arc::new(live.for_disaster_mode()))
    }
}

/// Configuration for entering Disaster Mode on a mesh node (Phase 3D.1).
///
/// Passed to
/// [`crate::routing::runner::TreeRunner::enter_disaster_mode_with_config`].
/// The runner stores the `batch_submitter` and fires it on
/// [`crate::routing::runner::TreeRunner::exit_disaster_mode_with_batch`].
///
/// Requires the `admission-trust` Cargo feature.
#[cfg(feature = "admission-trust")]
pub struct DisasterModeConfig {
    /// A `Verifier` pre-configured for disaster mode. Construct via
    /// [`DisasterWindow::build_verifier`] using the live verifier. A custom
    /// verifier must preserve the live endpoint's configured authority policy.
    ///
    /// This verifier is used for new QUIC connections (via
    /// `TrustMode::Disaster`) while disaster mode is active.
    pub verifier: Arc<Verifier>,
    /// The approved outage window.
    pub disaster_window: DisasterWindow,
    /// Batch submitter for retroactive Rekor ingestion. Stored by the runner
    /// and called on `exit_disaster_mode_with_batch`. `None` means no
    /// retroactive submission (e.g., production deployments that handle it
    /// outside the mesh runner).
    pub batch_submitter: Option<Arc<dyn ContentLogSubmitter>>,
}
