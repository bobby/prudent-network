//! Shared agent infrastructure: the [`Agent`] trait, the state-snapshot
//! types every consumer agent operates on, and the discriminated
//! [`AgentError`] enum (Phase 1C.0, ADR-0024).
//!
//! Each consumer agent (Nebula CA, Yggdrasil allowlist, MeshCore PSK,
//! Tor v3 authorized_clients) consumes a stream of [`AgentState`]
//! snapshots from a [`poller::RevocationPoller`] and projects them
//! into upstream-tool config artifacts. The trait is intentionally
//! narrow:
//!
//! ```ignore
//! pub trait Agent {
//!     type Output;
//!     fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError>;
//! }
//! ```
//!
//! Sync surface. Agents that need async I/O (HTTP CA submission,
//! Unix-socket admin API drives) wrap the sync `apply_state` call
//! with tokio at the caller layer. The Phase 1C default impls all
//! emit files via `std::io::Write` so the trait stays sync for tests
//! that use `Vec<u8>` buffers as the emission target.

use std::collections::HashSet;
use std::sync::Arc;

use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::credentials::DidUri;
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};
use thiserror::Error;

use crate::verifier::status::StatusError;

pub mod clock;
pub mod poller;

pub use clock::{Clock, FixedClock, SystemClock};
pub use poller::{
    confirm_recorded_withdrawals, ConfirmedWithdrawals, PollerConfig, RevocationPoller,
};

/// Atomic file write: write `bytes` to a sibling `.tmp` file, then
/// rename onto `path`. `rename(2)` is atomic within a filesystem on
/// POSIX, so a crash between create and rename leaves either the
/// previous content or no file — never a partially-written manifest
/// the operator's deploy script might consume. Used by every Phase
/// 1C agent that emits a config artifact.
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp_os = path.as_os_str().to_owned();
    tmp_os.push(".tmp");
    let tmp_path = std::path::PathBuf::from(tmp_os);
    // Best-effort cleanup of a stale tmp from a prior crash. Ignore
    // the result — if it doesn't exist, fine; if removal fails, the
    // `File::create` below will overwrite.
    let _ = std::fs::remove_file(&tmp_path);
    {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, path)
}

// --- shared encoding helpers ------------------------------------------------

/// Lowercase hex encoding of a byte slice. Every Phase 1C agent
/// encodes thumbprints / per-tool pubkeys / VC ids as lowercase hex
/// for emission; centralising the helper here keeps the byte-level
/// output identical across agents (L15-adjacent: the thumbprint is
/// the same identity across protocols, so its hex encoding must be
/// the same string too).
pub fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // `write!` to a pre-sized `String` avoids the per-byte
        // `format!` allocation the early Phase 1C agents shipped.
        let _ = write!(s, "{b:02x}");
    }
    s
}

// --- L7 caps ----------------------------------------------------------------

/// Caller-iteration cap on [`AgentState::members`]. Sized for a
/// 50k-member federation with headroom. Per
/// `feedback_cap_caller_iteration`: every public `pub fn` that
/// iterates a `Vec<T>` / `&[T]` parameter needs a `MAX_*` const +
/// length check + discriminated error variant.
pub const MAX_MEMBERS_PER_STATE: usize = 65_536;

/// Caller-iteration cap on the issuers a single poller tracks. Sized
/// for a 100-Site federation with headroom.
pub const MAX_ISSUERS_PER_POLLER: usize = 256;

// --- state types ------------------------------------------------------------

/// One verified member, distilled to the subset of fields every agent
/// needs. Produced by the verifier or by a chain of trusted
/// re-verifications; the [`RevocationPoller`] holds a registry of
/// these and emits state snapshots through [`AgentState`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberView {
    /// UUIDv7 identifying the underlying Member VC.
    pub vc_id: [u8; 16],
    /// Issuing Site's DID.
    pub issuer: DidUri,
    /// L15 cross-protocol identity anchor — SHA-256 over the four
    /// pubkeys in canonical order. Agents that key into the upstream
    /// tool by stable identifier (Nebula cert subject, MeshCore
    /// distribution key) use this.
    pub subject_pubkey_thumbprint: PubkeyThumbprint,
    /// The member's four-pubkey identity. Agents project the
    /// per-tool sub-key (Yggdrasil reads `ed25519`, Tor v3 reads
    /// `x25519`, MeshCore reads `mlkem` for ML-KEM encapsulation).
    pub subject_keys: KeySetBytes,
    /// Capability scopes the verifier accepted as granted. Agents
    /// filter on per-tool scopes: `mesh.peer` for Yggdrasil,
    /// `service.client` for Tor v3, `lora.member` for MeshCore.
    pub capabilities: ScopeSet,
    /// VC expiry (epoch ms). Agents drop members past this from the
    /// next state snapshot via the temporal cull.
    pub valid_until: u64,
    /// Bucket pointer the poller uses to look up the member's
    /// revocation bit.
    pub status_list_ref: prudent_core::credentials::StatusListRef,
}

impl MemberView {
    /// Project the accepted capability and time bounds into the adapter view.
    pub fn from_verified(verified: &crate::verifier::VerifiedClaim) -> Self {
        Self {
            vc_id: verified.claim.vc_id,
            issuer: verified.issuer.clone(),
            subject_pubkey_thumbprint: verified.claim.subject_pubkey_thumbprint,
            subject_keys: verified.claim.subject_keys.clone(),
            capabilities: verified.effective_capabilities.clone(),
            valid_until: verified.valid_until(),
            status_list_ref: verified.claim.status_list_ref.clone(),
        }
    }

    /// True iff the member's capability set contains the supplied
    /// scope. Convenience wrapper; agents typically project on a
    /// fixed per-agent scope (e.g., `mesh.peer` for Yggdrasil).
    pub fn has_scope(&self, scope: &Scope) -> bool {
        self.capabilities.contains(scope)
    }
}

/// One state snapshot a [`RevocationPoller`] emits to subscribed
/// agents. Agents call [`Agent::apply_state`] on each new snapshot
/// to project the verified admission view into their upstream tool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentState {
    /// All members the poller currently recognises as non-revoked
    /// and non-expired at `now_ms`. Length capped at
    /// [`MAX_MEMBERS_PER_STATE`]; the poller refuses to publish
    /// snapshots that exceed the cap.
    pub members: Arc<Vec<MemberView>>,
    /// Wall-clock time the snapshot was taken (epoch ms). Agents
    /// compute cert validity / file mtime / etc. against this.
    pub now_ms: u64,
    /// Pubkey thumbprints that were in the previous snapshot but
    /// have since been revoked or expired. Agents walk this delta
    /// to issue removals (cert revocations, allowlist drops, PSK
    /// rotations triggered by member churn).
    pub revoked_thumbprints: Arc<HashSet<PubkeyThumbprint>>,
    /// Monotonic counter incremented per emitted snapshot. Agents
    /// use this to deduplicate when multiple watch-channel ticks
    /// fire faster than the agent processes them.
    pub generation: u64,
}

impl AgentState {
    /// Construct a synthetic state — for use by agents' unit tests.
    /// Production states come exclusively from
    /// [`RevocationPoller::tick`] / [`RevocationPoller::run`].
    pub fn new_synthetic(
        members: Vec<MemberView>,
        now_ms: u64,
        revoked_thumbprints: HashSet<PubkeyThumbprint>,
        generation: u64,
    ) -> Result<Self, AgentError> {
        if members.len() > MAX_MEMBERS_PER_STATE {
            return Err(AgentError::TooManyMembers {
                count: members.len(),
                max: MAX_MEMBERS_PER_STATE,
            });
        }
        Ok(Self {
            members: Arc::new(members),
            now_ms,
            revoked_thumbprints: Arc::new(revoked_thumbprints),
            generation,
        })
    }

    /// Lookup helper: members filtered by a capability scope. Returns
    /// an iterator so per-agent projections (Yggdrasil's `mesh.peer`
    /// filter, Tor's `service.client` filter) compose cleanly.
    pub fn members_with_scope<'a>(
        &'a self,
        scope: &'a Scope,
    ) -> impl Iterator<Item = &'a MemberView> + 'a {
        self.members.iter().filter(move |m| m.has_scope(scope))
    }
}

// --- the trait --------------------------------------------------------------

/// The Phase 1C consumer-agent surface. Each agent (Nebula CA,
/// Yggdrasil allowlist, MeshCore PSK, Tor v3 authorized_clients) is
/// an implementor.
///
/// Implementors are sync — `apply_state` runs on the caller's
/// thread, typically a tokio task that's subscribed to a
/// [`RevocationPoller`]'s state channel. The Phase 1C default impls
/// emit files via `std::io::Write`-shaped traits so the same `apply`
/// call works against real `std::fs` paths in production AND against
/// `Vec<u8>` buffers in tests.
pub trait Agent: Send + Sync {
    /// Per-agent output type — Nebula's per-cert artifacts, Yggdrasil's
    /// `allowed-peers.json` bytes, MeshCore's per-member envelope
    /// files, Tor's `authorized_clients/*.auth` paths.
    type Output;

    /// Project the verified admission view into upstream-tool
    /// artifacts. Idempotent: agents MUST tolerate re-application of
    /// the same state (e.g., the watch channel fires faster than the
    /// agent can process) without producing duplicate side effects.
    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError>;
}

// --- error type -------------------------------------------------------------

/// Discriminated error surface for the Phase 1C agent infrastructure
/// (L11). Per-agent error variants forward via `#[from]` into the
/// agent's own error type; this enum carries the cross-cutting
/// variants every agent can hit.
#[derive(Debug, Error)]
pub enum AgentError {
    #[error("poll publication state unavailable")]
    PollerStateUnavailable,
    #[error("poll publication generation exhausted")]
    GenerationExhausted,
    #[error("poll decision time rejected: {0}")]
    DecisionTime(#[from] prudent_core::clock::DecisionTimeError),
    #[error("revocation polling worker panicked")]
    WorkerPanicked,
    #[error("revocation polling worker was cancelled")]
    WorkerCancelled,
    /// `apply_state` was handed a state whose `members.len()` exceeds
    /// [`MAX_MEMBERS_PER_STATE`]. Agents refuse to iterate
    /// unbounded inputs.
    #[error("agent state holds {count} members, exceeds MAX_MEMBERS_PER_STATE ({max})")]
    TooManyMembers { count: usize, max: usize },

    /// [`RevocationPoller`] was asked to track more than
    /// [`MAX_ISSUERS_PER_POLLER`] distinct issuers.
    #[error("poller registered {count} issuers, exceeds MAX_ISSUERS_PER_POLLER ({max})")]
    TooManyIssuers { count: usize, max: usize },

    /// A member referenced a capability scope the agent doesn't know
    /// how to map onto its upstream tool. The agent treats this as
    /// non-fatal (skips the member) by default; surfacing this
    /// variant gives operators a signal to extend the agent's scope
    /// projection.
    #[error("agent has no mapping for capability scope `{0:?}`")]
    UnsupportedCapability(Scope),

    /// A required field on a `MemberView` was missing or malformed.
    /// Surfaces during defensive checks the agent runs before
    /// projecting (e.g., Tor's x25519 pubkey is the wrong length).
    #[error("member view missing or malformed field: `{0}`")]
    MemberMissingExpectedField(&'static str),

    /// File emission failed at the OS level (no permission, disk
    /// full, etc.). Agents wrap the std::io error and surface the
    /// target path so operator logs are debuggable.
    #[error("agent failed to emit `{path}`: {source}")]
    EmitFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// The upstream tool rejected the emitted artifact (e.g.,
    /// `nebula-cert sign` returned non-zero for an invalid input).
    /// Stringified because each upstream tool's error surface is
    /// different.
    #[error("upstream tool rejected agent output: {0}")]
    UpstreamRejected(String),

    /// The [`RevocationPoller`]'s status fetch surface returned an
    /// error (network, signature, decode).
    #[error("status bucket fetch failed: {0}")]
    StatusFetch(#[from] StatusError),

    /// The status bucket's bitstring failed to decompress or was
    /// shorter than the bucket index demanded.
    #[error("status bucket bitstring error: {0}")]
    StatusBitstring(#[from] prudent_core::status_list::StatusListBucketError),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_thumbprint(b: u8) -> PubkeyThumbprint {
        PubkeyThumbprint([b; 32])
    }

    fn make_view(b: u8) -> MemberView {
        MemberView {
            vc_id: [b; 16],
            issuer: DidUri::new("did:web:site.example").unwrap(),
            subject_pubkey_thumbprint: make_thumbprint(b),
            subject_keys: KeySetBytes {
                ed25519: [b; 32],
                mldsa: vec![b; 1312],
                x25519: [b; 32],
                mlkem: vec![b; 1184],
            },
            capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap(),
            valid_until: 1_900_000_000_000,
            status_list_ref: prudent_core::credentials::StatusListRef::new(
                "https://site.example/status/0.cbor",
                0,
                u32::from(b),
            )
            .unwrap(),
        }
    }

    #[test]
    fn new_synthetic_rejects_oversize_members() {
        let mut members = Vec::with_capacity(MAX_MEMBERS_PER_STATE + 1);
        for i in 0..(MAX_MEMBERS_PER_STATE + 1) {
            members.push(make_view((i % 256) as u8));
        }
        let err =
            AgentState::new_synthetic(members, 1_700_000_000_000, HashSet::new(), 0).unwrap_err();
        assert!(matches!(
            err,
            AgentError::TooManyMembers {
                max: MAX_MEMBERS_PER_STATE,
                ..
            }
        ));
    }

    #[test]
    fn members_with_scope_filters_correctly() {
        let mut a = make_view(1);
        a.capabilities = ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap();
        let mut b = make_view(2);
        b.capabilities = ScopeSet::from_strings(vec!["service.client".to_string()]).unwrap();
        let state =
            AgentState::new_synthetic(vec![a.clone(), b.clone()], 0, HashSet::new(), 0).unwrap();
        let mesh_peer = Scope::admission("mesh.peer").unwrap();
        let svc_client = Scope::admission("service.client").unwrap();
        let mesh: Vec<_> = state.members_with_scope(&mesh_peer).collect();
        let svc: Vec<_> = state.members_with_scope(&svc_client).collect();
        assert_eq!(mesh.len(), 1);
        assert_eq!(mesh[0].vc_id, a.vc_id);
        assert_eq!(svc.len(), 1);
        assert_eq!(svc[0].vc_id, b.vc_id);
    }
}
