//! Nebula CA agent (Phase 1C.1 / ADR-0025).
//!
//! Projects [`AgentState`] into per-member Nebula manifests that the
//! operator's deploy script feeds to `nebula-cert sign`. The agent
//! does NOT mint certs itself; it emits the structured manifests
//! that describe what should be minted. This keeps the agent
//! testable without `nebula-cert` on `$PATH` (unit tests use
//! `Vec<u8>` buffers; the `#[ignore]`-gated `nebula_e2e.rs` upstream
//! test shells out to a real binary when one is available).
//!
//! # Capability → group projection
//!
//! Per `ADMISSION.md §10.1` Nebula's group memberships are the
//! authoritative projection of admission-layer capabilities into the
//! data plane. The default mapping (overridable via [`NebulaAgentConfig`]):
//!
//! | Capability scope | Nebula group |
//! |------------------|--------------|
//! | `mesh.peer`      | `peers`      |
//! | `mesh.gateway`   | `gateways`   |
//! | `mesh.relay`     | `relays`     |
//!
//! Site-namespaced scopes (`site:foo.example/admin`) map to
//! `site-foo.example-admin` (the `:` and `/` are replaced with `-`
//! since Nebula group names disallow them).
//!
//! # Member-level capability gate (L11)
//!
//! A `MemberView` whose capability projection produces zero groups
//! is **skipped** entirely — the agent does not emit an empty-groups
//! manifest. Operators that admit members for non-mesh roles
//! (audit, OID4VCI issuance, federation governance) get no Nebula
//! cert for those members, which matches the Yggdrasil agent's
//! `mesh.peer`-only gate (ADR-0026). The skip is surfaced via
//! [`NebulaAgentOutput::skipped`] so operator dashboards can monitor
//! drift between admitted-member count and emitted-manifest count.
//!
//! # Validity discipline
//!
//! `ADMISSION.md §10.1` mandates short-lived (1–7 day) Nebula host
//! certs. The agent rounds remaining validity down to whole seconds and
//! applies the configured cap. Operators who want shorter cycles lower
//! the cap via [`NebulaAgentConfig::max_duration_secs`].
//!
//! Members whose `valid_until <= now_ms` reach the agent only as a
//! poller-contract violation — the poller is supposed to cull them
//! before publishing the state. The agent surfaces this as
//! [`NebulaError::ExpiredMember`] rather than silently emitting a
//! `duration_secs: 0` manifest (L11). A current member with less than
//! one whole second left is skipped and any previous issuance manifest
//! is removed. Existing certificates have their own signed expiry.
//!
//! # Concurrent-revocation race
//!
//! If a `MemberView` is in `state.members` AND its thumbprint is in
//! `state.revoked_thumbprints` on the same tick (a race the poller
//! does not normally produce but which the agent defends against),
//! the active manifest is skipped and only the removal marker is
//! emitted. The skip count is surfaced via
//! [`NebulaAgentOutput::skipped`].
//!
//! # Stale-manifest cleanup
//!
//! When the agent emits `<thumb>.revoked.yaml` it also unlinks any
//! `<thumb>.yaml` that lingers from a prior tick. Without this, the
//! operator's deploy script would see both files and have to
//! cross-reference them to decide intent. Atomic via
//! [`super::common::write_atomic`] (tmp + rename) so a crash mid-emit
//! never leaves partial YAML on disk for the operator's script to
//! parse.

pub mod error;
pub mod manifest;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use prudent_core::capability::Scope;
use prudent_core::identity::PubkeyThumbprint;
use sha2::{Digest, Sha256};

use super::common::{
    hex_lower, write_atomic, Agent, AgentError, AgentState, ConfirmedWithdrawals, MemberView,
    MAX_MEMBERS_PER_STATE,
};

pub use error::NebulaError;
pub use manifest::{thumbprint_to_hex, NebulaCertManifest, NebulaRemovalMarker};

/// Default cap on Nebula cert validity (7 days in seconds).
pub const DEFAULT_MAX_DURATION_SECS: u64 = 7 * 86_400;

/// Per-agent configuration. Constructed once at Site-daemon startup
/// and reused across every `apply_state` call.
#[derive(Clone, Debug)]
pub struct NebulaAgentConfig {
    /// Positive maximum cert validity in seconds, capped by the member's
    /// remaining whole seconds of validity.
    pub max_duration_secs: u64,
    /// Output directory the agent writes per-member manifests + removal
    /// markers into. Operators point their deploy script at the same
    /// directory.
    pub output_dir: PathBuf,
}

impl NebulaAgentConfig {
    pub fn new(output_dir: impl Into<PathBuf>) -> Self {
        Self {
            max_duration_secs: DEFAULT_MAX_DURATION_SECS,
            output_dir: output_dir.into(),
        }
    }

    pub fn with_max_duration_secs(mut self, secs: u64) -> Self {
        self.max_duration_secs = secs;
        self
    }
}

/// Output of one `NebulaAgent::apply_state` call: the manifests
/// emitted this tick + the removal markers written for revoked
/// members since the previous tick + per-reason skip counters (L11
/// observability — operator dashboards reconcile admitted-member
/// count against `manifests.len()` and any drift surfaces as a
/// non-zero skip counter).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NebulaAgentOutput {
    pub manifests: Vec<NebulaCertManifest>,
    pub removals: Vec<NebulaRemovalMarker>,
    pub skipped: SkipCounters,
}

/// Per-reason counts of members the agent declined to emit a
/// manifest for this tick. Non-zero values are an L11 observability
/// signal (not necessarily an error — operators may have intentionally
/// admitted members for non-mesh roles).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SkipCounters {
    /// Member's capability projection produced zero Nebula groups.
    /// E.g., a member admitted purely for `service.host` or
    /// `audit.read` has no `mesh.*` scope and no `site:` scope.
    pub no_mappable_capabilities: u32,
    /// Member appeared in both `state.members` and
    /// `state.revoked_thumbprints` on the same tick (concurrent
    /// revocation race). Active manifest skipped; removal marker still
    /// emitted via the removals path.
    pub concurrent_revocation: u32,
    /// The member is current but no whole second of validity remains.
    pub insufficient_lifetime: u32,
}

/// The Nebula agent. Holds its configuration; otherwise stateless
/// (the upstream `RevocationPoller` owns the member registry and
/// the revocation delta).
#[derive(Clone, Debug)]
pub struct NebulaAgent {
    config: NebulaAgentConfig,
    deployment: Option<[u8; 32]>,
}

/// The scoped certificate name before its lowercase hexadecimal encoding.
pub fn deployment_certificate_name(deployment: [u8; 32], thumbprint: PubkeyThumbprint) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"prudent-nebula-certificate-name-v1\0");
    digest.update(deployment);
    digest.update(thumbprint.0);
    digest.finalize().into()
}

impl NebulaAgent {
    pub fn new(config: NebulaAgentConfig) -> Self {
        Self {
            config,
            deployment: None,
        }
    }

    /// Give certificate names and inventory markers the same deployment scope.
    pub fn for_deployment(config: NebulaAgentConfig, deployment: [u8; 32]) -> Self {
        Self {
            config,
            deployment: Some(deployment),
        }
    }

    fn certificate_name(&self, thumbprint: &PubkeyThumbprint) -> String {
        match self.deployment {
            Some(deployment) => hex_lower(&deployment_certificate_name(deployment, *thumbprint)),
            None => thumbprint_to_hex(thumbprint),
        }
    }

    fn removal_markers(
        &self,
        revoked: &HashSet<PubkeyThumbprint>,
        now_ms: u64,
    ) -> Vec<NebulaRemovalMarker> {
        let mut removals: Vec<_> = revoked
            .iter()
            .map(|thumbprint| NebulaRemovalMarker {
                name: self.certificate_name(thumbprint),
                deployment: self.deployment.as_ref().map(|id| hex_lower(id)),
                revoked_at_ms: now_ms,
            })
            .collect();
        removals.sort_by(|a, b| a.name.cmp(&b.name));
        removals
    }

    /// Project a single `MemberView` to a manifest. `pub` so tests
    /// can exercise the projection without going through
    /// `apply_state`.
    ///
    /// Returns [`NebulaError::ExpiredMember`] if `view.valid_until <=
    /// now_ms`; the poller's contract is to cull expired members
    /// before publishing the state, so this is a contract-violation
    /// surface rather than a silent `duration_secs: 0` emission (L11).
    /// Also rejects a current view that cannot support a whole second
    /// or a configuration with a zero duration cap.
    pub fn manifest_for(
        &self,
        view: &MemberView,
        now_ms: u64,
    ) -> Result<NebulaCertManifest, NebulaError> {
        self.manifest_for_host_key(view, now_ms, &view.subject_keys.x25519)
    }

    /// Project a verified member's separately authorized Nebula host key.
    pub fn manifest_for_host_key(
        &self,
        view: &MemberView,
        now_ms: u64,
        host_key: &[u8; 32],
    ) -> Result<NebulaCertManifest, NebulaError> {
        let duration_secs = compute_duration(view, now_ms, self.config.max_duration_secs)?;
        let groups = project_groups(&view.capabilities);
        let host_pubkey_x25519_hex = hex_lower(host_key);
        let name = self.certificate_name(&view.subject_pubkey_thumbprint);
        let vc_id = hex_lower(&view.vc_id);
        Ok(NebulaCertManifest {
            name,
            deployment: self.deployment.as_ref().map(|id| hex_lower(id)),
            vc_id,
            groups,
            host_pubkey_x25519_hex,
            duration_secs,
            not_after_ms: now_ms + duration_secs * 1000,
        })
    }

    /// Write manifests + removal markers to the configured output
    /// directory. Returns the [`NebulaAgentOutput`] that was emitted.
    ///
    /// Side effects beyond writing the per-tick artifacts: for every
    /// removal marker the agent also unlinks `<thumb>.yaml` (the
    /// previous tick's active manifest, if any), so the operator's
    /// deploy script never sees both an active manifest and a
    /// removal marker for the same thumbprint. Also unlinks any
    /// prior issuance manifest for a member with subsecond validity.
    pub fn apply_to_dir(&self, state: &AgentState) -> Result<NebulaAgentOutput, NebulaError> {
        let (output, short_lived) = self.project_manifests(state)?;
        let dir = &self.config.output_dir;
        ensure_output_dir(dir)?;
        for m in &output.manifests {
            let path = dir.join(m.filename());
            write_yaml_atomic(&path, m)?;
        }
        write_removals(dir, &output.removals)?;
        for name in short_lived {
            remove_manifest(dir, &name)?;
        }
        Ok(output)
    }

    /// Emit only confirmed withdrawal markers when a full issuance
    /// snapshot is unavailable. Prior manifests for other members keep
    /// their original deadlines. The caller still publishes the inventory
    /// and verifies receiver-side enforcement.
    pub fn apply_confirmed_withdrawals(
        &self,
        withdrawals: &ConfirmedWithdrawals,
    ) -> Result<Vec<NebulaRemovalMarker>, NebulaError> {
        let count = withdrawals.revoked.len();
        if count > MAX_MEMBERS_PER_STATE {
            return Err(AgentError::TooManyMembers {
                count,
                max: MAX_MEMBERS_PER_STATE,
            }
            .into());
        }
        let removals = self.removal_markers(&withdrawals.revoked, withdrawals.observed_at_ms());
        let dir = &self.config.output_dir;
        ensure_output_dir(dir)?;
        write_removals(dir, &removals)?;
        Ok(removals)
    }

    /// Project state to in-memory output WITHOUT writing files.
    /// `pub` so the agent's tests + the Phase 1C.5 federation
    /// testbed can capture the per-tick output without touching the
    /// filesystem.
    ///
    /// Filters:
    /// - Members with empty groups projection are skipped (L11
    ///   counter increments `no_mappable_capabilities`).
    /// - Members whose thumbprint appears in
    ///   `state.revoked_thumbprints` are skipped from the active
    ///   manifest set (L11 counter increments `concurrent_revocation`).
    ///   They still appear in the removals output.
    /// - Current members with less than one whole second left are
    ///   counted in `insufficient_lifetime`.
    ///
    /// Manifests are sorted by certificate name so byte-emission
    /// is deterministic at the agent boundary independent of upstream
    /// poller iteration order.
    pub fn project(&self, state: &AgentState) -> Result<NebulaAgentOutput, NebulaError> {
        self.project_manifests(state).map(|(output, _)| output)
    }

    fn project_manifests(
        &self,
        state: &AgentState,
    ) -> Result<(NebulaAgentOutput, BTreeSet<String>), NebulaError> {
        let revoked = &state.revoked_thumbprints;
        let mut skipped = SkipCounters::default();
        let mut short_lived = BTreeSet::new();
        // Collect into a BTreeMap keyed by name so the emit order is
        // structurally deterministic, not dependent on upstream
        // iteration order.
        let mut manifests_by_name: BTreeMap<String, NebulaCertManifest> = BTreeMap::new();
        for view in state.members.iter() {
            if revoked.contains(&view.subject_pubkey_thumbprint) {
                skipped.concurrent_revocation += 1;
                continue;
            }
            let manifest = match self.manifest_for(view, state.now_ms) {
                Ok(manifest) => manifest,
                Err(NebulaError::InsufficientLifetime) => {
                    skipped.insufficient_lifetime += 1;
                    short_lived.insert(self.certificate_name(&view.subject_pubkey_thumbprint));
                    continue;
                }
                Err(error) => return Err(error),
            };
            if manifest.groups.is_empty() {
                skipped.no_mappable_capabilities += 1;
                continue;
            }
            manifests_by_name.insert(manifest.name.clone(), manifest);
        }
        let manifests: Vec<NebulaCertManifest> = manifests_by_name.into_values().collect();
        let removals = self.removal_markers(revoked, state.now_ms);
        Ok((
            NebulaAgentOutput {
                manifests,
                removals,
                skipped,
            },
            short_lived,
        ))
    }
}

impl Agent for NebulaAgent {
    type Output = NebulaAgentOutput;

    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError> {
        // Delegate to `apply_to_dir`, mapping the Nebula-specific
        // error back into the shared `AgentError` via the
        // documented `EmitFailed` variant. The Nebula-specific error
        // is also available via `apply_to_dir`.
        self.apply_to_dir(state).map_err(|e| match e {
            NebulaError::Common(inner) => inner,
            NebulaError::WriteFailed { path, source } => AgentError::EmitFailed { path, source },
            NebulaError::YamlEncode(msg) => AgentError::UpstreamRejected(msg),
            NebulaError::ExpiredMember { thumbprint_hex } => AgentError::UpstreamRejected(format!(
                "poller emitted expired member {thumbprint_hex}"
            )),
            error @ (NebulaError::InsufficientLifetime | NebulaError::ZeroDurationCap) => {
                AgentError::UpstreamRejected(error.to_string())
            }
        })
    }
}

/// Project a capability set to Nebula group names. Deterministic
/// (BTreeSet collection order) so the same input always emits the
/// same output across runs.
fn project_groups(caps: &prudent_core::capability::ScopeSet) -> Vec<String> {
    let mut groups: BTreeSet<String> = BTreeSet::new();
    for scope in caps.as_slice() {
        if let Some(name) = scope_to_group(scope) {
            groups.insert(name);
        }
    }
    groups.into_iter().collect()
}

fn scope_to_group(scope: &Scope) -> Option<String> {
    match scope {
        Scope::Admission(s) => match s.as_str() {
            "mesh.peer" => Some("peers".into()),
            "mesh.gateway" => Some("gateways".into()),
            "mesh.relay" => Some("relays".into()),
            // Other admission-namespaced scopes don't project to
            // Nebula groups by default; operators that need a
            // mapping (e.g., `service.host` → `services`) supply it
            // via a future `NebulaAgentConfig::extra_scope_map`
            // field (Phase 1D refinement).
            _ => None,
        },
        Scope::Site { domain, name } => {
            // site:foo.example/admin → site-foo.example-admin
            // Nebula group names disallow `:` and `/`; both replaced
            // with `-`. The forward direction is unambiguous from
            // the colon-prefixed string.
            Some(format!("site-{domain}-{name}"))
        }
    }
}

fn compute_duration(view: &MemberView, now_ms: u64, max_secs: u64) -> Result<u64, NebulaError> {
    if view.valid_until <= now_ms {
        // Poller contract violation — `valid_until <= now_ms` means
        // the poller should have culled this member before publishing
        // the state. Surface as a discriminated error (L11) rather
        // than silently emitting a `duration_secs: 0` manifest.
        return Err(NebulaError::ExpiredMember {
            thumbprint_hex: thumbprint_to_hex(&view.subject_pubkey_thumbprint),
        });
    }
    if max_secs == 0 {
        return Err(NebulaError::ZeroDurationCap);
    }
    let remaining_secs = (view.valid_until - now_ms) / 1000;
    if remaining_secs == 0 {
        return Err(NebulaError::InsufficientLifetime);
    }
    Ok(remaining_secs.min(max_secs))
}

fn ensure_output_dir(dir: &Path) -> Result<(), NebulaError> {
    std::fs::create_dir_all(dir).map_err(|source| NebulaError::WriteFailed {
        path: dir.display().to_string(),
        source,
    })
}

fn write_removals(dir: &Path, removals: &[NebulaRemovalMarker]) -> Result<(), NebulaError> {
    for removal in removals {
        write_yaml_atomic(&dir.join(removal.filename()), removal)?;
        remove_manifest(dir, &removal.name)?;
    }
    Ok(())
}

fn remove_manifest(dir: &Path, name: &str) -> Result<(), NebulaError> {
    let path = dir.join(format!("{name}.yaml"));
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(NebulaError::WriteFailed {
            path: path.display().to_string(),
            source,
        }),
    }
}

fn write_yaml_atomic<T: serde::Serialize>(
    path: &std::path::Path,
    value: &T,
) -> Result<(), NebulaError> {
    let yaml =
        serde_saphyr::to_string(value).map_err(|e| NebulaError::YamlEncode(e.to_string()))?;
    write_atomic(path, yaml.as_bytes()).map_err(|source| NebulaError::WriteFailed {
        path: path.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::capability::ScopeSet;
    use prudent_core::credentials::{DidUri, StatusListRef};
    use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};
    use std::collections::HashSet;
    use std::sync::Arc;

    fn view(thumb: u8, caps: Vec<&str>, valid_until: u64) -> MemberView {
        MemberView {
            vc_id: [thumb; 16],
            issuer: DidUri::new("did:web:site.example").unwrap(),
            subject_pubkey_thumbprint: PubkeyThumbprint([thumb; 32]),
            subject_keys: KeySetBytes {
                ed25519: [thumb; 32],
                mldsa: vec![thumb; 1312],
                x25519: [thumb ^ 0xFF; 32],
                mlkem: vec![thumb; 1184],
            },
            capabilities: ScopeSet::from_strings(caps.into_iter().map(String::from)).unwrap(),
            valid_until,
            status_list_ref: StatusListRef::new(
                "https://site.example/status/0.cbor",
                0,
                u32::from(thumb),
            )
            .unwrap(),
        }
    }

    #[test]
    fn projection_maps_mesh_scopes_to_groups() {
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let m = view(0x11, vec!["mesh.peer", "mesh.gateway"], 1_900_000_000_000);
        let manifest = agent.manifest_for(&m, 1_700_000_000_000).unwrap();
        assert_eq!(manifest.groups, vec!["gateways", "peers"]); // sorted
        assert_eq!(manifest.name.len(), 64);
        assert_eq!(manifest.host_pubkey_x25519_hex.len(), 64);
        assert_eq!(manifest.host_pubkey_x25519_hex, "ee".repeat(32)); // 0x11 ^ 0xFF
    }

    #[test]
    fn projection_handles_site_namespaced_scopes() {
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let scope_set = ScopeSet::from_strings(vec![
            "mesh.peer".to_string(),
            "site:foo.example/admin".to_string(),
        ])
        .unwrap();
        let mut m = view(0x22, vec![], 1_900_000_000_000);
        m.capabilities = scope_set;
        let manifest = agent.manifest_for(&m, 1_700_000_000_000).unwrap();
        assert!(manifest.groups.contains(&"peers".to_string()));
        assert!(manifest
            .groups
            .contains(&"site-foo.example-admin".to_string()));
    }

    #[test]
    fn duration_capped_at_7_days() {
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let m = view(
            0x33,
            vec!["mesh.peer"],
            1_700_000_000_000 + 30 * 86_400 * 1000,
        );
        let manifest = agent.manifest_for(&m, 1_700_000_000_000).unwrap();
        assert_eq!(manifest.duration_secs, 7 * 86_400);
        assert_eq!(manifest.not_after_ms, 1_700_000_000_000 + 7 * 86_400 * 1000);
    }

    #[test]
    fn duration_tightened_to_valid_until_when_shorter() {
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let m = view(
            0x44,
            vec!["mesh.peer"],
            1_700_000_000_000 + 86_400 * 1000, // 1 day
        );
        let manifest = agent.manifest_for(&m, 1_700_000_000_000).unwrap();
        assert_eq!(manifest.duration_secs, 86_400);
        assert_eq!(manifest.not_after_ms, m.valid_until);
    }

    #[test]
    fn expired_member_surfaces_as_error_not_silent_zero_duration() {
        // Poller-contract violation: valid_until <= now_ms. Agent must
        // surface as ExpiredMember per L11, not silently emit a
        // `duration_secs: 0` manifest.
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let m = view(0x55, vec!["mesh.peer"], 1_600_000_000_000); // before now
        let err = agent.manifest_for(&m, 1_700_000_000_000).unwrap_err();
        assert!(matches!(err, NebulaError::ExpiredMember { .. }));
    }

    #[test]
    fn project_emits_one_manifest_per_active_member() {
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let members = vec![
            view(0xA1, vec!["mesh.peer"], 1_900_000_000_000),
            view(0xA2, vec!["mesh.peer"], 1_900_000_000_000),
            view(0xA3, vec!["mesh.relay"], 1_900_000_000_000),
        ];
        let state = AgentState {
            members: Arc::new(members),
            now_ms: 1_700_000_000_000,
            revoked_thumbprints: Arc::new(HashSet::new()),
            generation: 1,
        };
        let out = agent.project(&state).unwrap();
        assert_eq!(out.manifests.len(), 3);
        assert!(out.removals.is_empty());
        assert_eq!(out.skipped, SkipCounters::default());
    }

    #[test]
    fn project_manifests_are_sorted_by_name() {
        // Inputs in non-sorted order (HashSet iteration over the
        // poller's storage could yield any order). Agent output must
        // be deterministically sorted by name (thumbprint hex).
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let members = vec![
            view(0xFF, vec!["mesh.peer"], 1_900_000_000_000),
            view(0x00, vec!["mesh.peer"], 1_900_000_000_000),
            view(0x80, vec!["mesh.peer"], 1_900_000_000_000),
        ];
        let state = AgentState {
            members: Arc::new(members),
            now_ms: 1_700_000_000_000,
            revoked_thumbprints: Arc::new(HashSet::new()),
            generation: 1,
        };
        let out = agent.project(&state).unwrap();
        let names: Vec<&str> = out.manifests.iter().map(|m| m.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert_eq!(out.manifests[0].name, "00".repeat(32));
        assert_eq!(out.manifests[2].name, "ff".repeat(32));
    }

    #[test]
    fn project_skips_members_with_no_mappable_capabilities() {
        // Member-level capability gate (L11): zero groups projection
        // means no Nebula cert. The skip surfaces in
        // `SkipCounters::no_mappable_capabilities` so operators can
        // monitor for drift.
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let members = vec![
            view(0x11, vec!["mesh.peer"], 1_900_000_000_000),
            view(0x22, vec!["service.host"], 1_900_000_000_000), // dropped
            view(0x33, vec!["audit.read"], 1_900_000_000_000),   // dropped
        ];
        let state = AgentState {
            members: Arc::new(members),
            now_ms: 1_700_000_000_000,
            revoked_thumbprints: Arc::new(HashSet::new()),
            generation: 1,
        };
        let out = agent.project(&state).unwrap();
        assert_eq!(out.manifests.len(), 1);
        assert_eq!(out.manifests[0].name, "11".repeat(32));
        assert_eq!(out.skipped.no_mappable_capabilities, 2);
        assert_eq!(out.skipped.concurrent_revocation, 0);
    }

    #[test]
    fn project_skips_active_when_thumbprint_also_in_revoked() {
        // Concurrent-revocation race: same thumbprint in both
        // members and revoked_thumbprints. Active manifest skipped;
        // removal still emitted. Skip surfaces in
        // `SkipCounters::concurrent_revocation`.
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let m = view(0x77, vec!["mesh.peer"], 1_900_000_000_000);
        let revoked: HashSet<PubkeyThumbprint> =
            [m.subject_pubkey_thumbprint].into_iter().collect();
        let state = AgentState {
            members: Arc::new(vec![m]),
            now_ms: 1_700_000_000_000,
            revoked_thumbprints: Arc::new(revoked),
            generation: 1,
        };
        let out = agent.project(&state).unwrap();
        assert!(out.manifests.is_empty());
        assert_eq!(out.removals.len(), 1);
        assert_eq!(out.skipped.concurrent_revocation, 1);
        assert_eq!(out.skipped.no_mappable_capabilities, 0);
    }

    #[test]
    fn project_emits_removal_markers_for_revoked_thumbprints() {
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let revoked: HashSet<PubkeyThumbprint> =
            [PubkeyThumbprint([0xB1; 32]), PubkeyThumbprint([0xB2; 32])]
                .into_iter()
                .collect();
        let state = AgentState {
            members: Arc::new(vec![]),
            now_ms: 1_700_000_500_000,
            revoked_thumbprints: Arc::new(revoked),
            generation: 2,
        };
        let out = agent.project(&state).unwrap();
        assert!(out.manifests.is_empty());
        assert_eq!(out.removals.len(), 2);
        assert!(out
            .removals
            .iter()
            .all(|r| r.revoked_at_ms == 1_700_000_500_000));
        // Deterministically sorted by name.
        assert!(out.removals[0].name < out.removals[1].name);
    }

    #[test]
    fn apply_to_dir_writes_yaml_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = NebulaAgent::new(NebulaAgentConfig::new(dir.path()));
        let members = vec![view(0xC1, vec!["mesh.peer"], 1_900_000_000_000)];
        let state = AgentState {
            members: Arc::new(members),
            now_ms: 1_700_000_000_000,
            revoked_thumbprints: Arc::new(HashSet::new()),
            generation: 1,
        };
        agent.apply_to_dir(&state).expect("apply");
        let written: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(written.len(), 1);
        assert!(written[0].ends_with(".yaml"));
    }

    #[test]
    fn removal_marker_unlinks_stale_active_manifest() {
        // Tick 1 writes <thumb>.yaml. Tick 2 sees the thumbprint in
        // revoked_thumbprints and emits <thumb>.revoked.yaml — the
        // <thumb>.yaml from tick 1 must be removed so the operator's
        // deploy script doesn't see contradictory artifacts.
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = NebulaAgent::new(NebulaAgentConfig::new(dir.path()));
        let member = view(0xE7, vec!["mesh.peer"], 1_900_000_000_000);
        let thumb = member.subject_pubkey_thumbprint;
        let state1 = AgentState {
            members: Arc::new(vec![member.clone()]),
            now_ms: 1_700_000_000_000,
            revoked_thumbprints: Arc::new(HashSet::new()),
            generation: 1,
        };
        agent.apply_to_dir(&state1).expect("tick 1");
        let active_path = dir
            .path()
            .join(format!("{}.yaml", thumbprint_to_hex(&thumb)));
        assert!(active_path.exists());

        let state2 = AgentState {
            members: Arc::new(vec![]),
            now_ms: 1_700_000_600_000,
            revoked_thumbprints: Arc::new([thumb].into_iter().collect()),
            generation: 2,
        };
        agent.apply_to_dir(&state2).expect("tick 2");
        assert!(!active_path.exists(), "stale active manifest must be gone");
        let removal_path = dir
            .path()
            .join(format!("{}.revoked.yaml", thumbprint_to_hex(&thumb)));
        assert!(removal_path.exists());
    }
}
