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
//! # Validity discipline
//!
//! `ADMISSION.md §10.1` mandates short-lived (1–7 day) Nebula host
//! certs. The agent computes `duration_secs = min(7d, valid_until - now)`
//! per member. Operators that want shorter (e.g. 24h cycle) lower
//! the cap via [`NebulaAgentConfig::max_duration_secs`].

pub mod error;
pub mod manifest;

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use prudent_core::capability::Scope;

use super::common::{Agent, AgentError, AgentState, MemberView};

pub use error::NebulaError;
pub use manifest::{thumbprint_to_hex, NebulaCertManifest, NebulaRemovalMarker};

/// Default cap on Nebula cert validity (7 days in seconds).
pub const DEFAULT_MAX_DURATION_SECS: u64 = 7 * 86_400;

/// Per-agent configuration. Constructed once at Site-daemon startup
/// and reused across every `apply_state` call.
#[derive(Clone, Debug)]
pub struct NebulaAgentConfig {
    /// Maximum cert validity in seconds. Tightened per-member to
    /// `min(this, valid_until - now)`.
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
/// members since the previous tick.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NebulaAgentOutput {
    pub manifests: Vec<NebulaCertManifest>,
    pub removals: Vec<NebulaRemovalMarker>,
}

/// The Nebula agent. Holds its configuration; otherwise stateless
/// (the upstream `RevocationPoller` owns the member registry and
/// the revocation delta).
#[derive(Clone, Debug)]
pub struct NebulaAgent {
    config: NebulaAgentConfig,
}

impl NebulaAgent {
    pub fn new(config: NebulaAgentConfig) -> Self {
        Self { config }
    }

    /// Project a single `MemberView` to a manifest. `pub` so tests
    /// can exercise the projection without going through
    /// `apply_state`.
    pub fn manifest_for(&self, view: &MemberView, now_ms: u64) -> NebulaCertManifest {
        let duration_secs = compute_duration(view, now_ms, self.config.max_duration_secs);
        let groups = project_groups(&view.capabilities);
        let host_pubkey_x25519_hex = hex_lower(&view.subject_keys.x25519);
        let name = thumbprint_to_hex(&view.subject_pubkey_thumbprint);
        let vc_id = bytes16_hex(&view.vc_id);
        NebulaCertManifest {
            name,
            vc_id,
            groups,
            host_pubkey_x25519_hex,
            duration_secs,
        }
    }

    /// Write manifests + removal markers to the configured output
    /// directory. Returns the [`NebulaAgentOutput`] that was emitted.
    pub fn apply_to_dir(&self, state: &AgentState) -> Result<NebulaAgentOutput, NebulaError> {
        let output = self.project(state);
        let dir = &self.config.output_dir;
        std::fs::create_dir_all(dir).map_err(|source| NebulaError::WriteFailed {
            path: dir.display().to_string(),
            source,
        })?;
        for m in &output.manifests {
            let path = dir.join(m.filename());
            write_yaml(&path, m)?;
        }
        for r in &output.removals {
            let path = dir.join(r.filename());
            write_yaml(&path, r)?;
        }
        Ok(output)
    }

    /// Project state to in-memory output WITHOUT writing files.
    /// `pub` so the agent's tests + the Phase 1C.5 federation
    /// testbed can capture the per-tick output without touching the
    /// filesystem.
    pub fn project(&self, state: &AgentState) -> NebulaAgentOutput {
        let manifests: Vec<NebulaCertManifest> = state
            .members
            .iter()
            .map(|m| self.manifest_for(m, state.now_ms))
            .collect();
        let mut removals: Vec<NebulaRemovalMarker> = state
            .revoked_thumbprints
            .iter()
            .map(|t| NebulaRemovalMarker::for_thumbprint(t, state.now_ms))
            .collect();
        // Sort removals by name so emitted output is deterministic
        // across the iteration order of the underlying HashSet.
        removals.sort_by(|a, b| a.name.cmp(&b.name));
        NebulaAgentOutput {
            manifests,
            removals,
        }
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

fn compute_duration(view: &MemberView, now_ms: u64, max_secs: u64) -> u64 {
    if view.valid_until <= now_ms {
        // Should never happen — the poller already culls expired
        // members. Defensive: emit duration=0 so any operator
        // script reading the manifest sees a clearly-invalid value.
        return 0;
    }
    let remaining_ms = view.valid_until - now_ms;
    let remaining_secs = remaining_ms / 1000;
    remaining_secs.min(max_secs)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn bytes16_hex(b: &[u8; 16]) -> String {
    hex_lower(b)
}

fn write_yaml<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), NebulaError> {
    let yaml = serde_yaml::to_string(value).map_err(|e| NebulaError::YamlEncode(e.to_string()))?;
    let mut f = std::fs::File::create(path).map_err(|source| NebulaError::WriteFailed {
        path: path.display().to_string(),
        source,
    })?;
    f.write_all(yaml.as_bytes())
        .map_err(|source| NebulaError::WriteFailed {
            path: path.display().to_string(),
            source,
        })?;
    Ok(())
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
                u32::from(thumb),
            )
            .unwrap(),
        }
    }

    #[test]
    fn projection_maps_mesh_scopes_to_groups() {
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let m = view(0x11, vec!["mesh.peer", "mesh.gateway"], 1_900_000_000_000);
        let manifest = agent.manifest_for(&m, 1_700_000_000_000);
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
        let manifest = agent.manifest_for(&m, 1_700_000_000_000);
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
        let manifest = agent.manifest_for(&m, 1_700_000_000_000);
        assert_eq!(manifest.duration_secs, 7 * 86_400);
    }

    #[test]
    fn duration_tightened_to_valid_until_when_shorter() {
        let agent = NebulaAgent::new(NebulaAgentConfig::new("/tmp/test"));
        let m = view(
            0x44,
            vec!["mesh.peer"],
            1_700_000_000_000 + 86_400 * 1000, // 1 day
        );
        let manifest = agent.manifest_for(&m, 1_700_000_000_000);
        assert_eq!(manifest.duration_secs, 86_400); // 1 day, not 7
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
        let out = agent.project(&state);
        assert_eq!(out.manifests.len(), 3);
        assert!(out.removals.is_empty());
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
        let out = agent.project(&state);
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
}
