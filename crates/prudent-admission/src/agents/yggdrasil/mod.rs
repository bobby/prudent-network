//! Yggdrasil peering-allowlist agent (Phase 1C.2 / ADR-0026).
//!
//! Per `ADMISSION.md §10.2`: "Yggdrasil v0.5 supports peering
//! allowlists by Ed25519 public key. An admission-layer agent
//! maintains the allowlist from VC state. When a VC is issued, the
//! agent adds the member's Yggdrasil pubkey; when a VC is revoked
//! or expires, the agent removes it."
//!
//! Simplest of the four Phase 1C agents:
//! - One emitted artifact per `apply_state` call (`allowed-peers.json`).
//! - No per-member sub-files; no cert-mint workflow; no PSK rotation.
//! - Removal from the emitted list is intended peering configuration, not
//!   effective service-access revocation. An empty upstream AllowedPublicKeys
//!   list does not mean deny all (ADR-0104; docs/consumer-enforcement.md).
//!
//! # Capability gate: `mesh.peer` only
//!
//! Members without the `mesh.peer` scope are excluded from the
//! emitted allowlist. A VC issued for service-host duties (e.g.,
//! `service.host`) doesn't get auto-added to the data-plane mesh.
//! Operators that want broader admission can extend the gate via a
//! future `YggdrasilAgentConfig::required_scope` field (Phase 1D).
//!
//! # Operator workflow
//!
//! ```text
//! 1. agent.apply_to_dir(&state)  → writes <out>/allowed-peers.json
//! 2. deploy.sh reads allowed-peers.json
//! 3. deploy.sh merges allowed_public_keys[] into yggdrasil.conf's
//!    AllowedPublicKeys array
//! 4. deploy.sh runs `killall -SIGHUP yggdrasil` (or systemd
//!    `systemctl reload yggdrasil`)
//! ```
//!
//! The agent itself does NOT manage Yggdrasil's process; the
//! operator's deploy script does. Same separation as the Nebula
//! agent (ADR-0025 §1): agents are pure projections, lifecycle is
//! the operator's concern.

pub mod emit;
pub mod error;

use std::collections::BTreeSet;
use std::path::PathBuf;

use prudent_core::capability::Scope;

use super::common::{hex_lower, write_atomic, Agent, AgentError, AgentState, MemberView};

pub use emit::{RevokedAudit, YggdrasilAllowlist, ALLOWLIST_FILENAME};
pub use error::YggdrasilError;

/// Per-agent configuration.
#[derive(Clone, Debug)]
pub struct YggdrasilAgentConfig {
    /// Output directory for `allowed-peers.json`. The operator
    /// points their deploy script at this same directory.
    pub output_dir: PathBuf,
}

impl YggdrasilAgentConfig {
    pub fn new(output_dir: impl Into<PathBuf>) -> Self {
        Self {
            output_dir: output_dir.into(),
        }
    }
}

/// The Yggdrasil agent. Stateless beyond its config.
#[derive(Clone, Debug)]
pub struct YggdrasilAgent {
    config: YggdrasilAgentConfig,
}

impl YggdrasilAgent {
    pub fn new(config: YggdrasilAgentConfig) -> Self {
        Self { config }
    }

    /// Project state to in-memory allowlist WITHOUT writing files.
    /// `pub` so the federation testbed (1C.5) + tests can capture
    /// per-tick output without filesystem mediation.
    pub fn project(&self, state: &AgentState) -> YggdrasilAllowlist {
        let mesh_peer = mesh_peer_scope();
        let mut allowed: BTreeSet<String> = BTreeSet::new();
        for m in state.members.iter() {
            if member_qualifies(m, &mesh_peer) {
                allowed.insert(hex_lower(&m.subject_keys.ed25519));
            }
        }
        let mut revoked: Vec<RevokedAudit> = state
            .revoked_thumbprints
            .iter()
            .map(|t| RevokedAudit {
                thumbprint_hex: hex_lower(&t.0),
                revoked_at_ms: state.now_ms,
            })
            .collect();
        revoked.sort_by(|a, b| a.thumbprint_hex.cmp(&b.thumbprint_hex));
        YggdrasilAllowlist {
            v: 1,
            generated_at_ms: state.now_ms,
            allowed_public_keys: allowed.into_iter().collect(),
            revoked_this_tick: revoked,
        }
    }

    /// Write the allowlist to `<output_dir>/allowed-peers.json` and
    /// return what was emitted.
    pub fn apply_to_dir(&self, state: &AgentState) -> Result<YggdrasilAllowlist, YggdrasilError> {
        let allowlist = self.project(state);
        std::fs::create_dir_all(&self.config.output_dir).map_err(|source| {
            YggdrasilError::WriteFailed {
                path: self.config.output_dir.display().to_string(),
                source,
            }
        })?;
        let path = self.config.output_dir.join(ALLOWLIST_FILENAME);
        write_json(&path, &allowlist)?;
        Ok(allowlist)
    }
}

impl Agent for YggdrasilAgent {
    type Output = YggdrasilAllowlist;

    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError> {
        self.apply_to_dir(state).map_err(|e| match e {
            YggdrasilError::Common(inner) => inner,
            YggdrasilError::WriteFailed { path, source } => AgentError::EmitFailed { path, source },
            YggdrasilError::JsonEncode(msg) => AgentError::UpstreamRejected(msg),
        })
    }
}

fn mesh_peer_scope() -> Scope {
    // The "mesh.peer" string is a static admission-namespaced scope
    // per ADMISSION.md §11; the only failure mode in
    // `Scope::admission` is the lexical-char check, which this
    // literal passes.
    Scope::admission("mesh.peer").expect("static `mesh.peer` scope must construct")
}

fn member_qualifies(view: &MemberView, mesh_peer: &Scope) -> bool {
    view.has_scope(mesh_peer)
}

fn write_json<T: serde::Serialize>(
    path: &std::path::Path,
    value: &T,
) -> Result<(), YggdrasilError> {
    // `to_string_pretty` (not `to_string`) is intentional. The
    // emitted file is read by operators directly when debugging an
    // allowlist mismatch; pretty-printing dwarfs the byte overhead
    // for the operational gain. Determinism is preserved because the
    // pretty-printer is stable on sorted input, and the agent sorts
    // both `allowed_public_keys` and `revoked_this_tick` before
    // serializing.
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| YggdrasilError::JsonEncode(e.to_string()))?;
    write_atomic(path, json.as_bytes()).map_err(|source| YggdrasilError::WriteFailed {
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

    fn view(thumb: u8, caps: &[&str]) -> MemberView {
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
            capabilities: ScopeSet::from_strings(caps.iter().map(|s| (*s).to_string())).unwrap(),
            valid_until: 1_900_000_000_000,
            status_list_ref: StatusListRef::new(
                "https://site.example/status/0.cbor",
                0,
                u32::from(thumb),
            )
            .unwrap(),
        }
    }

    fn synthetic_state(members: Vec<MemberView>, revoked: HashSet<PubkeyThumbprint>) -> AgentState {
        AgentState {
            members: Arc::new(members),
            now_ms: 1_700_500_000_000,
            revoked_thumbprints: Arc::new(revoked),
            generation: 1,
        }
    }

    #[test]
    fn project_filters_to_mesh_peer_only() {
        let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new("/tmp/yg-test"));
        let state = synthetic_state(
            vec![
                view(0x11, &["mesh.peer"]),
                view(0x22, &["service.host"]), // no mesh.peer → dropped
                view(0x33, &["mesh.peer", "audit.read"]),
            ],
            HashSet::new(),
        );
        let out = agent.project(&state);
        assert_eq!(out.allowed_public_keys.len(), 2);
        assert!(out.allowed_public_keys.contains(&"11".repeat(32)));
        assert!(out.allowed_public_keys.contains(&"33".repeat(32)));
        assert!(!out.allowed_public_keys.contains(&"22".repeat(32)));
    }

    #[test]
    fn project_emits_sorted_pubkeys() {
        // Insert in reverse-sort order; expect sorted output.
        let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new("/tmp/yg-test"));
        let state = synthetic_state(
            vec![
                view(0xFF, &["mesh.peer"]),
                view(0x00, &["mesh.peer"]),
                view(0x80, &["mesh.peer"]),
            ],
            HashSet::new(),
        );
        let out = agent.project(&state);
        let mut sorted = out.allowed_public_keys.clone();
        sorted.sort();
        assert_eq!(out.allowed_public_keys, sorted);
    }

    #[test]
    fn project_records_revoked_audit_entries() {
        let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new("/tmp/yg-test"));
        let revoked: HashSet<_> = [PubkeyThumbprint([0xAA; 32]), PubkeyThumbprint([0xBB; 32])]
            .into_iter()
            .collect();
        let state = synthetic_state(vec![], revoked);
        let out = agent.project(&state);
        assert!(out.allowed_public_keys.is_empty());
        assert_eq!(out.revoked_this_tick.len(), 2);
        // Sorted by thumbprint hex.
        assert!(out.revoked_this_tick[0].thumbprint_hex < out.revoked_this_tick[1].thumbprint_hex);
        assert!(out
            .revoked_this_tick
            .iter()
            .all(|r| r.revoked_at_ms == 1_700_500_000_000));
    }

    #[test]
    fn empty_state_emits_empty_allowlist_no_revocations() {
        let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new("/tmp/yg-test"));
        let state = synthetic_state(vec![], HashSet::new());
        let out = agent.project(&state);
        assert!(out.allowed_public_keys.is_empty());
        assert!(out.revoked_this_tick.is_empty());
        // The `skip_serializing_if = Vec::is_empty` setting elides
        // revoked_this_tick from the JSON. Confirm.
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("revoked_this_tick"));
    }

    #[test]
    fn apply_to_dir_writes_allowed_peers_json() {
        let dir = tempfile::tempdir().unwrap();
        let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new(dir.path()));
        let state = synthetic_state(vec![view(0xC1, &["mesh.peer"])], HashSet::new());
        agent.apply_to_dir(&state).unwrap();
        let path = dir.path().join(ALLOWLIST_FILENAME);
        assert!(path.exists());
        let read: YggdrasilAllowlist =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(read.allowed_public_keys, vec!["c1".repeat(32)]);
    }

    #[test]
    fn re_apply_overwrites_file_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let agent = YggdrasilAgent::new(YggdrasilAgentConfig::new(dir.path()));
        let state = synthetic_state(vec![view(0xD1, &["mesh.peer"])], HashSet::new());
        agent.apply_to_dir(&state).unwrap();
        agent.apply_to_dir(&state).unwrap();
        let written: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(written, vec![ALLOWLIST_FILENAME.to_string()]);
    }
}
