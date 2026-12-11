//! Tor v3 client-auth agent (Phase 1C.4 / ADR-0028).
//!
//! Per `ADMISSION.md §10.4`: "This protocol issues Tor v3 client
//! authentication keys bound to member VCs. Sensitive Site-internal
//! services run as v3 onions; only members with current X-Site TC
//! chains to the service-operating Site can authenticate."
//!
//! Smallest crypto-bearing agent in Phase 1C: pure projection. For
//! each member with the `service.client` scope, read
//! `subject_keys.x25519`, base32-encode (RFC 4648, uppercase, no
//! padding), prepend `descriptor:x25519:`, write to
//! `<output_dir>/authorized_clients/<thumbprint_hex>.auth`. The
//! operator deploys the file into Tor's `HiddenServiceDir`
//! authorized-clients directory. Verify lifecycle behavior against the pinned
//! Tor binary; unlink/SIGHUP alone is not proof of effective revocation.
//! An empty valid-client set can disable client authorization rather than deny
//! all access. A private zero-member posture remains a pilot gate (ADR-0104).
//!
//! # Why thumbprint-keyed filenames, not vc_id-keyed
//!
//! The Phase 1C plan called for `<vc_id_hex>.auth` filenames. The
//! 1C.4 implementation deviates to `<thumbprint_hex>.auth` because
//! the revocation propagation path needs to know which file to
//! unlink — the poller's `revoked_thumbprints` delta is a set of
//! `PubkeyThumbprint`s, NOT a set of `vc_id`s. Keying the filename
//! by thumbprint (stable L15 identity, same across VC re-issuance)
//! makes unlink trivial. Auditability is preserved: each file's
//! contents are unchanged across re-issuance of the same member's
//! VC (the X25519 pubkey is part of the four-key set that defines
//! the L15 thumbprint), so the operator's audit pipeline can index
//! the file by content hash without losing per-issuance traceability.
//!
//! # No new cryptography
//!
//! The X25519 primitive is already in `prudent_core` (the four-key
//! set's KEM half). The agent does NOT generate keys — it reads the
//! member's existing `subject_keys.x25519` and renders it in Tor's
//! native format. No L25 domain-tag concern (the agent doesn't
//! sign), no L26 randomness concern (no per-call randomness needed).
//! Tor's hidden-service descriptor signing happens inside Tor; the
//! `*.auth` files just declare which client keys are admitted.
//!
//! # Operational disciplines inherited from `d9c6d6c`
//!
//! - Atomic writes via [`crate::agents::common::write_atomic`].
//! - Shared `hex_lower` from `agents::common` (no local re-roll).
//! - Byte-deterministic emission via `BTreeMap`.
//! - Stale-file cleanup: the agent tracks the previously-emitted
//!   thumbprint set in `Mutex<TorAgentState>` and unlinks `*.auth`
//!   for any thumbprint that falls out of the new emit set, NOT just
//!   those in `state.revoked_thumbprints`. This closes the
//!   capability-narrowing gap where a member's re-issued VC drops
//!   `service.client` (so they're absent from the current emit set)
//!   without their thumbprint appearing in the revoked set — without
//!   the diff, Tor would keep admitting them via a stale `.auth` file.
//! - L11 skip counters surface members who failed the
//!   `service.client` capability gate AND members the agent declined
//!   to emit for other reasons.

pub mod emit;
pub mod error;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;

use prudent_core::capability::Scope;

use super::common::{hex_lower, write_atomic, Agent, AgentError, AgentState};

#[cfg(test)]
use super::common::MemberView;

pub use emit::{render_auth_line, TOR_AUTH_EXT, TOR_AUTH_PREFIX};
pub use error::TorError;

/// Per-agent configuration.
#[derive(Clone, Debug)]
pub struct TorAgentConfig {
    /// Output directory for `authorized_clients/*.auth` files. The
    /// operator's deploy script copies / symlinks this into Tor's
    /// `HiddenServiceDir/authorized_clients/`. Actual activation, private
    /// zero-member behavior and session withdrawal require a tested apply path.
    pub output_dir: PathBuf,
}

impl TorAgentConfig {
    pub fn new(output_dir: impl Into<PathBuf>) -> Self {
        Self {
            output_dir: output_dir.into(),
        }
    }
}

/// Output of one `apply_state` call. Per-tick lists are sorted
/// deterministically; the lists are empty when membership didn't
/// change.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TorAgentOutput {
    /// Thumbprint hex of every `service.client` member emitted to
    /// disk this tick.
    pub emitted_clients: Vec<String>,
    /// Thumbprint hex of every `*.auth` file unlinked this tick
    /// (members that transitioned active → revoked).
    pub removed_clients: Vec<String>,
    /// Per-reason counts of members the agent declined to emit
    /// for. L11 observability.
    pub skipped: SkipCounters,
}

/// Reasons the agent skipped emission for a member.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SkipCounters {
    /// Member lacked the `service.client` admission scope. Counted
    /// for operator visibility but expected to be non-zero in
    /// practice (members admitted for mesh.peer / lora.member /
    /// admin roles don't need Tor client auth).
    pub no_service_client_scope: u32,
}

/// The Tor v3 agent. Carries internal `Mutex<TorAgentState>` to
/// track the previously-emitted thumbprint set across ticks so that
/// stale `*.auth` files get unlinked when a member drops the
/// `service.client` scope (capability narrowing) AND when a member
/// is revoked outright.
#[derive(Debug)]
pub struct TorAgent {
    config: TorAgentConfig,
    state: Mutex<TorAgentState>,
}

#[derive(Default, Debug)]
struct TorAgentState {
    /// Thumbprints (raw 32-byte) that received an `*.auth` file on
    /// the previous tick. `None` until the first tick.
    previous_emitted: Option<BTreeSet<[u8; 32]>>,
}

impl TorAgent {
    pub fn new(config: TorAgentConfig) -> Self {
        Self {
            config,
            state: Mutex::new(TorAgentState::default()),
        }
    }

    /// Compute the `(thumbprint → auth_line)` set for current members
    /// with the `service.client` scope. Internal helper consumed by
    /// both [`Self::project`] and [`Self::apply_to_dir`] so the two
    /// don't drift.
    fn build_emit(&self, state: &AgentState) -> (BTreeMap<[u8; 32], String>, SkipCounters) {
        let service_client = service_client_scope();
        let mut emit: BTreeMap<[u8; 32], String> = BTreeMap::new();
        let mut skipped = SkipCounters::default();
        for m in state.members.iter() {
            if !m.has_scope(&service_client) {
                skipped.no_service_client_scope = skipped.no_service_client_scope.saturating_add(1);
                continue;
            }
            emit.insert(
                m.subject_pubkey_thumbprint.0,
                render_auth_line(&m.subject_keys.x25519),
            );
        }
        (emit, skipped)
    }

    /// Project state to in-memory output WITHOUT writing files OR
    /// updating internal previous-emitted state. `pub` so the
    /// federation testbed (1C.5) + tests can inspect per-tick output
    /// without filesystem mediation.
    ///
    /// `removed_clients` is computed against the agent's own
    /// previously-emitted set, NOT `state.revoked_thumbprints`. This
    /// closes the capability-narrowing gap: a member dropping
    /// `service.client` via VC re-issuance is correctly reported as
    /// removed, even though they're not in the revoked set.
    pub fn project(&self, state: &AgentState) -> TorAgentOutput {
        let (emit, skipped) = self.build_emit(state);
        let current: BTreeSet<[u8; 32]> = emit.keys().copied().collect();
        let emitted_clients: Vec<String> = current.iter().map(|t| hex_lower(t)).collect();
        let removed_clients: Vec<String> = {
            let st = self.state.lock().expect("tor agent state poisoned");
            match &st.previous_emitted {
                None => Vec::new(),
                Some(prev) => {
                    let mut diff: Vec<String> =
                        prev.difference(&current).map(|t| hex_lower(t)).collect();
                    diff.sort();
                    diff
                }
            }
        };
        TorAgentOutput {
            emitted_clients,
            removed_clients,
            skipped,
        }
    }

    /// In-memory variant of `apply_to_dir`: returns per-client
    /// `(thumbprint_hex, auth_line)` pairs WITHOUT writing files.
    /// Used by tests + the federation testbed.
    pub fn auth_lines_for(&self, state: &AgentState) -> BTreeMap<String, String> {
        let (emit, _) = self.build_emit(state);
        emit.into_iter()
            .map(|(thumb, line)| (hex_lower(&thumb), line))
            .collect()
    }

    /// Write per-member `*.auth` files into
    /// `<output_dir>/authorized_clients/`, unlink files for
    /// thumbprints that fall out of the current emit set, and update
    /// internal previous-emitted tracking. Returns the
    /// [`TorAgentOutput`] that was emitted.
    pub fn apply_to_dir(&self, state: &AgentState) -> Result<TorAgentOutput, TorError> {
        let (emit, skipped) = self.build_emit(state);
        let current: BTreeSet<[u8; 32]> = emit.keys().copied().collect();

        // Diff against previous tick's emitted set BEFORE updating it.
        let removed_thumbs: BTreeSet<[u8; 32]> = {
            let st = self.state.lock().expect("tor agent state poisoned");
            match &st.previous_emitted {
                None => BTreeSet::new(),
                Some(prev) => prev.difference(&current).copied().collect(),
            }
        };

        let dir = self.config.output_dir.join("authorized_clients");
        std::fs::create_dir_all(&dir).map_err(|source| TorError::WriteFailed {
            path: dir.display().to_string(),
            source,
        })?;

        // Emit one *.auth file per service.client member.
        for (thumb, line) in &emit {
            let thumb_hex = hex_lower(thumb);
            let path = dir.join(format!("{thumb_hex}.{TOR_AUTH_EXT}"));
            // Include a trailing newline per the usual *.auth file
            // convention. Tor's parser tolerates either; explicit
            // newline is friendlier for `cat` + `grep`.
            let mut bytes = line.as_bytes().to_vec();
            bytes.push(b'\n');
            write_atomic(&path, &bytes).map_err(|source| TorError::WriteFailed {
                path: path.display().to_string(),
                source,
            })?;
        }

        // Unlink stale auth files for thumbprints that fell out of
        // the emit set (revocation OR capability narrowing).
        for thumb in &removed_thumbs {
            let thumb_hex = hex_lower(thumb);
            let path = dir.join(format!("{thumb_hex}.{TOR_AUTH_EXT}"));
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(TorError::WriteFailed {
                        path: path.display().to_string(),
                        source,
                    });
                }
            }
        }

        // Commit the new emit set as the next tick's previous set.
        {
            let mut st = self.state.lock().expect("tor agent state poisoned");
            st.previous_emitted = Some(current.clone());
        }

        let emitted_clients: Vec<String> = current.iter().map(|t| hex_lower(t)).collect();
        let removed_clients: Vec<String> = {
            let mut v: Vec<String> = removed_thumbs.iter().map(|t| hex_lower(t)).collect();
            v.sort();
            v
        };

        Ok(TorAgentOutput {
            emitted_clients,
            removed_clients,
            skipped,
        })
    }
}

impl Agent for TorAgent {
    type Output = TorAgentOutput;

    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError> {
        self.apply_to_dir(state).map_err(|e| match e {
            TorError::Common(inner) => inner,
            TorError::WriteFailed { path, source } => AgentError::EmitFailed { path, source },
        })
    }
}

fn service_client_scope() -> Scope {
    Scope::admission("service.client").expect("static `service.client` scope must construct")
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

    fn state(members: Vec<MemberView>, revoked: HashSet<PubkeyThumbprint>) -> AgentState {
        AgentState {
            members: Arc::new(members),
            now_ms: 1_700_000_500_000,
            revoked_thumbprints: Arc::new(revoked),
            generation: 1,
        }
    }

    #[test]
    fn project_filters_to_service_client_only() {
        let agent = TorAgent::new(TorAgentConfig::new("/tmp/tor-test"));
        let s = state(
            vec![
                view(0xA1, &["service.client"]),
                view(0xA2, &["mesh.peer"]),
                view(0xA3, &["service.client", "audit.read"]),
            ],
            HashSet::new(),
        );
        let out = agent.project(&s);
        assert_eq!(out.emitted_clients.len(), 2);
        assert_eq!(out.skipped.no_service_client_scope, 1);
        // Deterministic sort.
        assert!(out.emitted_clients[0] < out.emitted_clients[1]);
    }

    #[test]
    fn auth_lines_for_renders_x25519_in_tor_format() {
        let agent = TorAgent::new(TorAgentConfig::new("/tmp/tor-test"));
        let s = state(vec![view(0xB1, &["service.client"])], HashSet::new());
        let lines = agent.auth_lines_for(&s);
        assert_eq!(lines.len(), 1);
        let (thumb_hex, line) = lines.iter().next().unwrap();
        assert_eq!(thumb_hex, &"b1".repeat(32));
        assert!(line.starts_with(TOR_AUTH_PREFIX));
        // x25519 in the view is thumb ^ 0xFF, so 0xB1 ^ 0xFF = 0x4E.
        let suffix = &line[TOR_AUTH_PREFIX.len()..];
        let decoded = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, suffix).unwrap();
        assert_eq!(decoded, vec![0x4E; 32]);
    }

    #[test]
    fn apply_to_dir_writes_auth_files() {
        let dir = tempfile::tempdir().unwrap();
        let agent = TorAgent::new(TorAgentConfig::new(dir.path()));
        let s = state(
            vec![
                view(0xC1, &["service.client"]),
                view(0xC2, &["service.client"]),
            ],
            HashSet::new(),
        );
        agent.apply_to_dir(&s).unwrap();
        let auth_dir = dir.path().join("authorized_clients");
        let written: Vec<_> = std::fs::read_dir(&auth_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(written.len(), 2);
        assert!(written.iter().all(|n| n.ends_with(".auth")));

        // Each file contains a single line ending with a newline.
        for name in &written {
            let bytes = std::fs::read(auth_dir.join(name)).unwrap();
            assert!(bytes.ends_with(b"\n"));
            let line = std::str::from_utf8(&bytes[..bytes.len() - 1]).unwrap();
            assert!(line.starts_with(TOR_AUTH_PREFIX));
        }
    }

    #[test]
    fn revocation_unlinks_auth_file() {
        let dir = tempfile::tempdir().unwrap();
        let agent = TorAgent::new(TorAgentConfig::new(dir.path()));

        // First tick: emit two members.
        let _ = agent
            .apply_to_dir(&state(
                vec![
                    view(0xD1, &["service.client"]),
                    view(0xD2, &["service.client"]),
                ],
                HashSet::new(),
            ))
            .unwrap();

        // Second tick: D1 absent + present in revoked set.
        let revoked: HashSet<_> = [PubkeyThumbprint([0xD1; 32])].into_iter().collect();
        let out = agent
            .apply_to_dir(&state(vec![view(0xD2, &["service.client"])], revoked))
            .unwrap();
        assert_eq!(out.emitted_clients, vec!["d2".repeat(32)]);
        assert_eq!(out.removed_clients, vec!["d1".repeat(32)]);

        let auth_dir = dir.path().join("authorized_clients");
        let written: Vec<_> = std::fs::read_dir(&auth_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(written, vec![format!("{}.auth", "d2".repeat(32))]);
    }

    #[test]
    fn idempotent_re_apply() {
        let dir = tempfile::tempdir().unwrap();
        let agent = TorAgent::new(TorAgentConfig::new(dir.path()));
        let s = state(vec![view(0xE1, &["service.client"])], HashSet::new());
        let first = agent.apply_to_dir(&s).unwrap();
        let second = agent.apply_to_dir(&s).unwrap();
        assert_eq!(first, second);
        let auth_dir = dir.path().join("authorized_clients");
        let written: Vec<_> = std::fs::read_dir(&auth_dir).unwrap().collect();
        assert_eq!(written.len(), 1);
    }

    #[test]
    fn first_tick_revoke_is_safe_no_existing_file() {
        // The first apply may see revoked thumbprints from the
        // poller even though no auth file exists yet — must not error
        // AND must not list thumbprints that were never emitted as
        // "removed" (no file ever existed).
        let dir = tempfile::tempdir().unwrap();
        let agent = TorAgent::new(TorAgentConfig::new(dir.path()));
        let revoked: HashSet<_> = [PubkeyThumbprint([0xF1; 32])].into_iter().collect();
        let out = agent.apply_to_dir(&state(vec![], revoked)).unwrap();
        assert!(out.emitted_clients.is_empty());
        assert!(out.removed_clients.is_empty());
    }

    #[test]
    fn capability_narrowing_unlinks_stale_auth_file() {
        // Regression: a member's VC is re-issued WITHOUT
        // `service.client` (or the scope is narrowed via a Delta).
        // The member is still active (not revoked), so the previous
        // version of the agent never unlinked the stale `*.auth`
        // file — Tor would keep admitting them.
        //
        // New behavior: the agent diffs current emit set against the
        // previously-emitted set and unlinks anything that fell out.
        let dir = tempfile::tempdir().unwrap();
        let agent = TorAgent::new(TorAgentConfig::new(dir.path()));

        // Tick 1: member F0 has service.client → auth file written.
        let _ = agent
            .apply_to_dir(&state(
                vec![view(0xF0, &["service.client"])],
                HashSet::new(),
            ))
            .unwrap();
        let auth_dir = dir.path().join("authorized_clients");
        assert_eq!(std::fs::read_dir(&auth_dir).unwrap().count(), 1);

        // Tick 2: F0 still active (not in revoked set) but the VC
        // was re-issued without service.client. Stale auth file MUST
        // be unlinked.
        let out = agent
            .apply_to_dir(&state(vec![view(0xF0, &["mesh.peer"])], HashSet::new()))
            .unwrap();
        assert!(out.emitted_clients.is_empty());
        assert_eq!(out.removed_clients, vec!["f0".repeat(32)]);
        assert_eq!(out.skipped.no_service_client_scope, 1);
        assert_eq!(std::fs::read_dir(&auth_dir).unwrap().count(), 0);
    }

    #[test]
    fn project_reports_removed_thumbprints_from_previous_emit() {
        // `project` reads internal state but does not mutate it.
        // Calling project twice with a narrowed-membership tick
        // should report `removed_clients` consistently.
        let dir = tempfile::tempdir().unwrap();
        let agent = TorAgent::new(TorAgentConfig::new(dir.path()));

        let _ = agent
            .apply_to_dir(&state(
                vec![
                    view(0x10, &["service.client"]),
                    view(0x11, &["service.client"]),
                ],
                HashSet::new(),
            ))
            .unwrap();

        // Project (no mutation) with only 0x10 present.
        let projected = agent.project(&state(
            vec![view(0x10, &["service.client"])],
            HashSet::new(),
        ));
        assert_eq!(projected.emitted_clients, vec!["10".repeat(32)]);
        assert_eq!(projected.removed_clients, vec!["11".repeat(32)]);
    }
}
