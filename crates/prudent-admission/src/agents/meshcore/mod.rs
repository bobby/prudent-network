//! MeshCore / Reticulum LoRa group PSK rotation (ADMISSION.md §10.3).
//!
//! The agent stages a freshly encrypted envelope for every authorized
//! recipient when group membership changes. It reports the rotation ID
//! after staging completes. Consumers provision that ID through trusted
//! group policy before calling the recipient recovery API. Delivery and
//! radio activation are external operations.

pub mod crypto;
pub mod error;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;

use ::rand_core::Rng as RngTrait;
use prudent_core::capability::Scope;
use prudent_core::clock::DecisionTime;
use prudent_core::credentials::{
    DidUri, MeshCorePskBinding, MeshCorePskError, PskDistributionEnvelope, MAX_PSK_VALIDITY_MS,
};
use prudent_core::identity::SecretKeyBundle;
use zeroize::Zeroizing;

use super::common::{hex_lower, write_atomic, Agent, AgentError, AgentState, MemberView};

pub use error::MeshCoreError;

/// Default rotation envelope validity (24 hours in milliseconds).
/// LoRa group PSKs rotate frequently on churn; the envelope itself
/// is short-validity to bound replay if a rotation file leaks.
pub const DEFAULT_ENVELOPE_VALIDITY_MS: u64 = MAX_PSK_VALIDITY_MS;

/// Per-agent configuration.
pub struct MeshCoreAgentConfig {
    /// Output directory the agent writes per-recipient envelope
    /// files into. The operator's deploy script picks them up from
    /// here and delivers via the mesh's IP-overlay session OR an
    /// out-of-band QR (offline-offer machinery, Phase 1B.3).
    pub output_dir: PathBuf,
    /// Stable 16-byte identifier for the LoRa group whose PSK this
    /// agent manages. Operators with multiple LoRa groups run one
    /// agent per group.
    pub group_id: [u8; 16],
    /// Validity window for emitted envelopes in milliseconds.
    /// Use a nonzero interval of at most 24 hours. Defaults to [`DEFAULT_ENVELOPE_VALIDITY_MS`].
    pub envelope_validity_ms: u64,
    /// Issuing Site's DID, baked into each envelope. Static for the
    /// agent's lifetime.
    pub site_did: DidUri,
}

impl MeshCoreAgentConfig {
    pub fn new(output_dir: impl Into<PathBuf>, group_id: [u8; 16], site_did: DidUri) -> Self {
        Self {
            output_dir: output_dir.into(),
            group_id,
            envelope_validity_ms: DEFAULT_ENVELOPE_VALIDITY_MS,
            site_did,
        }
    }

    pub fn with_envelope_validity_ms(mut self, ms: u64) -> Self {
        self.envelope_validity_ms = ms;
        self
    }
}

/// Output of one `apply_state` call. Empty when the membership set
/// didn't change since the previous tick (no rotation).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MeshCoreOutput {
    /// True iff this tick performed a PSK rotation.
    pub did_rotate: bool,
    /// Present after all envelope files for a new rotation have been staged.
    /// Provision this ID through the authenticated operator control path.
    pub rotation_id: Option<[u8; 32]>,
    /// Per-recipient thumbprints whose envelope was written this
    /// tick. Empty when `did_rotate` is false.
    pub emitted_recipients: Vec<String>,
    /// Per-recipient thumbprints whose stale envelope was unlinked
    /// this tick (members who transitioned active → revoked OR
    /// active → expired between this tick and the previous tick).
    pub removed_recipients: Vec<String>,
    /// Per-reason counts of members the agent declined to emit an
    /// envelope for this tick. L11 observability.
    pub skipped: SkipCounters,
}

/// Reasons the agent skipped emission for a `lora.member`-scoped
/// member that would otherwise have received an envelope.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SkipCounters {
    /// Member's `subject_keys.mlkem` failed to parse as a valid
    /// ML-KEM-768 encapsulation key. The operator's issuance flow
    /// should never produce a member view with malformed keys;
    /// surfacing this counter makes a malformed-VC-passing-through
    /// scenario visible without taking the whole rotation down.
    pub malformed_recipient_pubkey: u32,
}

/// The MeshCore agent holds the last successfully staged membership set
/// behind a mutex, plus the caller-supplied RNG
/// for per-rotation randomness.
pub struct MeshCoreAgent {
    config: MeshCoreAgentConfig,
    site_signing_key: ed25519_dalek::SigningKey,
    rng: Mutex<Box<dyn RngTrait + Send>>,
    state: Mutex<RotationState>,
}

#[derive(Default)]
struct RotationState {
    /// Most recent `lora.member` set we projected from. `None` until
    /// the first tick.
    previous_members: Option<BTreeSet<[u8; 32]>>,
}

impl MeshCoreAgent {
    /// Construct a new agent with caller-supplied randomness source.
    /// Pass `Box::new(OsRng)` in production; a seeded
    /// `ChaCha20Rng` in tests.
    pub fn new(
        config: MeshCoreAgentConfig,
        site_signing_key: ed25519_dalek::SigningKey,
        rng: Box<dyn RngTrait + Send>,
    ) -> Self {
        Self {
            config,
            site_signing_key,
            rng: Mutex::new(rng),
            state: Mutex::new(RotationState::default()),
        }
    }

    /// Scan current `lora.member` members and split them into
    /// `(thumbprint → MemberView)` for those with a parseable
    /// `subject_keys.mlkem`, plus a count of those with malformed
    /// keys.
    ///
    /// Done per-tick (including no-rotation ticks) so the
    /// `malformed_recipient_pubkey` counter surfaces the condition
    /// continuously while a malformed-VC member persists — not only
    /// on the rotation that first attempted to encrypt to them.
    fn scan_lora_members<'a>(
        &self,
        state: &'a AgentState,
    ) -> (BTreeMap<[u8; 32], &'a MemberView>, u32) {
        let mut by_thumb: BTreeMap<[u8; 32], &'a MemberView> = BTreeMap::new();
        let lora_member = lora_member_scope();
        let mut malformed = 0u32;
        for m in state.members.iter() {
            if m.valid_until <= state.now_ms || !m.has_scope(&lora_member) {
                continue;
            }
            if !mlkem_pubkey_parseable(&m.subject_keys.mlkem) {
                malformed = malformed.saturating_add(1);
                continue;
            }
            by_thumb.insert(m.subject_pubkey_thumbprint.0, m);
        }
        (by_thumb, malformed)
    }

    /// Apply state to the filesystem. Detects membership change,
    /// rotates the PSK if needed, emits per-recipient envelopes,
    /// unlinks stale envelopes for members who transitioned away.
    pub fn apply_to_dir(&self, state: &AgentState) -> Result<MeshCoreOutput, MeshCoreError> {
        // Per-tick scan: also surfaces the malformed-pubkey counter
        // on no-rotation ticks (the malformed condition persists
        // beyond the rotation event that first observed it).
        let (by_thumb, malformed) = self.scan_lora_members(state);
        let current: BTreeSet<[u8; 32]> = by_thumb.keys().copied().collect();

        // Serialize staging and only acknowledge membership after all writes succeed.
        let mut rotation = self.state.lock().expect("rotation state poisoned");
        let did_rotate = rotation.previous_members.as_ref() != Some(&current);
        if !(1..=MAX_PSK_VALIDITY_MS).contains(&self.config.envelope_validity_ms) {
            return Err(MeshCorePskError::Validity.into());
        }
        let removed = rotation
            .previous_members
            .iter()
            .flat_map(|previous| previous.difference(&current));

        let dir = self.config.output_dir.join("psk");
        std::fs::create_dir_all(&dir).map_err(|source| MeshCoreError::WriteFailed {
            path: dir.display().to_string(),
            source,
        })?;

        // Unlink stale envelopes for removed members regardless of
        // whether a rotation happened (revocation propagates even
        // when no other members exist to receive a new PSK).
        let mut removed_recipients: Vec<String> = Vec::new();
        for thumb in removed {
            let hex = hex_lower(thumb);
            let path = dir.join(format!("{hex}.envelope.cbor"));
            match std::fs::remove_file(&path) {
                Ok(()) => removed_recipients.push(hex),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // First-tick or already-cleaned; still record
                    // for observability.
                    removed_recipients.push(hex);
                }
                Err(source) => {
                    return Err(MeshCoreError::WriteFailed {
                        path: path.display().to_string(),
                        source,
                    });
                }
            }
        }
        removed_recipients.sort();

        let mut out = MeshCoreOutput {
            did_rotate,
            rotation_id: None,
            emitted_recipients: Vec::new(),
            removed_recipients,
            skipped: SkipCounters {
                malformed_recipient_pubkey: malformed,
            },
        };
        if !did_rotate {
            return Ok(out);
        }

        let mut psk = Zeroizing::new([0u8; 32]);
        let mut rotation_id = [0; 32];
        {
            let mut rng = self.rng.lock().expect("agent rng poisoned");
            rng.fill_bytes(psk.as_mut());
            rng.fill_bytes(&mut rotation_id);
        }
        let valid_from = state.now_ms;
        let valid_until = state
            .now_ms
            .saturating_add(self.config.envelope_validity_ms);

        for (thumb, member) in &by_thumb {
            let mut m_i = Zeroizing::new([0u8; 32]);
            let mut nonce = [0u8; 12];
            {
                let mut rng = self.rng.lock().expect("agent rng poisoned");
                rng.fill_bytes(m_i.as_mut());
                rng.fill_bytes(&mut nonce);
            }

            let thumbprint_hex = hex_lower(thumb);
            // `scan_lora_members` already filtered out members with
            // malformed `subject_keys.mlkem`; this call cannot return
            // `MalformedRecipientPubkey` for any member in `by_thumb`.
            // The defensive branch below converts that case into a
            // counter bump rather than a hard error if a future
            // refactor breaks the invariant.
            let (kem_ct, aead_ct) = match crypto::kem_then_dem_encrypt(
                &member.subject_keys.mlkem,
                &m_i,
                &psk,
                &nonce,
                &thumbprint_hex,
            ) {
                Ok(p) => p,
                Err(MeshCoreError::MalformedRecipientPubkey { .. }) => {
                    out.skipped.malformed_recipient_pubkey =
                        out.skipped.malformed_recipient_pubkey.saturating_add(1);
                    continue;
                }
                Err(e) => return Err(e),
            };

            let envelope = PskDistributionEnvelope {
                recipient_thumbprint: *thumb,
                group_id: self.config.group_id,
                rotation_id,
                kem_ciphertext: kem_ct,
                aead_ciphertext: aead_ct,
                aead_nonce: nonce,
                valid_from,
                valid_until: valid_until.min(member.valid_until),
                site_did: self.config.site_did.clone(),
            };
            let wire_bytes = envelope.sign(&self.site_signing_key)?;

            let path = dir.join(format!("{thumbprint_hex}.envelope.cbor"));
            write_atomic(&path, &wire_bytes).map_err(|source| MeshCoreError::WriteFailed {
                path: path.display().to_string(),
                source,
            })?;
            out.emitted_recipients.push(thumbprint_hex);
        }
        out.emitted_recipients.sort();

        rotation.previous_members = Some(current);
        out.rotation_id = Some(rotation_id);
        Ok(out)
    }
}

/// Locally provisioned policy for one MeshCore key recovery decision.
pub struct MeshCoreRecipientPolicy<'a> {
    pub site: &'a DidUri,
    pub site_signing_key: &'a ed25519_dalek::VerifyingKey,
    pub group_id: [u8; 16],
    pub rotation_id: [u8; 32],
}

impl MeshCoreRecipientPolicy<'_> {
    /// Release the PSK for the expected rotation to its exact local recipient.
    pub fn recover_psk(
        &self,
        wire: &[u8],
        recipient: &SecretKeyBundle,
        time: DecisionTime,
    ) -> Result<Zeroizing<[u8; 32]>, MeshCoreError> {
        let binding = MeshCorePskBinding::new(
            self.site,
            self.group_id,
            *recipient.public_keys().thumbprint().as_bytes(),
            self.rotation_id,
        );
        let claim = PskDistributionEnvelope::verify(
            wire,
            &binding,
            self.site_signing_key,
            time.interval()?,
        )?;
        let key = crypto::recover_psk(&claim, &recipient.mlkem)?;
        time.check_interval_until(claim.valid_until)?;
        Ok(key)
    }
}

impl Agent for MeshCoreAgent {
    type Output = MeshCoreOutput;

    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError> {
        self.apply_to_dir(state).map_err(|e| match e {
            MeshCoreError::Common(inner) => inner,
            MeshCoreError::WriteFailed { path, source } => AgentError::EmitFailed { path, source },
            error => AgentError::UpstreamRejected(error.to_string()),
        })
    }
}

fn lora_member_scope() -> Scope {
    Scope::admission("lora.member").expect("static `lora.member` scope must construct")
}

/// Cheap check that `mlkem` bytes parse as an ML-KEM-768 encapsulation
/// key. Run on every member at every tick so the
/// `malformed_recipient_pubkey` counter fires continuously while a
/// malformed-VC member persists, not only on rotation ticks.
fn mlkem_pubkey_parseable(mlkem: &[u8]) -> bool {
    use ml_kem::TryKeyInit as _;
    if mlkem.len() != prudent_core::identity::MLKEM768_PUBKEY_LEN {
        return false;
    }
    ml_kem::EncapsulationKey768::new_from_slice(mlkem).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::rand_core::SeedableRng;
    use prudent_core::capability::ScopeSet;
    use prudent_core::clock::TimeInterval;
    use prudent_core::credentials::{DidUri, StatusListRef};

    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};
    use rand_chacha::ChaCha20Rng;
    use std::sync::Arc;

    fn site_keys() -> (
        DidUri,
        ed25519_dalek::VerifyingKey,
        ed25519_dalek::SigningKey,
    ) {
        let (ks, sks) = derive_keyset_from_seed([0x77; 32]);
        (
            DidUri::new("did:web:site.example").unwrap(),
            ks.ed25519,
            sks.ed25519.clone(),
        )
    }

    fn member_view(seed: [u8; 32], thumbprint: u8) -> (MemberView, ed25519_dalek::SigningKey) {
        let (ks, sks) = derive_keyset_from_seed(seed);
        let ks_bytes: KeySetBytes = (&ks).into();
        let view = MemberView {
            vc_id: [thumbprint; 16],
            issuer: DidUri::new("did:web:site.example").unwrap(),
            subject_pubkey_thumbprint: prudent_core::identity::PubkeyThumbprint([thumbprint; 32]),
            subject_keys: ks_bytes,
            capabilities: ScopeSet::from_strings(vec!["lora.member".to_string()]).unwrap(),
            valid_until: 1_900_000_000_000,
            status_list_ref: StatusListRef::new(
                "https://site.example/status/0.cbor",
                0,
                u32::from(thumbprint),
            )
            .unwrap(),
        };
        (view, sks.ed25519.clone())
    }

    fn state_with(members: Vec<MemberView>, now_ms: u64) -> AgentState {
        AgentState {
            members: Arc::new(members),
            now_ms,
            revoked_thumbprints: Arc::new(std::collections::HashSet::new()),
            generation: 1,
        }
    }

    #[test]
    fn first_tick_rotates_and_emits_envelope_per_lora_member() {
        let dir = tempfile::tempdir().unwrap();
        let (site_did, _site_pk, site_sk) = site_keys();
        let cfg = MeshCoreAgentConfig::new(dir.path(), [0xBB; 16], site_did);
        let rng = Box::new(ChaCha20Rng::from_seed([0xAA; 32]));
        let agent = MeshCoreAgent::new(cfg, site_sk, rng);

        let (a, _) = member_view([0x01; 32], 0xA1);
        let (b, _) = member_view([0x02; 32], 0xA2);
        let state = state_with(vec![a, b], 1_700_000_000_000);
        let out = agent.apply_to_dir(&state).unwrap();
        assert!(out.did_rotate);
        assert_eq!(out.emitted_recipients.len(), 2);
        assert!(out.removed_recipients.is_empty());

        let psk_dir = dir.path().join("psk");
        let written: Vec<_> = std::fs::read_dir(&psk_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(written.len(), 2);
    }

    #[test]
    fn steady_state_tick_does_not_rotate() {
        let dir = tempfile::tempdir().unwrap();
        let (site_did, _site_pk, site_sk) = site_keys();
        let cfg = MeshCoreAgentConfig::new(dir.path(), [0xCC; 16], site_did);
        let rng = Box::new(ChaCha20Rng::from_seed([0xBB; 32]));
        let agent = MeshCoreAgent::new(cfg, site_sk, rng);

        let (a, _) = member_view([0x01; 32], 0xB1);
        let state1 = state_with(vec![a.clone()], 1_700_000_000_000);
        let out1 = agent.apply_to_dir(&state1).unwrap();
        assert!(out1.did_rotate);

        // Same membership, next tick.
        let state2 = state_with(vec![a], 1_700_000_500_000);
        let out2 = agent.apply_to_dir(&state2).unwrap();
        assert!(!out2.did_rotate);
        assert!(out2.emitted_recipients.is_empty());
        assert!(out2.removed_recipients.is_empty());
    }

    #[test]
    fn added_member_triggers_rotation_to_all_current_members() {
        let dir = tempfile::tempdir().unwrap();
        let (site_did, _site_pk, site_sk) = site_keys();
        let cfg = MeshCoreAgentConfig::new(dir.path(), [0xDD; 16], site_did);
        let rng = Box::new(ChaCha20Rng::from_seed([0xCC; 32]));
        let agent = MeshCoreAgent::new(cfg, site_sk, rng);

        let (a, _) = member_view([0x01; 32], 0xC1);
        let (b, _) = member_view([0x02; 32], 0xC2);
        let _ = agent
            .apply_to_dir(&state_with(vec![a.clone()], 1_700_000_000_000))
            .unwrap();
        let out = agent
            .apply_to_dir(&state_with(vec![a, b], 1_700_000_500_000))
            .unwrap();
        assert!(out.did_rotate);
        // Both current members get a fresh envelope, not just the new one.
        assert_eq!(out.emitted_recipients.len(), 2);
    }

    #[test]
    fn removed_member_unlinks_envelope_and_rotates_remaining() {
        let dir = tempfile::tempdir().unwrap();
        let (site_did, _site_pk, site_sk) = site_keys();
        let cfg = MeshCoreAgentConfig::new(dir.path(), [0xEE; 16], site_did);
        let rng = Box::new(ChaCha20Rng::from_seed([0xDD; 32]));
        let agent = MeshCoreAgent::new(cfg, site_sk, rng);

        let (a, _) = member_view([0x01; 32], 0xD1);
        let (b, _) = member_view([0x02; 32], 0xD2);
        let _ = agent
            .apply_to_dir(&state_with(vec![a.clone(), b.clone()], 1_700_000_000_000))
            .unwrap();
        // Remove b.
        let out = agent
            .apply_to_dir(&state_with(vec![a], 1_700_000_500_000))
            .unwrap();
        assert!(out.did_rotate);
        assert_eq!(out.emitted_recipients.len(), 1);
        assert_eq!(out.removed_recipients.len(), 1);

        let psk_dir = dir.path().join("psk");
        let written: Vec<_> = std::fs::read_dir(&psk_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        // Only one envelope remains.
        assert_eq!(written.len(), 1);
        assert!(written[0].starts_with(&"d1".repeat(32)));
    }

    #[test]
    fn members_without_lora_member_scope_are_filtered() {
        let dir = tempfile::tempdir().unwrap();
        let (site_did, _site_pk, site_sk) = site_keys();
        let cfg = MeshCoreAgentConfig::new(dir.path(), [0x00; 16], site_did);
        let rng = Box::new(ChaCha20Rng::from_seed([0xEE; 32]));
        let agent = MeshCoreAgent::new(cfg, site_sk, rng);

        let (mut a, _) = member_view([0x01; 32], 0xE1);
        a.capabilities = ScopeSet::from_strings(vec!["service.host".to_string()]).unwrap();
        let out = agent
            .apply_to_dir(&state_with(vec![a], 1_700_000_000_000))
            .unwrap();
        assert!(out.did_rotate); // first-tick still counts as rotation
        assert!(out.emitted_recipients.is_empty()); // but no `lora.member`
    }

    #[test]
    fn failed_staging_leaves_the_rotation_retryable() {
        let dir = tempfile::tempdir().unwrap();
        // Obstruct the output directory before the first publish.
        let output = dir.path().join("psk");
        std::fs::write(&output, []).unwrap();
        let (site_did, site_pk, site_sk) = site_keys();
        let group = [0xFF; 16];
        let cfg = MeshCoreAgentConfig::new(dir.path(), group, site_did.clone());
        let agent = MeshCoreAgent::new(cfg, site_sk, Box::new(ChaCha20Rng::from_seed([0xFF; 32])));
        let (a, _) = member_view([0x01; 32], 0xF1);
        let state = state_with(vec![a], 1_700_000_000_000);
        assert!(agent.apply_to_dir(&state).is_err());
        std::fs::remove_file(&output).unwrap();

        let rotation_id = agent.apply_to_dir(&state).unwrap().rotation_id.unwrap();
        let envelope = output.join(format!("{}.envelope.cbor", "f1".repeat(32)));
        let wire = std::fs::read(envelope).unwrap();
        let binding = MeshCorePskBinding::new(&site_did, group, [0xF1; 32], rotation_id);
        assert!(PskDistributionEnvelope::verify(
            &wire,
            &binding,
            &site_pk,
            TimeInterval::at(state.now_ms)
        )
        .is_ok());
    }

    #[test]
    fn malformed_pubkey_counter_fires_on_every_tick_not_just_rotation() {
        // A member with a malformed `subject_keys.mlkem` should make
        // the counter visible on every tick — including no-rotation
        // steady-state ticks — so operators scraping the metric on an
        // interval don't miss the signal.
        let dir = tempfile::tempdir().unwrap();
        let (site_did, _site_pk, site_sk) = site_keys();
        let cfg = MeshCoreAgentConfig::new(dir.path(), [0x00; 16], site_did);
        let rng = Box::new(ChaCha20Rng::from_seed([0x12; 32]));
        let agent = MeshCoreAgent::new(cfg, site_sk, rng);

        let (good, _) = member_view([0x01; 32], 0xA1);
        let (mut bad, _) = member_view([0x02; 32], 0xA2);
        // Corrupt the mlkem field: wrong length defeats the parse.
        bad.subject_keys.mlkem = vec![0u8; 16];

        let out1 = agent
            .apply_to_dir(&state_with(
                vec![good.clone(), bad.clone()],
                1_700_000_000_000,
            ))
            .unwrap();
        assert!(out1.did_rotate);
        assert_eq!(out1.emitted_recipients.len(), 1);
        assert_eq!(out1.skipped.malformed_recipient_pubkey, 1);

        // Steady-state tick: same membership, NO rotation, but
        // counter MUST still surface the malformed member.
        let out2 = agent
            .apply_to_dir(&state_with(vec![good, bad], 1_700_000_500_000))
            .unwrap();
        assert!(!out2.did_rotate);
        assert!(out2.emitted_recipients.is_empty());
        assert_eq!(out2.skipped.malformed_recipient_pubkey, 1);
    }
}
