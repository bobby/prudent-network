//! MeshCore / Reticulum LoRa group PSK rotation agent
//! (Phase 1C.3 / ADR-0027).
//!
//! Per `ADMISSION.md §10.3`: "Each LoRa group is a single trust
//! domain identified by a rotating group PSK. The admission-layer
//! agent generates a new group PSK on member churn; distributes the
//! new PSK to current members via their existing IP-overlay session,
//! or out-of-band QR for offline members; coordinates with the LoRa
//! gateway node."
//!
//! # Rotation trigger
//!
//! The agent tracks the previous tick's `lora.member` set and rotates
//! ONLY when the set changes (member added OR removed). Steady-state
//! ticks emit nothing — the operator's deploy script keeps using the
//! previously-emitted envelopes.
//!
//! # KEM-then-DEM construction
//!
//! For each rotation:
//!
//! 1. The agent generates a fresh 32-byte group PSK from its
//!    caller-supplied RNG.
//! 2. For each current `lora.member`, the agent calls
//!    [`crypto::kem_then_dem_encrypt`] which:
//!    - ML-KEM-768 deterministic-encaps to the recipient's
//!      `subject_keys.mlkem` with a fresh per-recipient 32-byte `m_i`
//!      (also from the agent's RNG). Outputs `(kem_ct: 1088 B,
//!      shared_secret: 32 B)`.
//!    - HKDF-SHA256(shared_secret, info="prudent-meshcore-psk-dem-v1")
//!      → 32-byte AEAD key.
//!    - ChaCha20-Poly1305 encrypts the PSK under the key + a fresh
//!      per-recipient 12-byte nonce. Output: 48 B (32 PT + 16 tag).
//! 3. The agent assembles a [`PskDistributionEnvelope`] per recipient.
//! 4. The Site root Ed25519 signs the L25-domain-separated digest of
//!    each envelope's canonical payload (via
//!    [`psk_envelope_signing_input`]).
//! 5. Each `Ed25519Envelope`-wrapped artifact is written atomically
//!    to `<output_dir>/psk/<recipient_thumbprint_hex>.envelope.cbor`.
//!
//! # L25 + L26 disciplines from day one
//!
//! - **L25 (domain separation):** signing input uses
//!   [`prudent_core::credentials::MESHCORE_PSK_DOMAIN_TAG`] + length prefix.
//!   `Ed25519Envelope::verify(pk)` is NOT used directly (it signs
//!   over raw payload). Both signer + verifier compute
//!   [`prudent_core::credentials::psk_envelope_signing_input`] over
//!   the canonical payload.
//!   Cross-protocol-replay regression test:
//!   `tests/meshcore_e2e.rs::validate_rejects_cross_protocol_signed_payload`.
//!
//! - **L26 (no internal non-determinism):** all randomness is
//!   caller-supplied. The agent holds a `Mutex<Box<dyn RngTrait + Send>>`
//!   supplied at construction (production: `OsRng`; tests: seeded
//!   `ChaCha20Rng`). No `getrandom`, no `SystemTime::now()`, no
//!   internal `Instant`. The `Clock` trait from
//!   `agents/common/clock.rs` carries the wall-clock per-tick.
//!
//! # Operational disciplines reinforced by the 1C.1/1C.2 review (`d9c6d6c`)
//!
//! - **Atomic writes:** every per-recipient envelope goes through
//!   `agents::common::write_atomic` (tmp + fsync + rename).
//! - **Byte-deterministic emission:** per-recipient envelopes
//!   collected into a `BTreeMap` keyed by thumbprint hex; emit order
//!   is stable across runs.
//! - **Shared encoding helpers:** `hex_lower` from `agents::common`,
//!   no local re-rolls.
//! - **Stale-envelope cleanup on revocation:** when a member
//!   transitions active → revoked, the agent unlinks their stale
//!   envelope file. Same pattern as the Nebula agent's revoked
//!   marker (ADR-0025 §5).

pub mod crypto;
pub mod error;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;

use ::rand_core::Rng as RngTrait;
use prudent_core::capability::Scope;
use prudent_core::credentials::{psk_envelope_signing_input, DidUri, PskDistributionEnvelope};
use prudent_core::crypto::primitives::sign_ed25519;

use super::common::{hex_lower, write_atomic, Agent, AgentError, AgentState, MemberView};

pub use error::MeshCoreError;

/// Default rotation envelope validity (24 hours in milliseconds).
/// LoRa group PSKs rotate frequently on churn; the envelope itself
/// is short-validity to bound replay if a rotation file leaks.
pub const DEFAULT_ENVELOPE_VALIDITY_MS: u64 = 24 * 60 * 60 * 1000;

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
    /// Defaults to [`DEFAULT_ENVELOPE_VALIDITY_MS`].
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

/// The MeshCore agent. Holds rotation state (last membership set,
/// last-emitted PSK) behind a Mutex, plus the caller-supplied RNG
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
            if !m.has_scope(&lora_member) {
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

        // Decide rotation by membership-set diff.
        let (did_rotate, removed): (bool, BTreeSet<[u8; 32]>) = {
            let mut st = self.state.lock().expect("rotation state poisoned");
            let (rotate, removed_set) = match &st.previous_members {
                None => (true, BTreeSet::new()), // first tick → rotate
                Some(prev) => {
                    let removed = prev.difference(&current).copied().collect::<BTreeSet<_>>();
                    let added = current.difference(prev).copied().collect::<BTreeSet<_>>();
                    let changed = !removed.is_empty() || !added.is_empty();
                    (changed, removed)
                }
            };
            st.previous_members = Some(current.clone());
            (rotate, removed_set)
        };

        let dir = self.config.output_dir.join("psk");
        std::fs::create_dir_all(&dir).map_err(|source| MeshCoreError::WriteFailed {
            path: dir.display().to_string(),
            source,
        })?;

        // Unlink stale envelopes for removed members regardless of
        // whether a rotation happened (revocation propagates even
        // when no other members exist to receive a new PSK).
        let mut removed_recipients: Vec<String> = Vec::new();
        for thumb in &removed {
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
            emitted_recipients: Vec::new(),
            removed_recipients,
            skipped: SkipCounters {
                malformed_recipient_pubkey: malformed,
            },
        };
        if !did_rotate {
            return Ok(out);
        }

        // Generate the fresh PSK from caller-supplied randomness.
        let mut psk = [0u8; 32];
        self.rng
            .lock()
            .expect("agent rng poisoned")
            .fill_bytes(&mut psk);

        let valid_from = state.now_ms;
        let valid_until = state
            .now_ms
            .saturating_add(self.config.envelope_validity_ms);

        for (thumb, member) in &by_thumb {
            let mut m_i = [0u8; 32];
            let mut nonce = [0u8; 12];
            {
                let mut rng = self.rng.lock().expect("agent rng poisoned");
                rng.fill_bytes(&mut m_i);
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
                kem_ciphertext: kem_ct,
                aead_ciphertext: aead_ct,
                aead_nonce: nonce,
                valid_from,
                valid_until,
                site_did: self.config.site_did.clone(),
            };
            let payload = envelope.encode_payload();
            // Sign over the L25-domain-separated digest, NOT the raw
            // payload bytes (per ADR-0027 §3 / L25).
            let digest = psk_envelope_signing_input(&payload);
            let signature = sign_ed25519(&self.site_signing_key, &digest);
            let signed = envelope.encode_to_envelope(signature);
            let wire_bytes = signed
                .encode()
                .map_err(|e| MeshCoreError::Encode(format!("{e:?}")))?;

            let path = dir.join(format!("{thumbprint_hex}.envelope.cbor"));
            write_atomic(&path, &wire_bytes).map_err(|source| MeshCoreError::WriteFailed {
                path: path.display().to_string(),
                source,
            })?;
            out.emitted_recipients.push(thumbprint_hex);
        }
        out.emitted_recipients.sort();

        // PSK is no longer needed in memory; the recipients hold the
        // copies. Zero it out defensively (the array is on the
        // stack; this prevents accidental capture in a future
        // logging change).
        psk.fill(0);

        Ok(out)
    }
}

impl Agent for MeshCoreAgent {
    type Output = MeshCoreOutput;

    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError> {
        self.apply_to_dir(state).map_err(|e| match e {
            MeshCoreError::Common(inner) => inner,
            MeshCoreError::WriteFailed { path, source } => AgentError::EmitFailed { path, source },
            MeshCoreError::Encode(msg)
            | MeshCoreError::HkdfFailed(msg)
            | MeshCoreError::AeadEncryptFailed(msg) => AgentError::UpstreamRejected(msg),
            MeshCoreError::MalformedRecipientPubkey { thumbprint_hex } => {
                AgentError::UpstreamRejected(format!(
                    "malformed recipient pubkey: {thumbprint_hex}"
                ))
            }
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
    use prudent_core::codec::cose_sign1::Ed25519Envelope;
    use prudent_core::credentials::{DidUri, StatusListRef};
    use prudent_core::crypto::primitives::verify_ed25519;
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
    fn emitted_envelope_signature_verifies_under_l25_digest() {
        // Critical: the agent signs over the L25 digest, not the
        // raw envelope payload. The verifier MUST recompute the
        // digest and call verify_ed25519 against it directly.
        let dir = tempfile::tempdir().unwrap();
        let (site_did, site_pk, site_sk) = site_keys();
        let cfg = MeshCoreAgentConfig::new(dir.path(), [0xFF; 16], site_did);
        let rng = Box::new(ChaCha20Rng::from_seed([0xFF; 32]));
        let agent = MeshCoreAgent::new(cfg, site_sk, rng);

        let (a, _) = member_view([0x01; 32], 0xF1);
        let _ = agent
            .apply_to_dir(&state_with(vec![a.clone()], 1_700_000_000_000))
            .unwrap();
        let psk_dir = dir.path().join("psk");
        let entry = std::fs::read_dir(&psk_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let bytes = std::fs::read(entry.path()).unwrap();
        let env = Ed25519Envelope::decode(&bytes).expect("decode");
        let typed = PskDistributionEnvelope::decode_from_envelope(&env).expect("typed decode");
        assert_eq!(typed.recipient_thumbprint, [0xF1; 32]);

        // Verify the signature against the L25 digest, NOT raw payload.
        let digest = psk_envelope_signing_input(&env.payload);
        verify_ed25519(&site_pk, &digest, &env.signature).expect("L25 sig verifies");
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
