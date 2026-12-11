//! Cross-protocol substrate simulation — ADR-0074.
//!
//! Prudent's thesis is that **Admission is the binding substrate** across
//! heterogeneous data planes (Prudent Mesh, MeshCore, Yggdrasil, Tor v3),
//! all keyed by one L15 identity. This crate is the test harness that
//! exercises that thesis end-to-end: a single `AgentState` revocation
//! delta must fan out consistently to every consumer projection **and**
//! into the Prudent Mesh revocation-propagation path.
//!
//! It is a **test-only crate** — no production code ships from it. The
//! admission control plane is modelled as caller-authored `AgentState`
//! snapshots (via `AgentState::new_synthetic`), not a live
//! Rekor/transparency log: this harness tests *propagation and fan-out*,
//! not credential cryptography (which the unit + `*_e2e.rs` suites
//! already cover). See ADR-0074 for the full scope and the
//! deferred-scenario list (gateway node, disaster-mode consumer
//! fallback).
//!
//! Determinism (L18/L26): `now_ms` is caller-supplied throughout, and the
//! MeshCore agent takes a caller-seeded `ChaCha20Rng`. The consumer
//! agents write their artifacts under a private `TempDir`; assertions are
//! made on the in-memory `Output` each agent returns, not by reading the
//! filesystem back.

use std::collections::HashSet;

use prudent_admission::agents::l2_shim::{L2ShimAgent, L2ShimAgentConfig};
use prudent_admission::agents::meshcore::{MeshCoreAgent, MeshCoreAgentConfig};
use prudent_admission::agents::nebula::{NebulaAgent, NebulaAgentConfig};
use prudent_admission::agents::tor::{TorAgent, TorAgentConfig};
use prudent_admission::agents::yggdrasil::{YggdrasilAgent, YggdrasilAgentConfig};
use prudent_admission::agents::{Agent, AgentState, MemberView};
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_core::l2::MacAddr;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

/// Lowercase-hex of a thumbprint — the per-member identifier the Tor and
/// MeshCore agents key their artifacts by (matches `agents::common::hex_lower`).
/// The `gateway_node` test uses this as the expected cross-plane join key.
pub fn thumb_hex(thumb: PubkeyThumbprint) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in thumb.0 {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Build a synthetic verified member. Mirrors the `multi_agent_demo`
/// fixture: `tag` seeds every per-tool subkey so members are distinct
/// and deterministic. `caps` are the capability scope strings the member
/// holds (e.g. `mesh.peer`, `lora.member`, `service.client`).
pub fn member_view(tag: u8, caps: &[&str]) -> MemberView {
    MemberView {
        vc_id: [tag; 16],
        issuer: DidUri::new("did:web:prudent-interop.example").unwrap(),
        subject_pubkey_thumbprint: PubkeyThumbprint([tag; 32]),
        subject_keys: KeySetBytes {
            ed25519: [tag; 32],
            mldsa: vec![tag; 1312],
            x25519: [tag ^ 0xFF; 32],
            mlkem: vec![tag; 1184],
        },
        capabilities: ScopeSet::from_strings(caps.iter().map(|s| (*s).to_string())).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new(
            "https://prudent-interop.example/status/0.cbor",
            0,
            tag as u32,
        )
        .unwrap(),
    }
}

/// Author one admission snapshot. Thin wrapper over
/// [`AgentState::new_synthetic`] that panics on the cap-exceeded error
/// (test inputs are always within bounds).
pub fn agent_state(
    members: Vec<MemberView>,
    now_ms: u64,
    revoked: HashSet<PubkeyThumbprint>,
    generation: u64,
) -> AgentState {
    AgentState::new_synthetic(members, now_ms, revoked, generation)
        .expect("synthetic AgentState within MAX_MEMBERS_PER_STATE")
}

/// What each consumer agent did when projecting one [`AgentState`]. The
/// count fields are the fan-out signal `revocation_fanout` asserts on;
/// the `*_ids` lists carry the per-member thumbprint-hex identifiers
/// (Tor and MeshCore both key by `hex_lower(thumbprint)`), which the
/// `gateway_node` test uses to assert the L15 cross-binding — that one
/// identity is the consistent join key across heterogeneous data planes.
#[derive(Debug, Default, Clone)]
pub struct ConsumerReactions {
    pub nebula_manifests: usize,
    pub nebula_removals: usize,
    pub yggdrasil_allowed: usize,
    pub meshcore_rotated: bool,
    pub meshcore_recipients: usize,
    pub tor_emitted: usize,
    pub tor_removed: usize,
    /// Thumbprint-hex of each member Tor admitted this tick.
    pub tor_emitted_ids: Vec<String>,
    /// Thumbprint-hex of each member Tor removed this tick.
    pub tor_removed_ids: Vec<String>,
    /// Thumbprint-hex of each MeshCore PSK-envelope recipient this tick.
    pub meshcore_recipient_ids: Vec<String>,
    /// prudent-l2 (ADR-0084): whether the group epoch bumped this tick.
    pub l2_did_bump: bool,
    /// prudent-l2: the group epoch after this tick.
    pub l2_epoch: u16,
    /// prudent-l2: thumbprint-hex of each epoch-envelope recipient.
    pub l2_envelope_ids: Vec<String>,
    /// prudent-l2: thumbprint-hex of each pairwise SA torn down (the
    /// `revocation_fanout` harness pre-establishes an SA so this is
    /// non-empty on the revocation delta).
    pub l2_teardown_ids: Vec<String>,
    /// prudent-l2: whether a boot-nonce announcement was emitted (first
    /// tick only).
    pub l2_boot_nonce_emitted: bool,
}

/// Holds the four consumer agents + their private working dirs so a
/// *sequence* of [`AgentState`] deltas can be projected with each agent's
/// real stateful diffing (MeshCore tracks the prior member set;
/// Nebula/Tor diff against on-disk artifacts).
pub struct SubstrateHarness {
    nebula: NebulaAgent,
    yggdrasil: YggdrasilAgent,
    meshcore: MeshCoreAgent,
    tor: TorAgent,
    /// prudent-l2 shim, configured as the single group distributor
    /// (ADR-0084) — the fifth projection.
    l2_shim: L2ShimAgent,
    /// The distributor's own identity thumbprint (for establishing a
    /// pre-revocation pairwise SA in the teardown assertion).
    l2_own_thumb: PubkeyThumbprint,
    // Keeps the agents' working directories alive for the harness's life.
    _dir: tempfile::TempDir,
}

impl SubstrateHarness {
    /// Construct the four agents over a fresh temp directory. The
    /// MeshCore agent is seeded deterministically (L26).
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("create harness tempdir");
        let mk = |name: &str| {
            let p = dir.path().join(name);
            std::fs::create_dir_all(&p).expect("create agent dir");
            p
        };

        let nebula = NebulaAgent::new(NebulaAgentConfig::new(mk("nebula")));
        let yggdrasil = YggdrasilAgent::new(YggdrasilAgentConfig::new(mk("yggdrasil")));

        // MeshCore PSK envelopes are Site-root Ed25519-signed; derive a
        // deterministic Site signing key + a seeded RNG (L26).
        let (_site_ks, site_sks) = derive_keyset_from_seed([0x77; 32]);
        let meshcore_cfg = MeshCoreAgentConfig::new(
            mk("meshcore"),
            [0xAB; 16],
            DidUri::new("did:web:prudent-interop.example").unwrap(),
        );
        let meshcore = MeshCoreAgent::new(
            meshcore_cfg,
            site_sks.ed25519.clone(),
            Box::new(ChaCha20Rng::from_seed([0xAA; 32])),
        );

        let tor = TorAgent::new(TorAgentConfig::new(mk("tor")));

        // prudent-l2 shim as the single distributor. Its own identity is
        // a deterministic derived keyset (L26 seeded RNG).
        let (l2_ks, l2_sks) = derive_keyset_from_seed([0x5C; 32]);
        let l2_kb: KeySetBytes = (&l2_ks).into();
        let l2_own_thumb = l2_ks.thumbprint();
        let l2_shim = L2ShimAgent::new(
            L2ShimAgentConfig::new([0x5C; 16], MacAddr([2, 0, 0, 0, 0, 0x5C]), true),
            &l2_kb,
            l2_sks,
            Box::new(ChaCha20Rng::from_seed([0x5C; 32])),
        )
        .expect("l2-shim agent");

        Self {
            nebula,
            yggdrasil,
            meshcore,
            tor,
            l2_shim,
            l2_own_thumb,
            _dir: dir,
        }
    }

    /// Establish a pairwise SA from the distributor to `peer` at
    /// `now_ms` so a subsequent revocation delta exercises the
    /// immediate-teardown path (ADR-0084 §5). Test-support only.
    pub fn l2_establish_sa(&self, peer: PubkeyThumbprint, now_ms: u64, generation: u64) {
        self.l2_shim
            .establish_sa_for_test(self.l2_own_thumb, peer, now_ms, generation);
    }

    /// Project one snapshot through all four consumers and collect their
    /// reactions. Idempotent per the [`Agent`] contract; the stateful
    /// agents diff against their prior projection.
    pub fn project(&self, state: &AgentState) -> ConsumerReactions {
        let nebula = self.nebula.apply_state(state).expect("nebula project");
        let yggdrasil = self
            .yggdrasil
            .apply_state(state)
            .expect("yggdrasil project");
        let meshcore = self.meshcore.apply_state(state).expect("meshcore project");
        let tor = self.tor.apply_state(state).expect("tor project");
        let l2 = self.l2_shim.apply_state(state).expect("l2-shim project");

        ConsumerReactions {
            nebula_manifests: nebula.manifests.len(),
            nebula_removals: nebula.removals.len(),
            yggdrasil_allowed: yggdrasil.allowed_public_keys.len(),
            meshcore_rotated: meshcore.did_rotate,
            meshcore_recipients: meshcore.emitted_recipients.len(),
            tor_emitted: tor.emitted_clients.len(),
            tor_removed: tor.removed_clients.len(),
            tor_emitted_ids: tor.emitted_clients.clone(),
            tor_removed_ids: tor.removed_clients.clone(),
            meshcore_recipient_ids: meshcore.emitted_recipients.clone(),
            l2_did_bump: l2.did_bump,
            l2_epoch: l2.epoch,
            l2_envelope_ids: l2.envelopes.iter().map(|(t, _)| thumb_hex(*t)).collect(),
            l2_teardown_ids: l2.teardowns.iter().map(|t| thumb_hex(*t)).collect(),
            l2_boot_nonce_emitted: l2.boot_nonce_announcement.is_some(),
        }
    }
}

impl Default for SubstrateHarness {
    fn default() -> Self {
        Self::new()
    }
}

/// Bind an admission revocation to the **Prudent Mesh** revocation-flood
/// path: build the `RevocationMutation` the mesh data plane would carry
/// for `revoked`, confirm it round-trips through dCBOR, and confirm the
/// mesh `RevocationCache` accepts it once and then deduplicates the
/// replay (ADR-0060 flood semantics). Returns `true` iff the full
/// binding holds.
///
/// The body is the revoked member's thumbprint bytes standing in for the
/// opaque status-list mutation the admission layer emits — this harness
/// tests propagation, not the mutation's cryptographic contents.
pub fn mesh_revocation_binds(revoked: PubkeyThumbprint) -> bool {
    use prudent_mesh::trust::revocation::{mutation_id_for, RevocationCache, RevocationMutation};

    let body = revoked.0.to_vec();
    let mutation = RevocationMutation::new(body.clone());
    let bytes = mutation.encode_dcbor();

    // Round-trips through the wire format.
    let decoded = match RevocationMutation::decode_dcbor(&bytes) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if decoded.encode_dcbor() != bytes {
        return false;
    }

    // `check_and_insert` returns `false` for a new mutation_id (and
    // inserts it) and `true` for a replay. So the first sighting must be
    // new and the replay must be deduplicated.
    let id = mutation_id_for(&body);
    let mut cache = RevocationCache::new();
    let first_is_new = !cache.check_and_insert(id);
    let replay_is_dup = cache.check_and_insert(id);
    first_is_new && replay_is_dup
}
