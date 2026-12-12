//! prudent-l2 control-plane dispatch (ADR-0084 §3) — the pure
//! decode → verify → apply logic for inbound control frames, shared by the
//! `prudent-l2d` daemon and the interop harness.
//!
//! Like [`crate::pipeline`], this is deliberately **synchronous and
//! caller-driven** (no I/O, no clock, no randomness — L18/L26): the caller
//! supplies the decoded control-frame `(tag, envelope)`, the member
//! directory, the [`L2ShimAgent`] (which owns the signing keys, RNG, and
//! state machines), and `now_ms`.
//!
//! # The trust chain (security-critical)
//!
//! Every inbound control frame is **verified before any state changes**:
//!
//! 1. The [`HybridEnvelope44`] and its typed body decode (L7-capped).
//! 2. The claimed sender thumbprint is resolved to its four-pubkey
//!    [`KeySetBytes`] in the [`MemberDirectory`] — an out-of-band,
//!    admission-provided trust root. An unknown sender is dropped; the
//!    frame's own bytes are never a source of trust (no TOFU).
//! 3. Both signatures (Ed25519 + ML-DSA-44, L4) are verified using the
//!    frame's COSE purpose and the agent's configured group ID.
//! 4. The claimed MAC must equal the MAC deterministically derived from the
//!    sender's thumbprint ([`local_mac_from_thumbprint`], ADR-0084 §3
//!    identity↔MAC binding) — an admitted member cannot spoof another
//!    member's originator MAC.
//! 5. Type-specific authorization: an epoch envelope must be signed by the
//!    group's **authorized distributor**; a boot-nonce announcement must be
//!    strictly newer than the last accepted from that sender (anti-replay).
//!
//! Only then is the verified message handed to the [`L2ShimAgent`] to drive
//! the pairwise / epoch state machines. Every rejection bumps a dedicated
//! [`L2Counters`] field (L11/L28); a frame simply not addressed to us on a
//! shared broadcast substrate is [`ControlOutcome::NotForMe`] and is **not**
//! counted as a failure.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use prudent_admission::agents::l2_shim::{EpochApplyOutcome, L2ShimAgent, L2ShimError};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::crypto::hybrid_kem::hybrid_public_key;
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint, ThumbprintError};
use prudent_core::l2::{
    BootNonceAnnouncement, GroupEpochEnvelope, MacAddr, PairwiseInit, PairwiseResp,
    CTRL_TAG_BOOT_NONCE, CTRL_TAG_GROUP_EPOCH, CTRL_TAG_PAIRWISE_INIT, CTRL_TAG_PAIRWISE_RESP,
};

use crate::counters::L2Counters;
use crate::frame::control::encode_control_frame;

/// Derive a node's stable originator MAC from its pubkey thumbprint.
///
/// The MAC is directory-bound to the L15 identity (ADR-0084 §3): batman-adv
/// routes on originator MACs resolved back to the VC-bound keys, so the MAC
/// is a deterministic function of the identity — never randomly generated.
/// The first six thumbprint bytes are taken and the first octet is forced
/// to a **locally-administered unicast** address (set `0x02`, clear the I/G
/// bit `0x01`) so it never collides with an OUI-assigned burned-in address
/// and is never mistaken for a group destination. Because it is
/// deterministic, a receiver holding a member's thumbprint can check any
/// claimed MAC against it — closing MAC spoofing between admitted members.
pub fn local_mac_from_thumbprint(tp: &PubkeyThumbprint) -> MacAddr {
    let b = tp.as_bytes();
    let mut mac = [b[0], b[1], b[2], b[3], b[4], b[5]];
    mac[0] = (mac[0] | 0x02) & 0xfe;
    MacAddr(mac)
}

/// The trusted member directory: thumbprint → four-pubkey [`KeySetBytes`],
/// with a derived MAC → thumbprint reverse index (the MAC is a
/// deterministic function of the thumbprint, so no separate MAC field is
/// stored or trusted). Populated out of band from the admission layer (the
/// membership source is the daemon-wiring follow-up); this module treats it
/// as the authenticated trust root for control-frame verification.
#[derive(Clone, Debug, Default)]
pub struct MemberDirectory {
    by_thumb: BTreeMap<PubkeyThumbprint, KeySetBytes>,
    by_mac: BTreeMap<MacAddr, PubkeyThumbprint>,
}

impl MemberDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a member from its four-pubkey keyset. Returns the computed
    /// thumbprint, or [`ThumbprintError`] if any pubkey buffer is the wrong
    /// length (L7, validated at the boundary).
    pub fn insert(&mut self, keys: KeySetBytes) -> Result<PubkeyThumbprint, ThumbprintError> {
        let thumb = keys.thumbprint()?;
        self.by_mac.insert(local_mac_from_thumbprint(&thumb), thumb);
        self.by_thumb.insert(thumb, keys);
        Ok(thumb)
    }

    /// The keyset for `thumb`, if present.
    pub fn get(&self, thumb: &PubkeyThumbprint) -> Option<&KeySetBytes> {
        self.by_thumb.get(thumb)
    }

    /// Resolve a claimed originator MAC to a member thumbprint (the
    /// deterministic reverse of [`local_mac_from_thumbprint`]).
    pub fn thumb_for_mac(&self, mac: &MacAddr) -> Option<PubkeyThumbprint> {
        self.by_mac.get(mac).copied()
    }

    /// Iterate `(thumbprint, keyset)` for every member — the distributor's
    /// emit tick projects this into the admission member set it applies.
    pub fn iter(&self) -> impl Iterator<Item = (&PubkeyThumbprint, &KeySetBytes)> {
        self.by_thumb.iter()
    }

    pub fn len(&self) -> usize {
        self.by_thumb.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_thumb.is_empty()
    }
}

/// The maps the boot-nonce path learns into (supplied by the caller so the
/// daemon can share them with the [`crate::pipeline`] ingress state).
pub struct ControlLearn<'a> {
    /// Per-sender boot nonces (feeds the group per-sender traffic key).
    pub boots: &'a mut BTreeMap<MacAddr, [u8; 8]>,
    /// Originator MAC → thumbprint (feeds pairwise SA lookup on ingress).
    pub mac_to_thumb: &'a mut BTreeMap<MacAddr, PubkeyThumbprint>,
    /// Per-sender last accepted `issued_at_ms` (boot-nonce anti-replay).
    pub last_boot_issued: &'a mut BTreeMap<PubkeyThumbprint, u64>,
}

/// The result of applying one inbound control frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlOutcome {
    /// State was updated (boot learned / epoch installed / SA established)
    /// with nothing to send back.
    Consumed,
    /// A control frame to write back to the substrate (a signed
    /// [`PairwiseResp`], already framed with `dst` = the initiator's MAC).
    Reply(Vec<u8>),
    /// The frame verified but was not addressed to this node — benign on a
    /// shared broadcast substrate (every node sees every frame). Not a
    /// failure; no counter.
    NotForMe,
    /// The frame was rejected; a dedicated [`L2Counters`] field was bumped.
    Dropped,
}

/// Verify a control frame's hybrid signature against the sender's directory
/// keys using the configured group and operation context. Bumps the
/// unknown-sender / auth-failed counter on rejection and returns `false`.
fn verify_signed(
    dir: &MemberDirectory,
    sender: &PubkeyThumbprint,
    context: prudent_core::codec::CoseContext<'_>,
    env: &HybridEnvelope44,
    counters: &L2Counters,
) -> bool {
    let Some(keys) = dir.get(sender) else {
        counters.ctrl_unknown_sender.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    match env.verify_bytes(context, &keys.ed25519, &keys.mldsa) {
        Ok(()) => true,
        Err(_) => {
            counters.ctrl_auth_failed.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// Dispatch one inbound control frame `(tag, envelope)` through the full
/// verify → apply path. `my_mac` is used to source any [`ControlOutcome::Reply`];
/// `authorized_distributor` is the group's single epoch distributor;
/// `generation` stamps a frame-driven pairwise SA (the caller's current
/// admission-state generation). See the module docs for the trust chain.
#[allow(clippy::too_many_arguments)]
pub fn apply_control_frame(
    agent: &L2ShimAgent,
    dir: &MemberDirectory,
    learn: ControlLearn<'_>,
    authorized_distributor: &PubkeyThumbprint,
    counters: &L2Counters,
    my_mac: MacAddr,
    tag: u8,
    envelope: &[u8],
    now_ms: u64,
    generation: u64,
) -> ControlOutcome {
    match tag {
        CTRL_TAG_BOOT_NONCE => apply_boot_nonce(agent, dir, learn, counters, envelope),
        CTRL_TAG_GROUP_EPOCH => apply_epoch(
            agent,
            dir,
            authorized_distributor,
            counters,
            envelope,
            now_ms,
        ),
        CTRL_TAG_PAIRWISE_INIT => {
            handle_init(agent, dir, counters, my_mac, envelope, now_ms, generation)
        }
        CTRL_TAG_PAIRWISE_RESP => handle_resp(agent, dir, counters, envelope, now_ms),
        _ => {
            counters
                .unknown_ctrl_tag_dropped
                .fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Dropped
        }
    }
}

/// Decode + verify a boot-nonce announcement, then learn the sender's boot
/// nonce and MAC↔thumbprint binding.
fn apply_boot_nonce(
    agent: &L2ShimAgent,
    dir: &MemberDirectory,
    learn: ControlLearn<'_>,
    counters: &L2Counters,
    envelope: &[u8],
) -> ControlOutcome {
    let Ok(env) = HybridEnvelope44::decode(envelope) else {
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    let Ok(msg) = BootNonceAnnouncement::decode_from_envelope(&env) else {
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    let sender = PubkeyThumbprint(msg.sender_thumbprint);
    let context = BootNonceAnnouncement::signing_context(agent.group_id());
    if !verify_signed(dir, &sender, context, &env, counters) {
        return ControlOutcome::Dropped;
    }
    // ADR-0084 §3: the claimed MAC must match the thumbprint-derived MAC.
    if msg.src_mac != local_mac_from_thumbprint(&sender) {
        counters.ctrl_mac_mismatch.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    }
    // Per-sender monotonicity. An exact re-broadcast (`== last`) is a benign
    // refresh — the distributor's periodic replay — and is neither learned
    // again nor counted. A strictly-older `issued_at` is a genuine
    // replay/reorder and is dropped + counted so a key-flip drop storm can't
    // be induced (boot_nonce.rs module note).
    if let Some(last) = learn.last_boot_issued.get(&sender) {
        if msg.issued_at_ms == *last {
            return ControlOutcome::NotForMe;
        }
        if msg.issued_at_ms < *last {
            counters.ctrl_replay_dropped.fetch_add(1, Ordering::Relaxed);
            return ControlOutcome::Dropped;
        }
    }
    learn.boots.insert(msg.src_mac, msg.boot_nonce);
    learn.mac_to_thumb.insert(msg.src_mac, sender);
    learn.last_boot_issued.insert(sender, msg.issued_at_ms);
    counters.boot_nonce_learned.fetch_add(1, Ordering::Relaxed);
    ControlOutcome::Consumed
}

/// Decode + verify a group-epoch envelope from the authorized distributor,
/// then hand it to the agent to open + install.
fn apply_epoch(
    agent: &L2ShimAgent,
    dir: &MemberDirectory,
    authorized_distributor: &PubkeyThumbprint,
    counters: &L2Counters,
    envelope: &[u8],
    now_ms: u64,
) -> ControlOutcome {
    let Ok(env) = HybridEnvelope44::decode(envelope) else {
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    let Ok(msg) = GroupEpochEnvelope::decode_from_envelope(&env) else {
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    // Single-distributor rule: only the group's authorized distributor may
    // originate epoch envelopes, even though any admitted member's keys are
    // in the directory. Check authorization BEFORE the signature so a
    // non-distributor member cannot force a verify.
    let distributor = PubkeyThumbprint(msg.distributor_thumbprint);
    if distributor != *authorized_distributor {
        counters
            .ctrl_unauthorized_distributor
            .fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    }
    let context = GroupEpochEnvelope::signing_context(agent.group_id());
    if !verify_signed(dir, &distributor, context, &env, counters) {
        return ControlOutcome::Dropped;
    }
    match agent.apply_epoch_envelope(&msg, now_ms) {
        Ok(EpochApplyOutcome::Installed) => {
            counters.epoch_installed.fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Consumed
        }
        // Not for us, or a benign re-broadcast of the epoch we already
        // hold — neither is a failure on a broadcast substrate.
        Ok(EpochApplyOutcome::NotForMe | EpochApplyOutcome::Duplicate) => ControlOutcome::NotForMe,
        Ok(EpochApplyOutcome::Stale) => {
            counters.epoch_stale_dropped.fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Dropped
        }
        Err(_) => {
            counters.epoch_open_failed.fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Dropped
        }
    }
}

/// Decode + verify a pairwise init, then (responder side) establish the SA
/// and return the signed [`PairwiseResp`], framed to the initiator's MAC.
///
/// # Anti-replay (ADR-0084 §3)
///
/// A verified init is authentic, so an attacker's only lever is to *replay*
/// a captured valid init — which without a freshness gate forces the
/// responder to re-establish (fresh ephemeral keys each time), a bounded
/// rekey-DoS. The
/// [`PairwiseSaManager`](prudent_admission::agents::l2_shim::PairwiseSaManager)
/// state machine gates init `issued_at_ms` monotonicity per initiator: a
/// strictly-older `issued_at` is dropped and counted
/// ([`pairwise_init_replay_dropped`](crate::counters::L2Counters)); an exact
/// duplicate is a benign no-op. Mirrors the boot-nonce anti-replay in
/// [`apply_boot_nonce`].
fn handle_init(
    agent: &L2ShimAgent,
    dir: &MemberDirectory,
    counters: &L2Counters,
    my_mac: MacAddr,
    envelope: &[u8],
    now_ms: u64,
    generation: u64,
) -> ControlOutcome {
    let Ok(env) = HybridEnvelope44::decode(envelope) else {
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    let Ok(msg) = PairwiseInit::decode_from_envelope(&env) else {
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    let initiator = PubkeyThumbprint(msg.initiator_thumbprint);
    let context = PairwiseInit::signing_context(agent.group_id());
    if !verify_signed(dir, &initiator, context, &env, counters) {
        return ControlOutcome::Dropped;
    }
    if msg.initiator_mac != local_mac_from_thumbprint(&initiator) {
        counters.ctrl_mac_mismatch.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    }
    // The initiator's static hybrid-KEM pub is a projection of its directory
    // keyset (the `verify_signed` lookup guarantees it is present).
    let keys = dir
        .get(&initiator)
        .expect("verified sender is in directory");
    let static_pub = hybrid_public_key(&keys.x25519, &keys.mlkem);
    match agent.handle_pairwise_init(&msg, &static_pub, now_ms, generation) {
        Ok(Some(resp_env)) => {
            let mut frame = Vec::new();
            if encode_control_frame(
                msg.initiator_mac,
                my_mac,
                CTRL_TAG_PAIRWISE_RESP,
                &resp_env,
                &mut frame,
            )
            .is_err()
            {
                // A resp envelope over the frame cap is a construction bug,
                // not attacker input; count it as a decode failure and drop.
                counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
                return ControlOutcome::Dropped;
            }
            counters
                .pairwise_resp_emitted
                .fetch_add(1, Ordering::Relaxed);
            counters
                .pairwise_established
                .fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Reply(frame)
        }
        // Not the addressed responder / simultaneous-init yield / exact
        // duplicate init — all benign on a shared broadcast substrate.
        Ok(None) => ControlOutcome::NotForMe,
        // A replay of a captured valid init (strictly-older `issued_at`) —
        // count it distinctly from a crypto fault or a spoof (L28, ADR-0084 §3).
        Err(L2ShimError::PairwiseInitReplay) => {
            counters
                .pairwise_init_replay_dropped
                .fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Dropped
        }
        // The signature already verified above, so this is a KEM/AEAD
        // handshake failure, not a spoofed identity — count it distinctly.
        Err(_) => {
            counters
                .pairwise_crypto_failed
                .fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Dropped
        }
    }
}

/// Decode + verify a pairwise resp (resolving the responder by MAC, since
/// the resp body carries no thumbprint), then (initiator side) complete the
/// SA.
fn handle_resp(
    agent: &L2ShimAgent,
    dir: &MemberDirectory,
    counters: &L2Counters,
    envelope: &[u8],
    now_ms: u64,
) -> ControlOutcome {
    let Ok(env) = HybridEnvelope44::decode(envelope) else {
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    let Ok(msg) = PairwiseResp::decode_from_envelope(&env) else {
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    // The resp body carries no thumbprint — resolve the responder from its
    // MAC via the deterministic binding. An unknown MAC is an unknown
    // sender.
    let Some(responder) = dir.thumb_for_mac(&msg.responder_mac) else {
        counters.ctrl_unknown_sender.fetch_add(1, Ordering::Relaxed);
        return ControlOutcome::Dropped;
    };
    let context = PairwiseResp::signing_context(agent.group_id());
    if !verify_signed(dir, &responder, context, &env, counters) {
        return ControlOutcome::Dropped;
    }
    match agent.handle_pairwise_resp(responder, &msg, now_ms) {
        Ok(()) => {
            counters
                .pairwise_established
                .fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Consumed
        }
        // No in-flight init for this peer — a resp for an exchange we did not
        // initiate (every node sees every resp on a broadcast substrate).
        Err(L2ShimError::PairwiseState(_)) => ControlOutcome::NotForMe,
        // Signature verified above; this is a KEM/AEAD decapsulation
        // failure, not a spoofed identity.
        Err(_) => {
            counters
                .pairwise_crypto_failed
                .fetch_add(1, Ordering::Relaxed);
            ControlOutcome::Dropped
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use prudent_admission::agents::l2_shim::{L2ShimAgent, L2ShimAgentConfig};
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// A test node: its agent, keyset, thumbprint, and derived MAC.
    struct Node {
        agent: L2ShimAgent,
        kb: KeySetBytes,
        thumb: PubkeyThumbprint,
        mac: MacAddr,
    }

    fn node(seed: u8, group: [u8; 16], distributor: bool) -> Node {
        let (ks, sks) = derive_keyset_from_seed([seed; 32]);
        let kb: KeySetBytes = (&ks).into();
        let thumb = ks.thumbprint();
        let mac = local_mac_from_thumbprint(&thumb);
        let cfg = L2ShimAgentConfig::new(group, mac, distributor);
        let agent = L2ShimAgent::new(
            cfg,
            &kb,
            sks,
            Box::new(ChaCha20Rng::from_seed([seed ^ 0x5A; 32])),
        )
        .expect("agent");
        Node {
            agent,
            kb,
            thumb,
            mac,
        }
    }

    fn dir_of(nodes: &[&Node]) -> MemberDirectory {
        let mut d = MemberDirectory::new();
        for n in nodes {
            d.insert(n.kb.clone()).expect("insert");
        }
        d
    }

    #[allow(clippy::type_complexity)] // a test-local tuple of the three learn maps
    fn learn_maps() -> (
        BTreeMap<MacAddr, [u8; 8]>,
        BTreeMap<MacAddr, PubkeyThumbprint>,
        BTreeMap<PubkeyThumbprint, u64>,
    ) {
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new())
    }

    /// The derived originator MAC is a deterministic function of the
    /// thumbprint, locally-administered (bit 0x02 set), and unicast (I/G bit
    /// 0x01 clear) — so it never collides with a burned-in OUI address and
    /// is never a group destination.
    #[test]
    fn local_mac_is_deterministic_locally_administered_unicast() {
        // First octet with both target bits the "wrong" way (0x02 clear,
        // 0x01 set) exercises the force to LAA + unicast.
        let mut raw = [0x11u8; 32];
        raw[0] = 0x01;
        let tp = PubkeyThumbprint(raw);
        let mac = local_mac_from_thumbprint(&tp);
        assert_eq!(mac.0[0] & 0x02, 0x02, "locally-administered bit set");
        assert_eq!(mac.0[0] & 0x01, 0x00, "unicast (I/G clear)");
        assert_eq!(local_mac_from_thumbprint(&tp), mac, "deterministic");
        assert_eq!(&mac.0[1..], &raw[1..6], "drawn from the thumbprint tail");
        assert_eq!(mac.0[0], 0x02);
    }

    /// The MAC↔thumbprint binding is deterministic and reversible via the
    /// directory.
    #[test]
    fn directory_resolves_mac_to_thumbprint() {
        let a = node(0x11, [0; 16], false);
        let dir = dir_of(&[&a]);
        assert_eq!(dir.thumb_for_mac(&a.mac), Some(a.thumb));
        assert_eq!(dir.get(&a.thumb).map(|k| k.ed25519), Some(a.kb.ed25519));
        assert!(dir.thumb_for_mac(&MacAddr([0xAB; 6])).is_none());
    }

    /// Happy path: a boot-nonce announcement A emits is verified + learned
    /// by B, binding A's MAC → thumbprint and boot nonce.
    #[test]
    fn boot_nonce_verified_and_learned() {
        let group = [0x01; 16];
        let a = node(0x0A, group, false);
        let b = node(0x0B, group, false);
        let dir = dir_of(&[&a, &b]);

        // A emits its first boot-nonce announcement via a tick.
        let out = a.agent.apply(&empty_state(1_000, 1)).expect("A tick");
        let env = out.boot_nonce_announcement.expect("A announces on tick 1");

        let counters = L2Counters::new();
        let (mut boots, mut m2t, mut last) = learn_maps();
        let learn = ControlLearn {
            boots: &mut boots,
            mac_to_thumb: &mut m2t,
            last_boot_issued: &mut last,
        };
        let outcome = apply_control_frame(
            &b.agent,
            &dir,
            learn,
            &a.thumb, // authorized_distributor (unused for boot nonce)
            &counters,
            b.mac,
            CTRL_TAG_BOOT_NONCE,
            &env,
            1_000,
            1,
        );
        assert_eq!(outcome, ControlOutcome::Consumed);
        assert_eq!(counters.boot_nonce_learned.load(Ordering::Relaxed), 1);
        assert!(boots.contains_key(&a.mac), "A's MAC → boot learned");
        assert_eq!(m2t.get(&a.mac), Some(&a.thumb));
    }

    #[test]
    fn control_artifacts_are_accepted_only_in_the_configured_group() {
        use crate::frame::control::decode_control_frame;
        use prudent_admission::agents::{AgentState, MemberView};
        use prudent_core::capability::ScopeSet;
        use prudent_core::credentials::{DidUri, StatusListRef};

        let group = [0x11; 16];
        let other_group = [0x22; 16];
        let distributor = node(0x11, group, true);
        let member = node(0x22, group, false);
        let other_distributor = node(0x11, other_group, true);
        let other_member = node(0x22, other_group, false);
        let directory = dir_of(&[&distributor, &member]);
        let now = 1_000;
        let generation = 1;
        let admission = AgentState::new_synthetic(
            vec![MemberView {
                vc_id: [0x33; 16],
                issuer: DidUri::new("did:web:site.example").unwrap(),
                subject_pubkey_thumbprint: member.thumb,
                subject_keys: member.kb.clone(),
                capabilities: ScopeSet::from_strings(["mesh.l2e2e".to_string()]).unwrap(),
                valid_until: 2_000,
                status_list_ref: StatusListRef::new("https://site.example/status/0", 0, 0).unwrap(),
            }],
            now,
            Default::default(),
            generation,
        )
        .unwrap();

        let mut sender_output = distributor.agent.apply(&admission).unwrap();
        let boot = sender_output.boot_nonce_announcement.take().unwrap();
        let (_, epoch) = sender_output.envelopes.pop().unwrap();
        let init = distributor
            .agent
            .initiate_pairwise(member.thumb, now, generation)
            .unwrap();

        let counters = L2Counters::new();
        let (mut boots, mut mac_to_thumb, mut last_boot_issued) = learn_maps();
        let mut deliver = |target: &Node, tag, envelope: &[u8]| {
            apply_control_frame(
                &target.agent,
                &directory,
                ControlLearn {
                    boots: &mut boots,
                    mac_to_thumb: &mut mac_to_thumb,
                    last_boot_issued: &mut last_boot_issued,
                },
                &distributor.thumb,
                &counters,
                target.mac,
                tag,
                envelope,
                now,
                generation,
            )
        };
        for (tag, envelope) in [
            (CTRL_TAG_BOOT_NONCE, &boot),
            (CTRL_TAG_GROUP_EPOCH, &epoch),
            (CTRL_TAG_PAIRWISE_INIT, &init),
        ] {
            assert_eq!(
                deliver(&other_member, tag, envelope),
                ControlOutcome::Dropped
            );
        }
        assert_eq!(counters.boot_nonce_learned.load(Ordering::Relaxed), 0);
        assert_eq!(counters.epoch_installed.load(Ordering::Relaxed), 0);
        assert_eq!(counters.pairwise_established.load(Ordering::Relaxed), 0);
        assert_eq!(
            deliver(&member, CTRL_TAG_BOOT_NONCE, &boot),
            ControlOutcome::Consumed
        );
        assert_eq!(
            deliver(&member, CTRL_TAG_GROUP_EPOCH, &epoch),
            ControlOutcome::Consumed
        );
        let ControlOutcome::Reply(response) = deliver(&member, CTRL_TAG_PAIRWISE_INIT, &init)
        else {
            panic!("a member replies to a matching-group init");
        };
        let response = decode_control_frame(&response).unwrap();
        assert_eq!(response.tag, CTRL_TAG_PAIRWISE_RESP);

        // Reuse the same synthetic identity and entropy on the other
        // distributor so the same pairwise exchange is pending there.
        other_distributor.agent.apply(&admission).unwrap();
        other_distributor
            .agent
            .initiate_pairwise(member.thumb, now, generation)
            .unwrap();
        assert_eq!(
            deliver(&other_distributor, response.tag, response.envelope),
            ControlOutcome::Dropped
        );
        assert_eq!(
            deliver(&distributor, response.tag, response.envelope),
            ControlOutcome::Consumed
        );
        assert_eq!(counters.ctrl_auth_failed.load(Ordering::Relaxed), 4);
        assert_eq!(counters.boot_nonce_learned.load(Ordering::Relaxed), 1);
        assert_eq!(counters.epoch_installed.load(Ordering::Relaxed), 1);
        assert_eq!(counters.pairwise_established.load(Ordering::Relaxed), 2);
    }

    /// A tampered signature is rejected with `ctrl_auth_failed`, no learn.
    #[test]
    fn boot_nonce_forged_signature_rejected() {
        let group = [0x02; 16];
        let a = node(0x1A, group, false);
        let b = node(0x1B, group, false);
        let dir = dir_of(&[&a, &b]);

        let out = a.agent.apply(&empty_state(1_000, 1)).unwrap();
        let mut env = out.boot_nonce_announcement.unwrap();
        // Flip a byte inside the envelope's signature region (tail).
        let n = env.len();
        env[n - 1] ^= 0x01;

        let counters = L2Counters::new();
        let (mut boots, mut m2t, mut last) = learn_maps();
        let outcome = apply_control_frame(
            &b.agent,
            &dir,
            ControlLearn {
                boots: &mut boots,
                mac_to_thumb: &mut m2t,
                last_boot_issued: &mut last,
            },
            &a.thumb,
            &counters,
            b.mac,
            CTRL_TAG_BOOT_NONCE,
            &env,
            1_000,
            1,
        );
        assert_eq!(outcome, ControlOutcome::Dropped);
        // Either the CBOR body no longer decodes, or the signature fails —
        // both are dedicated drops, and NOTHING is learned.
        let decode = counters.ctrl_decode_failed.load(Ordering::Relaxed);
        let auth = counters.ctrl_auth_failed.load(Ordering::Relaxed);
        assert_eq!(decode + auth, 1, "exactly one dedicated drop counter fired");
        assert_eq!(counters.boot_nonce_learned.load(Ordering::Relaxed), 0);
        assert!(boots.is_empty());
    }

    /// A sender not in the directory is dropped as an unknown sender.
    #[test]
    fn boot_nonce_unknown_sender_rejected() {
        let group = [0x03; 16];
        let a = node(0x2A, group, false);
        let b = node(0x2B, group, false);
        // Directory holds only B — A is unknown.
        let dir = dir_of(&[&b]);

        let out = a.agent.apply(&empty_state(1_000, 1)).unwrap();
        let env = out.boot_nonce_announcement.unwrap();

        let counters = L2Counters::new();
        let (mut boots, mut m2t, mut last) = learn_maps();
        let outcome = apply_control_frame(
            &b.agent,
            &dir,
            ControlLearn {
                boots: &mut boots,
                mac_to_thumb: &mut m2t,
                last_boot_issued: &mut last,
            },
            &b.thumb,
            &counters,
            b.mac,
            CTRL_TAG_BOOT_NONCE,
            &env,
            1_000,
            1,
        );
        assert_eq!(outcome, ControlOutcome::Dropped);
        assert_eq!(counters.ctrl_unknown_sender.load(Ordering::Relaxed), 1);
        assert!(boots.is_empty());
    }

    /// An exact re-broadcast (same `issued_at`) of an already-learned
    /// announcement is a benign refresh: `NotForMe`, not re-learned, and NOT
    /// counted as a replay drop (the distributor's periodic replay must not
    /// tick the drop counter on synced nodes).
    #[test]
    fn boot_nonce_exact_rebroadcast_is_benign() {
        let group = [0x04; 16];
        let a = node(0x3A, group, false);
        let b = node(0x3B, group, false);
        let dir = dir_of(&[&a, &b]);
        let env = a
            .agent
            .apply(&empty_state(5_000, 1))
            .unwrap()
            .boot_nonce_announcement
            .unwrap();

        let counters = L2Counters::new();
        let (mut boots, mut m2t, mut last) = learn_maps();
        for expected in [ControlOutcome::Consumed, ControlOutcome::NotForMe] {
            let outcome = apply_control_frame(
                &b.agent,
                &dir,
                ControlLearn {
                    boots: &mut boots,
                    mac_to_thumb: &mut m2t,
                    last_boot_issued: &mut last,
                },
                &a.thumb,
                &counters,
                b.mac,
                CTRL_TAG_BOOT_NONCE,
                &env,
                5_000,
                1,
            );
            assert_eq!(outcome, expected);
        }
        assert_eq!(counters.boot_nonce_learned.load(Ordering::Relaxed), 1);
        assert_eq!(counters.ctrl_replay_dropped.load(Ordering::Relaxed), 0);
    }

    /// A strictly-older announcement (a genuine replay / reorder) IS dropped
    /// and counted, after a newer one was learned.
    #[test]
    fn boot_nonce_strictly_older_is_replay_dropped() {
        use prudent_core::l2::BootNonceAnnouncement;

        let group = [0x05; 16];
        let a = node(0x3C, group, false);
        let b = node(0x3D, group, false);
        let dir = dir_of(&[&a, &b]);
        // Learn A at issued_at = 5_000.
        let env = a
            .agent
            .apply(&empty_state(5_000, 1))
            .unwrap()
            .boot_nonce_announcement
            .unwrap();
        let counters = L2Counters::new();
        let (mut boots, mut m2t, mut last) = learn_maps();
        assert_eq!(
            apply_control_frame(
                &b.agent,
                &dir,
                ControlLearn {
                    boots: &mut boots,
                    mac_to_thumb: &mut m2t,
                    last_boot_issued: &mut last,
                },
                &a.thumb,
                &counters,
                b.mac,
                CTRL_TAG_BOOT_NONCE,
                &env,
                5_000,
                1,
            ),
            ControlOutcome::Consumed
        );

        // Manually sign an OLDER announcement from A (issued_at = 4_999).
        // Re-derive A's secrets from its seed (the agent consumed the first).
        let (_a_ks, a_sks) = derive_keyset_from_seed([0x3C; 32]);
        let older = BootNonceAnnouncement {
            sender_thumbprint: a.thumb.0,
            src_mac: a.mac,
            boot_nonce: [0xEE; 8],
            issued_at_ms: 4_999,
        };
        let payload = older.encode_payload();
        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            BootNonceAnnouncement::signing_context(&group),
            &a_sks.ed25519,
            &a_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let older_env = older.encode_to_envelope(sig).encode().unwrap();

        assert_eq!(
            apply_control_frame(
                &b.agent,
                &dir,
                ControlLearn {
                    boots: &mut boots,
                    mac_to_thumb: &mut m2t,
                    last_boot_issued: &mut last,
                },
                &a.thumb,
                &counters,
                b.mac,
                CTRL_TAG_BOOT_NONCE,
                &older_env,
                5_000,
                1,
            ),
            ControlOutcome::Dropped
        );
        assert_eq!(counters.ctrl_replay_dropped.load(Ordering::Relaxed), 1);
        assert_eq!(counters.boot_nonce_learned.load(Ordering::Relaxed), 1);
    }

    /// An unknown control tag is a dedicated drop.
    #[test]
    fn unknown_tag_dropped() {
        let a = node(0x4A, [0; 16], false);
        let dir = dir_of(&[&a]);
        let counters = L2Counters::new();
        let (mut boots, mut m2t, mut last) = learn_maps();
        let outcome = apply_control_frame(
            &a.agent,
            &dir,
            ControlLearn {
                boots: &mut boots,
                mac_to_thumb: &mut m2t,
                last_boot_issued: &mut last,
            },
            &a.thumb,
            &counters,
            a.mac,
            0x7F, // no such tag
            &[0xAB; 64],
            1_000,
            1,
        );
        assert_eq!(outcome, ControlOutcome::Dropped);
        assert_eq!(counters.unknown_ctrl_tag_dropped.load(Ordering::Relaxed), 1);
    }

    /// Helper: an empty admission state at `(now, generation)` — no members,
    /// no revocations. Exercises the boot-nonce announcement tick without
    /// needing a full member set.
    pub(super) fn empty_state(
        now_ms: u64,
        generation: u64,
    ) -> prudent_admission::agents::common::AgentState {
        use std::collections::HashSet;
        prudent_admission::agents::common::AgentState::new_synthetic(
            Vec::new(),
            now_ms,
            HashSet::new(),
            generation,
        )
        .expect("empty synthetic state")
    }
}
