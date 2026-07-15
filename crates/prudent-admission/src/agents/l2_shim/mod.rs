//! prudent-l2 shim control-plane agent (`agent-l2-shim`, ADR-0084).
//!
//! The plane-tier data path (frame codec, AEAD seal/open, the
//! `prudent-l2d` daemon) lives in the `prudent-l2` crate; THIS module
//! is the adapter-tier control plane, following the crate-consolidation
//! doctrine (a feature-gated module in `prudent-admission`, not a new
//! crate). It projects an admission [`AgentState`] into the key
//! material and control frames the data path needs:
//!
//! - **Group DEK epochs** ([`epoch::GroupEpochManager`]): as the single
//!   distributor (`PROTOCOLS.md §9.6`), rotate the group DEK on member
//!   removal and emit one hybrid-signed [`GroupEpochEnvelope`] per
//!   current member; on addition, emit at the current epoch without a
//!   bump. Debounce-floored per ADR-0083.
//! - **Pairwise SAs** ([`pairwise::PairwiseSaManager`]): tear down on
//!   revocation immediately (no grace for unicast); flag rekey-due SAs.
//!   Establishment itself is frame-driven and lives in the daemon.
//! - **Boot nonce**: drawn once at construction from the injected RNG
//!   (L26), announced on the first tick.
//!
//! # Disciplines
//!
//! - **L25:** every control frame is signed over its
//!   `*_signing_input` domain-separated digest (never the raw payload),
//!   via the shared helpers in `prudent_core::l2`.
//! - **L26:** all randomness is the caller's `rng`; the wall clock is
//!   `AgentState::now_ms`. No `getrandom` / `SystemTime::now` inside.
//! - **L10:** DEKs and derived keys are `Zeroizing`.
//! - **L11:** every skip / suppression / teardown is a discriminated,
//!   counted output field.
//! - **L7:** the member set is capped at `MAX_MEMBERS_PER_STATE`.

pub mod crypto;
pub mod epoch;
pub mod error;
pub mod keys;
pub mod pairwise;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use ::rand_core::Rng as RngTrait;
use zeroize::Zeroizing;

use prudent_core::capability::Scope;
use prudent_core::crypto::hybrid::{sign_hybrid_44, HybridSignature44};
use prudent_core::crypto::hybrid_kem::{hybrid_public_key, KEY_MATERIAL_LEN, PUBLIC_KEY_LEN};
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint, SecretKeyBundle};
use prudent_core::l2::{
    boot_nonce_signing_input, group_epoch_signing_input, pairwise_init_signing_input,
    pairwise_resp_signing_input, BootNonceAnnouncement, GroupEpochEnvelope, MacAddr, PairwiseInit,
    PairwiseResp,
};

use super::common::{Agent, AgentError, AgentState, MAX_MEMBERS_PER_STATE};

pub use epoch::{BumpDecision, EpochAcceptance, GroupEpochManager};
pub use error::L2ShimError;
pub use pairwise::{PairwiseSaManager, RekeyFlag, StaticKemSecret, TeardownReason};

/// The capability scope a member must hold to participate in the
/// prudent-l2 plane.
pub const L2_SCOPE: &str = "mesh.l2e2e";

fn l2_scope() -> Scope {
    Scope::admission(L2_SCOPE).expect("static `mesh.l2e2e` scope must construct")
}

/// Per-agent configuration.
pub struct L2ShimAgentConfig {
    /// 16-byte stable identifier for the L2 group this agent serves.
    pub group_id: [u8; 16],
    /// This node's originator MAC (bound to its identity via the VC,
    /// directory-based per ADR-0084 §3).
    pub local_mac: MacAddr,
    /// Whether this node is the group's single epoch distributor
    /// (`PROTOCOLS.md §9.6`). Only the distributor emits epoch
    /// envelopes; a non-distributor's `apply_state` manages pairwise
    /// SAs and boot-nonce only.
    pub distributor: bool,
}

impl L2ShimAgentConfig {
    pub fn new(group_id: [u8; 16], local_mac: MacAddr, distributor: bool) -> Self {
        Self {
            group_id,
            local_mac,
            distributor,
        }
    }
}

/// Output of one `apply_state` tick.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct L2ShimOutput {
    /// True iff this tick bumped the group epoch.
    pub did_bump: bool,
    /// The group epoch after this tick.
    pub epoch: u16,
    /// Hybrid-signed epoch envelopes to emit, `(recipient, wire bytes)`,
    /// sorted by recipient. Empty on a non-distributor or a no-change
    /// tick.
    pub envelopes: Vec<(PubkeyThumbprint, Vec<u8>)>,
    /// The signed boot-nonce announcement to emit (first tick only).
    pub boot_nonce_announcement: Option<Vec<u8>>,
    /// Peers whose pairwise SA was torn down this tick (revocation +
    /// rekey), sorted.
    pub teardowns: Vec<PubkeyThumbprint>,
    /// How many of `teardowns` were rekeys (lifetime/generation sweep)
    /// rather than revocations. A rekey is routine SA churn, not attrition;
    /// the daemon counts it under `sa_rekey`, not `sa_teardown` (L11/L28).
    /// A revoked peer's SA is removed before the rekey sweep runs, so
    /// rekeys and revocations never overlap and `teardowns.len() - rekeys`
    /// is the revocation count.
    pub rekeys: u32,
    /// Count of epoch bumps the ADR-0083 floor suppressed so far.
    pub suppressed_bumps: u64,
    /// Per-reason skip counts (L11).
    pub skipped: SkipCounters,
}

/// Reasons the agent skipped a `mesh.l2e2e` member during envelope
/// emission.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SkipCounters {
    /// The member's `subject_keys` did not form a valid hybrid-KEM
    /// public key. Surfaced every tick while the malformed member
    /// persists (not just on the bump that first tried to encrypt to
    /// them).
    pub malformed_recipient_pubkey: u32,
}

/// Outcome of applying a verified [`GroupEpochEnvelope`] on the receiver
/// side ([`L2ShimAgent::apply_epoch_envelope`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochApplyOutcome {
    /// The envelope's DEK was installed at a strictly-greater
    /// `(generation, epoch)`.
    Installed,
    /// The envelope was addressed to a different recipient — benign on a
    /// shared broadcast substrate where every node sees every envelope.
    NotForMe,
    /// The DEK opened and its `(generation, epoch)` exactly equals what we
    /// already hold — a benign re-broadcast refresh (the distributor's
    /// periodic replay), not a failure.
    Duplicate,
    /// The DEK opened but its `(generation, epoch)` was strictly older than
    /// local state (genuinely stale).
    Stale,
}

struct ShimState {
    epoch_mgr: GroupEpochManager,
    sa_mgr: PairwiseSaManager,
    boot_nonce: [u8; 8],
    boot_nonce_announced: bool,
}

/// The prudent-l2 shim agent.
pub struct L2ShimAgent {
    config: L2ShimAgentConfig,
    signing: SecretKeyBundle,
    own_thumbprint: PubkeyThumbprint,
    rng: Mutex<Box<dyn RngTrait + Send>>,
    state: Mutex<ShimState>,
    /// The admission generation at which the datapath should stamp newly
    /// established pairwise SAs. The pairwise rekey sweep in [`Self::apply`]
    /// (`sa_mgr.tick`) tears down any SA whose stored generation is older than
    /// the live one, so SAs MUST be established at the current generation or a
    /// stable membership re-keys them every tick. The daemon's control tick
    /// publishes the live `AgentState` generation here before each `apply`, and
    /// the egress / ingress loops read it when they initiate / answer a pairwise
    /// exchange. Defaults to `1` (the datapath's `CONTROL_GENERATION`) until the
    /// first control tick sets it.
    membership_generation: AtomicU64,
}

impl L2ShimAgent {
    /// Construct the agent. `identity` is this node's own four-pubkey
    /// keyset (its thumbprint anchors the distributor identity);
    /// `signing` carries the hybrid signing + static KEM secrets;
    /// `rng` is the caller-supplied entropy source (production:
    /// `OsRng`; tests: seeded `ChaCha20Rng`). The initial DEK and the
    /// boot nonce are drawn from `rng` now.
    pub fn new(
        config: L2ShimAgentConfig,
        identity: &KeySetBytes,
        signing: SecretKeyBundle,
        mut rng: Box<dyn RngTrait + Send>,
    ) -> Result<Self, L2ShimError> {
        let own_thumbprint = identity
            .thumbprint()
            .map_err(|_| L2ShimError::Common(AgentError::MemberMissingExpectedField("identity")))?;
        // L10: the initial DEK is live key material until the first
        // epoch install replaces it — keep the local copy zeroized.
        let mut initial_dek = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(initial_dek.as_mut_slice());
        let mut boot_nonce = [0u8; 8];
        rng.fill_bytes(&mut boot_nonce);
        let state = ShimState {
            epoch_mgr: GroupEpochManager::new(*initial_dek, 0),
            sa_mgr: PairwiseSaManager::new(),
            boot_nonce,
            boot_nonce_announced: false,
        };
        Ok(Self {
            config,
            signing,
            own_thumbprint,
            rng: Mutex::new(rng),
            state: Mutex::new(state),
            // Matches the datapath's `CONTROL_GENERATION` until the first
            // control tick publishes the live admission generation.
            membership_generation: AtomicU64::new(1),
        })
    }

    /// The generation at which the datapath should establish new pairwise SAs
    /// so the [`Self::apply`] rekey sweep stays coherent with a stable
    /// membership. Read by the egress / ingress loops when they start / answer a
    /// pairwise exchange; kept in step with the live admission generation by
    /// [`Self::set_membership_generation`].
    pub fn membership_generation(&self) -> u64 {
        self.membership_generation.load(Ordering::Relaxed)
    }

    /// Publish the live admission generation the next pairwise sweep will run at.
    /// The daemon's control tick calls this with the same generation it feeds to
    /// [`Self::apply`], so SAs established after it are not immediately swept.
    pub fn set_membership_generation(&self, generation: u64) {
        self.membership_generation
            .store(generation, Ordering::Relaxed);
    }

    fn fill(&self, buf: &mut [u8]) {
        self.rng.lock().expect("agent rng poisoned").fill_bytes(buf);
    }

    /// Datapath seam (ADR-0084 Gate V2): run `f` with `&mut` access to the
    /// group-epoch and pairwise-SA managers plus this node's boot nonce,
    /// under the agent's existing state lock. The `prudent-l2d` datapath
    /// calls this per frame to select keys / open / seal, and to apply
    /// received epoch envelopes and drive the frame-driven pairwise
    /// establishment — the managers the control-plane `apply` mutates but
    /// does not surface in its outputs. `apply` and the datapath therefore
    /// serialize on one lock (single node, negligible contention); neither
    /// calls the other while holding it, so there is no deadlock.
    pub fn with_datapath<R>(
        &self,
        f: impl FnOnce(&mut GroupEpochManager, &mut PairwiseSaManager, &[u8; 8]) -> R,
    ) -> R {
        let mut st = self.state.lock().expect("shim state poisoned");
        let ShimState {
            epoch_mgr,
            sa_mgr,
            boot_nonce,
            ..
        } = &mut *st;
        f(epoch_mgr, sa_mgr, boot_nonce)
    }

    /// Test-support: establish an in-flight pairwise SA to `peer` so a
    /// subsequent revocation delta exercises the immediate-teardown
    /// path. Not part of the production flow (establishment is
    /// frame-driven in the daemon); exposed for the ADR-0074 interop
    /// harness and the Gate Q1 sim.
    #[doc(hidden)]
    pub fn establish_sa_for_test(
        &self,
        my_thumb: PubkeyThumbprint,
        peer: PubkeyThumbprint,
        now_ms: u64,
        generation: u64,
    ) {
        let mut eph = [0u8; 96];
        let mut init_id = [0u8; 16];
        self.fill(&mut eph);
        self.fill(&mut init_id);
        let mut st = self.state.lock().expect("shim state poisoned");
        let _ = st.sa_mgr.initiate(
            my_thumb,
            self.config.local_mac,
            peer,
            now_ms,
            generation,
            eph,
            init_id,
        );
    }

    /// Scan `mesh.l2e2e` members → `(thumbprint → static hybrid pub)`
    /// for those with a well-formed keyset, plus a malformed count.
    fn scan_members(&self, state: &AgentState) -> (BTreeMap<PubkeyThumbprint, Vec<u8>>, u32) {
        let scope = l2_scope();
        let mut out: BTreeMap<PubkeyThumbprint, Vec<u8>> = BTreeMap::new();
        let mut malformed = 0u32;
        for m in state.members.iter() {
            if !m.has_scope(&scope) {
                continue;
            }
            match static_hybrid_pub(&m.subject_keys) {
                Some(pk) => {
                    out.insert(m.subject_pubkey_thumbprint, pk);
                }
                None => malformed = malformed.saturating_add(1),
            }
        }
        (out, malformed)
    }

    /// Sign a boot-nonce announcement over its L25 digest.
    fn sign_boot_nonce(&self, now_ms: u64, boot_nonce: [u8; 8]) -> Result<Vec<u8>, L2ShimError> {
        let msg = BootNonceAnnouncement {
            sender_thumbprint: self.own_thumbprint.0,
            src_mac: self.config.local_mac,
            boot_nonce,
            issued_at_ms: now_ms,
        };
        let payload = msg.encode_payload();
        let digest = boot_nonce_signing_input(&payload);
        let sig = sign_hybrid_44(&self.signing.ed25519, &self.signing.mldsa, &digest);
        msg.encode_to_envelope(sig)
            .encode()
            .map_err(|e| L2ShimError::Common(AgentError::UpstreamRejected(format!("{e:?}"))))
    }

    /// Build + sign one epoch envelope for `recipient`.
    fn build_envelope(
        &self,
        recipient: PubkeyThumbprint,
        recipient_pub: &[u8],
        generation: u64,
        epoch: u16,
        dek: &[u8; 32],
        now_ms: u64,
    ) -> Result<Vec<u8>, L2ShimError> {
        let mut eph_scalar = [0u8; 32];
        let mut mlkem_m = [0u8; 32];
        let mut aead_nonce = [0u8; 12];
        self.fill(&mut eph_scalar);
        self.fill(&mut mlkem_m);
        self.fill(&mut aead_nonce);

        let (kem_ct, aead_ct) =
            crypto::seal_epoch_dek(recipient_pub, dek, &eph_scalar, &mlkem_m, &aead_nonce)?;

        let msg = GroupEpochEnvelope {
            generation,
            epoch,
            distributor_thumbprint: self.own_thumbprint.0,
            recipient_thumbprint: recipient.0,
            kem_ciphertext: kem_ct,
            aead_ciphertext: aead_ct,
            aead_nonce,
            issued_at_ms: now_ms,
        };
        let payload = msg.encode_payload();
        let digest = group_epoch_signing_input(&payload);
        let sig = sign_hybrid_44(&self.signing.ed25519, &self.signing.mldsa, &digest);
        msg.encode_to_envelope(sig)
            .encode()
            .map_err(|e| L2ShimError::Common(AgentError::UpstreamRejected(format!("{e:?}"))))
    }

    /// Core tick logic (testable without the `Agent` trait's error
    /// flattening).
    pub fn apply(&self, state: &AgentState) -> Result<L2ShimOutput, L2ShimError> {
        if state.members.len() > MAX_MEMBERS_PER_STATE {
            return Err(L2ShimError::Common(AgentError::TooManyMembers {
                count: state.members.len(),
                max: MAX_MEMBERS_PER_STATE,
            }));
        }

        let (members, malformed) = self.scan_members(state);
        let member_set: BTreeSet<PubkeyThumbprint> = members.keys().copied().collect();
        let revoked: Vec<PubkeyThumbprint> = state.revoked_thumbprints.iter().copied().collect();

        let mut st = self.state.lock().expect("shim state poisoned");

        // Pairwise: immediate teardown on revocation, plus rekey sweep.
        // Count the rekeys separately so the daemon can attribute them to
        // `sa_rekey` (routine churn) rather than `sa_teardown` (attrition).
        let mut teardowns = st.sa_mgr.on_revocation(&revoked);
        let mut rekeys: u32 = 0;
        for flag in st.sa_mgr.tick(state.now_ms, state.generation) {
            teardowns.push(flag.peer);
            rekeys = rekeys.saturating_add(1);
        }
        teardowns.sort();
        teardowns.dedup();

        // Boot-nonce announcement on the first tick.
        let boot_nonce_announcement = if !st.boot_nonce_announced {
            let bytes = self.sign_boot_nonce(state.now_ms, st.boot_nonce)?;
            st.boot_nonce_announced = true;
            Some(bytes)
        } else {
            None
        };

        let mut out = L2ShimOutput {
            did_bump: false,
            epoch: st.epoch_mgr.current_epoch(),
            envelopes: Vec::new(),
            boot_nonce_announcement,
            teardowns,
            rekeys,
            suppressed_bumps: st.epoch_mgr.suppressed_bumps(),
            skipped: SkipCounters {
                malformed_recipient_pubkey: malformed,
            },
        };

        // Only the distributor manages the epoch.
        if !self.config.distributor {
            return Ok(out);
        }

        // L10: the candidate DEK becomes live key material if `maybe_bump`
        // rotates; keep the local copy zeroized.
        let mut fresh_dek = Zeroizing::new([0u8; 32]);
        self.fill(fresh_dek.as_mut_slice());
        let decision = st
            .epoch_mgr
            .maybe_bump(&member_set, state.now_ms, state.generation, *fresh_dek)
            .map_err(|e| L2ShimError::Common(AgentError::UpstreamRejected(format!("{e}"))))?;

        // Decide recipients: a bump re-keys everyone; an addition sends
        // the current epoch to everyone (idempotent for existing
        // members; the daemon dedups by (recipient, epoch)).
        let (emit, epoch) = match decision {
            BumpDecision::Bumped { epoch } => {
                out.did_bump = true;
                (true, epoch)
            }
            BumpDecision::AdditionOnly { epoch } => (true, epoch),
            BumpDecision::NoChange | BumpDecision::Suppressed => {
                (false, st.epoch_mgr.current_epoch())
            }
        };
        out.epoch = st.epoch_mgr.current_epoch();
        out.suppressed_bumps = st.epoch_mgr.suppressed_bumps();

        if emit {
            let generation = st.epoch_mgr.current_generation();
            // L10: `current_dek_copy` hands back a bare plaintext copy of
            // the live group DEK; wrap it so it is scrubbed when the
            // per-recipient seal loop below drops it.
            let dek_for_epoch = Zeroizing::new(st.epoch_mgr.current_dek_copy());
            // Drop the state lock's borrow of epoch internals before
            // the (independent) per-recipient crypto loop.
            drop(st);
            for (recipient, recipient_pub) in &members {
                match self.build_envelope(
                    *recipient,
                    recipient_pub,
                    generation,
                    epoch,
                    &dek_for_epoch,
                    state.now_ms,
                ) {
                    Ok(bytes) => out.envelopes.push((*recipient, bytes)),
                    Err(L2ShimError::Kem(_)) => {
                        out.skipped.malformed_recipient_pubkey =
                            out.skipped.malformed_recipient_pubkey.saturating_add(1);
                    }
                    Err(e) => return Err(e),
                }
            }
            out.envelopes.sort_by(|a, b| a.0 .0.cmp(&b.0 .0));
        }

        Ok(out)
    }

    /// Sign an L2 control-frame digest with this node's hybrid pair.
    /// The `digest` MUST already be the L25 domain-separated signing
    /// input for the specific frame type (never the raw payload).
    fn sign_l2(&self, digest: &[u8; 32]) -> HybridSignature44 {
        sign_hybrid_44(&self.signing.ed25519, &self.signing.mldsa, digest)
    }

    /// Frame-driven pairwise establishment — **initiator** side. Begin an
    /// exchange with `peer` and return the signed [`PairwiseInit`] envelope
    /// bytes for the daemon to wrap in a control frame. Replaces any prior
    /// SA to `peer` (`PairwiseSaManager::initiate`). Entropy (the ephemeral
    /// KEM material + the exchange id) is drawn from the agent's injected
    /// RNG (L26).
    pub fn initiate_pairwise(
        &self,
        peer: PubkeyThumbprint,
        now_ms: u64,
        generation: u64,
    ) -> Result<Vec<u8>, L2ShimError> {
        let mut eph_material = Zeroizing::new([0u8; KEY_MATERIAL_LEN]);
        let mut init_id = [0u8; 16];
        self.fill(eph_material.as_mut_slice());
        self.fill(&mut init_id);
        let init = {
            let mut st = self.state.lock().expect("shim state poisoned");
            st.sa_mgr.initiate(
                self.own_thumbprint,
                self.config.local_mac,
                peer,
                now_ms,
                generation,
                *eph_material,
                init_id,
            )
        };
        let digest = pairwise_init_signing_input(&init.encode_payload());
        let sig = self.sign_l2(&digest);
        init.encode_to_envelope(sig)
            .encode()
            .map_err(|e| L2ShimError::Common(AgentError::UpstreamRejected(format!("{e:?}"))))
    }

    /// Frame-driven pairwise establishment — **responder** side. Handle a
    /// (caller-verified) [`PairwiseInit`] whose `initiator_static_pub` was
    /// resolved from the member directory, establish the SA, and return the
    /// signed [`PairwiseResp`] envelope bytes.
    ///
    /// Returns `Ok(None)` when the init is not addressed to us or the
    /// simultaneous-init tiebreak yields (both benign on a shared
    /// substrate); `Err` only on a genuine crypto failure. All KEM
    /// randomness is the agent's injected RNG (L26).
    pub fn handle_pairwise_init(
        &self,
        init: &PairwiseInit,
        initiator_static_pub: &[u8],
        now_ms: u64,
        generation: u64,
    ) -> Result<Option<Vec<u8>>, L2ShimError> {
        let mut eph0 = Zeroizing::new([0u8; 32]);
        let mut eph1 = Zeroizing::new([0u8; 32]);
        let mut st0 = Zeroizing::new([0u8; 32]);
        let mut st1 = Zeroizing::new([0u8; 32]);
        self.fill(eph0.as_mut_slice());
        self.fill(eph1.as_mut_slice());
        self.fill(st0.as_mut_slice());
        self.fill(st1.as_mut_slice());
        let resp = {
            let mut st = self.state.lock().expect("shim state poisoned");
            match st.sa_mgr.handle_init(
                self.own_thumbprint,
                self.config.local_mac,
                init,
                initiator_static_pub,
                now_ms,
                generation,
                (&*eph0, &*eph1),
                (&*st0, &*st1),
            ) {
                Ok(resp) => resp,
                // Not the addressed responder / simultaneous-init yield —
                // benign; no reply, no error.
                Err(L2ShimError::PairwiseState(_)) => return Ok(None),
                Err(e) => return Err(e),
            }
        };
        let digest = pairwise_resp_signing_input(&resp.encode_payload());
        let sig = self.sign_l2(&digest);
        let bytes = resp
            .encode_to_envelope(sig)
            .encode()
            .map_err(|e| L2ShimError::Common(AgentError::UpstreamRejected(format!("{e:?}"))))?;
        Ok(Some(bytes))
    }

    /// Frame-driven pairwise establishment — **initiator completion**.
    /// Handle a (caller-verified) [`PairwiseResp`] from `peer`, decapsulate
    /// with this node's own static KEM secret, and reach the Established
    /// state. `peer` is the responder resolved from the directory (the resp
    /// body carries no thumbprint — the caller resolves it by MAC).
    pub fn handle_pairwise_resp(
        &self,
        peer: PubkeyThumbprint,
        resp: &PairwiseResp,
        now_ms: u64,
    ) -> Result<(), L2ShimError> {
        let x = Zeroizing::new(self.signing.x25519.to_bytes());
        let my_static = StaticKemSecret {
            x25519_scalar: &x,
            mlkem_dk: &self.signing.mlkem,
        };
        let mut st = self.state.lock().expect("shim state poisoned");
        st.sa_mgr.handle_resp(peer, resp, &my_static, now_ms)
    }

    /// Receiver side: apply a (caller-verified, distributor-authorized)
    /// [`GroupEpochEnvelope`]. Opens the wrapped DEK with this node's static
    /// KEM secret and installs it via the strict `(generation, epoch)`
    /// ordering rule. The recipient check runs first (an envelope for
    /// another member is a no-op on a broadcast substrate); a stale ordinal
    /// is reported, not installed. `Err` only on a KEM/AEAD open failure.
    pub fn apply_epoch_envelope(
        &self,
        env: &GroupEpochEnvelope,
        now_ms: u64,
    ) -> Result<EpochApplyOutcome, L2ShimError> {
        if env.recipient_thumbprint != self.own_thumbprint.0 {
            return Ok(EpochApplyOutcome::NotForMe);
        }
        let x = Zeroizing::new(self.signing.x25519.to_bytes());
        let dek = crypto::open_epoch_dek(
            env.kem_ciphertext.as_slice(),
            &env.aead_ciphertext,
            &env.aead_nonce,
            &x,
            &self.signing.mlkem,
        )?;
        let mut st = self.state.lock().expect("shim state poisoned");
        let current = (
            st.epoch_mgr.current_generation(),
            st.epoch_mgr.current_epoch(),
        );
        let installed = st
            .epoch_mgr
            .apply_epoch(env.generation, env.epoch, *dek, now_ms);
        Ok(if installed {
            EpochApplyOutcome::Installed
        } else if (env.generation, env.epoch) == current {
            // Exactly the epoch we already hold — a benign re-broadcast
            // refresh, not a stale/older ordinal. Distinguished so the daemon
            // doesn't count a periodic replay as a drop.
            EpochApplyOutcome::Duplicate
        } else {
            EpochApplyOutcome::Stale
        })
    }
}

impl Agent for L2ShimAgent {
    type Output = L2ShimOutput;

    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError> {
        self.apply(state).map_err(|e| match e {
            L2ShimError::Common(inner) => inner,
            other => AgentError::UpstreamRejected(format!("{other}")),
        })
    }
}

/// Assemble a member's static hybrid-KEM public key
/// (`x25519_pk ‖ mlkem_ek` = 1216 bytes) from its L15 keyset, or
/// `None` if either half is the wrong length.
fn static_hybrid_pub(ks: &KeySetBytes) -> Option<Vec<u8>> {
    if ks.mlkem.len() != prudent_core::identity::MLKEM768_PUBKEY_LEN {
        return None;
    }
    let pk = hybrid_public_key(&ks.x25519, &ks.mlkem);
    if pk.len() != PUBLIC_KEY_LEN {
        return None;
    }
    // Structural validation of the ML-KEM half (defends the daemon's
    // encapsulate against a member view with a wrong-shaped key).
    if prudent_core::crypto::hybrid_kem::validate_public_key(&pk).is_err() {
        return None;
    }
    Some(pk)
}

#[cfg(test)]
mod tests {
    use super::super::common::MemberView;
    use super::*;
    use ::rand_core::SeedableRng;
    use prudent_core::capability::ScopeSet;
    use prudent_core::credentials::{DidUri, StatusListRef};
    use prudent_core::identity::derive_keyset_from_seed;
    use rand_chacha::ChaCha20Rng;
    use std::collections::HashSet;
    use std::sync::Arc;

    fn agent(distributor: bool) -> (L2ShimAgent, KeySetBytes) {
        let (ks, sks) = derive_keyset_from_seed([0x77; 32]);
        let kb: KeySetBytes = (&ks).into();
        let cfg = L2ShimAgentConfig::new([0xBB; 16], MacAddr([2, 0, 0, 0, 0, 1]), distributor);
        let rng = Box::new(ChaCha20Rng::from_seed([0xAA; 32]));
        let a = L2ShimAgent::new(cfg, &kb, sks, rng).expect("agent");
        (a, kb)
    }

    fn member(seed: [u8; 32], thumb: u8, scoped: bool) -> MemberView {
        let (ks, _) = derive_keyset_from_seed(seed);
        let kb: KeySetBytes = (&ks).into();
        let caps = if scoped {
            ScopeSet::from_strings(vec!["mesh.l2e2e".to_string()]).unwrap()
        } else {
            ScopeSet::from_strings(vec!["service.host".to_string()]).unwrap()
        };
        MemberView {
            vc_id: [thumb; 16],
            issuer: DidUri::new("did:web:site.example").unwrap(),
            subject_pubkey_thumbprint: ks.thumbprint(),
            subject_keys: kb,
            capabilities: caps,
            valid_until: 1_900_000_000_000,
            status_list_ref: StatusListRef::new("https://s.example/0.cbor", u32::from(thumb))
                .unwrap(),
        }
    }

    fn state(
        members: Vec<MemberView>,
        now_ms: u64,
        gen: u64,
        revoked: HashSet<PubkeyThumbprint>,
    ) -> AgentState {
        AgentState {
            members: Arc::new(members),
            now_ms,
            revoked_thumbprints: Arc::new(revoked),
            generation: gen,
        }
    }

    #[test]
    fn first_tick_emits_boot_nonce_and_envelopes_per_member() {
        let (a, _) = agent(true);
        let m1 = member([0x01; 32], 0xA1, true);
        let m2 = member([0x02; 32], 0xA2, true);
        let out = a
            .apply(&state(vec![m1, m2], 1_000, 1, HashSet::new()))
            .unwrap();
        assert!(out.boot_nonce_announcement.is_some());
        // First tick is an "addition" from empty → emits at epoch 0.
        assert_eq!(out.envelopes.len(), 2);
        assert_eq!(out.epoch, 0);
        assert!(!out.did_bump);
    }

    #[test]
    fn second_tick_no_boot_nonce() {
        let (a, _) = agent(true);
        let m1 = member([0x01; 32], 0xA1, true);
        let _ = a
            .apply(&state(vec![m1.clone()], 1_000, 1, HashSet::new()))
            .unwrap();
        let out = a.apply(&state(vec![m1], 2_000, 1, HashSet::new())).unwrap();
        assert!(out.boot_nonce_announcement.is_none());
        // No membership change → no envelopes.
        assert!(out.envelopes.is_empty());
    }

    #[test]
    fn removal_bumps_epoch_and_reemits() {
        let (a, _) = agent(true);
        let m1 = member([0x01; 32], 0xA1, true);
        let m2 = member([0x02; 32], 0xA2, true);
        let _ = a
            .apply(&state(
                vec![m1.clone(), m2.clone()],
                1_000,
                1,
                HashSet::new(),
            ))
            .unwrap();
        // Remove m2 at t=5000 (past the 1s floor).
        let out = a.apply(&state(vec![m1], 5_000, 2, HashSet::new())).unwrap();
        assert!(out.did_bump);
        assert_eq!(out.epoch, 1);
        // Remaining member gets a fresh envelope at epoch 1.
        assert_eq!(out.envelopes.len(), 1);
    }

    #[test]
    fn revocation_appears_in_teardowns() {
        let (a, _) = agent(true);
        let m1 = member([0x01; 32], 0xA1, true);
        let m2 = member([0x02; 32], 0xA2, true);
        // Establish a pairwise SA to m2 by hand so the teardown has a
        // target (the agent's apply doesn't itself initiate).
        {
            let mut st = a.state.lock().unwrap();
            let _ = st.sa_mgr.initiate(
                a.own_thumbprint,
                a.config.local_mac,
                m2.subject_pubkey_thumbprint,
                500,
                1,
                [0x11; 96],
                [0x1D; 16],
            );
        }
        let mut revoked = HashSet::new();
        revoked.insert(m2.subject_pubkey_thumbprint);
        let out = a.apply(&state(vec![m1], 5_000, 2, revoked)).unwrap();
        assert_eq!(out.teardowns, vec![m2.subject_pubkey_thumbprint]);
    }

    #[test]
    fn non_distributor_emits_no_envelopes() {
        let (a, _) = agent(false);
        let m1 = member([0x01; 32], 0xA1, true);
        let out = a.apply(&state(vec![m1], 1_000, 1, HashSet::new())).unwrap();
        assert!(out.envelopes.is_empty());
        assert!(out.boot_nonce_announcement.is_some());
    }

    #[test]
    fn malformed_member_key_counted_not_fatal() {
        let (a, _) = agent(true);
        let good = member([0x01; 32], 0xA1, true);
        let mut bad = member([0x02; 32], 0xA2, true);
        bad.subject_keys.mlkem = vec![0u8; 16]; // wrong length
        let out = a
            .apply(&state(vec![good, bad], 1_000, 1, HashSet::new()))
            .unwrap();
        assert_eq!(out.skipped.malformed_recipient_pubkey, 1);
        assert_eq!(out.envelopes.len(), 1);
    }
}
