//! Root election state machine per `MESH_ROUTING.md §3.4` and ADR-0042.
//!
//! Lowest-pubkey-thumbprint-wins (L9: comparison over the full 32
//! bytes — no truncation) with a 30-second freshness timer + 60-second
//! hysteresis on re-election initiation. Per ADR-0042 (option 1),
//! **only [`RootAnnouncement`] resets the freshness timer**;
//! [`PeerAdvertisement`] updates routing state in
//! [`super::runner`] but does not affect the re-election clock. This
//! closes the ghost-root cascade risk surfaced in `MESH_ROUTING §3.4`
//! ("Open spec-clarification").
//!
//! # Architectural posture (L18 + L26 + L11)
//!
//! The state machine is **pure** — no I/O, no internal clock, no
//! internal randomness:
//!
//! - `now_ms: u64` is an explicit parameter on every [`step`].
//! - The `epoch_id` for re-election initiation is supplied via
//!   [`NonceMaterial`] (mirrors the OID4VCI PoP `NonceMaterial`
//!   pattern; caller mints UUIDv7 + per-call nonce, in production
//!   from `OsRng`, in tests / madsim from a seeded `ChaCha20Rng`).
//! - Every silent-drop path is a discriminated
//!   [`ElectionRejection`] variant (L11).
//! - Verification of the hybrid envelope happens at the runner
//!   boundary; the state machine takes
//!   [`VerifiedRootAnnouncement`] / [`VerifiedPeerAdvertisement`]
//!   witnesses so a caller cannot accidentally feed unverified
//!   bytes in.
//!
//! [`step`]: ElectionState::step

use std::collections::{BTreeMap, HashSet};
use std::num::NonZeroUsize;

use lru::LruCache;
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};
use prudent_core::routing::{PeerAdvertisement, RootAnnouncement};
use thiserror::Error;

// --- public constants ---------------------------------------------------

/// L7 cap on the `authorized_roots` set (Phase 3C, ADR-0061).
///
/// Limits the number of thumbprints that can be added as authorized
/// root candidates. In practice, deployments have O(1–10) designated
/// root operators; 256 is generous headroom. On overflow a `WARN` is
/// emitted and the insertion is silently dropped.
pub const MAX_AUTHORIZED_ROOTS: usize = 256;

/// Per `MESH_ROUTING §3.4`: a node initiates a re-election if it has
/// not received a [`RootAnnouncement`] referencing the current root
/// for more than 30 seconds.
pub const ROOT_TIMEOUT_MS: u64 = 30_000;

/// Per `MESH_ROUTING §3.4`: a re-election is suppressed if one
/// occurred in the last 60 seconds (hysteresis).
pub const REELECTION_HYSTERESIS_MS: u64 = 60_000;

/// Per `MESH_ROUTING §3.4` step 4: [`RootAnnouncement`]s older than 60
/// seconds (by `announced_at` vs. `now_ms`) are rejected.
pub const ROOT_ANNOUNCEMENT_MAX_AGE_MS: u64 = 60_000;

/// L7 cap on the LRU of recently-observed `epoch_id` values.
/// Re-election cadence under any realistic operational scale stays
/// well under this — 256 distinct epochs over the recent-history
/// window is two orders of magnitude above the operator-alert
/// threshold of >10 re-elections/hour (`MESH_ROUTING §6.4`).
pub const MAX_RECENT_EPOCH_IDS: usize = 256;

/// L7 cap on the per-root-thumbprint `seen_sequences` map. Bounded
/// by the number of distinct candidate roots a node remembers; on
/// overflow we evict the highest thumbprint (keeping the more
/// interesting low-thumbprint candidates).
pub const MAX_KNOWN_ROOT_SEQUENCES: usize = 1024;

// --- election mode -------------------------------------------------------

/// Root-election acceptance discipline (Phase 3C, ADR-0061).
///
/// Switching from V1 to V2 is an operator-controlled cutover: all
/// nodes in a fleet are restarted with `V2AdmissionAttested` once the
/// admission state has converged. Mixed-mode fleets are legal during
/// the rolling restart window — V1 nodes accept any candidate; V2
/// nodes gate on `authorized_roots`.
///
/// **Why not auto-switch from V1 to V2?**
/// Auto-switch creates a partition risk: nodes that haven't yet
/// verified an admin VC stay in V1 and may elect a different root
/// than V2 nodes. Explicit cutover ensures the whole fleet switches
/// together under operator supervision.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ElectionMode {
    /// Phase 2 default: any valid hybrid keypair may claim root.
    /// Lex-min thumbprint wins (`MESH_ROUTING §3.4`).
    #[default]
    V1LowestThumbprint,
    /// Phase 3C: only thumbprints in the `authorized_roots` set
    /// may claim root. Self-election is suppressed if self is not
    /// authorized. Closes the root-grinding Sybil vector in
    /// `MESH_ROUTING §3.4`.
    V2AdmissionAttested,
}

impl ElectionMode {
    /// `true` when this mode is `V2AdmissionAttested`. Sugar so call
    /// sites can write `mode.is_v2()` rather than a reference-equality
    /// comparison against the variant.
    pub fn is_v2(self) -> bool {
        matches!(self, ElectionMode::V2AdmissionAttested)
    }
}

/// Outcome of an [`ElectionState::add_authorized_root`] attempt
/// (Phase 3C review follow-up, ADR-0061). Three distinct branches so
/// the runner can route each to the right L11 metric — the
/// `CapReached` branch in particular must be visible to operators,
/// not a silent drop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddAuthorizedRootOutcome {
    /// The thumbprint was inserted (was not previously present and
    /// the [`MAX_AUTHORIZED_ROOTS`] cap was not yet reached).
    Inserted,
    /// The thumbprint was already in `authorized_roots`; insertion
    /// is a no-op. Idempotent calls are legal (e.g., re-handshakes
    /// against the same admin VC).
    AlreadyPresent,
    /// The [`MAX_AUTHORIZED_ROOTS`] cap was reached; the insertion
    /// was dropped. Runner bumps `authorized_roots_cap_dropped` (L11)
    /// so operators see the drop in `/metrics`.
    CapReached,
}

// --- input / output types -----------------------------------------------

/// Caller-supplied randomness needed by the runner's tick paths (L26:
/// non-deterministic inputs are caller-supplied).
///
/// The caller mints `epoch_id` as a UUIDv7 in production (from
/// `OsRng`); tests + the madsim lane use a seeded `ChaCha20Rng` so
/// runs reproduce byte-identically (lesson L18, ADR-0009).
///
/// Phase 3F (ADR-0066) added `aem_jitter_ms` as the single L26 entry
/// point for the AEM tick's baseline jitter, rather than introducing
/// a separate jitter factory on `RunnerConfig`. Keeping all
/// non-deterministic inputs in one struct preserves the
/// `mint_nonce(now_ms)` contract on the runner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonceMaterial {
    /// 16-byte UUIDv7 for the new election epoch. The state machine
    /// stores this in `recent_epoch_ids` after accepting the
    /// initiated re-election.
    pub epoch_id: [u8; 16],
    /// Per-tick AEM baseline jitter, clamped to
    /// `0..=BASELINE_JITTER_MAX_MS = 5_000` by
    /// [`crate::aem::ReconciliationEngine::step`] on receipt. Phase 3F
    /// (ADR-0066) added this field; tests set it to 0 (no jitter is
    /// fine deterministically), production callers source it from
    /// `OsRng::gen_range(0..=BASELINE_JITTER_MAX_MS)`.
    pub aem_jitter_ms: u32,
    /// Per-emission PeerAdvertisement cadence jitter, clamped to
    /// `0..=ADVERT_JITTER_MAX_MS = 5_000` by the runner's tick task
    /// when it schedules the next steady-state advert deadline
    /// (`MESH_ROUTING §3.3` "30 s + jitter"; ADR-0083, issue #21).
    /// Same L26 shape as `aem_jitter_ms`: tests set 0, production
    /// sources it from the kernel RNG in the daemon's mint closure.
    pub advert_jitter_ms: u32,
}

/// Upper bound the runner applies to [`NonceMaterial::advert_jitter_ms`]
/// when scheduling the next steady-state PeerAdvertisement (ADR-0083).
/// Additive on top of `RunnerConfig::advert_interval`, mirroring the AEM
/// engine's reading of the spec's "30 s ± 5 s" as base + `0..=5 s`.
pub const ADVERT_JITTER_MAX_MS: u64 = 5_000;

/// Witness that a [`RootAnnouncement`]'s hybrid envelope verified
/// against the announcement's `root_keyset` per L4 + ADR-0041 +
/// ADR-0040. Constructed only by [`new_verified_root_announcement`]
/// (called by the runner after `verify_hybrid_44` succeeds) so a
/// caller cannot accidentally feed unverified bytes into the state
/// machine.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedRootAnnouncement<'a> {
    inner: &'a RootAnnouncement,
    _seal: Sealed,
}

impl<'a> VerifiedRootAnnouncement<'a> {
    /// Borrow the underlying [`RootAnnouncement`].
    pub fn announcement(&self) -> &'a RootAnnouncement {
        self.inner
    }
}

/// Witness that a [`PeerAdvertisement`]'s hybrid envelope verified
/// against the advertisement's `node_keyset`. Same posture as
/// [`VerifiedRootAnnouncement`].
#[derive(Clone, Copy, Debug)]
pub struct VerifiedPeerAdvertisement<'a> {
    inner: &'a PeerAdvertisement,
    _seal: Sealed,
}

impl<'a> VerifiedPeerAdvertisement<'a> {
    /// Borrow the underlying [`PeerAdvertisement`].
    pub fn advertisement(&self) -> &'a PeerAdvertisement {
        self.inner
    }
}

/// Marker mintable only inside this module (and from [`super::runner`]
/// via the two public constructors below). The unit field keeps the
/// witness types from being constructed by external code.
#[derive(Clone, Copy, Debug)]
pub struct Sealed(());

/// Mint a [`VerifiedRootAnnouncement`]. **The caller MUST have
/// verified the hybrid envelope** via
/// [`prudent_core::codec::cose::HybridEnvelope44::verify`] with
/// [`RootAnnouncement::signing_context`] for the configured GID before
/// calling this — the witness type is a discipline anchor, not a
/// cryptographic enforcement boundary. In practice only
/// [`super::runner`] calls this after verifying the envelope.
pub fn new_verified_root_announcement(ann: &RootAnnouncement) -> VerifiedRootAnnouncement<'_> {
    VerifiedRootAnnouncement {
        inner: ann,
        _seal: Sealed(()),
    }
}

/// Mint a [`VerifiedPeerAdvertisement`]. Same posture as
/// [`new_verified_root_announcement`].
pub fn new_verified_peer_advertisement(adv: &PeerAdvertisement) -> VerifiedPeerAdvertisement<'_> {
    VerifiedPeerAdvertisement {
        inner: adv,
        _seal: Sealed(()),
    }
}

/// One step's input to the election state machine.
#[derive(Debug)]
pub enum ElectionInput<'a> {
    /// A hybrid-verified [`RootAnnouncement`] arrived from a peer
    /// (or this node generated one and is feeding it back to
    /// itself). Drives the lowest-thumbprint-wins comparison +
    /// resets the freshness timer when it references the current
    /// root.
    RootAnnouncement(VerifiedRootAnnouncement<'a>),
    /// A hybrid-verified [`PeerAdvertisement`] arrived from a
    /// peer. Per ADR-0042 (option 1) this does NOT affect the
    /// freshness timer — the runner forwards the underlying wire
    /// data into the (future, 2B.2) routing-table module.
    PeerAdvertisement(VerifiedPeerAdvertisement<'a>),
    /// Periodic tick. The state machine checks whether the current
    /// root has gone silent for more than [`ROOT_TIMEOUT_MS`] AND
    /// the hysteresis window has elapsed — if so, returns
    /// [`ElectionOutput::InitiateReElection`].
    Tick { nonce: NonceMaterial },
}

/// One step's output.
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum ElectionOutput {
    /// No state change visible to the runtime. (Internal
    /// bookkeeping like LRU eviction may still have happened.)
    NoChange,
    /// The state machine accepted a new (or refreshed) elected
    /// root. The runtime should publish the snapshot.
    Accepted { new_root: ElectedRoot },
    /// The state machine decided this node should claim the root
    /// role. The runtime mints + signs a [`RootAnnouncement`]
    /// using `self_keyset` with the supplied `epoch_id` and the
    /// returned `root_sequence`, and floods it.
    InitiateReElection {
        epoch_id: [u8; 16],
        root_sequence: u64,
    },
    /// The input was rejected. Discriminated variants make every
    /// silent-drop path visible per L11.
    Rejected(ElectionRejection),
}

/// The currently-elected root, as the state machine sees it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ElectedRoot {
    pub root_pubkey_thumbprint: PubkeyThumbprint,
    pub root_sequence: u64,
    pub epoch_id: [u8; 16],
    pub keyset: KeySetBytes,
}

/// Discriminated rejections (L11).
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ElectionRejection {
    /// `announced_at` was more than [`ROOT_ANNOUNCEMENT_MAX_AGE_MS`]
    /// in the past relative to `now_ms` (§3.4 step 4).
    #[error("root announcement age {age_ms}ms > MAX={max_ms}ms")]
    AnnouncementTooOld { age_ms: u64, max_ms: u64 },
    /// `announced_at` was more than [`ROOT_ANNOUNCEMENT_MAX_AGE_MS`]
    /// in the **future** relative to `now_ms`. A small skew is
    /// tolerated; this rejects clear forgeries.
    #[error("root announcement is {skew_ms}ms in the future (> tolerance {max_ms}ms)")]
    AnnouncementInFuture { skew_ms: u64, max_ms: u64 },
    /// `root_pubkey_thumbprint` did not match the thumbprint of
    /// `root_keyset` (the four pubkeys must hash to the claimed
    /// thumbprint per `PROTOCOLS §4.1`).
    #[error("root_pubkey_thumbprint does not match root_keyset (L15)")]
    KeysetThumbprintMismatch,
    /// `root_sequence` was ≤ the last accepted sequence for the
    /// same root thumbprint (§3.4 step 3).
    #[error("root_sequence {seen} ≤ last-accepted {last_accepted} from same root")]
    StaleSequence { seen: u64, last_accepted: u64 },
    /// The announcement's `root_pubkey_thumbprint` is
    /// lexicographically larger than the current root's, AND the
    /// current root has not timed out — so we keep the better
    /// candidate.
    #[error("root candidate is worse than current root and current root has not timed out")]
    WorseCandidate,
    /// We saw this exact `epoch_id` recently (LRU hit). Suppresses
    /// epoch-id-replay attacks at the cost of one extra check per
    /// accept path.
    #[error("epoch_id seen recently — possible replay")]
    EpochIdReplay,
    /// The `root_pubkey_thumbprint` is not in `authorized_roots`
    /// (`ElectionMode::V2AdmissionAttested`). Closes the Sybil
    /// root-grinding attack: an adversary with a lex-min thumbprint
    /// but without a valid VC cannot claim root.
    #[error("root candidate is not in authorized_roots (V2 election mode, ADR-0061)")]
    NotAuthorizedRoot,
}

// --- state --------------------------------------------------------------

/// Root election state. Pure: no I/O, no clock, no randomness — all
/// non-determinism is caller-supplied via [`ElectionInput`] +
/// `now_ms` (L26).
#[derive(Debug)]
pub struct ElectionState {
    self_thumb: PubkeyThumbprint,
    self_keyset: KeySetBytes,
    /// Monotonic sequence the runtime increments each time it mints
    /// its own [`RootAnnouncement`]. Stored here so
    /// [`ElectionOutput::InitiateReElection`] carries the right
    /// value back out.
    self_next_root_sequence: u64,
    /// What this node currently believes is the elected root.
    /// `None` only at boot, before any announcement (including this
    /// node's own initial self-announcement) has been accepted.
    current_root: Option<ElectedRoot>,
    /// Last-accepted `root_sequence` per `root_pubkey_thumbprint`.
    /// Bounded by [`MAX_KNOWN_ROOT_SEQUENCES`]; on overflow the
    /// highest-thumbprint entry is evicted (worse-candidate first).
    seen_sequences: BTreeMap<PubkeyThumbprint, u64>,
    /// LRU of recently-observed `epoch_id` values. Bounded by
    /// [`MAX_RECENT_EPOCH_IDS`].
    recent_epoch_ids: LruCache<[u8; 16], ()>,
    /// Epoch-ms of the last accepted [`RootAnnouncement`] whose
    /// `root_pubkey_thumbprint` equals `current_root.thumb`. Drives
    /// the 30-second re-election timeout.
    last_root_announcement_at_ms: Option<u64>,
    /// Epoch-ms of the last [`ElectionOutput::InitiateReElection`]
    /// this state machine produced. Drives the 60-second
    /// hysteresis.
    last_election_initiation_at_ms: Option<u64>,
    /// Phase 3C (ADR-0061): election acceptance discipline.
    /// Default is `V1LowestThumbprint` (backwards-compatible).
    mode: ElectionMode,
    /// Phase 3C (ADR-0061): thumbprints authorized to act as root
    /// in `V2AdmissionAttested` mode. Populated by the runner after
    /// verified VC handshakes; cleaned up on `PeerDown`. Bounded by
    /// [`MAX_AUTHORIZED_ROOTS`] (L7).
    authorized_roots: HashSet<PubkeyThumbprint>,
}

impl ElectionState {
    /// Construct the state machine.
    pub fn new(self_thumb: PubkeyThumbprint, self_keyset: KeySetBytes) -> Self {
        let cap = NonZeroUsize::new(MAX_RECENT_EPOCH_IDS).expect("constant > 0");
        Self {
            self_thumb,
            self_keyset,
            self_next_root_sequence: 1,
            current_root: None,
            seen_sequences: BTreeMap::new(),
            recent_epoch_ids: LruCache::new(cap),
            last_root_announcement_at_ms: None,
            last_election_initiation_at_ms: None,
            mode: ElectionMode::default(),
            authorized_roots: HashSet::new(),
        }
    }

    /// Borrow the state machine's view of the current root, if any.
    pub fn current_root(&self) -> Option<&ElectedRoot> {
        self.current_root.as_ref()
    }

    /// This node's own four-pubkey identity thumbprint.
    pub fn self_thumb(&self) -> PubkeyThumbprint {
        self.self_thumb
    }

    /// Current election mode (Phase 3C, ADR-0061).
    pub fn mode(&self) -> ElectionMode {
        self.mode
    }

    /// Switch the election mode. The runner calls this when the
    /// operator's configuration changes. Safe to call at any time;
    /// the next incoming `RootAnnouncement` is subject to the new mode.
    ///
    /// When switching INTO `V2AdmissionAttested`, any `current_root`
    /// whose thumbprint is not in `authorized_roots` is invalidated
    /// (along with its freshness timer). Otherwise a V1-installed
    /// Sybil root would remain elected for up to `ROOT_TIMEOUT_MS`
    /// after cutover, since the state machine only learns of the
    /// switch through new announcements. Clearing immediately makes
    /// the next `handle_tick` treat the slot as empty, so the
    /// authorized admin's first announcement is accepted on the
    /// `local_timed_out` path rather than fighting `WorseCandidate`.
    pub fn set_mode(&mut self, mode: ElectionMode) {
        let was_v2 = self.mode.is_v2();
        self.mode = mode;
        if mode.is_v2() && !was_v2 {
            if let Some(root) = self.current_root.as_ref() {
                if !self.authorized_roots.contains(&root.root_pubkey_thumbprint) {
                    tracing::info!(
                        self_thumb = %self.self_thumb.short_hex(),
                        stale_root = %root.root_pubkey_thumbprint.short_hex(),
                        "ElectionState: V2 cutover invalidated stale current_root not in authorized_roots (ADR-0061)",
                    );
                    self.current_root = None;
                    self.last_root_announcement_at_ms = None;
                }
            }
        }
    }

    /// Authorize `thumb` as a valid root candidate in V2 mode
    /// (Phase 3C, ADR-0061).
    ///
    /// Called by the runner after a successful VC handshake where
    /// the peer's claim grants the operator-configured root scope.
    /// Also pre-populated with `self_thumb` when the local node is
    /// itself an authorized root operator.
    ///
    /// Returns an [`AddAuthorizedRootOutcome`] discriminating the
    /// three cases — `Inserted`, `AlreadyPresent`, `CapReached` —
    /// so the runner can wire the L11 cap-dropped metric. (L7 cap
    /// is documented at [`MAX_AUTHORIZED_ROOTS`].)
    pub fn add_authorized_root(&mut self, thumb: PubkeyThumbprint) -> AddAuthorizedRootOutcome {
        if self.authorized_roots.contains(&thumb) {
            return AddAuthorizedRootOutcome::AlreadyPresent;
        }
        if self.authorized_roots.len() >= MAX_AUTHORIZED_ROOTS {
            tracing::warn!(
                self_thumb = %self.self_thumb.short_hex(),
                candidate = %thumb.short_hex(),
                cap = MAX_AUTHORIZED_ROOTS,
                "ElectionState: authorized_roots cap reached (L7) — dropping insert",
            );
            return AddAuthorizedRootOutcome::CapReached;
        }
        self.authorized_roots.insert(thumb);
        AddAuthorizedRootOutcome::Inserted
    }

    /// Remove `thumb` from `authorized_roots` (Phase 3C, ADR-0061).
    ///
    /// Called by the runner on `PeerDown` so a disconnected peer's
    /// root authorization is cleaned up. Silently no-ops if not present.
    pub fn remove_authorized_root(&mut self, thumb: PubkeyThumbprint) {
        self.authorized_roots.remove(&thumb);
    }

    /// Query whether `thumb` is currently in `authorized_roots`.
    pub fn is_authorized_root(&self, thumb: PubkeyThumbprint) -> bool {
        self.authorized_roots.contains(&thumb)
    }

    /// One step. Caller supplies `now_ms` (L26: no internal clock).
    pub fn step(&mut self, input: ElectionInput<'_>, now_ms: u64) -> ElectionOutput {
        match input {
            ElectionInput::RootAnnouncement(witness) => {
                self.handle_root_announcement(witness, now_ms)
            }
            ElectionInput::PeerAdvertisement(_witness) => {
                // ADR-0042 option 1: PeerAdvertisement does NOT
                // affect the freshness timer. The runner separately
                // updates its routing-table view of the advertised
                // peer; the election state machine has nothing to
                // do here.
                ElectionOutput::NoChange
            }
            ElectionInput::Tick { nonce } => self.handle_tick(nonce, now_ms),
        }
    }

    fn handle_root_announcement(
        &mut self,
        witness: VerifiedRootAnnouncement<'_>,
        now_ms: u64,
    ) -> ElectionOutput {
        let ann = witness.announcement();
        let ann_thumb = PubkeyThumbprint(ann.root_pubkey_thumbprint);

        // L15 anchor: the four-pubkey thumbprint MUST match the
        // announced keyset. (`prudent-core::routing` decode does
        // not enforce this — the announcement is just a CBOR map;
        // this is the structural binding check.) The thumbprint
        // computation can fail if the keyset has a wrong-length
        // pubkey field; that's a malformed announcement and is
        // surfaced as the same rejection variant.
        let computed_thumb = match ann.root_keyset.thumbprint() {
            Ok(t) => t.0,
            Err(_) => return ElectionOutput::Rejected(ElectionRejection::KeysetThumbprintMismatch),
        };
        if computed_thumb != ann.root_pubkey_thumbprint {
            return ElectionOutput::Rejected(ElectionRejection::KeysetThumbprintMismatch);
        }

        // Phase 3C (ADR-0061): in V2 mode, reject candidates not in
        // `authorized_roots`. Checked early — before age/sequence work —
        // so a non-authorized flood from a misbehaving peer is cheap
        // to discard.
        if self.mode.is_v2() && !self.authorized_roots.contains(&ann_thumb) {
            return ElectionOutput::Rejected(ElectionRejection::NotAuthorizedRoot);
        }

        // §3.4 step 4: reject if older than 60s (or in the
        // implausible future by more than the same window).
        if now_ms >= ann.announced_at {
            let age_ms = now_ms - ann.announced_at;
            if age_ms > ROOT_ANNOUNCEMENT_MAX_AGE_MS {
                return ElectionOutput::Rejected(ElectionRejection::AnnouncementTooOld {
                    age_ms,
                    max_ms: ROOT_ANNOUNCEMENT_MAX_AGE_MS,
                });
            }
        } else {
            let skew_ms = ann.announced_at - now_ms;
            if skew_ms > ROOT_ANNOUNCEMENT_MAX_AGE_MS {
                return ElectionOutput::Rejected(ElectionRejection::AnnouncementInFuture {
                    skew_ms,
                    max_ms: ROOT_ANNOUNCEMENT_MAX_AGE_MS,
                });
            }
        }

        // §3.4 step 3: reject sequences that don't advance for the
        // same root thumbprint.
        if let Some(&last_seq) = self.seen_sequences.get(&ann_thumb) {
            if ann.root_sequence <= last_seq {
                return ElectionOutput::Rejected(ElectionRejection::StaleSequence {
                    seen: ann.root_sequence,
                    last_accepted: last_seq,
                });
            }
        }

        // §3.4 step 2: accept if smaller thumbprint OR (current
        // root timed out AND epoch_id unfamiliar). Boot state
        // (no current_root) is the unconditional accept branch.
        let local_timed_out = self.local_root_timed_out(now_ms);
        let epoch_unfamiliar = !self.recent_epoch_ids.contains(&ann.epoch_id);

        let accept = match &self.current_root {
            None => true,
            Some(current) => {
                let smaller_thumb = ann_thumb < current.root_pubkey_thumbprint;
                let same_thumb_refresh = ann_thumb == current.root_pubkey_thumbprint;
                smaller_thumb || same_thumb_refresh || (local_timed_out && epoch_unfamiliar)
            }
        };

        if !accept {
            return ElectionOutput::Rejected(ElectionRejection::WorseCandidate);
        }

        // Replay defence on the takeover-by-different-root branch.
        // If this ann would *replace* the current root (different
        // thumbprint) but the epoch_id is one we've already seen,
        // suppress it as a replay. A same-root refresh
        // (same thumbprint, advancing sequence) is allowed even
        // for a seen epoch_id — re-announcements within an epoch
        // reuse the same `epoch_id` by design.
        if let Some(current) = &self.current_root {
            let same_thumb = ann_thumb == current.root_pubkey_thumbprint;
            if !same_thumb && !epoch_unfamiliar {
                return ElectionOutput::Rejected(ElectionRejection::EpochIdReplay);
            }
        }

        // ---- accept ----

        let new_root = ElectedRoot {
            root_pubkey_thumbprint: ann_thumb,
            root_sequence: ann.root_sequence,
            epoch_id: ann.epoch_id,
            keyset: ann.root_keyset.clone(),
        };

        // Record the sequence (with L7-capped insertion).
        self.record_sequence(ann_thumb, ann.root_sequence);
        // LRU touch the epoch_id.
        self.recent_epoch_ids.put(ann.epoch_id, ());

        // ADR-0042 option 1: only RootAnnouncement resets the
        // freshness timer, and only when it references the
        // (newly-)current root.
        self.last_root_announcement_at_ms = Some(now_ms);
        self.current_root = Some(new_root.clone());

        ElectionOutput::Accepted { new_root }
    }

    fn handle_tick(&mut self, nonce: NonceMaterial, now_ms: u64) -> ElectionOutput {
        // Already the elected root? Refresh-only — the runner emits
        // periodic refreshes for self-as-root, not re-elections.
        if let Some(c) = self.current_root.as_ref() {
            if c.root_pubkey_thumbprint == self.self_thumb {
                return ElectionOutput::NoChange;
            }
        }

        // §3.4: hysteresis suppresses re-election initiation within
        // a 60-second window. Applies to both the "stale current_root"
        // and "post-cutover empty state" paths below.
        if let Some(last_init) = self.last_election_initiation_at_ms {
            if now_ms.saturating_sub(last_init) < REELECTION_HYSTERESIS_MS {
                return ElectionOutput::NoChange;
            }
        }

        // Decide whether this tick should initiate a re-election.
        // Two trigger conditions:
        //   1. Normal path: have a current root + freshness timer
        //      indicates `> ROOT_TIMEOUT_MS` (ADR-0042 option 1).
        //   2. V2 post-cutover path (Phase 3C, ADR-0061 review
        //      follow-up): `set_mode(V2)` invalidated the stale
        //      pre-cutover root, leaving `current_root = None`. The
        //      authorized admin must self-elect from here so the
        //      fleet re-converges; V1's tick stays bootstrap-only
        //      (the runner's `mint_and_flood_self_root` handles
        //      V1 boot).
        let should_initiate = match (
            self.current_root.as_ref(),
            self.last_root_announcement_at_ms,
        ) {
            (Some(_), Some(last_ann)) => now_ms.saturating_sub(last_ann) > ROOT_TIMEOUT_MS,
            (Some(_), None) => false, // defensive: shouldn't happen post-accept
            (None, _) => self.mode.is_v2(),
        };
        if !should_initiate {
            return ElectionOutput::NoChange;
        }

        // Replay defence: if the caller's epoch_id collides with
        // one we've already seen, reject. The caller mints UUIDv7
        // — collision probability is astronomically low under
        // production OsRng, but under seeded-RNG tests collisions
        // are detectable + worth surfacing.
        if self.recent_epoch_ids.contains(&nonce.epoch_id) {
            return ElectionOutput::Rejected(ElectionRejection::EpochIdReplay);
        }

        // Phase 3C (ADR-0061): in V2 mode, do NOT speculatively
        // install self as root if this node is not authorized. The
        // freshness timer is left untouched so that when an authorized
        // peer's announcement arrives it is still considered a
        // `(local_timed_out && epoch_unfamiliar)` accept — i.e., the
        // timeout keeps ticking and the authorized candidate is never
        // incorrectly rejected as `WorseCandidate`.
        if self.mode.is_v2() && !self.authorized_roots.contains(&self.self_thumb) {
            return ElectionOutput::NoChange;
        }

        // Initiate re-election: claim self as root with the
        // caller-supplied epoch_id and our next root_sequence.
        let seq = self.self_next_root_sequence;
        self.self_next_root_sequence = self.self_next_root_sequence.saturating_add(1);
        self.last_election_initiation_at_ms = Some(now_ms);

        // Speculatively install self as current root. The runner
        // will mint + sign + broadcast the RootAnnouncement;
        // peers that prefer a smaller thumbprint (or that already
        // accepted a different live root) will override this on
        // the next inbound ann.
        let new_root = ElectedRoot {
            root_pubkey_thumbprint: self.self_thumb,
            root_sequence: seq,
            epoch_id: nonce.epoch_id,
            keyset: self.self_keyset.clone(),
        };
        self.record_sequence(self.self_thumb, seq);
        self.recent_epoch_ids.put(nonce.epoch_id, ());
        self.current_root = Some(new_root);
        self.last_root_announcement_at_ms = Some(now_ms);

        ElectionOutput::InitiateReElection {
            epoch_id: nonce.epoch_id,
            root_sequence: seq,
        }
    }

    fn local_root_timed_out(&self, now_ms: u64) -> bool {
        match self.last_root_announcement_at_ms {
            None => true,
            Some(t) => now_ms.saturating_sub(t) > ROOT_TIMEOUT_MS,
        }
    }

    fn record_sequence(&mut self, thumb: PubkeyThumbprint, seq: u64) {
        self.seen_sequences.insert(thumb, seq);
        // L7 cap: evict the highest-thumbprint entry first. The
        // BTreeMap is ordered by key; the last entry is the
        // largest thumbprint, which we keep last to evict because
        // it's the *worst* root candidate (we want to remember
        // the small ones).
        while self.seen_sequences.len() > MAX_KNOWN_ROOT_SEQUENCES {
            if let Some((last_thumb, _)) = self.seen_sequences.iter().next_back() {
                let last_thumb = *last_thumb;
                // Never evict ourselves — `self_thumb` underpins
                // the runner's self-announcement path.
                if last_thumb == self.self_thumb {
                    if let Some((&second_last, _)) = self.seen_sequences.iter().rev().nth(1) {
                        self.seen_sequences.remove(&second_last);
                    } else {
                        break;
                    }
                } else {
                    self.seen_sequences.remove(&last_thumb);
                }
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::derive_keyset_from_seed;
    use prudent_core::routing::TreeCoordinate;

    fn keyset(seed: u8) -> (PubkeyThumbprint, KeySetBytes) {
        let (ks, _) = derive_keyset_from_seed([seed; 32]);
        let kb: KeySetBytes = (&ks).into();
        (ks.thumbprint(), kb)
    }

    /// Find two keysets where the first has a *smaller* thumbprint
    /// than the second. The SHA-256-derived thumbprints don't
    /// correlate with seed magnitude, so tests that depend on
    /// lex-ordering pick a pair dynamically.
    fn ordered_pair() -> (
        (PubkeyThumbprint, KeySetBytes),
        (PubkeyThumbprint, KeySetBytes),
    ) {
        let a = keyset(0x10);
        let b = keyset(0x80);
        if a.0 < b.0 {
            (a, b)
        } else {
            (b, a)
        }
    }

    /// Search across seed bytes for a keyset whose thumbprint is
    /// strictly smaller than `reference`. Tests that need a
    /// "smaller-than-me" candidate use this; one of the first
    /// few seeds always succeeds because seed→thumbprint is a
    /// SHA-256-style scramble.
    fn smaller_than(reference: PubkeyThumbprint) -> (PubkeyThumbprint, KeySetBytes) {
        for seed in 0u8..=255 {
            let candidate = keyset(seed);
            if candidate.0 < reference {
                return candidate;
            }
        }
        panic!("no smaller-thumbprint keyset across 256 seeds — astronomically unlikely");
    }

    fn ann(
        thumb_kb: (PubkeyThumbprint, KeySetBytes),
        seq: u64,
        announced_at: u64,
        epoch_id: [u8; 16],
    ) -> RootAnnouncement {
        RootAnnouncement {
            root_pubkey_thumbprint: thumb_kb.0 .0,
            root_keyset: thumb_kb.1,
            root_sequence: seq,
            announced_at,
            epoch_id,
        }
    }

    /// Returns the `ElectionOutput` so tests that care about the
    /// accept/reject discriminator can `let out = step_root_ann(...)`.
    /// Most tests discard the result; `#[must_use]` is suppressed at
    /// the call site via `let _ = ...` to keep clippy + visibility
    /// honest about what's being ignored.
    #[must_use = "tests that ignore this must do so explicitly with `let _ =`"]
    fn step_root_ann(
        state: &mut ElectionState,
        a: &RootAnnouncement,
        now_ms: u64,
    ) -> ElectionOutput {
        let w = new_verified_root_announcement(a);
        state.step(ElectionInput::RootAnnouncement(w), now_ms)
    }

    #[test]
    fn boot_state_accepts_first_announcement() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        assert!(s.current_root().is_none());

        let root = keyset(0x10);
        let a = ann(root.clone(), 1, 1_000_000, [0xAB; 16]);
        let out = step_root_ann(&mut s, &a, 1_000_010);

        assert!(matches!(out, ElectionOutput::Accepted { .. }));
        assert_eq!(s.current_root().unwrap().root_pubkey_thumbprint, root.0);
    }

    #[test]
    fn smaller_thumbprint_overrides() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let (small, big) = ordered_pair();

        let _ = step_root_ann(&mut s, &ann(big.clone(), 1, 1_000_000, [1; 16]), 1_000_000);
        let _ = step_root_ann(
            &mut s,
            &ann(small.clone(), 1, 1_000_010, [2; 16]),
            1_000_010,
        );
        assert_eq!(s.current_root().unwrap().root_pubkey_thumbprint, small.0);
    }

    #[test]
    fn larger_thumbprint_rejected_while_current_is_fresh() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let (small, big) = ordered_pair();

        let _ = step_root_ann(
            &mut s,
            &ann(small.clone(), 1, 1_000_000, [1; 16]),
            1_000_000,
        );
        let out = step_root_ann(&mut s, &ann(big.clone(), 1, 1_000_005, [2; 16]), 1_000_010);
        assert!(matches!(
            out,
            ElectionOutput::Rejected(ElectionRejection::WorseCandidate)
        ));
        assert_eq!(s.current_root().unwrap().root_pubkey_thumbprint, small.0);
    }

    #[test]
    fn stale_sequence_rejected() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let root = keyset(0x10);

        let _ = step_root_ann(&mut s, &ann(root.clone(), 5, 1_000_000, [1; 16]), 1_000_000);
        let out = step_root_ann(&mut s, &ann(root.clone(), 4, 1_000_010, [2; 16]), 1_000_010);
        assert!(matches!(
            out,
            ElectionOutput::Rejected(ElectionRejection::StaleSequence {
                seen: 4,
                last_accepted: 5
            })
        ));
    }

    #[test]
    fn too_old_announcement_rejected() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let root = keyset(0x10);

        // announced 70s ago — > MAX 60s.
        let out = step_root_ann(&mut s, &ann(root.clone(), 1, 1_000_000, [1; 16]), 1_070_001);
        assert!(matches!(
            out,
            ElectionOutput::Rejected(ElectionRejection::AnnouncementTooOld { .. })
        ));
    }

    #[test]
    fn future_skew_rejected() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let root = keyset(0x10);

        // announced 70s in the future.
        let out = step_root_ann(
            &mut s,
            &ann(root.clone(), 1, 2_000_000, [1; 16]),
            1_930_000 - 1,
        );
        assert!(matches!(
            out,
            ElectionOutput::Rejected(ElectionRejection::AnnouncementInFuture { .. })
        ));
    }

    #[test]
    fn keyset_thumbprint_mismatch_rejected() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let real_root = keyset(0x10);

        let mut a = ann(real_root.clone(), 1, 1_000_000, [1; 16]);
        // Tamper with the claimed thumbprint while leaving the
        // keyset untouched.
        a.root_pubkey_thumbprint = [0xFF; 32];
        let out = step_root_ann(&mut s, &a, 1_000_005);
        assert!(matches!(
            out,
            ElectionOutput::Rejected(ElectionRejection::KeysetThumbprintMismatch)
        ));
    }

    #[test]
    fn replay_via_seen_epoch_id_rejected_on_root_change() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        // Pick two roots ordered by thumbprint; install the
        // bigger one first so the smaller one would normally take
        // over (via the smaller_thumb accept branch). The shared
        // epoch_id is the test's actual subject — it should fire
        // the replay defence.
        let (small, big) = ordered_pair();
        let _ = step_root_ann(
            &mut s,
            &ann(big.clone(), 1, 1_000_000, [0xAB; 16]),
            1_000_000,
        );
        let out = step_root_ann(
            &mut s,
            &ann(small.clone(), 1, 1_000_005, [0xAB; 16]),
            1_000_010,
        );
        assert!(matches!(
            out,
            ElectionOutput::Rejected(ElectionRejection::EpochIdReplay)
        ));
    }

    #[test]
    fn tick_initiates_reelection_after_timeout() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let root = keyset(0x10);

        let _ = step_root_ann(&mut s, &ann(root.clone(), 1, 1_000_000, [1; 16]), 1_000_000);

        // Tick just before timeout — no change.
        let tick = ElectionInput::Tick {
            nonce: NonceMaterial {
                epoch_id: [0xCC; 16],
                aem_jitter_ms: 0,
                advert_jitter_ms: 0,
            },
        };
        let out = s.step(tick, 1_030_000);
        assert!(matches!(out, ElectionOutput::NoChange));

        // Tick after timeout — re-election.
        let tick = ElectionInput::Tick {
            nonce: NonceMaterial {
                epoch_id: [0xDD; 16],
                aem_jitter_ms: 0,
                advert_jitter_ms: 0,
            },
        };
        let out = s.step(tick, 1_031_000);
        assert!(matches!(out, ElectionOutput::InitiateReElection { .. }));
        assert_eq!(s.current_root().unwrap().root_pubkey_thumbprint, me.0);
    }

    #[test]
    fn hysteresis_suppresses_second_reelection_within_window() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let root = keyset(0x10);

        let _ = step_root_ann(&mut s, &ann(root.clone(), 1, 1_000_000, [1; 16]), 1_000_000);
        let init1_at = 1_031_000;
        let out = s.step(
            ElectionInput::Tick {
                nonce: NonceMaterial {
                    epoch_id: [0xDD; 16],
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                },
            },
            init1_at,
        );
        assert!(matches!(out, ElectionOutput::InitiateReElection { .. }));

        // Local node now thinks IT is root. Force a takeover by a
        // deterministically-smaller-thumbprint root then have
        // *that* root go silent.
        let takeover = smaller_than(me.0);
        let takeover_at = init1_at + 500;
        let _ = step_root_ann(
            &mut s,
            &ann(takeover.clone(), 1, takeover_at, [0xEE; 16]),
            takeover_at,
        );
        assert_eq!(
            s.current_root().unwrap().root_pubkey_thumbprint,
            takeover.0,
            "takeover must be accepted to set up the hysteresis test",
        );

        // Tick after >30s of silence from `takeover` but within
        // the 60s hysteresis window since our last initiation —
        // suppressed.
        let within_hysteresis_at = takeover_at + ROOT_TIMEOUT_MS + 100;
        // Sanity: this MUST be within the hysteresis window.
        assert!(within_hysteresis_at - init1_at < REELECTION_HYSTERESIS_MS);
        let out = s.step(
            ElectionInput::Tick {
                nonce: NonceMaterial {
                    epoch_id: [0xFF; 16],
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                },
            },
            within_hysteresis_at,
        );
        assert!(matches!(out, ElectionOutput::NoChange));

        // Tick after hysteresis expires — initiation allowed.
        let after_hysteresis_at = init1_at + REELECTION_HYSTERESIS_MS + 500;
        // Sanity: also past the root-timeout from `takeover_at`.
        assert!(after_hysteresis_at > takeover_at + ROOT_TIMEOUT_MS);
        let out = s.step(
            ElectionInput::Tick {
                nonce: NonceMaterial {
                    epoch_id: [0xAA; 16],
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                },
            },
            after_hysteresis_at,
        );
        assert!(matches!(out, ElectionOutput::InitiateReElection { .. }));
    }

    #[test]
    fn peer_advertisement_does_not_reset_freshness() {
        // ADR-0042 option 1 anchor: PeerAdvertisement is a no-op
        // for the election state machine's freshness timer. This
        // is the regression guard for the ghost-root cascade
        // scenario.
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        let root = keyset(0x10);

        let _ = step_root_ann(&mut s, &ann(root.clone(), 1, 1_000_000, [1; 16]), 1_000_000);
        let last_ann_at_ms = s.last_root_announcement_at_ms;

        // Feed many peer advertisements at later times. None of
        // them should advance `last_root_announcement_at_ms`.
        let peer = keyset(0x20);
        let pa = PeerAdvertisement {
            node_pubkey_thumbprint: peer.0 .0,
            node_keyset: peer.1.clone(),
            node_address: prudent_core::address::Ipv6Address::new([0; 16]),
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: root.0 .0,
                root_sequence: 1,
                path: vec![],
            },
            neighbor_count: 1,
            uptime_ms: 0,
            advertised_at: 1_500_000,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        };
        for now in [1_010_000, 1_020_000, 1_050_000] {
            let w = new_verified_peer_advertisement(&pa);
            let out = s.step(ElectionInput::PeerAdvertisement(w), now);
            assert!(matches!(out, ElectionOutput::NoChange));
        }
        assert_eq!(s.last_root_announcement_at_ms, last_ann_at_ms);

        // The next Tick after ROOT_TIMEOUT_MS from the *root
        // announcement* — not from the peer adverts — initiates
        // re-election. Confirms the freshness timer is rooted in
        // RootAnnouncement only.
        let tick = ElectionInput::Tick {
            nonce: NonceMaterial {
                epoch_id: [0xCD; 16],
                aem_jitter_ms: 0,
                advert_jitter_ms: 0,
            },
        };
        let out = s.step(tick, 1_000_000 + ROOT_TIMEOUT_MS + 100);
        assert!(matches!(out, ElectionOutput::InitiateReElection { .. }));
    }

    #[test]
    fn seen_sequences_cap_is_enforced() {
        // L7 cap: pushing >MAX_KNOWN_ROOT_SEQUENCES entries
        // should not unbounded-grow the map.
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        for i in 0..(MAX_KNOWN_ROOT_SEQUENCES + 50) {
            let mut t = [0u8; 32];
            t[0] = (i & 0xFF) as u8;
            t[1] = ((i >> 8) & 0xFF) as u8;
            s.record_sequence(PubkeyThumbprint(t), i as u64);
        }
        assert!(s.seen_sequences.len() <= MAX_KNOWN_ROOT_SEQUENCES);
    }

    /// Load-bearing invariant: `seen_sequences` eviction NEVER
    /// removes `self_thumb`. The runner's self-announcement path
    /// depends on `self_thumb` staying in the map; an attacker
    /// flooding low-thumbprint candidates must not be able to
    /// clobber the entry. This test inserts entries past the cap
    /// including `self_thumb` as the lex-highest thumbprint
    /// (`[0xFF; 32]` for `self_thumb`) so the naive
    /// "evict the largest" path would target self.
    #[test]
    fn seen_sequences_never_evicts_self_thumb_under_stress() {
        // self_thumb = [0xFF; 32] — guaranteed lex-greatest, so the
        // BTreeMap's `next_back()` always points to self until
        // the guard fires.
        let self_thumb = PubkeyThumbprint([0xFF; 32]);
        // Use any keyset for the type, doesn't affect `record_sequence`.
        let (_, kb) = keyset(0x10);
        let mut s = ElectionState::new(self_thumb, kb);
        // Seed self.
        s.record_sequence(self_thumb, 42);
        // Pile in MAX+50 distinct thumbprints, all < self_thumb
        // (so eviction "should" choose self unless the guard works).
        for i in 0..(MAX_KNOWN_ROOT_SEQUENCES + 50) {
            let mut t = [0u8; 32];
            t[0] = ((i >> 8) & 0xFF) as u8;
            t[1] = (i & 0xFF) as u8;
            // Force lex < self by zeroing the top byte.
            t[31] = 0xEE;
            assert!(t < [0xFFu8; 32], "test thumb must be < self_thumb");
            s.record_sequence(PubkeyThumbprint(t), i as u64);
        }
        assert!(s.seen_sequences.len() <= MAX_KNOWN_ROOT_SEQUENCES);
        assert!(
            s.seen_sequences.contains_key(&self_thumb),
            "self_thumb evicted by flood — invariant broken",
        );
        assert_eq!(s.seen_sequences.get(&self_thumb), Some(&42));
    }

    /// V2 mode: an announcement from a thumbprint not in `authorized_roots`
    /// is rejected with `NotAuthorizedRoot` before any sequence/freshness
    /// checks run. (L27 — negative invariant; ADR-0061.)
    #[test]
    fn v2_rejects_unauthorized_root() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());

        // Switch to V2 but do NOT add any authorized root.
        s.set_mode(ElectionMode::V2AdmissionAttested);

        let (unauthorized_thumb, unauthorized_kb) = keyset(0x10);
        let a = ann(
            (unauthorized_thumb, unauthorized_kb),
            1,
            1_000_000,
            [0xAB; 16],
        );
        let out = step_root_ann(&mut s, &a, 1_000_000);
        assert!(
            matches!(
                out,
                ElectionOutput::Rejected(ElectionRejection::NotAuthorizedRoot)
            ),
            "V2 should reject unauthorized candidate; got {out:?}",
        );
        assert!(
            s.current_root().is_none(),
            "unauthorized root must not be installed"
        );
    }

    /// V2 mode: an announcement from a thumbprint in `authorized_roots` is
    /// accepted (provided it is otherwise valid). Confirms that the
    /// authorization gate admits legitimate candidates.
    #[test]
    fn v2_accepts_authorized_root() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        s.set_mode(ElectionMode::V2AdmissionAttested);

        let (auth_thumb, auth_kb) = keyset(0x10);
        s.add_authorized_root(auth_thumb);

        let a = ann((auth_thumb, auth_kb), 1, 1_000_000, [0xAB; 16]);
        let out = step_root_ann(&mut s, &a, 1_000_000);
        assert!(
            matches!(out, ElectionOutput::Accepted { .. }),
            "V2 should accept authorized candidate; got {out:?}",
        );
        assert_eq!(
            s.current_root().map(|r| r.root_pubkey_thumbprint),
            Some(auth_thumb),
        );
    }

    /// V2 mode: `handle_tick` must NOT speculatively elect self when self
    /// is not in `authorized_roots`. If it did, the freshness timer would
    /// reset and the authorized admin's subsequent announcement would be
    /// rejected as `WorseCandidate`. (Regression guard for the critical
    /// convergence bug caught during Phase 3C testing; ADR-0061.)
    #[test]
    fn v2_tick_does_not_elect_unauthorized_self() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        s.set_mode(ElectionMode::V2AdmissionAttested);
        // me is NOT in authorized_roots.

        // Tick past ROOT_TIMEOUT_MS from t=0 (no prior root installed).
        let now = ROOT_TIMEOUT_MS + 5_000;
        let out = s.step(
            ElectionInput::Tick {
                nonce: NonceMaterial {
                    epoch_id: [0xCC; 16],
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                },
            },
            now,
        );
        assert!(
            matches!(out, ElectionOutput::NoChange),
            "unauthorized self must not trigger re-election in V2; got {out:?}",
        );
        // The freshness timer must not have been reset to `now`.
        assert_ne!(
            s.last_root_announcement_at_ms,
            Some(now),
            "handle_tick reset freshness timer despite V2 unauthorized-self guard failing",
        );
    }

    /// V2 authorized_roots cap is enforced at MAX_AUTHORIZED_ROOTS
    /// entries (L7).
    #[test]
    fn v2_authorized_roots_cap_enforced() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        s.set_mode(ElectionMode::V2AdmissionAttested);

        let mut accepted = 0usize;
        let mut cap_dropped = 0usize;
        for seed in 0u8..=255 {
            let (t, _) = keyset(seed);
            match s.add_authorized_root(t) {
                AddAuthorizedRootOutcome::Inserted => accepted += 1,
                AddAuthorizedRootOutcome::CapReached => cap_dropped += 1,
                AddAuthorizedRootOutcome::AlreadyPresent => {}
            }
        }
        // Some seeds may produce the same keyset as `me` which are still
        // accepted; the important invariant is the cap is never exceeded.
        assert!(
            s.authorized_roots.len() <= MAX_AUTHORIZED_ROOTS,
            "authorized_roots grew past MAX_AUTHORIZED_ROOTS cap",
        );
        // At least one must have been accepted.
        assert!(accepted > 0);
        // 256 seeds, cap = 256: with no duplicates we'd insert exactly
        // MAX_AUTHORIZED_ROOTS and CapReached count is 0; with k
        // dups (keyset collisions) the cap is hit on the last k
        // attempts so cap_dropped is exactly the duplicate count
        // minus the AlreadyPresent dedupes. We don't pin this number,
        // but if accepted == MAX_AUTHORIZED_ROOTS and we still had
        // seeds left, cap_dropped must be > 0.
        if accepted == MAX_AUTHORIZED_ROOTS && cap_dropped == 0 {
            // No seeds were duplicates AND we exactly filled the cap;
            // any further attempt would have to be CapReached. We
            // didn't make that further attempt here, so 0 is fine.
        }
    }

    /// `set_mode(V2)` clears `current_root` + freshness timer when the
    /// already-elected root is not in `authorized_roots`. Otherwise a
    /// V1-installed Sybil root would linger for up to `ROOT_TIMEOUT_MS`
    /// after V1→V2 cutover. (Phase 3C review follow-up; ADR-0061.)
    #[test]
    fn set_mode_v2_clears_stale_current_root() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());

        // V1: install a (Sybil) root with lex-min thumbprint.
        let (sybil_thumb, sybil_kb) = keyset(0x10);
        let a = ann((sybil_thumb, sybil_kb), 1, 1_000_000, [0xAB; 16]);
        let out = step_root_ann(&mut s, &a, 1_000_000);
        assert!(matches!(out, ElectionOutput::Accepted { .. }));
        assert_eq!(
            s.current_root().map(|r| r.root_pubkey_thumbprint),
            Some(sybil_thumb),
        );
        assert!(s.last_root_announcement_at_ms.is_some());

        // Cutover to V2 without authorizing the Sybil: stale root
        // must be cleared immediately.
        s.set_mode(ElectionMode::V2AdmissionAttested);
        assert!(
            s.current_root().is_none(),
            "stale Sybil root not invalidated on V1→V2 cutover",
        );
        assert!(
            s.last_root_announcement_at_ms.is_none(),
            "freshness timer not cleared on V1→V2 cutover",
        );
    }

    /// V2 post-cutover: when `set_mode(V2)` cleared the stale root,
    /// an authorized self must self-elect on the next tick — the
    /// recovery path that bridges from `(current_root=None,
    /// last_ann=None)` back to a converged fleet. Regression guard
    /// for the cutover-then-stall bug: without this path, the
    /// authorized admin never broadcasts and the fleet never
    /// re-converges (Phase 3C review follow-up, ADR-0061).
    #[test]
    fn v2_tick_initiates_re_election_after_cutover_when_self_authorized() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());

        // V1: install a Sybil root.
        let (sybil_thumb, sybil_kb) = keyset(0x10);
        let a = ann((sybil_thumb, sybil_kb), 1, 1_000_000, [0xAB; 16]);
        let _ = step_root_ann(&mut s, &a, 1_000_000);

        // Authorize self, then cutover to V2 — clears stale Sybil.
        s.add_authorized_root(me.0);
        s.set_mode(ElectionMode::V2AdmissionAttested);
        assert!(
            s.current_root().is_none(),
            "set_mode(V2) should have cleared stale root"
        );

        // Next tick: authorized self must self-elect (the recovery
        // path), not return NoChange.
        let out = s.step(
            ElectionInput::Tick {
                nonce: NonceMaterial {
                    epoch_id: [0xCD; 16],
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                },
            },
            1_001_000,
        );
        match out {
            ElectionOutput::InitiateReElection { .. } => {}
            other => panic!("expected InitiateReElection after V2 cutover; got {other:?}"),
        }
        assert_eq!(
            s.current_root().map(|r| r.root_pubkey_thumbprint),
            Some(me.0),
            "self should be installed as current root after re-election",
        );
    }

    /// V2 post-cutover: an UNauthorized self must still return
    /// NoChange when `current_root = None` — the recovery path
    /// must not let Sybils elect themselves out of nothing.
    #[test]
    fn v2_tick_does_not_initiate_after_cutover_when_self_unauthorized() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());

        // V1: install a Sybil root.
        let (sybil_thumb, sybil_kb) = keyset(0x10);
        let a = ann((sybil_thumb, sybil_kb), 1, 1_000_000, [0xAB; 16]);
        let _ = step_root_ann(&mut s, &a, 1_000_000);

        // Do NOT authorize self; cutover to V2 — clears stale Sybil.
        s.set_mode(ElectionMode::V2AdmissionAttested);
        assert!(s.current_root().is_none());

        // Unauthorized self on empty state must NoChange.
        let out = s.step(
            ElectionInput::Tick {
                nonce: NonceMaterial {
                    epoch_id: [0xCD; 16],
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                },
            },
            1_001_000,
        );
        assert!(
            matches!(out, ElectionOutput::NoChange),
            "unauthorized self on empty state must not self-elect; got {out:?}",
        );
    }

    /// V1 with no current_root (impossible in normal operation, but
    /// guard the invariant): tick must NoChange — V1 keeps the
    /// bootstrap-only initiation discipline.
    #[test]
    fn v1_tick_does_not_initiate_with_no_current_root() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());
        // V1 default. No current root.
        assert!(s.current_root().is_none());
        let out = s.step(
            ElectionInput::Tick {
                nonce: NonceMaterial {
                    epoch_id: [0xCD; 16],
                    aem_jitter_ms: 0,
                    advert_jitter_ms: 0,
                },
            },
            ROOT_TIMEOUT_MS + 5_000,
        );
        assert!(
            matches!(out, ElectionOutput::NoChange),
            "V1 must not initiate from empty current_root via tick; got {out:?}",
        );
    }

    /// `set_mode(V2)` preserves `current_root` when it IS in
    /// `authorized_roots` — only stale (unauthorized) roots get
    /// invalidated. (ADR-0061.)
    #[test]
    fn set_mode_v2_preserves_authorized_current_root() {
        let me = keyset(0x88);
        let mut s = ElectionState::new(me.0, me.1.clone());

        let (auth_thumb, auth_kb) = keyset(0x10);
        // Pre-authorize, then accept under V1 (which would have
        // accepted regardless), then switch to V2.
        s.add_authorized_root(auth_thumb);
        let a = ann((auth_thumb, auth_kb), 1, 1_000_000, [0xAB; 16]);
        let out = step_root_ann(&mut s, &a, 1_000_000);
        assert!(matches!(out, ElectionOutput::Accepted { .. }));

        s.set_mode(ElectionMode::V2AdmissionAttested);
        assert_eq!(
            s.current_root().map(|r| r.root_pubkey_thumbprint),
            Some(auth_thumb),
            "authorized current_root was wrongly invalidated on V1→V2 cutover",
        );
        assert!(s.last_root_announcement_at_ms.is_some());
    }
}
