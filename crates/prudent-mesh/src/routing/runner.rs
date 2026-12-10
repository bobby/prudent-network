//! [`TreeRunner`] — the production `prudent_sim::TreeRunnerLike`
//! implementation wrapping the [`super::election::ElectionState`]
//! state machine (Phase 2B.1, ADR-0042).
//!
//! The runner is the boundary between bytes-on-the-wire and the pure
//! state machine. It:
//!
//! 1. Decode inbound routing frames into root announcements and peer adverts.
//! 2. Verify both COSE signature legs with the expected operation purpose.
//! 3. Mint verified witnesses and feed them to `ElectionState::step`.
//! 4. Drive election ticks with the injected clock, sign and disseminate updates.
//! 5. Self-elect on boot; lexicographic root election converges as peers exchange
//!    announcements. Sender identity and network binding checks remain mandatory.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use prudent_core::clock::Clock;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint, SecretKeyBundle};
use prudent_core::routing::{PeerAdvertisement, RootAnnouncement, TreeCoordinate};
// ADR-0070 Wave B.1: these types relocated INTO prudent-mesh from
// prudent-sim. Production code no longer touches `prudent-sim`.
use crate::routing::runner_traits::{TreeRunnerLike, TreeSnapshotLike};
use crate::transport::{FrameSize, PeerDelivery, TransportEvent};
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tokio::task::JoinHandle;

// Phase 3F (ADR-0066): `Reconciler` trait must be in scope so
// `initiate` / `step_inbound` are callable on the concrete
// `PinSketchReconciler` / `NegentropyReconciler` values.
use crate::aem::Reconciler as _;

use super::election::{
    new_verified_peer_advertisement, new_verified_root_announcement, ElectedRoot, ElectionInput,
    ElectionOutput, ElectionState, NonceMaterial,
};
use super::forward::{pick_next_hop, ForwardingDecision, ForwardingInputs};
use crate::peer::table::PeerTable;

/// L7 cap on the direct-peer set. Bounded externally by the actor sim
/// today (which gates link wiring); the cap exists so a future
/// adversarial transport (QUIC, Phase 2C+) cannot grow the set
/// unboundedly via `TransportEvent::PeerUp` flooding.
pub const MAX_DIRECT_PEERS: usize = 1024;

/// Maximum accepted-and-flooded [`RootAnnouncement`]s per claimed
/// `root_pubkey_thumbprint` per [`ROOT_ANNOUNCEMENT_RATE_WINDOW_MS`].
/// Mirrors `CLAUDE.md`'s "QUIC handshake rate limit: 10 / minute per
/// source IP" — the same shape of cap applied to the routing control
/// plane (ADR-0042 §Implementation notes). Bounds the propagation
/// cost a fast-incrementing low-thumbprint attacker can impose on the
/// fleet before 2B.4's root-grinding detector observes + alerts.
pub const MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW: u32 = 10;

/// Sliding window for [`MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW`]. 60 s
/// matches `ROOT_ANNOUNCEMENT_MAX_AGE_MS` from the state machine.
pub const ROOT_ANNOUNCEMENT_RATE_WINDOW_MS: u64 = 60_000;

/// L7 cap on the per-root rate-limiter map. Bounded by the number of
/// distinct candidate roots the runner remembers across one window;
/// on overflow the entry with the oldest window-start is evicted.
pub const MAX_RATE_LIMITED_ROOTS: usize = 256;

/// ADR-0083: minimum interval between two consecutive **expedited**
/// (content-change) PeerAdvertisement emissions from this node. The
/// first content change after a quiet period still fires immediately
/// (hot-reload propagation stays at ~one tick); this floor only bounds
/// a *storm* — a flapping host role-manager toggling `is_gateway`, or a
/// lossy link oscillating `neighbor_count` — from driving an unbounded
/// flood of ~KB hybrid-signed (Ed25519+ML-DSA) adverts at the tick rate
/// (up to 5/s at the 200 ms production tick). That is exactly the
/// signed-frame burst ADR-0083 set out to remove on constrained bench
/// hardware (RK3528/HaLow), so re-admitting it per-content-flap would
/// undo the ADR. Suppressed expedites are not lost: the content still
/// differs, so the next tick past the floor (or the steady-state
/// deadline, whichever is first) emits it. The steady-state deadline
/// path is never throttled by this.
pub const MIN_EXPEDITED_ADVERT_INTERVAL_MS: u64 = 1_000;

/// Wire-side frame routed by the actor sim. Discriminates between
/// hybrid-signed [`RootAnnouncement`] envelopes,
/// [`PeerAdvertisement`] envelopes,
/// [`crate::trust::revocation::RevocationMutation`] floods, and the
/// AEM PinSketch / Negentropy reconciliation frames (Phase 3F).
#[derive(Clone, Debug)]
pub enum RoutingFrame {
    RootAnn(HybridEnvelope44),
    PeerAd(HybridEnvelope44),
    /// Phase 3B (ADR-0060): dCBOR-encoded `RevocationMutation` body.
    /// The raw encoded bytes are carried so the runner can forward
    /// them verbatim without re-encoding. Backed by `bytes::Bytes`
    /// so per-peer fan-out clones a refcount, not the ≤ 8 KiB body.
    RevMut(Bytes),
    /// Phase 3F (ADR-0066): raw PinSketch sketch bytes. Treated as
    /// opaque by the runner; `crate::aem::PinSketchReconciler`
    /// decodes the inner sketch.
    AemPinSketch(Bytes),
    /// Phase 3F (ADR-0066): raw Negentropy v1 message bytes. Treated
    /// as opaque by the runner; `crate::aem::NegentropyReconciler`
    /// decodes the inner message.
    AemNegentropy(Bytes),
    /// ADR-0078: dCBOR-encoded `GroupFrame` envelope bytes. Treated as
    /// opaque by the runner; the group-channel module decodes the
    /// envelope + MLS ciphertext. Carried as `Bytes` so per-peer
    /// fan-out clones a refcount, not the body.
    Group(Bytes),
}

impl FrameSize for RoutingFrame {
    fn encoded_len(&self) -> usize {
        // Encoded length under the MTU gate: payload bytes + ML-DSA
        // sig + Ed25519 sig. Close enough for the gate's purpose;
        // the canonical envelope encoding adds a small constant
        // for framing which the test transport's MTU caps already
        // absorb. The exact COSE_Sign encoded length lands in
        // 2B.2's transport integration.
        match self {
            RoutingFrame::RootAnn(e) | RoutingFrame::PeerAd(e) => {
                e.payload.len() + e.signature.ed25519.len() + e.signature.mldsa.len()
            }
            RoutingFrame::RevMut(bytes)
            | RoutingFrame::AemPinSketch(bytes)
            | RoutingFrame::AemNegentropy(bytes)
            | RoutingFrame::Group(bytes) => bytes.len(),
        }
    }
}

/// Construction-time runner config.
///
/// Not `Debug` because the `mint_nonce` closure is opaque; the
/// fields are documented inline and the runtime emits its
/// per-tick state via `tracing` rather than a `Debug` impl.
#[derive(Clone)]
pub struct RunnerConfig {
    /// Periodic-tick cadence. Drives both the election state
    /// machine's `Tick` input and the runner's own RootAnnouncement
    /// refresh (when this node IS the elected root). Default 200ms —
    /// frequent enough that a 30s freshness window is checked >100
    /// times during the timeout, infrequent enough to keep CI tests
    /// cheap.
    pub tick_interval: Duration,
    /// Caller-supplied wall clock. Tests + the madsim lane pass
    /// `FixedClock`; production passes `SystemClock` (lesson L26).
    pub clock: Arc<dyn Clock>,
    /// Caller-supplied nonce factory. The runner calls
    /// `mint_nonce(now_ms)` each tick so the state machine never
    /// reads OS randomness. Tests pass a seeded ChaCha20Rng-backed
    /// closure; production passes one that draws from `OsRng`.
    pub mint_nonce: Arc<dyn Fn(u64) -> NonceMaterial + Send + Sync>,
    /// Phase 2B.3 (ADR-0044): optional tier-aware forwarding
    /// policy. When `Some`, [`TreeRunner::pick_next_hop`] routes
    /// through `super::forward::pick_next_hop_with_policy` so the
    /// active policy tiebreaks among equidistant candidates
    /// (`crate::peer::RandomReachable`,
    /// `crate::peer::SignalStrengthTopK`, or any user-supplied
    /// impl). `None` keeps the deterministic baseline.
    pub policy: Option<Arc<dyn crate::peer::selection::SelectionPolicy>>,
    /// Phase 2B.4 (ADR-0045): optional operator-metrics registry.
    /// When `Some`, the runner increments typed counters at every
    /// load-bearing decision point (election, forwarding, peer
    /// table, rate-limit, grinding). When `None`, the runner
    /// constructs a default registry and operators can read it
    /// via [`TreeRunner::metrics`]. Either way, the metrics
    /// `Arc<MeshMetrics>` is exposed on the runner so operator
    /// dashboards can scrape it without taking the runner mutex.
    pub metrics: Option<Arc<crate::metrics::MeshMetrics>>,
    /// Phase 3C (ADR-0061, review follow-up): initial election mode
    /// the runner applies BEFORE the self-bootstrap announcement.
    /// Setting this to `V2AdmissionAttested` ensures a node started
    /// directly into V2 never broadcasts a V1 self-root at boot
    /// (which would happen if `set_election_mode` were only callable
    /// after `start()` returned — racing the bootstrap task).
    /// Defaults to [`crate::routing::election::ElectionMode::V1LowestThumbprint`].
    pub election_mode: crate::routing::election::ElectionMode,
    /// Phase 3C (ADR-0061, review follow-up): thumbprints to seed
    /// into `authorized_roots` BEFORE bootstrap. Used together with
    /// `election_mode = V2AdmissionAttested` so V2 nodes know their
    /// authorized admin set at t=0; otherwise a self-authorized node
    /// in V2 mode would suppress its own bootstrap announcement.
    /// Excess entries past [`crate::routing::election::MAX_AUTHORIZED_ROOTS`]
    /// are silently dropped (and counted via
    /// `authorized_roots_cap_dropped_total`).
    pub initial_authorized_roots: Vec<PubkeyThumbprint>,
    /// Phase 3F (ADR-0066): AEM tick cadence. Drives the third tick
    /// task that ticks the production `ReconciliationEngine` per
    /// `MESH_ROUTING §6` ("30s ± 5s jitter per peer"). The base
    /// interval here is 30s; per-tick baseline jitter is sourced from
    /// `NonceMaterial::aem_jitter_ms` (L26 entry point).
    ///
    /// Tests using the actor-sim typically set this to a much smaller
    /// value (~50 ms) so multi-tick convergence completes inside the
    /// test budget. Production uses the 30s default.
    pub aem_tick_interval: Duration,
    /// ADR-0083 (issue #21): steady-state PeerAdvertisement cadence.
    /// Production uses 30 s per `MESH_ROUTING §3.3`, plus additive
    /// per-emission jitter from [`NonceMaterial::advert_jitter_ms`]
    /// (clamped to [`crate::routing::election::ADVERT_JITTER_MAX_MS`]).
    /// Emission is deadline-gated inside the election tick task, so the
    /// effective granularity is `tick_interval`. A *content change*
    /// (gateway flag, federated prefixes, tree position, neighbor
    /// count, network GID) bypasses the deadline and emits on the next
    /// tick — hot-reload propagation stays at ~one tick regardless of
    /// this interval. Tests that predate the decoupling set this equal
    /// to `tick_interval` to keep their historical per-tick cadence.
    pub advert_interval: Duration,
    /// ADR-0083 (issue #21): steady-state cadence at which the elected
    /// root re-mints + floods its own RootAnnouncement so peers'
    /// freshness windows stay reset. Production uses 10 s =
    /// [`crate::routing::election::ROOT_TIMEOUT_MS`]/3: two consecutive
    /// refresh losses still leave the 30 s freshness window intact, and
    /// 6 accepts/min sits under the per-root flood rate limit
    /// ([`MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW`] per
    /// [`ROOT_ANNOUNCEMENT_RATE_WINDOW_MS`]) so multi-hop refresh
    /// forwarding is not rate-suppressed. Election *events*
    /// (re-election, bootstrap, takeover) emit immediately regardless.
    /// Tests that predate the decoupling set this equal to
    /// `tick_interval`.
    pub root_refresh_interval: Duration,
}

/// Snapshot the runner publishes via `watch::Sender`. Implements
/// [`TreeSnapshotLike`] so the sim aggregator can read it through
/// the common projection.
#[derive(Clone, Debug)]
pub struct RunnerSnapshot {
    pub self_thumb: PubkeyThumbprint,
    pub elected_root: Option<ElectedRoot>,
    pub registered_peer_count: usize,
}

impl TreeSnapshotLike for RunnerSnapshot {
    fn elected_root(&self) -> Option<PubkeyThumbprint> {
        self.elected_root.as_ref().map(|r| r.root_pubkey_thumbprint)
    }
    fn current_parent(&self) -> PubkeyThumbprint {
        // 2B.1 stub: until forwarding lands (2B.2), parent ≡ self
        // when self is root, else the elected root. Returns
        // self_thumb if there's no current root view.
        self.elected_root
            .as_ref()
            .map(|r| r.root_pubkey_thumbprint)
            .unwrap_or(self.self_thumb)
    }
    fn registered_peer_count(&self) -> usize {
        self.registered_peer_count
    }
    fn merge_accepted(&self) -> u64 {
        0
    }
    fn unknown_issuer(&self) -> u64 {
        0
    }
    fn crdt_record_count(&self) -> usize {
        0
    }
}

/// Sliding-window rate-limiter keyed by claimed root thumbprint
/// (ADR-0042 §Implementation notes; addresses the option-1 DoS
/// vector where a fast-incrementing low-thumbprint peer mints a
/// stream of monotonically-valid `RootAnnouncement`s, each
/// triggering a full N-1 fanout flood).
///
/// Per-root because the attack vector lives in the announcement's
/// *claim* (the announced root thumbprint), not the transport-peer
/// hop the bytes arrived on — bouncing the same announcement via
/// many transport peers must not multiply the accepted-and-flooded
/// rate.
///
/// Map bounded at [`MAX_RATE_LIMITED_ROOTS`]; on overflow the entry
/// with the oldest `window_start_ms` is evicted (always re-creatable
/// on the next accept). NEVER evicts `self_thumb` so the runner's
/// self-announcement path is never starved by attacker-controlled
/// candidate flooding.
#[derive(Debug)]
struct RootAnnouncementRateLimiter {
    self_thumb: PubkeyThumbprint,
    entries: BTreeMap<PubkeyThumbprint, RateEntry>,
}

#[derive(Clone, Copy, Debug)]
struct RateEntry {
    window_start_ms: u64,
    count_in_window: u32,
}

impl RootAnnouncementRateLimiter {
    fn new(self_thumb: PubkeyThumbprint) -> Self {
        Self {
            self_thumb,
            entries: BTreeMap::new(),
        }
    }

    /// Returns `true` if a fresh accept-and-flood is permitted for
    /// `root` at `now_ms`; updates the sliding window accordingly.
    fn check_and_record(&mut self, root: PubkeyThumbprint, now_ms: u64) -> bool {
        let entry = self.entries.entry(root).or_insert(RateEntry {
            window_start_ms: now_ms,
            count_in_window: 0,
        });
        if now_ms.saturating_sub(entry.window_start_ms) >= ROOT_ANNOUNCEMENT_RATE_WINDOW_MS {
            entry.window_start_ms = now_ms;
            entry.count_in_window = 0;
        }
        if entry.count_in_window >= MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW {
            return false;
        }
        entry.count_in_window = entry.count_in_window.saturating_add(1);

        // L7 eviction. Evict oldest-window entry that isn't us.
        while self.entries.len() > MAX_RATE_LIMITED_ROOTS {
            let victim = self
                .entries
                .iter()
                .filter(|(t, _)| **t != self.self_thumb)
                .min_by_key(|(_, e)| e.window_start_ms)
                .map(|(t, _)| *t);
            match victim {
                Some(v) => {
                    self.entries.remove(&v);
                }
                None => break, // only self remains; nothing to evict
            }
        }
        true
    }
}

/// Internal state shared between the event-loop task and the
/// periodic-tick task. Held under `Arc<Mutex<...>>` so both tasks
/// can read+write the election state machine + peer set.
///
/// The [`PeerTable`] is its own `Arc<RwLock<...>>` (Phase 2B.2) so
/// the future packet-forwarding path can read the table without
/// contending with the election state machine's mutex.
struct RunnerState {
    election: ElectionState,
    self_thumb: PubkeyThumbprint,
    self_keyset: KeySetBytes,
    /// This node's own current tree coordinate (kept fresh from
    /// accepted RootAnnouncements + tick-driven refreshes).
    self_tree_coord: TreeCoordinate,
    secrets: SecretKeyBundle,
    /// Set of *directly-connected* peers (populated by
    /// `TransportEvent::PeerUp`/`PeerDown`). Used by the runner
    /// to decide where to flood `RootAnnouncement`s. Distinct
    /// from [`PeerTable`] (which holds *every* peer this node has
    /// heard advertise itself, including multi-hop ones).
    ///
    /// Capped at [`MAX_DIRECT_PEERS`] per L7. The actor sim today
    /// bounds wiring externally; the cap exists so a future
    /// adversarial transport can't grow the set unboundedly via
    /// repeated `PeerUp` events.
    direct_peers: std::collections::BTreeSet<PubkeyThumbprint>,
    /// Network-wide peer table populated by accepted
    /// `PeerAdvertisement`s. Shared with the forwarding API so
    /// `pick_next_hop` can read without contending with the
    /// election mutex.
    peer_table: Arc<PeerTable>,
    /// Per-root sliding-window rate-limiter for accepted-and-
    /// flooded `RootAnnouncement`s (ADR-0042 §Implementation notes).
    root_ann_rate_limiter: RootAnnouncementRateLimiter,
    /// Phase 2B.4 (ADR-0045): per-root re-election sliding-window
    /// observer. Emits an operator alert (`tracing::warn!` +
    /// `MeshMetrics::inc_root_grinding_alert`) when >10 re-elections
    /// per hour for a single claimed root cross the threshold —
    /// `MESH_ROUTING §6.4`.
    grinding_detector: crate::metrics::RootGrindingDetector,
    /// Phase 3B (ADR-0060): LRU-backed dedup cache for
    /// `RevocationMutation` floods. Entries are keyed by
    /// `mutation_id` (32-byte SHA-256). Prevents a mutation from
    /// being flooded more than once through this node.
    revocation_cache: crate::trust::revocation::RevocationCache,
    /// Phase 3B follow-up: per-immediate-source sliding-window rate
    /// limiter for inbound `RevocationMutation` floods. Defence-in-
    /// depth before the admission `Verifier` is wired into the QUIC
    /// receive path — caps the bandwidth amplifier a misbehaving
    /// neighbour can impose by churning distinct mutation ids.
    revmut_rate_limiter: crate::trust::revocation::RevMutRateLimiter,
    /// Phase 3D (ADR-0062): Unix ms when disaster mode was entered.
    /// `None` = not in disaster mode. Feature-unconditional so
    /// `is_disaster_mode_active()` is callable without the
    /// `admission-trust` feature gate.
    disaster_entered_at_ms: Option<u64>,
    /// Phase 3D: optional batch submitter stored on `enter_disaster_mode_with_config`.
    /// Fired by `exit_disaster_mode_with_batch` and then cleared.
    /// Only present when the `admission-trust` feature is enabled.
    #[cfg(feature = "admission-trust")]
    disaster_batch_submitter: Option<Arc<dyn prudent_admission::transparency::ContentLogSubmitter>>,
    /// ADR-0077: per-VC-admitted-peer gateway authorization. Presence of
    /// a key means the peer was admitted via a Member VC; the value is
    /// whether that VC's `effective_capabilities` include `mesh.gateway`.
    /// Populated at VC admission (`admit_quic_peer_with_vc`); consulted
    /// at advert ingest to downgrade an unauthorized `is_gateway` claim.
    /// A peer ABSENT from this map was not VC-admitted (TofuOpen) — its
    /// signed flag is trusted as-is (no capability enforcement in TOFU).
    /// Only present under `admission-trust`.
    #[cfg(feature = "admission-trust")]
    vc_gateway_authorization: std::collections::BTreeMap<PubkeyThumbprint, bool>,
    /// M5 (scoped federation adverts): per-VC-admitted-peer federation
    /// authorization — the `mesh.federation` mirror of
    /// `vc_gateway_authorization` above (same population sites, same
    /// keying on the authenticated thumbprint, same TOFU semantics for
    /// absent keys, same `PeerDown` cleanup). Consulted at advert
    /// ingest to clear an unauthorized `federated_prefixes` claim.
    /// Only present under `admission-trust`.
    #[cfg(feature = "admission-trust")]
    vc_federation_authorization: std::collections::BTreeMap<PubkeyThumbprint, bool>,
    /// Phase 3E (ADR-0063): shared handle to the QUIC
    /// [`crate::quic::endpoint::PeerEndpoint`]'s [`crate::trust::TrustMode`].
    /// `None` = no endpoint attached (mesh-routing-only deployments or unit
    /// tests that exercise the disaster state machine without a real QUIC
    /// stack). When `Some`, `enter_disaster_mode_with_config` publishes the
    /// `TrustMode::Disaster {..}` to it and `exit_disaster_mode_with_batch`
    /// restores the prior mode.
    #[cfg(feature = "admission-trust")]
    endpoint_trust_mode: Option<crate::quic::endpoint::TrustModeHandle>,
    /// Phase 3E (ADR-0063): pre-disaster `TrustMode` captured on
    /// `enter_disaster_mode_with_config` so `exit_disaster_mode_with_batch`
    /// can restore exactly the mode the endpoint was in (typically
    /// `AdmissionGated { live_verifier, .. }`) rather than blindly
    /// resetting to `TofuOpen`.
    #[cfg(feature = "admission-trust")]
    pre_disaster_trust_mode: Option<crate::trust::TrustMode>,
    /// Phase 3F (ADR-0066): production AEM reconciliation engine.
    /// Ticked by `aem_tick_task` every `aem_tick_interval` ± per-tick
    /// `aem_jitter_ms`. The engine is pure data; it produces `AemOutput`
    /// values the runner dispatches in 3F.2 (inbound/outbound frames)
    /// and 3F.3 (`DemeritPeer` / `DisconnectPeer`).
    aem_engine: crate::aem::ReconciliationEngine,
    /// Phase 3F: PinSketch reconciler — primary anti-entropy algorithm
    /// per `MESH_ROUTING §6.2`. Used by the AEM dispatch in
    /// [`initiate_pinsketch`] and the `RoutingFrame::AemPinSketch` arm
    /// of [`handle_frame`].
    aem_pinsketch: crate::aem::PinSketchReconciler,
    /// Phase 3F: Negentropy reconciler — fallback when PinSketch
    /// decode fails. Used by [`initiate_negentropy`] and the
    /// `RoutingFrame::AemNegentropy` arm of [`handle_frame`].
    aem_negentropy: crate::aem::NegentropyReconciler,
    /// Phase 3F (ADR-0066) sub-batch 3F.3: live QUIC connections to
    /// directly-connected, VC-verified peers. Populated by
    /// [`TreeRunner::admit_quic_peer_with_vc`] (the admission-trust
    /// success path), consumed by [`TreeRunner::disconnect_peer`] when
    /// AEM signals a `DisconnectPeer`. Strong handles, not `Weak`:
    /// `quinn::Connection` is `Arc`-shaped internally so the runner
    /// becoming the keeper-of-record after admission is cheap and
    /// correct. The actor-sim path never populates this map (the sim
    /// has no QUIC), so `disconnect_peer` on a sim node finds no
    /// entry and bumps `aem_disconnect_close_failed_total`.
    ///
    /// **Lifetime note.** Dropping the [`TreeRunner`] runs the default
    /// `Drop` for this `BTreeMap`, which drops each
    /// `quinn::Connection`. Each `Connection` is an `Arc` over the
    /// internal `quinn::ConnectionInner`; dropping the runner-held
    /// handle only decrements the Arc. If the QUIC endpoint task
    /// (`PeerEndpoint`) still holds a clone, the connection stays
    /// alive — operationally correct, since the endpoint is the
    /// transport-level owner and the runner is only the
    /// keeper-of-record for admission. To fully tear down peer
    /// traffic, the caller must drop the `PeerEndpoint` after the
    /// `TreeRunner` (in that order, so admission-state cleanup
    /// completes before transport teardown).
    peer_connections: std::collections::BTreeMap<PubkeyThumbprint, quinn::Connection>,
    /// ADR-0077: whether this node advertises `is_gateway = true` and
    /// will egress non-member destinations. Owned by the host
    /// role-manager (set via [`TreeRunner::set_gateway`] before
    /// `start()`); the daemon never probes interfaces (L26).
    is_gateway: bool,
    /// M5 (scoped federation adverts): the peer-network prefixes this
    /// node advertises it can reach across a federation boundary.
    /// Owned by the host role-manager (set via
    /// [`TreeRunner::set_federated_prefixes`], same provenance as
    /// `is_gateway` — the daemon never probes interfaces, L26).
    /// Empty = no federated reach; bounded by
    /// `MAX_FEDERATED_PREFIXES` at the setter (L7, matching the
    /// advert decode cap).
    federated_prefixes: Vec<prudent_core::address::Ipv6Prefix>,
    /// Network GID used to derive THIS node's mesh IPv6 in
    /// [`emit_peer_advertisement`]. MUST match the GID the daemon uses
    /// to register peers in `QuicPeerLinks` (the cert-derived address),
    /// otherwise the advertised `node_address` won't match the
    /// transport-layer key and address-keyed lookups (the ADR-0077
    /// gateway selection, the peer address index) silently fail to
    /// resolve. Defaults to the all-zero placeholder; the daemon sets
    /// the real GID via [`TreeRunner::set_network_gid`] before `start()`.
    network_gid: prudent_core::address::NetworkGid,
    /// ADR-0083: clock-ms deadline for the next steady-state
    /// PeerAdvertisement. Initialised to 0 so the very first tick
    /// emits immediately (startup adverts are load-bearing for
    /// ADR-0077 gateway selection). Reset to
    /// `now + advert_interval + jitter` after every emission —
    /// including expedited (content-change) ones, since those refresh
    /// peers just the same.
    next_advert_deadline_ms: u64,
    /// ADR-0083: the routing-relevant content of the last emitted
    /// PeerAdvertisement. A tick whose current content differs emits
    /// immediately (expedited) instead of waiting for the deadline —
    /// this is what keeps `set_gateway` / `set_federated_prefixes`
    /// hot-reload propagation at ~one tick. `None` until first emit.
    last_advert_content: Option<AdvertContent>,
    /// ADR-0083: clock-ms of the last *expedited* (content-change)
    /// PeerAdvertisement emission, or 0 if none yet. Gates the
    /// [`MIN_EXPEDITED_ADVERT_INTERVAL_MS`] floor so a flapping input
    /// cannot drive an unbounded expedited-advert flood; the
    /// steady-state deadline path ignores it.
    last_expedited_advert_ms: u64,
    /// ADR-0083: clock-ms deadline for the next steady-state self-root
    /// RootAnnouncement refresh (only consulted while this node is the
    /// elected root). Initialised to 0; reset after every self-mint
    /// (bootstrap, takeover, re-election, refresh).
    next_root_refresh_ms: u64,
    /// ADR-0083: the last accepted-or-self-minted RootAnnouncement
    /// envelope (signed, verbatim) + its `announced_at`, cached for
    /// targeted replay to a newly-registered direct peer so join /
    /// partition-merge convergence does not wait out
    /// `root_refresh_interval`. Replay is age-gated at
    /// [`crate::routing::election::ROOT_TIMEOUT_MS`] (the receiver's
    /// freshness window, not the wider acceptance bound); trust posture
    /// is identical to the existing verbatim accept-and-flood
    /// forwarding (the receiver re-verifies).
    last_root_ann: Option<(HybridEnvelope44, u64)>,
    /// ADR-0083 (issue #22): the last emitted PeerAdvertisement envelope
    /// (signed, verbatim) + its `advertised_at`, cached for targeted
    /// replay to a newly-registered direct peer. Symmetric to
    /// [`Self::last_root_ann`], it closes the same-tick-reconnect gap: a
    /// `PeerDown`+`PeerUp` that nets an unchanged `neighbor_count`
    /// triggers no expedited emit, so without this replay the joiner has
    /// no peer-table entry for this node until the next `advert_interval`
    /// deadline (~30 s), degrading greedy routing to snake fallback.
    /// Replay is age-gated at [`crate::peer::table::STALE_PEER_AGE_MS`]
    /// — the peer-table freshness contract, not a liveness window: unlike
    /// a RootAnnouncement a self-advert cannot name a dead node, and the
    /// receiver re-stamps `last_seen_ms` on receipt, so a benign-stale
    /// replay still yields a fresh entry with current content (any
    /// content change would already have refreshed this cache via the
    /// expedited path). Trust posture matches accept-and-flood: the
    /// envelope travels verbatim and the receiver re-verifies (L4 + L25).
    last_signed_advert: Option<(HybridEnvelope44, u64)>,
}

/// ADR-0083: the fields of a PeerAdvertisement whose change warrants
/// an expedited (off-deadline) emission. Deliberately EXCLUDES
/// `tree_coord.root_sequence`: the root's periodic refresh bumps every
/// node's stored sequence, and including it would cascade each refresh
/// into a mesh-wide advert burst at 3× the spec cadence. The sequence
/// still rides whatever advert is emitted — it just never triggers one.
/// (`advertised_at` and `uptime_ms` are likewise emission metadata,
/// not content.)
#[derive(Clone, PartialEq, Eq)]
struct AdvertContent {
    network_gid: prudent_core::address::NetworkGid,
    coord_root: [u8; 32],
    coord_path: Vec<u16>,
    neighbor_count: u32,
    is_gateway: bool,
    federated_prefixes: Vec<prudent_core::address::Ipv6Prefix>,
}

/// Production root-election runner. Implements
/// `prudent_sim::TreeRunnerLike` so the actor framework drives
/// the state machine end-to-end under both tokio and madsim
/// (lesson L18).
pub struct TreeRunner {
    snapshot_rx: watch::Receiver<RunnerSnapshot>,
    snapshot_tx: watch::Sender<RunnerSnapshot>,
    event_task: JoinHandle<()>,
    tick_task: JoinHandle<()>,
    /// Phase 3F (ADR-0066): third tick task. Drives
    /// `RunnerState::aem_engine` at `RunnerConfig::aem_tick_interval`
    /// with the L26 baseline jitter sourced from
    /// `NonceMaterial::aem_jitter_ms`.
    aem_tick_task: JoinHandle<()>,
    /// Shared peer table — Phase 2B.2 ADR-0043. Exposed via
    /// [`TreeRunner::pick_next_hop`] and
    /// [`TreeRunner::peer_table`] so the future packet-forwarding
    /// path can read it without taking the election mutex.
    peer_table: Arc<PeerTable>,
    /// Snapshot of the runner's identity (immutable post-spawn) so
    /// the public forwarding API can build [`ForwardingInputs`]
    /// without locking.
    self_thumb: PubkeyThumbprint,
    /// Cached `Arc<Mutex<...>>` of the runner state, exposed so the
    /// forwarding API can read `self_tree_coord` without copying it
    /// into a separate atomic. Reads are short — borrow, clone the
    /// coord, release.
    state: Arc<Mutex<RunnerState>>,
    /// Phase 2B.3 (ADR-0044): active forwarding policy. `None`
    /// keeps the deterministic baseline; `Some` routes through
    /// [`pick_next_hop_with_policy`] so the policy tiebreaks among
    /// equidistant candidates.
    policy: Option<Arc<dyn crate::peer::selection::SelectionPolicy>>,
    /// Phase 2B.4 (ADR-0045): typed operator-metrics counters.
    /// Shared via `Arc` so external scrape endpoints can read the
    /// counters without taking the runner mutex.
    metrics: Arc<crate::metrics::MeshMetrics>,
}

impl Drop for TreeRunner {
    fn drop(&mut self) {
        self.event_task.abort();
        self.tick_task.abort();
        self.aem_tick_task.abort();
    }
}

/// Inputs the runner needs in addition to what [`TreeRunnerLike`]
/// supplies. Construction goes through [`TreeRunner::spawn_with`]
/// which folds these in; the bare [`TreeRunnerLike::spawn`] is
/// implemented on a wrapper type
/// (an `AdapterConfig`) that pre-binds the secrets +
/// config.
pub struct TreeRunnerExtra {
    pub self_keyset: KeySetBytes,
    pub secrets: SecretKeyBundle,
    pub config: RunnerConfig,
}

impl TreeRunner {
    /// Spawn the runner with explicit access to the node's signing
    /// secrets + the wall clock. The actor sim wires this through
    /// an `AdapterConfig` (which implements `TreeRunnerLike`)
    /// for the convergence + churn tests; production deployments
    /// call this directly (in 2D+ when the QUIC transport lands).
    pub fn spawn_with(
        self_thumb: PubkeyThumbprint,
        extra: TreeRunnerExtra,
        delivery: Arc<dyn PeerDelivery<RoutingFrame>>,
        mut mailbox_rx: mpsc::Receiver<TransportEvent<RoutingFrame>>,
        mut shutdown_rx: broadcast::Receiver<()>,
    ) -> Self {
        let mut tick_shutdown_rx = shutdown_rx.resubscribe();
        let mut aem_tick_shutdown_rx = shutdown_rx.resubscribe();
        let TreeRunnerExtra {
            self_keyset,
            secrets,
            config,
        } = extra;
        let policy = config.policy.clone();
        let metrics = config
            .metrics
            .clone()
            .unwrap_or_else(crate::metrics::MeshMetrics::arc);

        // Phase 3C review follow-up (ADR-0061): construct the
        // election state with the operator-supplied mode + initial
        // authorized_roots BEFORE the bootstrap task spawns. This
        // closes the race where a V2-configured node would briefly
        // start in V1 (default), broadcast a self-root announcement
        // from the bootstrap path, and only then accept a later
        // `set_election_mode(V2)` call. With the seed here, V2 nodes
        // either know themselves to be authorized (and broadcast) or
        // suppress the bootstrap announcement (in `mint_and_flood_self_root`).
        let mut election = ElectionState::new(self_thumb, self_keyset.clone());
        election.set_mode(config.election_mode);
        for thumb in &config.initial_authorized_roots {
            match election.add_authorized_root(*thumb) {
                crate::routing::election::AddAuthorizedRootOutcome::CapReached => {
                    metrics.inc_authorized_roots_cap_dropped();
                }
                crate::routing::election::AddAuthorizedRootOutcome::Inserted
                | crate::routing::election::AddAuthorizedRootOutcome::AlreadyPresent => {}
            }
        }

        let peer_table = PeerTable::arc();
        let state = Arc::new(Mutex::new(RunnerState {
            election,
            self_thumb,
            self_keyset: self_keyset.clone(),
            // Boot: self is its own root (path=[]). Refreshed
            // whenever a new root is accepted (see
            // `refresh_self_tree_coord`).
            self_tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: self_thumb.0,
                root_sequence: 0,
                path: Vec::new(),
            },
            direct_peers: std::collections::BTreeSet::new(),
            peer_table: peer_table.clone(),
            root_ann_rate_limiter: RootAnnouncementRateLimiter::new(self_thumb),
            grinding_detector: crate::metrics::RootGrindingDetector::new(self_thumb),
            revocation_cache: crate::trust::revocation::RevocationCache::new(),
            revmut_rate_limiter: crate::trust::revocation::RevMutRateLimiter::new(self_thumb),
            secrets,
            disaster_entered_at_ms: None,
            #[cfg(feature = "admission-trust")]
            disaster_batch_submitter: None,
            #[cfg(feature = "admission-trust")]
            vc_gateway_authorization: std::collections::BTreeMap::new(),
            #[cfg(feature = "admission-trust")]
            vc_federation_authorization: std::collections::BTreeMap::new(),
            #[cfg(feature = "admission-trust")]
            endpoint_trust_mode: None,
            #[cfg(feature = "admission-trust")]
            pre_disaster_trust_mode: None,
            // Phase 3F (ADR-0066): production AEM engine + reconcilers.
            // `with_nonce_seed` would let an operator mix in additional
            // randomness for cycle-ID unpredictability; for 3F.1 the
            // existing `new()` is sufficient since 3F.2 wires the
            // outbound frames that consume cycle IDs.
            aem_engine: crate::aem::ReconciliationEngine::new(self_thumb),
            aem_pinsketch: crate::aem::PinSketchReconciler::new(),
            aem_negentropy: crate::aem::NegentropyReconciler::new(),
            peer_connections: std::collections::BTreeMap::new(),
            // ADR-0077: default non-gateway. The daemon flips this via
            // `TreeRunner::set_gateway` before `start()` when the host
            // role-manager reports a live uplink + `gateway = true`.
            is_gateway: false,
            // M5: default no federated reach; the daemon supplies the
            // host-configured prefixes via `set_federated_prefixes`.
            federated_prefixes: Vec::new(),
            // Placeholder GID; the daemon overrides via set_network_gid
            // before start() so advertised addresses match the real
            // overlay/peer-links addresses (load-bearing for ADR-0077).
            network_gid: prudent_core::address::NetworkGid::new([0u8; 5]),
            // ADR-0083: 0-deadlines → the first tick emits an advert
            // and (if self-root) a refresh immediately.
            next_advert_deadline_ms: 0,
            last_advert_content: None,
            last_expedited_advert_ms: 0,
            last_signed_advert: None,
            next_root_refresh_ms: 0,
            last_root_ann: None,
        }));

        let (snapshot_tx, snapshot_rx) = watch::channel(RunnerSnapshot {
            self_thumb,
            elected_root: None,
            registered_peer_count: 0,
        });

        // Self-bootstrap: seed the election state machine with a
        // RootAnnouncement from ourselves so we have a non-empty
        // `current_root` view at t=0. Any peer with a smaller
        // thumbprint will displace this on its first inbound
        // announcement.
        let bootstrap_clock = config.clock.clone();
        let bootstrap_nonce = (config.mint_nonce)(bootstrap_clock.now_ms());
        {
            let state2 = state.clone();
            let snapshot_tx2 = snapshot_tx.clone();
            let delivery2 = Arc::clone(&delivery);
            let bootstrap_metrics = metrics.clone();
            let bootstrap_refresh_ms = config.root_refresh_interval.as_millis() as u64;
            // Spawn the bootstrap step as a one-shot so the event
            // + tick loops don't race against it.
            tokio::spawn(async move {
                let mut s = state2.lock().await;
                let now = bootstrap_clock.now_ms();
                if mint_and_flood_self_root(
                    &mut s,
                    bootstrap_nonce.epoch_id,
                    now,
                    &snapshot_tx2,
                    &delivery2,
                    &bootstrap_metrics,
                )
                .await
                {
                    // ADR-0083: the bootstrap announcement counts as a
                    // refresh — don't double-mint on the first tick.
                    s.next_root_refresh_ms = now.saturating_add(bootstrap_refresh_ms);
                }
            });
        }

        // Event-loop task: drain mailbox, decode + verify, feed
        // into the election state machine.
        let event_state = state.clone();
        let event_snapshot_tx = snapshot_tx.clone();
        let event_clock = config.clock.clone();
        let event_delivery = Arc::clone(&delivery);
        let event_metrics = metrics.clone();
        // Phase 3F (ADR-0066): event_task mints a NonceMaterial per
        // event so the AEM dispatch (PeerAdvertisementNewThumb /
        // PinSketchReceived / NegentropyFrame paths in `handle_frame`)
        // can source the L26 expedited-jitter from the same nonce
        // factory as the election tick.
        let event_mint = config.mint_nonce.clone();
        let event_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.recv() => {
                        tracing::trace!(
                            thumb = %self_thumb.short_hex(),
                            "tree runner: event-loop shutdown",
                        );
                        return;
                    }
                    maybe = mailbox_rx.recv() => {
                        let event = match maybe {
                            Some(e) => e,
                            None => return,
                        };
                        let now = event_clock.now_ms();
                        // Phase 3B follow-up: `handle_frame` parks any
                        // pending RevMut flood in `deferred` so we can
                        // execute the per-peer try_send AFTER dropping
                        // the runner mutex.
                        let mut deferred: Option<RevMutFlood> = None;
                        let mut s = event_state.lock().await;
                        match event {
                            TransportEvent::PeerUp(p) => {
                                // L7: bounded direct-peer set. The actor
                                // sim wires links externally; in 2C+
                                // QUIC mode an adversarial peer-flood
                                // would otherwise grow this unboundedly.
                                if s.direct_peers.len() >= MAX_DIRECT_PEERS
                                    && !s.direct_peers.contains(&p)
                                {
                                    tracing::warn!(
                                        thumb = %self_thumb.short_hex(),
                                        new_peer = %p.short_hex(),
                                        cap = MAX_DIRECT_PEERS,
                                        "tree runner: dropping PeerUp — direct-peer cap reached",
                                    );
                                    event_metrics.inc_direct_peer_cap_dropped();
                                } else {
                                    // ADR-0083: with the self-root
                                    // refresh gated at
                                    // `root_refresh_interval`, a joiner
                                    // would otherwise believe itself
                                    // root (wrong tree coordinate,
                                    // degraded forwarding) until the
                                    // next refresh flood. Replay the
                                    // cached signed announcement to the
                                    // new peer only — verbatim, so the
                                    // trust posture equals the existing
                                    // accept-and-flood forwarding.
                                    //
                                    // Replay on ANY (non-cap-dropped)
                                    // PeerUp, not just when `insert`
                                    // reports a new entry: a reconnect
                                    // whose stale PeerDown has not yet
                                    // been processed leaves the peer
                                    // already present (insert → false),
                                    // yet it lost its root state on the
                                    // reconnect and still needs the
                                    // replay. `insert` stays idempotent.
                                    s.direct_peers.insert(p);
                                    replay_root_announcement_to_new_peer(
                                        &s,
                                        p,
                                        now,
                                        &event_delivery,
                                        &event_metrics,
                                    );
                                    // ADR-0083 (issue #22): symmetric
                                    // targeted replay of this node's cached
                                    // PeerAdvertisement. A same-tick
                                    // reconnect that nets an unchanged
                                    // `neighbor_count` triggers no expedited
                                    // emit, so without this the joiner has no
                                    // peer-table entry for us until the next
                                    // advert deadline (~30 s); snake fallback
                                    // covers reachability meanwhile, but
                                    // greedy routing degrades. Fires on the
                                    // same ANY-PeerUp condition as the
                                    // RootAnnouncement replay above.
                                    replay_peer_advertisement_to_new_peer(
                                        &s,
                                        p,
                                        now,
                                        &event_delivery,
                                        &event_metrics,
                                    );
                                }
                            }
                            TransportEvent::PeerDown(p) => {
                                cleanup_after_peer_down(&mut s, p);
                            }
                            // ADR-0077: record the peer's VC gateway-role
                            // authorization so the advert-ingest downgrade gate
                            // can enforce it. Arrives before the matching
                            // `PeerUp` (the daemon's chokepoint emits it first),
                            // so the entry is present before any advert from
                            // `thumb` is ingested. Removed at `PeerDown` by
                            // `cleanup_after_peer_down`. The variant is always
                            // present (cross-crate exhaustiveness); only the map
                            // write is `admission-trust`-gated.
                            TransportEvent::VcGatewayAuthorization { thumb, authorized } => {
                                #[cfg(feature = "admission-trust")]
                                s.vc_gateway_authorization.insert(thumb, authorized);
                                #[cfg(not(feature = "admission-trust"))]
                                {
                                    let _ = (&mut s, thumb, authorized);
                                }
                            }
                            // M5: same mechanism as the gateway variant
                            // above, for the `mesh.federation` scope.
                            TransportEvent::VcFederationAuthorization { thumb, authorized } => {
                                #[cfg(feature = "admission-trust")]
                                s.vc_federation_authorization.insert(thumb, authorized);
                                #[cfg(not(feature = "admission-trust"))]
                                {
                                    let _ = (&mut s, thumb, authorized);
                                }
                            }
                            TransportEvent::Frame { from, frame } => {
                                let nonce = (event_mint)(now);
                                let _ = handle_frame(
                                    &mut s,
                                    from,
                                    frame,
                                    now,
                                    &event_snapshot_tx,
                                    &event_delivery,
                                    &event_metrics,
                                    &mut deferred,
                                    nonce.aem_jitter_ms,
                                ).await;
                            }
                        }
                        publish_snapshot(&s, &event_snapshot_tx);
                        drop(s);
                        if let Some(flood) = deferred {
                            flood.execute(&event_delivery, &event_metrics);
                        }
                    }
                }
            }
        });

        // Tick task: every config.tick_interval, feed Tick into the
        // state machine; if self is the elected root, re-broadcast
        // an announcement to refresh peers' freshness windows.
        let tick_state = state.clone();
        let tick_clock = config.clock.clone();
        let tick_mint = config.mint_nonce.clone();
        let tick_snapshot_tx = snapshot_tx.clone();
        let tick_delivery = Arc::clone(&delivery);
        let tick_metrics = metrics.clone();
        let tick_interval = config.tick_interval;
        // ADR-0083: cadences for the deadline-gated steady-state
        // emissions inside this task (granularity = tick_interval).
        let advert_interval_ms = config.advert_interval.as_millis() as u64;
        let root_refresh_interval_ms = config.root_refresh_interval.as_millis() as u64;
        let tick_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tick_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = tick_shutdown_rx.recv() => {
                        tracing::trace!(
                            thumb = %self_thumb.short_hex(),
                            "tree runner: tick-loop shutdown",
                        );
                        return;
                    }
                    _ = ticker.tick() => {}
                }
                let now = tick_clock.now_ms();
                let nonce = (tick_mint)(now);
                let mut s = tick_state.lock().await;
                tick_metrics.inc_tick_elapsed();
                let out = s.election.step(ElectionInput::Tick { nonce }, now);
                match out {
                    ElectionOutput::InitiateReElection { epoch_id, .. } => {
                        // The state machine already installed `self`
                        // as current root; mint + sign + flood the
                        // announcement so peers learn about it.
                        tick_metrics.inc_root_election_initiated();
                        // Phase 2B.4 (ADR-0045): observe the
                        // re-election in the grinding detector and
                        // fire an operator alert if >10/hour for
                        // this claimed root (self in this branch).
                        let self_t = s.self_thumb;
                        if s.grinding_detector.observe(self_t, now) {
                            tracing::warn!(
                                thumb = %self_thumb.short_hex(),
                                claimed_root = %self_t.short_hex(),
                                threshold = crate::metrics::MAX_REELECTIONS_PER_HOUR,
                                "tree runner: root-grinding alert — >10 re-elections/hour for this root (MESH_ROUTING §6.4)",
                            );
                            tick_metrics.inc_root_grinding_alert();
                        }
                        if emit_root_announcement_for_current_root(
                            &mut s,
                            epoch_id,
                            now,
                            &tick_delivery,
                            &tick_metrics,
                        )
                        .await
                        {
                            // ADR-0083: an election event counts as a
                            // refresh — push the steady-state deadline out.
                            s.next_root_refresh_ms = now.saturating_add(root_refresh_interval_ms);
                        }
                    }
                    ElectionOutput::NoChange => {
                        // If we ARE the current root, periodically
                        // re-broadcast so peers' freshness timers
                        // stay reset.
                        // Phase 3C (ADR-0061): skip in V2 mode if self
                        // is not authorized — an unauthorized node must
                        // not re-broadcast itself as root.
                        let is_self_root = s
                            .election
                            .current_root()
                            .map(|r| r.root_pubkey_thumbprint == s.self_thumb)
                            .unwrap_or(false);
                        let v2_authorized = !s.election.mode().is_v2()
                            || s.election.is_authorized_root(s.self_thumb);
                        // ADR-0083 (issue #21): the steady-state refresh
                        // is deadline-gated at `root_refresh_interval`
                        // (production 10 s = ROOT_TIMEOUT_MS/3), not
                        // per-tick — per-tick re-minting flooded a ~2.5 KB
                        // hybrid-signed announcement 5×/s mesh-wide and
                        // kept the per-root flood limiter saturated.
                        if is_self_root && v2_authorized && now >= s.next_root_refresh_ms {
                            // Bump our sequence and re-emit.
                            let epoch_id = s
                                .election
                                .current_root()
                                .map(|r| r.epoch_id)
                                .unwrap_or([0u8; 16]);
                            if mint_and_flood_self_root(
                                &mut s,
                                epoch_id,
                                now,
                                &tick_snapshot_tx,
                                &tick_delivery,
                                &tick_metrics,
                            )
                            .await
                            {
                                s.next_root_refresh_ms =
                                    now.saturating_add(root_refresh_interval_ms);
                            }
                        }
                    }
                    // L11: every drop path is visible. `handle_tick`
                    // can produce `Rejected(EpochIdReplay)` if the
                    // caller's nonce factory degenerates; surface it
                    // so a misbehaving nonce source doesn't silently
                    // stall re-election.
                    ElectionOutput::Rejected(rejection) => {
                        tracing::warn!(
                            thumb = %self_thumb.short_hex(),
                            ?rejection,
                            "tree runner: tick rejected (degenerate nonce or replay)",
                        );
                        tick_metrics.inc_tick_rejected();
                    }
                    // `handle_tick` does not produce `Accepted` today.
                    // If a future variant introduces this path, fall
                    // through and publish so the state change is visible.
                    ElectionOutput::Accepted { .. } => {
                        publish_snapshot(&s, &tick_snapshot_tx);
                    }
                }

                // Phase 2B.2 / ADR-0083: each tick *considers* a
                // PeerAdvertisement so direct peers' peer tables
                // (and indirectly, multi-hop peers via flood
                // gossip) stay populated. Steady-state emission is
                // deadline-gated at `advert_interval` + jitter
                // (`MESH_ROUTING §3.3`, issue #21); a content change
                // (gateway flag, federated prefixes, tree position,
                // neighbor count, GID) emits expedited on this tick.
                // The advertisement carries our current
                // `self_tree_coord` snapshot + signed via the L25
                // domain-tagged digest.
                maybe_emit_peer_advertisement(
                    &mut s,
                    now,
                    advert_interval_ms,
                    nonce.advert_jitter_ms,
                    &tick_delivery,
                    &tick_metrics,
                )
                .await;

                // Phase 2B.2 follow-up: actually invoke
                // `prune_stale`. Without this, the peer table grows
                // monotonically (entries past STALE_PEER_AGE_MS are
                // only ever removed by capacity eviction).
                let pruned = s.peer_table.prune_stale(now);
                if pruned > 0 {
                    tracing::debug!(
                        thumb = %self_thumb.short_hex(),
                        pruned,
                        "tree runner: pruned stale peer table entries",
                    );
                    tick_metrics.add_peer_table_stale_pruned(pruned as u64);
                }

                publish_snapshot(&s, &tick_snapshot_tx);
            }
        });

        // Phase 3F (ADR-0066): third tick task — drives the AEM
        // ReconciliationEngine at `aem_tick_interval`. Election + AEM
        // run on independent cadences (election ~200ms snake-freshness;
        // AEM 30s ± jitter per MESH_ROUTING §6). Multiplexing one
        // would either over-tick AEM or under-tick election.
        //
        // 3F.1 dispatches the engine's outputs but only acts on the
        // bookkeeping ones (`NoChange`, `Rejected`). The actionable
        // variants — `InitiateBaseline`/`InitiateExpedited` /
        // `BeginNegentropyFallback` / `CycleCompleted` — are routed to
        // a `tracing::warn!` with a "deferred to 3F.2" note so an
        // unexpectedly-firing variant (which shouldn't happen yet,
        // since no peer state is populated via
        // `PeerAdvertisementNewThumb` until 3F.2) surfaces visibly per
        // L11. `DemeritPeer` / `DisconnectPeer` are deferred to 3F.3.
        let aem_tick_state = state.clone();
        let aem_tick_clock = config.clock.clone();
        let aem_tick_mint = config.mint_nonce.clone();
        let aem_tick_interval = config.aem_tick_interval;
        let aem_tick_self_thumb = self_thumb;
        let aem_tick_metrics = metrics.clone();
        let aem_tick_delivery = Arc::clone(&delivery);
        let aem_tick_snapshot_tx = snapshot_tx.clone();
        let aem_tick_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(aem_tick_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = aem_tick_shutdown_rx.recv() => {
                        tracing::trace!(
                            thumb = %aem_tick_self_thumb.short_hex(),
                            "tree runner: aem-tick-loop shutdown",
                        );
                        return;
                    }
                    _ = ticker.tick() => {}
                }
                let now = aem_tick_clock.now_ms();
                let nonce = (aem_tick_mint)(now);
                // ADR-0066 belt-and-braces: the engine clamps
                // `baseline_jitter_ms` to
                // `0..=aem::BASELINE_JITTER_MAX_MS` internally, but
                // callers that overshoot still silently lose precision.
                // Catch misconfiguration early in tests / madsim so the
                // L26 contract (caller picks within the spec range) is
                // enforced at the entry point.
                debug_assert!(
                    nonce.aem_jitter_ms <= crate::aem::BASELINE_JITTER_MAX_MS,
                    "NonceMaterial::aem_jitter_ms = {} exceeds MESH_ROUTING §6 \
                     BASELINE_JITTER_MAX_MS = {}; engine will clamp but caller \
                     is supplying out-of-spec values",
                    nonce.aem_jitter_ms,
                    crate::aem::BASELINE_JITTER_MAX_MS,
                );
                let mut s = aem_tick_state.lock().await;
                aem_tick_metrics.inc_aem_tick_elapsed();
                let out = s.aem_engine.step(
                    crate::aem::AemInput::Tick {
                        baseline_jitter_ms: nonce.aem_jitter_ms,
                    },
                    now,
                );
                execute_aem_output(
                    out,
                    &mut s,
                    now,
                    &aem_tick_delivery,
                    &aem_tick_snapshot_tx,
                    &aem_tick_metrics,
                );
            }
        });

        Self {
            snapshot_rx,
            snapshot_tx,
            event_task,
            tick_task,
            aem_tick_task,
            peer_table,
            self_thumb,
            state,
            policy,
            metrics,
        }
    }

    /// Decide where to forward a packet destined to `dest_thumb`
    /// per `MESH_ROUTING §3.5` (greedy + snake). Reads:
    ///
    /// - `self_tree_coord` (snapshot under the runner mutex);
    /// - the `direct_peers` set (snapshot under the runner mutex);
    /// - the peer-table snapshot (for `dest_coord` lookup AND for
    ///   the per-link-neighbour `tree_coord` needed by greedy);
    ///
    /// then builds `candidates` as the **intersection** of
    /// `direct_peers` and the peer table (so every next-hop option
    /// is reachable in one transport hop), and calls the pure
    /// [`pick_next_hop`] (forward.rs).
    pub async fn pick_next_hop(&self, dest_thumb: PubkeyThumbprint) -> ForwardingDecision {
        let (self_coord, link_thumbs) = {
            let s = self.state.lock().await;
            let lt: Vec<PubkeyThumbprint> = s.direct_peers.iter().copied().collect();
            (s.self_tree_coord.clone(), lt)
        };
        let dest_coord = self.peer_table.get(dest_thumb).map(|e| e.tree_coord);
        // Build candidates = direct_peers ∩ peer_table, carrying
        // the most-recent `tree_coord` per link. Link peers not yet
        // in the peer table (haven't advertised) get a synthesized
        // placeholder coord (root_thumb = peer_thumb, path = []) so
        // they remain eligible for snake fallback; greedy's
        // `tree_distance(self, peer)` returns `None` across that
        // root mismatch and the peer is effectively snake-only
        // until a real advertisement lands.
        let candidates: Vec<crate::peer::selection::PeerCandidate> = link_thumbs
            .iter()
            .map(|t| match self.peer_table.get(*t) {
                Some(e) => crate::peer::selection::PeerCandidate {
                    thumb: *t,
                    tree_coord: e.tree_coord,
                    tier: e.tier,
                    signal_strength: e.signal_strength,
                    last_seen_ms: e.last_seen_ms,
                    is_gateway: e.is_gateway,
                    federated_prefixes: e.federated_prefixes,
                },
                None => crate::peer::selection::PeerCandidate {
                    thumb: *t,
                    tree_coord: TreeCoordinate {
                        root_pubkey_thumbprint: t.0,
                        root_sequence: 0,
                        path: Vec::new(),
                    },
                    tier: crate::peer::selection::PeerTier::Single,
                    signal_strength: None,
                    last_seen_ms: 0,
                    // No advert yet → unknown gateway status → false.
                    is_gateway: false,
                    // Likewise: no advert → no federated-reach claim.
                    federated_prefixes: Vec::new(),
                },
            })
            .collect();
        let inputs = ForwardingInputs {
            self_thumb: self.self_thumb,
            self_coord: &self_coord,
            dest_thumb,
            dest_coord: dest_coord.as_ref(),
            candidates: &candidates,
            // This thumbprint-keyed API only ever routes toward known
            // members; the non-member (gateway / federation) path is
            // reached through the data-plane surface
            // (`DirectPeersNextHopTable`).
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        // Phase 2B.3 (ADR-0044): when a policy is configured,
        // tiebreak greedy/snake equivalents via the policy. `None`
        // keeps the deterministic baseline (the 2B.2 behaviour).
        let decision = match self.policy.as_ref() {
            Some(p) => super::forward::pick_next_hop_with_policy(&inputs, p.as_ref()),
            None => pick_next_hop(&inputs),
        };
        // Phase 2B.4: record the forwarding outcome on the
        // metrics surface. Snake-fallback detection: greedy
        // engages iff `dest_coord` is known, both coordinates
        // share a root, and self is not the placeholder. If any
        // of those is false AND we returned a Forward, the
        // decision came from snake (or, for the trivial direct-
        // neighbour case, Step 2 short-circuited). Operators
        // care about "how often does greedy fail to engage", so
        // we count snake fallbacks specifically.
        use crate::metrics::ForwardingOutcome;
        match decision {
            ForwardingDecision::Local => {
                self.metrics.inc_forwarding(ForwardingOutcome::Local);
            }
            ForwardingDecision::Forward(_) => {
                self.metrics.inc_forwarding(ForwardingOutcome::Forward);
                let greedy_eligible = dest_coord.as_ref().is_some_and(|dc| {
                    dc.root_pubkey_thumbprint == self_coord.root_pubkey_thumbprint
                        && !(self_coord.path.is_empty()
                            && self_coord.root_pubkey_thumbprint != self.self_thumb.0)
                });
                // Step 2 (direct-neighbour short-circuit) is the
                // other "no greedy" path; we don't count it as
                // snake fallback — it's structurally distinct.
                let was_direct = candidates.iter().any(|c| c.thumb == dest_thumb);
                if !greedy_eligible && !was_direct && inputs.dest_thumb != self.self_thumb {
                    self.metrics.inc_forwarding_snake_fallback();
                }
            }
            // ADR-0077 / M5: the gateway + federation variants are
            // unreachable through this member-only API (dest_is_member
            // is always true), but the match stays exhaustive + counts
            // them correctly should a future caller route a non-member
            // destination here.
            ForwardingDecision::ToGateway(_) => {
                self.metrics.inc_forwarding(ForwardingOutcome::Forward);
                self.metrics.inc_gateway_selected();
            }
            ForwardingDecision::Egress => {
                self.metrics.inc_gateway_egress();
            }
            ForwardingDecision::ToFederation(_) => {
                self.metrics.inc_forwarding(ForwardingOutcome::Forward);
                self.metrics.inc_federation_selected();
            }
            ForwardingDecision::FederationEgress => {
                self.metrics.inc_federation_egress();
            }
            ForwardingDecision::Drop => {
                self.metrics.inc_forwarding(ForwardingOutcome::Drop);
            }
        }
        decision
    }

    /// Borrow the underlying [`PeerTable`] (Phase 2B.2). Useful for
    /// diagnostics, operator metrics, and integration tests.
    pub fn peer_table(&self) -> Arc<PeerTable> {
        self.peer_table.clone()
    }

    /// Borrow the operator-metrics registry (Phase 2B.4 / ADR-0045).
    /// Returns the `Arc<MeshMetrics>` the runner is incrementing;
    /// operator scrape endpoints clone this `Arc` to read the
    /// counters without taking the runner mutex.
    pub fn metrics(&self) -> Arc<crate::metrics::MeshMetrics> {
        self.metrics.clone()
    }

    /// ADR-0077: set whether this node advertises `is_gateway = true`
    /// (i.e. that it holds a live uplink and will egress non-member
    /// destinations on the mesh's behalf). The host role-manager owns
    /// this decision; the daemon calls this before `start()` so the
    /// very first `PeerAdvertisement` already carries the correct
    /// claim. The daemon never probes interfaces (L26) — the value is
    /// always supplied from outside.
    pub async fn set_gateway(&self, is_gateway: bool) {
        let mut s = self.state.lock().await;
        s.is_gateway = is_gateway;
    }

    /// M5 (scoped federation adverts): set the peer-network prefixes
    /// this node advertises it can reach across a federation boundary.
    /// Same ownership contract as [`TreeRunner::set_gateway`]: the host
    /// role-manager decides, the daemon relays before `start()` (or on
    /// a config hot-reload), the runner never probes anything (L26).
    ///
    /// Rejects more than
    /// [`prudent_core::routing::MAX_FEDERATED_PREFIXES`] entries with
    /// the same discriminated error the advert decoder uses (L7 parity
    /// on the produce side): a config that would emit an advert every
    /// peer rejects must fail loudly here, not on the wire.
    pub async fn set_federated_prefixes(
        &self,
        prefixes: Vec<prudent_core::address::Ipv6Prefix>,
    ) -> Result<(), prudent_core::routing::RoutingWireError> {
        if prefixes.len() > prudent_core::routing::MAX_FEDERATED_PREFIXES {
            return Err(
                prudent_core::routing::RoutingWireError::FederatedPrefixesTooLong {
                    actual: prefixes.len(),
                    max: prudent_core::routing::MAX_FEDERATED_PREFIXES,
                },
            );
        }
        let mut s = self.state.lock().await;
        s.federated_prefixes = prefixes;
        Ok(())
    }

    /// Set the network GID used to derive this node's advertised mesh
    /// address. The daemon calls this before `start()` with the same GID
    /// it uses to derive the node's transport cert / `QuicPeerLinks`
    /// key, so advertised `node_address` matches the real overlay
    /// address. Without this the runner advertises a placeholder
    /// (all-zero-GID) address and ADR-0077 gateway selection — which
    /// matches the advertised address against `peer_links` — never
    /// resolves a gateway.
    pub async fn set_network_gid(&self, gid: prudent_core::address::NetworkGid) {
        let mut s = self.state.lock().await;
        s.network_gid = gid;
    }

    /// Current snapshot.
    pub fn snapshot(&self) -> RunnerSnapshot {
        self.snapshot_rx.borrow().clone()
    }

    /// Subscribe to snapshot updates.
    pub fn subscribe(&self) -> watch::Receiver<RunnerSnapshot> {
        let _ = &self.snapshot_tx;
        self.snapshot_rx.clone()
    }

    /// Admit a new directly-connected peer — the QUIC-transport-side
    /// equivalent of the sim's `TransportEvent::PeerUp`. In
    /// `TofuOpen` mode, callers that have completed the QUIC
    /// handshake call this directly (no VC exchange). In
    /// `AdmissionGated` / `Disaster` mode use
    /// [`TreeRunner::admit_quic_peer_with_vc`] which runs the VC
    /// protocol first and calls this on success.
    ///
    /// Returns `true` if the peer was inserted; `false` if the
    /// [`MAX_DIRECT_PEERS`] cap was already reached (L7).
    pub async fn admit_direct_peer(&self, peer_thumb: PubkeyThumbprint) -> bool {
        let mut s = self.state.lock().await;
        admit_direct_peer_under_lock(&mut s, peer_thumb, self.self_thumb, &self.metrics)
    }

    /// Phase 3F (ADR-0066) sub-batch 3F.3: atomic admit + QUIC-connection
    /// registration under a single lock acquisition. Closes the two-lock
    /// race that existed when `admit_quic_peer_with_vc` called
    /// `admit_direct_peer` (lock #1, insert into `direct_peers`) and
    /// then re-took the lock to insert into `peer_connections`: a
    /// concurrent `disconnect_peer` between the two locks would observe
    /// the peer in `direct_peers` and clean it up, then the second
    /// insert would leave a stale entry in `peer_connections` for a peer
    /// no longer in routing state.
    ///
    /// Returns `true` if both inserts succeeded, `false` if the
    /// `MAX_DIRECT_PEERS` cap was reached (in which case neither map is
    /// modified). Only compiled when the `admission-trust` Cargo feature
    /// is active — the only caller is `admit_quic_peer_with_vc`.
    #[cfg(feature = "admission-trust")]
    async fn admit_direct_peer_with_quic(
        &self,
        peer_thumb: PubkeyThumbprint,
        conn: quinn::Connection,
    ) -> bool {
        let mut s = self.state.lock().await;
        if !admit_direct_peer_under_lock(&mut s, peer_thumb, self.self_thumb, &self.metrics) {
            return false;
        }
        s.peer_connections.insert(peer_thumb, conn);
        true
    }

    /// Admit a new directly-connected peer after running the
    /// post-handshake VC presentation protocol (Phase 3A, ADR-0059).
    ///
    /// Runs [`crate::quic::transport::PeerConnection::vc_negotiate`]
    /// concurrently with the peer. On success the peer is added to
    /// `direct_peers` and `vc_presentations_accepted_total` is
    /// incremented. On failure `vc_presentations_rejected_total` is
    /// incremented and the error is returned; the caller should close
    /// the connection.
    ///
    /// Returns [`crate::trust::TrustError::DirectPeerCapReached`] if VC
    /// negotiation succeeded but the `MAX_DIRECT_PEERS` cap is full —
    /// in that case the connection is NOT in `PeerTable` and the caller
    /// MUST close it. The `direct_peer_cap_dropped_total` metric is
    /// also incremented by `admit_direct_peer`. The accepted counter
    /// only bumps on full success (VC verified AND peer inserted) so
    /// `vc_presentations_accepted_total` matches the `PeerTable`
    /// population, not just the VC-verify population.
    ///
    /// Query whether this node has already processed a
    /// `RevocationMutation` with the given `mutation_id` (Phase 3B,
    /// ADR-0060). Used by integration tests to assert flood propagation.
    pub async fn seen_revocation(&self, mutation_id: [u8; 32]) -> bool {
        let s = self.state.lock().await;
        s.revocation_cache.contains(&mutation_id)
    }

    /// Switch the root-election mode (Phase 3C, ADR-0061).
    ///
    /// In production the operator restarts the fleet with the new mode
    /// in config; this method also enables integration tests to switch
    /// modes on a live runner without a restart.
    pub async fn set_election_mode(&self, mode: crate::routing::election::ElectionMode) {
        let mut s = self.state.lock().await;
        s.election.set_mode(mode);
    }

    /// Authorize `thumb` as a valid root candidate in V2 election
    /// mode (Phase 3C, ADR-0061).
    ///
    /// In production, called by the runner after `vc_negotiate` when
    /// the verified claim grants the operator-configured root scope.
    /// In integration tests, called directly to set up V2 scenarios
    /// without a full admission stack.
    ///
    /// Returns the [`crate::routing::election::AddAuthorizedRootOutcome`]
    /// — `Inserted`, `AlreadyPresent`, or `CapReached`. The runner bumps
    /// `authorized_roots_cap_dropped_total` on the `CapReached` branch
    /// so operators see L7 cap-hits in `/metrics` instead of a silent
    /// drop.
    pub async fn add_authorized_root(
        &self,
        thumb: PubkeyThumbprint,
    ) -> crate::routing::election::AddAuthorizedRootOutcome {
        let mut s = self.state.lock().await;
        let outcome = s.election.add_authorized_root(thumb);
        if matches!(
            outcome,
            crate::routing::election::AddAuthorizedRootOutcome::CapReached
        ) {
            self.metrics.inc_authorized_roots_cap_dropped();
        }
        outcome
    }

    /// Remove `thumb` from `authorized_roots` (Phase 3C, ADR-0061).
    ///
    /// Exposed for tests; in production the `PeerDown` event calls
    /// this automatically.
    pub async fn remove_authorized_root(&self, thumb: PubkeyThumbprint) {
        let mut s = self.state.lock().await;
        s.election.remove_authorized_root(thumb);
    }

    /// Snapshot of whether `thumb` is currently in `authorized_roots`
    /// (Phase 3C, ADR-0061). Operator tooling + tests use this to
    /// verify the AEM disconnect path cleared the per-peer
    /// authorization per ADR-0066 §3 (the load-bearing L27 invariant
    /// for `TreeRunner::disconnect_peer`).
    pub async fn is_authorized_root(&self, thumb: PubkeyThumbprint) -> bool {
        let s = self.state.lock().await;
        s.election.is_authorized_root(thumb)
    }

    /// Snapshot of whether `thumb` is currently in `direct_peers`.
    /// Mirrors [`Self::is_authorized_root`] — pair them in tests to
    /// confirm `disconnect_peer` cleared both, not just one.
    pub async fn has_direct_peer(&self, thumb: PubkeyThumbprint) -> bool {
        let s = self.state.lock().await;
        s.direct_peers.contains(&thumb)
    }

    /// Snapshot of whether a `quinn::Connection` is currently
    /// registered for `thumb` in `peer_connections` (Phase 3F,
    /// ADR-0066 sub-batch 3F.3). Test-only assertion that
    /// `disconnect_peer` cleared the QUIC handle too — independently
    /// of whether the connection was actually closed.
    pub async fn has_peer_connection_registered(&self, thumb: PubkeyThumbprint) -> bool {
        let s = self.state.lock().await;
        s.peer_connections.contains_key(&thumb)
    }

    // ------------------------------------------------------------------ //
    // Phase 3D — Disaster Mode entry / exit (ADR-0062)
    // ------------------------------------------------------------------ //

    /// Return `true` when this node is currently in Disaster Mode.
    ///
    /// Unconditional — does not require the `admission-trust` feature.
    pub async fn is_disaster_mode_active(&self) -> bool {
        self.state.lock().await.disaster_entered_at_ms.is_some()
    }

    /// Unix ms when disaster mode was entered, or `None`.
    ///
    /// Unconditional — does not require the `admission-trust` feature.
    pub async fn disaster_entered_at_ms(&self) -> Option<u64> {
        self.state.lock().await.disaster_entered_at_ms
    }

    /// Attach a QUIC [`crate::quic::endpoint::PeerEndpoint`]'s trust-mode
    /// handle so this runner's Disaster Mode entry / exit also flips the
    /// endpoint's live [`crate::trust::TrustMode`] (Phase 3E, ADR-0063).
    ///
    /// Production wiring:
    ///
    /// ```ignore
    /// let endpoint = PeerEndpoint::bind(..)?;
    /// let runner = TreeRunner::spawn_with(..);
    /// runner
    ///     .attach_endpoint_trust_mode(Some(endpoint.trust_mode_handle()))
    ///     .await?;
    /// // ... later ...
    /// runner.enter_disaster_mode_with_config(config, now_ms).await?;
    /// // -> endpoint.trust_mode() now returns TrustMode::Disaster { .. }
    /// ```
    ///
    /// Attachment is optional. A runner with no endpoint handle continues to
    /// drive the disaster state machine + metrics correctly; the swap step
    /// is a no-op tracked by `endpoint_trust_mode_switch_skipped_total`.
    /// This keeps the mesh-routing-only unit tests + the Phase 3D
    /// integration tests (which exercise the runner without a QUIC stack)
    /// behaviour-compatible.
    ///
    /// Allowed transitions:
    /// - `None` → `Some(h)`: attach. Always allowed, including mid-disaster
    ///   (the "late attach" path — `exit_disaster_mode_with_batch` will
    ///   decline to restore because no prior was captured for this handle,
    ///   bumping `endpoint_trust_mode_restore_declined_total`).
    /// - `Some(h)` → `Some(h')` / `Some(h)` → `None` **while not in
    ///   disaster mode OR while no prior is captured**: allowed.
    /// - `Some(h)` → `Some(h')` / `Some(h)` → `None` **while a prior is
    ///   captured for `h`**: REFUSED with
    ///   [`DisasterModeError::EndpointHandleChangeForbidden`]. Allowing
    ///   the swap would either write the captured prior to a different
    ///   endpoint on exit (corrupting it) or strand the original endpoint
    ///   in `Disaster` (detach). The caller must `exit_disaster_mode*`
    ///   first.
    ///
    /// Requires the `admission-trust` Cargo feature.
    ///
    /// [`DisasterModeError::EndpointHandleChangeForbidden`]: crate::trust::disaster::DisasterModeError::EndpointHandleChangeForbidden
    #[cfg(feature = "admission-trust")]
    pub async fn attach_endpoint_trust_mode(
        &self,
        handle: Option<crate::quic::endpoint::TrustModeHandle>,
    ) -> Result<(), crate::trust::disaster::DisasterModeError> {
        let mut s = self.state.lock().await;
        // Short-circuit no-op transitions (same-handle re-attach, or
        // double-detach). Skipping the write keeps the operation a true
        // no-op rather than a self-overwrite, and means the refusal check
        // below only fires on genuine handle changes.
        let unchanged = match (&s.endpoint_trust_mode, &handle) {
            (None, None) => true,
            (Some(cur), Some(new)) => Arc::ptr_eq(cur, new),
            _ => false,
        };
        if unchanged {
            return Ok(());
        }
        // Refuse changes that would corrupt mid-disaster state. A captured
        // `pre_disaster_trust_mode` means the runner swapped the currently-
        // attached handle into `Disaster` and is committed to restoring
        // that exact handle on exit. Switching handles (or detaching) now
        // would either write the captured prior to a foreign endpoint or
        // strand the original in `Disaster`.
        //
        // The `None → Some` path remains allowed: no prior was captured
        // (the enter ran without a handle), so late-attach is safe — the
        // exit path's "handle present, prior absent" branch declines the
        // restore and bumps the dedicated declined counter.
        if s.pre_disaster_trust_mode.is_some() && s.endpoint_trust_mode.is_some() {
            return Err(crate::trust::disaster::DisasterModeError::EndpointHandleChangeForbidden);
        }
        s.endpoint_trust_mode = handle;
        Ok(())
    }

    /// Snapshot of the currently-attached endpoint trust mode, if any.
    ///
    /// Intended for tests + operator tooling that wants to inspect the
    /// live mode without going through the endpoint handle directly.
    #[cfg(feature = "admission-trust")]
    pub async fn endpoint_trust_mode_snapshot(&self) -> Option<Arc<crate::trust::TrustMode>> {
        self.state
            .lock()
            .await
            .endpoint_trust_mode
            .as_ref()
            .map(|h| h.load_full())
    }

    /// Enter Disaster Mode (unconditional variant).
    ///
    /// Sets the internal `disaster_entered_at_ms` flag and flips the
    /// `disaster_mode_active` metric to `1`. Does NOT configure a batch
    /// submitter; use [`enter_disaster_mode_with_config`] for that.
    ///
    /// Returns [`DisasterModeError::AlreadyInDisasterMode`] if the runner
    /// is already in disaster mode — re-entry is not silently re-stamped
    /// (would lose the original entry timestamp + telemetry). The caller
    /// must `exit_disaster_mode*` first.
    ///
    /// [`enter_disaster_mode_with_config`]: TreeRunner::enter_disaster_mode_with_config
    /// [`DisasterModeError::AlreadyInDisasterMode`]: crate::trust::disaster::DisasterModeError::AlreadyInDisasterMode
    pub async fn enter_disaster_mode(
        &self,
        now_ms: u64,
    ) -> Result<(), crate::trust::disaster::DisasterModeError> {
        let mut s = self.state.lock().await;
        if let Some(entered_at_ms) = s.disaster_entered_at_ms {
            return Err(
                crate::trust::disaster::DisasterModeError::AlreadyInDisasterMode { entered_at_ms },
            );
        }
        s.disaster_entered_at_ms = Some(now_ms);
        drop(s);
        self.metrics.set_disaster_mode_active(true);
        Ok(())
    }

    /// Exit Disaster Mode (unconditional variant).
    ///
    /// Clears `disaster_entered_at_ms` and (under the `admission-trust`
    /// feature) drops any stored `ContentLogSubmitter` so a subsequent
    /// `enter_disaster_mode_with_config` starts from a clean slate. Does
    /// NOT trigger retroactive batch submission; use
    /// [`exit_disaster_mode_with_batch`] for that.
    ///
    /// Idempotent: calling on a non-disaster-mode runner is a no-op.
    ///
    /// [`exit_disaster_mode_with_batch`]: TreeRunner::exit_disaster_mode_with_batch
    pub async fn exit_disaster_mode(&self) {
        let mut s = self.state.lock().await;
        s.disaster_entered_at_ms = None;
        // Drop any stored submitter so unconditional exit cannot leave
        // stale state behind a subsequent enter_with_config would silently
        // overwrite.
        #[cfg(feature = "admission-trust")]
        let endpoint_swap = {
            s.disaster_batch_submitter = None;
            // Phase 3E (ADR-0063): mirror exit_disaster_mode_with_batch's
            // restore behaviour — drop the captured prior mode and
            // restore it to the endpoint if both are present. The
            // unconditional variant must not leave the endpoint stuck
            // in Disaster after the runner has reset its own flag.
            let endpoint_swap = s.endpoint_trust_mode.as_ref().map(Arc::clone);
            let prior = s.pre_disaster_trust_mode.take();
            let restored = match (endpoint_swap.as_ref(), prior) {
                (Some(handle), Some(mode)) => {
                    handle.store(Arc::new(mode));
                    true
                }
                (None, Some(_)) => {
                    // Captured prior without an attached handle — unreachable
                    // through the public API. `pre_disaster_trust_mode` is
                    // only set in `enter_disaster_mode_with_config` when a
                    // handle was attached at enter time, and
                    // `attach_endpoint_trust_mode` refuses the mid-disaster
                    // detach that would produce this state. Guard against
                    // a future relaxation of either invariant.
                    debug_assert!(
                        false,
                        "captured pre_disaster_trust_mode without an \
                         attached handle at exit — attach_endpoint_trust_mode \
                         should refuse the detach that would produce this state",
                    );
                    false
                }
                (Some(_), None) | (None, None) => false,
            };
            (endpoint_swap, restored)
        };
        drop(s);
        self.metrics.set_disaster_mode_active(false);
        #[cfg(feature = "admission-trust")]
        {
            let (endpoint_swap, restored) = endpoint_swap;
            if restored {
                self.metrics.inc_endpoint_trust_mode_restored();
            } else if endpoint_swap.is_none() {
                self.metrics.inc_endpoint_trust_mode_switch_skipped();
            } else {
                // Handle attached but no captured prior — the late-attach
                // path. Decline the restore (clobbering could demote a
                // live AdmissionGated to a default) but surface the
                // misconfiguration so the operator can correct the wiring.
                self.metrics.inc_endpoint_trust_mode_restore_declined();
            }
        }
    }

    /// Enter Disaster Mode with a full [`crate::trust::disaster::DisasterModeConfig`].
    ///
    /// Validates the supplied snapshot at the public boundary:
    /// - Snapshot age: rejects with
    ///   [`DisasterModeError::SnapshotExpired`] if
    ///   `!config.cached_snapshot.is_valid_at(now_ms)` (30-day window per
    ///   `ADMISSION.md §14`).
    /// - Bucket count: rejects with
    ///   [`DisasterModeError::TooManyCachedBuckets`] if the snapshot
    ///   carries more than
    ///   [`crate::trust::disaster::MAX_CACHED_STATUS_BUCKETS`] (L7).
    /// - Re-entry: rejects with
    ///   [`DisasterModeError::AlreadyInDisasterMode`] if the runner is
    ///   already in disaster mode.
    ///
    /// On success, stores the batch submitter from `config` for use by
    /// [`exit_disaster_mode_with_batch`] and — if an endpoint trust-mode
    /// handle has been attached via [`attach_endpoint_trust_mode`] —
    /// atomically publishes
    /// `TrustMode::Disaster { verifier: config.verifier, cached_snapshot: config.cached_snapshot.clone() }`
    /// to the endpoint (Phase 3E, ADR-0063). The next
    /// [`crate::quic::transport::PeerConnection::vc_negotiate`] call
    /// loads the disaster verifier lock-free. The prior `TrustMode` is
    /// stashed in `pre_disaster_trust_mode` so
    /// [`exit_disaster_mode_with_batch`] restores it exactly rather
    /// than blindly resetting to `TofuOpen`.
    ///
    /// When no endpoint handle is attached the runner still records the
    /// disaster state machine + the metric flip, and bumps
    /// `endpoint_trust_mode_switch_skipped_total` (L11) so a deployment
    /// that wired the disaster bookkeeping without the QUIC swap is
    /// detectable from `/metrics` rather than appearing healthy.
    ///
    /// Requires the `admission-trust` Cargo feature.
    ///
    /// [`attach_endpoint_trust_mode`]: TreeRunner::attach_endpoint_trust_mode
    /// [`exit_disaster_mode_with_batch`]: TreeRunner::exit_disaster_mode_with_batch
    /// [`DisasterModeError::SnapshotExpired`]: crate::trust::disaster::DisasterModeError::SnapshotExpired
    /// [`DisasterModeError::TooManyCachedBuckets`]: crate::trust::disaster::DisasterModeError::TooManyCachedBuckets
    /// [`DisasterModeError::AlreadyInDisasterMode`]: crate::trust::disaster::DisasterModeError::AlreadyInDisasterMode
    #[cfg(feature = "admission-trust")]
    pub async fn enter_disaster_mode_with_config(
        &self,
        config: crate::trust::disaster::DisasterModeConfig,
        now_ms: u64,
    ) -> Result<(), crate::trust::disaster::DisasterModeError> {
        use crate::trust::disaster::{DisasterModeError, MAX_CACHED_STATUS_BUCKETS};

        if !config.cached_snapshot.is_valid_at(now_ms) {
            return Err(DisasterModeError::SnapshotExpired {
                age_ms: config.cached_snapshot.age_ms(now_ms),
                max_age_ms: crate::trust::disaster::CachedSnapshot::MAX_AGE_MS,
            });
        }
        let bucket_count = config.cached_snapshot.status_buckets.len();
        if bucket_count > MAX_CACHED_STATUS_BUCKETS {
            return Err(DisasterModeError::TooManyCachedBuckets {
                count: bucket_count,
                max: MAX_CACHED_STATUS_BUCKETS,
            });
        }

        // Build the Disaster TrustMode value before taking the state
        // lock so the (rare) clone work stays off the critical section.
        let disaster_mode = crate::trust::TrustMode::Disaster {
            verifier: Arc::clone(&config.verifier),
            cached_snapshot: config.cached_snapshot.clone(),
        };

        let mut s = self.state.lock().await;
        if let Some(entered_at_ms) = s.disaster_entered_at_ms {
            return Err(DisasterModeError::AlreadyInDisasterMode { entered_at_ms });
        }
        s.disaster_entered_at_ms = Some(now_ms);
        s.disaster_batch_submitter = config.batch_submitter;

        // Phase 3E (ADR-0063): swap the endpoint's TrustMode if a
        // handle is attached. The prior mode is captured so
        // exit_disaster_mode_with_batch restores it exactly.
        let endpoint_swap = s.endpoint_trust_mode.as_ref().map(Arc::clone);
        if let Some(handle) = &endpoint_swap {
            let prior = handle.load_full();
            s.pre_disaster_trust_mode = Some((*prior).clone());
            handle.store(Arc::new(disaster_mode));
        }
        drop(s);

        self.metrics.set_disaster_mode_active(true);
        if endpoint_swap.is_some() {
            self.metrics.inc_endpoint_trust_mode_set_to_disaster();
        } else {
            self.metrics.inc_endpoint_trust_mode_switch_skipped();
        }
        Ok(())
    }

    /// Exit Disaster Mode, submitting `batch_envelope` retroactively to Rekor.
    /// Returns the validated detached bundle for protected audit persistence;
    /// completion metrics do not replace retaining this evidence. An explicit
    /// batch without a configured submitter is an error, not a silent skip.
    ///
    /// Steps:
    /// 1. Takes the stored `ContentLogSubmitter` (set by
    ///    [`enter_disaster_mode_with_config`]).
    /// 2. If both `batch_envelope` and a submitter are present, calls
    ///    `batch_envelope.submit(submitter, now_ms / 1000).await`. On `Ok` bumps
    ///    `retroactive_ingestions_completed`; on `Err` bumps
    ///    `retroactive_ingestion_failures` and emits `tracing::error!`
    ///    so the failure is visible (L11) without making the runner
    ///    panic on a Rekor submission failure.
    /// 3. Clears `disaster_entered_at_ms` and resets `disaster_mode_active`
    ///    regardless of submitter outcome — the operator can retry the
    ///    batch externally; the routing plane must not stay pinned in
    ///    disaster mode because submission failed.
    ///
    /// `batch_envelope` is a retryable [`prudent_admission::transparency::PendingLogged44`]
    /// prepared from [`prudent_admission::disaster::build_batch`] with its actual
    /// Site keys, private opening, and selected log. Retain it for retry on
    /// submission failure. `now_ms` is the caller's trusted observation clock.
    /// Pass `None`
    /// to skip retroactive submission (useful when the caller handles
    /// submission externally or no credentials were issued during the
    /// partition).
    ///
    /// Requires the `admission-trust` Cargo feature.
    ///
    /// [`enter_disaster_mode_with_config`]: TreeRunner::enter_disaster_mode_with_config
    #[cfg(feature = "admission-trust")]
    pub async fn exit_disaster_mode_with_batch(
        &self,
        batch_envelope: Option<&prudent_admission::transparency::PendingLogged44>,
        now_ms: u64,
    ) -> Result<
        Option<prudent_core::transparency::LoggedEnvelope44>,
        prudent_admission::transparency::ContentLogError,
    > {
        let mut s = self.state.lock().await;
        s.disaster_entered_at_ms = None;
        let submitter = s.disaster_batch_submitter.take();

        // Phase 3E (ADR-0063): if the runner attached an endpoint
        // trust-mode handle on enter_disaster_mode_with_config, restore
        // the captured pre-disaster mode. Without a captured prior mode
        // (handle attached late, or never entered with the QUIC swap),
        // leave the endpoint where it is — clobbering with a default
        // would risk demoting a live AdmissionGated mode to TofuOpen.
        let endpoint_swap = s.endpoint_trust_mode.as_ref().map(Arc::clone);
        let prior = s.pre_disaster_trust_mode.take();
        let restored = match (endpoint_swap.as_ref(), prior) {
            (Some(handle), Some(mode)) => {
                handle.store(Arc::new(mode));
                true
            }
            (None, Some(_)) => {
                // Captured prior without an attached handle — unreachable
                // through the public API. `pre_disaster_trust_mode` is only
                // set in `enter_disaster_mode_with_config` when a handle
                // was attached at enter time, and `attach_endpoint_trust_mode`
                // refuses the mid-disaster detach that would produce this
                // state. Guard against a future relaxation of either
                // invariant.
                debug_assert!(
                    false,
                    "captured pre_disaster_trust_mode without an attached \
                     handle at exit_disaster_mode_with_batch — \
                     attach_endpoint_trust_mode should refuse the detach \
                     that would produce this state",
                );
                false
            }
            (Some(_), None) | (None, None) => false,
        };
        drop(s); // release the lock before any potentially-blocking I/O

        let submission = match (submitter, batch_envelope) {
            (Some(submitter), Some(pending)) => pending
                .submit(submitter.as_ref(), now_ms / 1000)
                .await
                .map(Some),
            (None, Some(_)) => Err(prudent_admission::transparency::ContentLogError::Response(
                "no content log submitter configured for requested batch",
            )),
            (_, None) => Ok(None),
        };
        match &submission {
            Ok(Some(_)) => self.metrics.inc_retroactive_ingestion_completed(),
            Ok(None) => {}
            Err(error) => {
                self.metrics.inc_retroactive_ingestion_failure();
                tracing::error!(target:"prudent_mesh::disaster",error=%error,
                    "retroactive batch submission failed; retain pending artifact and retry externally");
            }
        }
        self.metrics.set_disaster_mode_active(false);
        if restored {
            self.metrics.inc_endpoint_trust_mode_restored();
        } else if endpoint_swap.is_none() {
            // No handle attached at exit time — disaster bookkeeping ran
            // without a real endpoint behind it. L11: surface visibly.
            self.metrics.inc_endpoint_trust_mode_switch_skipped();
        } else {
            // Handle present but no prior-mode captured (the late-attach
            // path). Clobbering the current mode could demote a live
            // AdmissionGated to a default that hides the misconfiguration,
            // so decline the restore but bump a dedicated counter — the
            // (set_to_disaster - restored) imbalance reads 0/0 in this
            // case and would otherwise mask the wiring fault.
            self.metrics.inc_endpoint_trust_mode_restore_declined();
        }
        submission
    }

    /// Caller must check
    /// [`crate::trust::TrustMode::requires_vc_exchange`] before
    /// dispatching here vs. [`TreeRunner::admit_direct_peer`].
    ///
    /// Only compiled when the `admission-trust` Cargo feature is active.
    #[cfg(feature = "admission-trust")]
    pub async fn admit_quic_peer_with_vc(
        &self,
        peer_conn: &crate::quic::transport::PeerConnection,
        peer_thumb: PubkeyThumbprint,
        is_initiator: bool,
        local_vc: &crate::trust::VcPresentation,
        now_ms: u64,
    ) -> Result<(), crate::trust::TrustError> {
        let verified_claim = peer_conn
            .vc_negotiate(is_initiator, local_vc, now_ms)
            .await
            .inspect_err(|_| self.metrics.inc_vc_presentation_rejected())?;
        // ADR-0077: record whether this peer's VC authorizes it to act
        // as an internet gateway (the `mesh.gateway` scope). The advert-
        // ingest path consults this set to downgrade an unauthorized
        // `is_gateway` claim (L15: the signed flag is authentic to the
        // keyset, but authorization is a VC-scoped property).
        let authorized =
            crate::trust::vc_authorizes_gateway(&verified_claim.effective_capabilities);
        // M5: same recording for the federation-carrier role (the
        // `mesh.federation` scope); the advert-ingest path clears an
        // unauthorized `federated_prefixes` claim.
        let federation_authorized =
            crate::trust::vc_authorizes_federation(&verified_claim.effective_capabilities);
        {
            let mut s = self.state.lock().await;
            s.vc_gateway_authorization.insert(peer_thumb, authorized);
            s.vc_federation_authorization
                .insert(peer_thumb, federation_authorized);
        }
        // Phase 3F (ADR-0066) sub-batch 3F.3: atomic admit + QUIC
        // registration via `admit_direct_peer_with_quic` — both inserts
        // happen under a single lock acquisition, closing the two-lock
        // window where a concurrent `disconnect_peer` could observe
        // mismatched state. `peer_conn.quinn()` is `Arc`-shaped
        // internally; the clone is cheap. Re-admission overwrites any
        // existing entry — a peer reconnecting overwrites the stale handle.
        if self
            .admit_direct_peer_with_quic(peer_thumb, peer_conn.quinn().clone())
            .await
        {
            self.metrics.inc_vc_presentation_accepted();
            Ok(())
        } else {
            // VC was valid but PeerTable is full — caller MUST close the
            // QUIC connection. We do NOT bump accepted (the peer never
            // entered PeerTable) and we do NOT bump rejected (the VC
            // itself was valid); the helper already bumped
            // direct_peer_cap_dropped_total under the lock.
            Err(crate::trust::TrustError::DirectPeerCapReached)
        }
    }

    // -----------------------------------------------------------------
    // Phase 3F (ADR-0066) sub-batch 3F.3 — AEM demerit / disconnect
    // -----------------------------------------------------------------

    /// Observe that the AEM engine flagged `peer` as accumulating
    /// demerits (`AemOutput::DemeritPeer`).
    ///
    /// 3F.3 bumps the dedicated counter and returns; forwarding-priority
    /// integration (deprioritise routes through demerited peers) is a
    /// separate follow-up per ADR-0066 §"Open follow-ups". The metric
    /// is the operator's visibility into per-peer misbehaviour
    /// independent of whether the demerit count reaches the disconnect
    /// threshold.
    pub fn observe_peer_demerit(&self, peer: PubkeyThumbprint) {
        self.metrics.inc_aem_peer_demerited();
        tracing::debug!(
            thumb = %self.self_thumb.short_hex(),
            peer = %peer.short_hex(),
            "AEM: peer demerited (forwarding-priority integration is a follow-up)",
        );
    }

    /// Disconnect `peer` from this node — the AEM-driven peer-kick path
    /// for `AemOutput::DisconnectPeer`. Also callable directly by
    /// operator tooling that wants to evict a peer for any reason.
    ///
    /// **Critical security ordering (ADR-0066 §3 + ADR-0061).** This
    /// method clears routing state (`direct_peers` + `authorized_roots`)
    /// BEFORE closing the QUIC connection. The reverse order is unsafe:
    /// if QUIC closed first and a future revision wired natural
    /// connection-down events back into the cleanup path, the in-between
    /// window would leave `authorized_roots` stale. An attacker
    /// re-connecting with the same `pubkey_thumbprint` during that
    /// window would skip the VC re-verification that ADR-0061's
    /// `PeerDown` cleanup at `runner.rs` enforces. The current
    /// implementation runs both steps under-the-lock so the window is
    /// zero today; the ordering is preserved as future-proofing for
    /// when natural close events get wired.
    ///
    /// Idempotent: a second call for the same peer is a no-op on
    /// routing state (already removed) and bumps
    /// `aem_disconnect_close_failed_total` (no connection to close).
    pub async fn disconnect_peer(&self, peer: PubkeyThumbprint) {
        // Take the connection out under the lock; run the routing-state
        // cleanup BEFORE releasing. The synthetic cleanup is the
        // load-bearing security action; the QUIC close is operational
        // cleanup that follows.
        //
        // LOAD-BEARING-AEM-DISCONNECT-ORDERING: this path and
        // `execute_aem_output`'s `DisconnectPeer` arm both call
        // `aem_extract_conn_and_cleanup_under_lock` + `aem_close_extracted_conn`
        // in the same order. If you change the ordering here, change it
        // there too (or refactor to share even more — currently the only
        // difference is whether the caller holds the lock).
        let conn_to_close = {
            let mut s = self.state.lock().await;
            aem_extract_conn_and_cleanup_under_lock(&mut s, peer)
        };

        aem_close_extracted_conn(conn_to_close, self.self_thumb, peer, &self.metrics);
    }

    /// Evict every currently-connected direct peer whose thumbprint is
    /// in `revoked` — the **mid-session revocation-eviction** path
    /// (ADR-0075, closes issue #11). Returns the number of peers
    /// actually evicted, and bumps `peer_revocation_evicted` per
    /// eviction (L11 — distinct from the AEM/operator disconnect
    /// counter).
    ///
    /// Eviction is keyed by [`PubkeyThumbprint`] — the same key the
    /// peer table uses — so it needs no retained VC and no parsing of
    /// the opaque `RevocationMutation` body. The caller supplies the
    /// revoked set; in production that is a `RevocationPoller` watch
    /// (ADR-0075 §2).
    ///
    /// Snapshots `direct_peers ∩ revoked` under a short state-lock, then
    /// releases the lock and calls [`Self::disconnect_peer`] per target
    /// (which re-locks and honours the ADR-0066 §3
    /// routing-cleanup-before-QUIC-close ordering). The lock is never
    /// held across `disconnect_peer`.
    pub async fn disconnect_revoked(
        &self,
        revoked: &std::collections::HashSet<PubkeyThumbprint>,
    ) -> usize {
        if revoked.is_empty() {
            return 0;
        }
        let targets: Vec<PubkeyThumbprint> = {
            let s = self.state.lock().await;
            s.direct_peers
                .iter()
                .filter(|p| revoked.contains(*p))
                .copied()
                .collect()
        };
        for peer in &targets {
            self.disconnect_peer(*peer).await;
            self.metrics.inc_peer_revocation_evicted();
        }
        targets.len()
    }
}

// --- TreeRunnerLike adapter ----------------------------------------------

/// Adapter implementing [`TreeRunnerLike`] over [`TreeRunner`] so
/// the actor framework can spawn one runner per simulated node. The
/// `Config` carries the secrets + the [`RunnerConfig`] together
/// because [`TreeRunnerLike::spawn`]'s signature doesn't accept
/// per-node secrets out of the box.
#[derive(Clone)]
pub struct TreeRunnerLikeAdapter;

/// Per-node config the adapter consumes. Cloned across the actor
/// framework's `spawn` boundary (the
/// [`TreeRunnerLike::Config`] trait bound requires `Clone`).
///
/// [`SecretKeyBundle`] intentionally does not implement `Clone` —
/// it holds raw private-key material gated by `ZeroizeOnDrop` (L10).
/// The Arc-Mutex-Option cell pattern lets the adapter satisfy the
/// trait's `Clone` bound while preserving the single-use ownership
/// of the secret: the first `spawn` `.take()`s it; a second `spawn`
/// against the same config would panic. Tests construct one fresh
/// `AdapterConfig` per node so this is the natural shape.
#[derive(Clone)]
pub struct AdapterConfig {
    pub self_keyset: KeySetBytes,
    pub secrets: Arc<std::sync::Mutex<Option<SecretKeyBundle>>>,
    pub runner: RunnerConfig,
}

impl AdapterConfig {
    /// Helper: wrap a [`SecretKeyBundle`] in the take-once cell.
    pub fn with_secrets(
        self_keyset: KeySetBytes,
        secrets: SecretKeyBundle,
        runner: RunnerConfig,
    ) -> Self {
        Self {
            self_keyset,
            secrets: Arc::new(std::sync::Mutex::new(Some(secrets))),
            runner,
        }
    }
}

impl TreeRunnerLike for TreeRunner {
    type Config = AdapterConfig;
    type Snapshot = RunnerSnapshot;
    type Frame = RoutingFrame;

    fn spawn(
        self_thumb: PubkeyThumbprint,
        delivery: Arc<dyn PeerDelivery<RoutingFrame>>,
        mailbox_rx: mpsc::Receiver<TransportEvent<RoutingFrame>>,
        shutdown_rx: broadcast::Receiver<()>,
        cfg: Self::Config,
    ) -> Self {
        let AdapterConfig {
            self_keyset,
            secrets,
            runner,
        } = cfg;
        // Single-use take from the Arc-Mutex-Option cell. See
        // `AdapterConfig` docs for the rationale (`SecretKeyBundle`
        // is intentionally non-Clone per L10).
        let secrets = secrets
            .lock()
            .expect("AdapterConfig.secrets mutex poisoned")
            .take()
            .expect("AdapterConfig.secrets already consumed by a prior spawn");
        Self::spawn_with(
            self_thumb,
            TreeRunnerExtra {
                self_keyset,
                secrets,
                config: runner,
            },
            delivery,
            mailbox_rx,
            shutdown_rx,
        )
    }

    fn snapshot(&self) -> Self::Snapshot {
        self.snapshot()
    }

    fn subscribe(&self) -> watch::Receiver<Self::Snapshot> {
        self.subscribe()
    }
}

// --- internal helpers ----------------------------------------------------

/// Deferred fan-out plan produced by the `RevMut` arm of
/// [`handle_frame`]. The event loop executes it after dropping the
/// runner mutex so per-peer `try_send` does not block other state
/// transitions on the runner. Phase 3B follow-up: addresses the
/// review finding that the original implementation held the state
/// mutex across the entire flood loop.
struct RevMutFlood {
    self_thumb: PubkeyThumbprint,
    dests: Vec<PubkeyThumbprint>,
    /// The encoded `RevocationMutation` frame, refcounted via
    /// `bytes::Bytes` so per-peer cloning is O(1).
    bytes: Bytes,
}

impl RevMutFlood {
    /// Execute the per-peer `try_send` outside the runner mutex.
    /// Bumps `revocations_forwarded_total` per successful enqueue and
    /// `revocations_forward_dropped_total` per backpressure drop.
    fn execute(
        self,
        delivery: &dyn PeerDelivery<RoutingFrame>,
        metrics: &crate::metrics::MeshMetrics,
    ) {
        for p in self.dests {
            match delivery.send_frame(p, RoutingFrame::RevMut(self.bytes.clone())) {
                Ok(()) => metrics.inc_revocation_forwarded(),
                Err(send_err) => {
                    tracing::warn!(
                        thumb = %self.self_thumb.short_hex(),
                        peer = %p.short_hex(),
                        error = ?send_err,
                        "tree runner: dropped RevocationMutation flood frame",
                    );
                    metrics.inc_revocation_forward_dropped();
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
/// Phase 3F (ADR-0066): `aem_jitter_ms` is the per-event L26 jitter
/// for AEM expedited scheduling. Minted by the event task once per
/// `TransportEvent` via `mint_nonce(now_ms)`; passed in rather than
/// re-minted here so a single event's AEM dispatches share one jitter
/// value.
async fn handle_frame(
    s: &mut RunnerState,
    from: PubkeyThumbprint,
    frame: RoutingFrame,
    now_ms: u64,
    snapshot_tx: &watch::Sender<RunnerSnapshot>,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
    deferred: &mut Option<RevMutFlood>,
    aem_jitter_ms: u32,
) -> Result<(), ()> {
    match frame {
        RoutingFrame::RootAnn(env) => {
            let ann = match RootAnnouncement::decode_payload(&env.payload) {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(
                        thumb = %s.self_thumb.short_hex(),
                        from = %from.short_hex(),
                        error = %e,
                        "tree runner: rejected malformed RootAnnouncement",
                    );
                    return Err(());
                }
            };
            // Verify the RFC structure with the expected root-announcement purpose.

            if let Err(e) = (env).verify_bytes(
                prudent_core::codec::CosePurpose::RootAnnouncement,
                &ann.root_keyset.ed25519,
                &ann.root_keyset.mldsa,
            ) {
                tracing::warn!(
                    thumb = %s.self_thumb.short_hex(),
                    from = %from.short_hex(),
                    error = ?e,
                    "tree runner: rejected RootAnnouncement with bad hybrid signature",
                );
                return Err(());
            }
            // L8 deferred: a Phase-2F admission-VC capability-chain
            // check on `ann.root_keyset` against the network's
            // admission scope lands with the trust-modes work.
            // Today (2B.1+2B.2) anyone holding a valid hybrid keypair
            // can claim root. Anchor here so future reviewers do not
            // mistake the L4 envelope verification above for an
            // admission scope check.

            // Snapshot the current root before stepping the state
            // machine so the grinding detector can distinguish a
            // root *change* from a same-root refresh.
            let prev_root_thumb = s.election.current_root().map(|r| r.root_pubkey_thumbprint);

            let witness = new_verified_root_announcement(&ann);
            let out = s
                .election
                .step(ElectionInput::RootAnnouncement(witness), now_ms);
            // L11 + Phase 2B.4: record the accept-or-reject
            // outcome on the metrics surface so operator
            // dashboards see the election traffic shape.
            match &out {
                ElectionOutput::Accepted { .. } => {
                    metrics.inc_root_announcement_accepted();
                }
                ElectionOutput::Rejected(rejection) => {
                    use crate::metrics::RootAnnouncementRejectionKind as K;
                    let kind = match rejection {
                        crate::routing::election::ElectionRejection::AnnouncementTooOld {
                            ..
                        } => K::AnnouncementTooOld,
                        crate::routing::election::ElectionRejection::AnnouncementInFuture {
                            ..
                        } => K::AnnouncementInFuture,
                        crate::routing::election::ElectionRejection::KeysetThumbprintMismatch => {
                            K::KeysetThumbprintMismatch
                        }
                        crate::routing::election::ElectionRejection::StaleSequence { .. } => {
                            K::StaleSequence
                        }
                        crate::routing::election::ElectionRejection::WorseCandidate => {
                            K::WorseCandidate
                        }
                        crate::routing::election::ElectionRejection::EpochIdReplay => {
                            K::EpochIdReplay
                        }
                        crate::routing::election::ElectionRejection::NotAuthorizedRoot => {
                            K::NotAuthorizedRoot
                        }
                    };
                    metrics.inc_root_announcement_rejected(kind);
                }
                _ => {}
            }
            // Phase 2B.4: only observe root *changes* in the grinding
            // detector. The current root periodically re-broadcasts
            // its RootAnnouncement at ~30s cadence; every non-root
            // node accepts each as a same_thumb_refresh, producing
            // ~120 observations/hour — 12× the 10/hour alert
            // threshold. Filtering to root-changes keeps the counter
            // meaningful (a grinding attack cycles through distinct
            // claimed roots, not the same root).
            if matches!(out, ElectionOutput::Accepted { .. }) {
                let ann_root = PubkeyThumbprint(ann.root_pubkey_thumbprint);
                let is_root_change = prev_root_thumb
                    .map(|p| p.0 != ann.root_pubkey_thumbprint)
                    .unwrap_or(true);
                if is_root_change && s.grinding_detector.observe(ann_root, now_ms) {
                    tracing::warn!(
                        thumb = %s.self_thumb.short_hex(),
                        claimed_root = %ann_root.short_hex(),
                        threshold = crate::metrics::MAX_REELECTIONS_PER_HOUR,
                        "tree runner: root-grinding alert — >10 re-elections/hour for this root (MESH_ROUTING §6.4)",
                    );
                    metrics.inc_root_grinding_alert();
                }
            }
            if matches!(out, ElectionOutput::Accepted { .. }) {
                // ADR-0083: cache the accepted signed envelope
                // (verbatim) for targeted replay to future joining
                // peers — same trust posture as the flood-forward
                // below (the receiver re-verifies).
                s.last_root_ann = Some((env.clone(), ann.announced_at));
                // Phase 2B.2: refresh `self_tree_coord` so the
                // forwarding API has an up-to-date view of which
                // tree this node is positioned in. The path is the
                // placeholder sentinel for non-root self (root_thumb
                // != self_thumb): until the spanning-tree-build
                // sub-phase lands, `tree_distance` returns `None`
                // for non-root self so greedy degrades cleanly to
                // snake rather than misdirecting (ADR-0043 update).
                s.self_tree_coord = TreeCoordinate {
                    root_pubkey_thumbprint: ann.root_pubkey_thumbprint,
                    root_sequence: ann.root_sequence,
                    path: Vec::new(),
                };
                metrics.set_tree_depth(s.self_tree_coord.path.len() as u64);
                // ADR-0042 option 1 + §3.4 forwarding step: peers
                // forward RootAnnouncements through the tree.
                // 2B.2 still floods on accept (greedy/snake is for
                // data packets, not control plane).
                //
                // L7 + ADR-0042 §Implementation notes: rate-limit
                // the accept-and-flood per claimed root_thumb so a
                // fast-incrementing low-thumbprint attacker cannot
                // mint a stream of monotonic-sequence announcements
                // and force a full N-1 fanout flood per accept.
                let ann_root = PubkeyThumbprint(ann.root_pubkey_thumbprint);
                let permit = s.root_ann_rate_limiter.check_and_record(ann_root, now_ms);
                if !permit {
                    tracing::warn!(
                        thumb = %s.self_thumb.short_hex(),
                        from = %from.short_hex(),
                        root = %ann_root.short_hex(),
                        cap = MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW,
                        window_ms = ROOT_ANNOUNCEMENT_RATE_WINDOW_MS,
                        "tree runner: suppressing RootAnnouncement flood — per-root rate limit hit",
                    );
                    metrics.inc_root_announcement_flood_rate_limited();
                } else {
                    let forwarded = RoutingFrame::RootAnn(env);
                    let dests: Vec<PubkeyThumbprint> = s
                        .direct_peers
                        .iter()
                        .copied()
                        .filter(|p| *p != from)
                        .collect();
                    for p in dests {
                        if let Err(send_err) = delivery.send_frame(p, forwarded.clone()) {
                            tracing::warn!(
                                thumb = %s.self_thumb.short_hex(),
                                peer = %p.short_hex(),
                                error = ?send_err,
                                "tree runner: dropped RootAnnouncement flood frame",
                            );
                            metrics.inc_inter_peer_frame_send_failed(
                                crate::metrics::FrameKind::RootAnnouncement,
                            );
                        }
                    }
                }
                publish_snapshot(s, snapshot_tx);
            }
            Ok(())
        }
        RoutingFrame::RevMut(bytes) => {
            // Phase 3B (ADR-0060) + Phase 3B follow-up:
            //
            //   1. Per-source rate limit (defence-in-depth before Verifier
            //      wiring) bounds the bandwidth amplifier a misbehaving
            //      neighbour can impose by churning distinct mutation ids.
            //   2. The fan-out is *not* performed under the runner mutex.
            //      We do dedup + rate-limit + target-snapshot inline (cheap)
            //      and stage the per-peer try_send via [`RevMutFlood`]
            //      so the event loop can drop the lock before flooding.
            //   3. `bytes::Bytes` refcounts the body so per-peer clone is
            //      O(1) instead of O(body_len).
            //
            // No admission-Verifier call here — verification happens in
            // the QUIC receive path before the mutation is enqueued. The
            // runner handles routing only.
            if !s.revmut_rate_limiter.check_and_record(from, now_ms) {
                tracing::warn!(
                    thumb = %s.self_thumb.short_hex(),
                    from = %from.short_hex(),
                    cap = crate::trust::revocation::MAX_REVMUTS_PER_WINDOW,
                    window_ms = crate::trust::revocation::REVMUT_RATE_WINDOW_MS,
                    "tree runner: per-source RevocationMutation rate cap reached, dropping",
                );
                metrics.inc_revocation_rate_limited();
                return Ok(());
            }
            let mutation = match crate::trust::revocation::RevocationMutation::decode_dcbor(&bytes)
            {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(
                        thumb = %s.self_thumb.short_hex(),
                        from = %from.short_hex(),
                        error = %e,
                        "tree runner: dropped malformed RevocationMutation",
                    );
                    return Err(());
                }
            };
            // Dedup: if already seen, drop silently (not an error) and
            // bump the dedup-dropped counter so the silent path is
            // observable (L11).
            if s.revocation_cache.check_and_insert(mutation.mutation_id) {
                metrics.inc_revocation_dedup_dropped();
                return Ok(());
            }
            metrics.inc_revocation_received();
            // Stage the fan-out under the lock; the event loop will
            // execute it after dropping the runner mutex.
            let self_thumb = s.self_thumb;
            let dests: Vec<PubkeyThumbprint> = s
                .direct_peers
                .iter()
                .copied()
                .filter(|p| *p != from)
                .collect();
            *deferred = Some(RevMutFlood {
                self_thumb,
                dests,
                bytes,
            });
            Ok(())
        }
        RoutingFrame::PeerAd(env) => {
            let adv = match PeerAdvertisement::decode_payload(&env.payload) {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(
                        thumb = %s.self_thumb.short_hex(),
                        from = %from.short_hex(),
                        error = %e,
                        "tree runner: rejected malformed PeerAdvertisement",
                    );
                    return Err(());
                }
            };

            if let Err(e) = (env).verify_bytes(
                prudent_core::codec::CosePurpose::PeerAdvertisement,
                &adv.node_keyset.ed25519,
                &adv.node_keyset.mldsa,
            ) {
                tracing::warn!(
                    thumb = %s.self_thumb.short_hex(),
                    from = %from.short_hex(),
                    error = ?e,
                    "tree runner: rejected PeerAdvertisement with bad hybrid signature",
                );
                return Err(());
            }
            // ADR-0077: admission-trust gateway gate. If this peer was
            // VC-admitted and its VC does NOT carry `mesh.gateway`,
            // downgrade an `is_gateway` claim to false (+ dedicated
            // counter). A peer absent from the map was not VC-admitted
            // (TofuOpen) — its signed flag is trusted as-is. The
            // unconditionally-compiled routing core stays VC-free.
            //
            // The gate keys on `from` — the AUTHENTICATED connection
            // identity (the `peer_thumb` established by the VC handshake,
            // the same key `vc_gateway_authorization` is populated under).
            // It must NOT key on `adv.node_pubkey_thumbprint`: that field
            // is self-declared and unbound (the advert's hybrid signature
            // only covers `node_keyset.{ed25519,mldsa}`, and the KEM
            // pubkeys that complete the thumbprint are attacker-chosen),
            // so an unauthorized member could set it to any value to miss
            // the map lookup and keep `is_gateway = true`. Binding by the
            // authenticated `from` closes that bypass (L15 / L8).
            #[cfg(feature = "admission-trust")]
            let adv = {
                let mut adv = adv;
                if adv.is_gateway && s.vc_gateway_authorization.get(&from) == Some(&false) {
                    adv.is_gateway = false;
                    metrics.inc_gateway_claim_unauthorized();
                }
                // M5: same gate for the federation-carrier role. A
                // VC-admitted peer whose VC lacks `mesh.federation` has
                // its `federated_prefixes` claim cleared before the
                // peer-table ingest — the forwarder never routes
                // federated traffic toward an unauthorized carrier.
                // Same authenticated-`from` keying as above (L15 / L8).
                if !adv.federated_prefixes.is_empty()
                    && s.vc_federation_authorization.get(&from) == Some(&false)
                {
                    adv.federated_prefixes.clear();
                    metrics.inc_federation_claim_unauthorized();
                }
                adv
            };
            let witness = new_verified_peer_advertisement(&adv);
            // ADR-0042 option 1: state machine returns NoChange
            // for the freshness timer. The peer-table update is
            // the 2B.2 contribution (ADR-0043): every accepted
            // PeerAdvertisement refreshes the table entry for the
            // advertising peer.
            let _ = s
                .election
                .step(ElectionInput::PeerAdvertisement(witness), now_ms);
            metrics.inc_peer_advertisement_accepted();
            let outcome = s.peer_table.update_from_advert(&adv, now_ms);
            match outcome {
                crate::peer::table::UpdateOutcome::Inserted => {
                    metrics.inc_peer_table_inserted();
                    // Phase 3F (ADR-0066): newly-observed thumbprint →
                    // feed `PeerAdvertisementNewThumb` to the AEM engine
                    // so it schedules an expedited cycle. The engine
                    // coalesces if a cycle is already in flight per
                    // ADR-0055 §6.3.
                    let new_thumb = PubkeyThumbprint(adv.node_pubkey_thumbprint);
                    let aem_out = s.aem_engine.step(
                        crate::aem::AemInput::PeerAdvertisementNewThumb {
                            peer: new_thumb,
                            jitter_ms: aem_jitter_ms,
                        },
                        now_ms,
                    );
                    execute_aem_output(aem_out, s, now_ms, delivery, snapshot_tx, metrics);
                }
                crate::peer::table::UpdateOutcome::Refreshed => {
                    metrics.inc_peer_table_refreshed();
                }
                crate::peer::table::UpdateOutcome::FullRefusedNew { thumb } => {
                    tracing::warn!(
                        self_thumb = %s.self_thumb.short_hex(),
                        refused = %thumb.short_hex(),
                        "tree runner: peer-table full — refused new PeerAdvertisement (L7 cap)",
                    );
                    metrics.inc_peer_table_full_refused();
                }
            }
            Ok(())
        }
        RoutingFrame::AemPinSketch(bytes) => {
            // Phase 3F (ADR-0066): mirrors `aem/sim_runner.rs:341–387`
            // except (1) no `MembershipList` reply (production drops
            // the convergence shortcut), (2) outbound NoChange-path
            // reconciler-step is what surfaces the engine transition,
            // not the ack.
            metrics.inc_inter_peer_frame_received(crate::metrics::FrameKind::AemPinSketch);
            let out = s.aem_engine.step(
                crate::aem::AemInput::PinSketchReceived {
                    from,
                    sketch_bytes: &bytes,
                },
                now_ms,
            );
            // If the engine is fine with the receipt (`NoChange`),
            // walk the reconciler's inbound step to detect decode
            // failure → drive PinSketch failure into the engine so a
            // Negentropy fallback fires on next dispatch.
            if matches!(out, crate::aem::AemOutput::NoChange) {
                let peer_state = match s.aem_engine.peer_state(from) {
                    Some(ps) => ps.clone(),
                    None => {
                        // No peer state yet → unexpected (engine input
                        // should have created it). Skip rather than panic.
                        return Ok(());
                    }
                };
                use crate::aem::ReconcilerStep;
                // `step_inbound` takes `&Self::Frame` which is `&Vec<u8>`
                // for both reconcilers; `&bytes` is `&Bytes`. Materialise
                // once for the call (cheap — the inbound body is already
                // bounded by `MAX_FRAME_BODY_LEN`).
                let bytes_vec = bytes.to_vec();
                let step = s.aem_pinsketch.step_inbound(&peer_state, &bytes_vec);
                match step {
                    ReconcilerStep::Done => {
                        let _ = s.aem_engine.force_complete_cycle(from, now_ms);
                        metrics.inc_aem_cycle_completed();
                    }
                    ReconcilerStep::Failed { reason } => {
                        let follow = s.aem_engine.step(
                            crate::aem::AemInput::PinSketchFailure { from, reason },
                            now_ms,
                        );
                        execute_aem_output(follow, s, now_ms, delivery, snapshot_tx, metrics);
                    }
                    ReconcilerStep::Continue { .. } => {
                        // PinSketch's `step_inbound` never returns
                        // Continue today (single-roundtrip protocol).
                        // L11: log visibly if a future revision starts.
                        tracing::warn!(
                            thumb = %s.self_thumb.short_hex(),
                            from = %from.short_hex(),
                            "AEM PinSketch step_inbound returned Continue — unexpected single-roundtrip violation",
                        );
                    }
                }
            } else {
                execute_aem_output(out, s, now_ms, delivery, snapshot_tx, metrics);
            }
            Ok(())
        }
        RoutingFrame::AemNegentropy(bytes) => {
            // Phase 3F (ADR-0066): mirrors `aem/sim_runner.rs:388–414`.
            // Negentropy is multi-roundtrip; `Continue { reply }`
            // sends a fresh `AemNegentropy` frame back.
            metrics.inc_inter_peer_frame_received(crate::metrics::FrameKind::AemNegentropy);
            let out = s.aem_engine.step(
                crate::aem::AemInput::NegentropyFrame {
                    from,
                    frame: &bytes,
                },
                now_ms,
            );
            if matches!(out, crate::aem::AemOutput::NoChange) {
                let peer_state = match s.aem_engine.peer_state(from) {
                    Some(ps) => ps.clone(),
                    None => return Ok(()),
                };
                use crate::aem::ReconcilerStep;
                let bytes_vec = bytes.to_vec();
                let step = s.aem_negentropy.step_inbound(&peer_state, &bytes_vec);
                match step {
                    ReconcilerStep::Continue { reply } => {
                        send_aem_frame(
                            delivery,
                            from,
                            RoutingFrame::AemNegentropy(Bytes::from(reply)),
                            metrics,
                            crate::metrics::FrameKind::AemNegentropy,
                        );
                    }
                    ReconcilerStep::Done => {
                        let _ = s.aem_engine.force_complete_cycle(from, now_ms);
                        metrics.inc_aem_cycle_completed();
                    }
                    ReconcilerStep::Failed { .. } => {
                        let follow = s
                            .aem_engine
                            .step(crate::aem::AemInput::CycleFailed { peer: from }, now_ms);
                        execute_aem_output(follow, s, now_ms, delivery, snapshot_tx, metrics);
                    }
                }
            } else {
                execute_aem_output(out, s, now_ms, delivery, snapshot_tx, metrics);
            }
            Ok(())
        }
        RoutingFrame::Group(bytes) => {
            // ADR-0078 group channel. The transport layer already
            // counted receipt (`inc_inter_peer_frame_received(Group)` in
            // `received_from_decoded`), so we do NOT re-bump here — same
            // convention as the RootAnn/PeerAd/RevMut arms.
            //
            // M3.1 (wire plumbing): the `GroupFrame` envelope reaches the
            // runner as opaque `bytes`. The MLS group engine + local IPC
            // to the group-payload consumer (the cot-gateway) land in M3.3
            // (ADR-0078 §1/§2); until then a received group frame is
            // accepted (visible via the received counter) and dropped. Bump
            // a dedicated drop counter (L11/L28) so the discard is an
            // explicit signal, not inferred from `group_received` having no
            // downstream effect.
            metrics.inc_inter_peer_frame_group_unhandled();
            let _ = (bytes, from);
            Ok(())
        }
    }
}

/// Returns `true` iff an announcement was actually minted + flooded
/// (ADR-0083: callers use this to reset the steady-state refresh
/// deadline only on real emissions).
async fn mint_and_flood_self_root(
    s: &mut RunnerState,
    epoch_id: [u8; 16],
    now_ms: u64,
    snapshot_tx: &watch::Sender<RunnerSnapshot>,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) -> bool {
    // Bootstrap suboptimality fix: if a *worse* peer's
    // RootAnnouncement arrived before the bootstrap task ran, we
    // still want to announce ourselves so the fleet converges on
    // the actual lex-min root immediately — not 30 s later via
    // re-election. So `want_self_root` is true when:
    //  - no current root yet (boot), OR
    //  - we ARE the current root (refresh path), OR
    //  - self_thumb < current root's thumbprint (smaller-thumb
    //    takeover; the peer-side state machine will accept
    //    our announcement under §3.4 step 2).
    let current_thumb = s.election.current_root().map(|r| r.root_pubkey_thumbprint);
    let want_self_root = match current_thumb {
        None => true,
        Some(t) => t == s.self_thumb || s.self_thumb < t,
    };
    if !want_self_root {
        publish_snapshot(s, snapshot_tx);
        return false;
    }

    // Phase 3C (ADR-0061): in V2 mode, suppress self-root announcement
    // if this node is not in `authorized_roots`. A non-authorized node
    // keeps running the state machine (accepting authorized candidates
    // it hears from peers) but never broadcasts itself as a root
    // candidate — closing the Sybil root-grinding attack vector.
    if s.election.mode().is_v2() && !s.election.is_authorized_root(s.self_thumb) {
        publish_snapshot(s, snapshot_tx);
        return false;
    }

    let next_seq = s
        .election
        .current_root()
        .map(|r| r.root_sequence.saturating_add(1))
        .unwrap_or(1);
    let ann = RootAnnouncement {
        root_pubkey_thumbprint: s.self_thumb.0,
        root_keyset: s.self_keyset.clone(),
        root_sequence: next_seq,
        announced_at: now_ms,
        epoch_id,
    };

    // Feed the self-announcement through the state machine so
    // last_root_announcement_at_ms updates + the LRU touches.
    let witness = new_verified_root_announcement(&ann);
    let _ = s
        .election
        .step(ElectionInput::RootAnnouncement(witness), now_ms);

    let payload = ann.encode_payload();

    let env = match prudent_core::codec::cose::HybridEnvelope44::sign(
        payload,
        prudent_core::codec::CosePurpose::RootAnnouncement,
        &s.secrets.ed25519,
        &s.secrets.mldsa,
    ) {
        Ok(envelope) => envelope,
        Err(error) => {
            tracing::warn!(error = %error, "routing artifact COSE signing rejected");
            return false;
        }
    };
    // ADR-0083: cache for targeted replay to future joining peers.
    s.last_root_ann = Some((env.clone(), ann.announced_at));
    let frame = RoutingFrame::RootAnn(env);
    let peers: Vec<PubkeyThumbprint> = s.direct_peers.iter().copied().collect();
    for p in peers {
        if let Err(send_err) = delivery.send_frame(p, frame.clone()) {
            tracing::warn!(
                thumb = %s.self_thumb.short_hex(),
                peer = %p.short_hex(),
                error = ?send_err,
                "tree runner: dropped self-root announcement frame",
            );
            metrics.inc_inter_peer_frame_send_failed(crate::metrics::FrameKind::RootAnnouncement);
        }
    }
    publish_snapshot(s, snapshot_tx);
    true
}

/// Returns `true` iff an announcement was emitted (ADR-0083: callers
/// reset the steady-state refresh deadline only on real emissions).
async fn emit_root_announcement_for_current_root(
    s: &mut RunnerState,
    epoch_id: [u8; 16],
    now_ms: u64,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) -> bool {
    let (thumb, seq) = match s.election.current_root() {
        Some(r) => (r.root_pubkey_thumbprint, r.root_sequence),
        None => return false,
    };
    if thumb != s.self_thumb {
        return false;
    }
    // Phase 3C (ADR-0061): defence-in-depth — do not broadcast
    // a self-root announcement in V2 mode if self is not authorized.
    // The state machine's handle_tick already returns NoChange in this
    // case; this guard catches any future code path that calls this
    // function directly without going through handle_tick.
    if s.election.mode().is_v2() && !s.election.is_authorized_root(s.self_thumb) {
        return false;
    }
    let ann = RootAnnouncement {
        root_pubkey_thumbprint: s.self_thumb.0,
        root_keyset: s.self_keyset.clone(),
        root_sequence: seq,
        announced_at: now_ms,
        epoch_id,
    };
    let payload = ann.encode_payload();

    let env = match prudent_core::codec::cose::HybridEnvelope44::sign(
        payload,
        prudent_core::codec::CosePurpose::RootAnnouncement,
        &s.secrets.ed25519,
        &s.secrets.mldsa,
    ) {
        Ok(envelope) => envelope,
        Err(error) => {
            tracing::warn!(error = %error, "routing artifact COSE signing rejected");
            return false;
        }
    };
    // ADR-0083: cache for targeted replay to future joining peers.
    s.last_root_ann = Some((env.clone(), ann.announced_at));
    let frame = RoutingFrame::RootAnn(env);
    let peers: Vec<PubkeyThumbprint> = s.direct_peers.iter().copied().collect();
    for p in peers {
        if let Err(send_err) = delivery.send_frame(p, frame.clone()) {
            tracing::warn!(
                thumb = %s.self_thumb.short_hex(),
                peer = %p.short_hex(),
                error = ?send_err,
                "tree runner: dropped current-root refresh frame",
            );
            metrics.inc_inter_peer_frame_send_failed(crate::metrics::FrameKind::RootAnnouncement);
        }
    }
    true
}

/// ADR-0083: targeted replay of the cached signed [`RootAnnouncement`]
/// envelope to a newly-registered direct peer, so join /
/// partition-merge convergence does not wait out
/// `root_refresh_interval` (the joiner would believe itself root —
/// wrong tree coordinate, degraded forwarding — until the next
/// refresh flood).
///
/// Age-gated at [`crate::routing::election::ROOT_TIMEOUT_MS`] (the
/// receiver's freshness window), NOT the wider
/// `ROOT_ANNOUNCEMENT_MAX_AGE_MS` acceptance bound: a cache older than
/// ROOT_TIMEOUT_MS names a root that may already be dead, so replaying
/// it would delay the joiner's convergence to the live root rather than
/// speed it up (see the gate comment in the body). Trust posture is
/// identical to accept-and-flood forwarding — the envelope travels
/// verbatim and the receiver re-verifies (L4 + L25).
///
/// L11/L28: the two skip reasons get dedicated counters —
/// `root_announcement_replay_skipped_no_cache_total` (no envelope yet,
/// normal at boot) vs `root_announcement_replay_skipped_stale_total` (a
/// real degraded condition: the cache is past our freshness window) —
/// so an operator can tell benign boot noise from a persistently-stale
/// cache. Successful replays land on `root_announcement_replayed_total`.
fn replay_root_announcement_to_new_peer(
    s: &RunnerState,
    peer: PubkeyThumbprint,
    now_ms: u64,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) {
    // Shared body; the RootAnnouncement gate (ROOT_TIMEOUT_MS) and cache
    // (`last_root_ann`) are selected by the `kind` — see the doc-comment
    // above for why the gate is the tight ROOT_TIMEOUT_MS.
    replay_cached_control_frame(
        s,
        peer,
        now_ms,
        JoinReplayKind::RootAnnouncement,
        delivery,
        metrics,
    );
}

/// ADR-0083 (issue #22): targeted replay of the cached signed
/// [`PeerAdvertisement`] envelope to a newly-registered direct peer, so a
/// same-tick reconnect populates the joiner's peer-table / greedy-routing
/// entry for this node immediately instead of waiting out the next
/// `advert_interval` deadline.
///
/// The gap this closes: a `PeerDown`+`PeerUp` racing on the same tick can
/// net an unchanged `neighbor_count`, so [`advert_content_differs`]
/// reports no change and `maybe_emit_peer_advertisement` emits nothing to
/// the rejoiner. Reachability is preserved by snake fallback throughout,
/// but greedy routing to this node degrades for up to one advert interval
/// (~30 s) until the periodic emit repopulates the entry. This is the
/// PeerAdvertisement analogue of [`replay_root_announcement_to_new_peer`].
///
/// Age-gated at [`crate::peer::table::STALE_PEER_AGE_MS`], NOT the tight
/// `ROOT_TIMEOUT_MS` used for RootAnnouncement replay: a self-advert
/// cannot name a dead node (this node is demonstrably alive — a peer just
/// connected to it), and the receiver stamps `last_seen_ms` at receipt
/// (`PeerTable::update_from_advert`), so a within-window replay yields a
/// *fresh* entry regardless of the cached `advertised_at`. The cache's
/// content is current by construction — any change to the advertised
/// fields refreshes it via the expedited path — so the only thing the
/// gate guards is a *stalled advert cadence* (cache older than the
/// peer-table's own freshness horizon means the tick loop is not
/// refreshing, a genuinely degraded condition). Trust posture is
/// identical to accept-and-flood forwarding: the envelope travels
/// verbatim and the receiver re-verifies the hybrid signature (L4 + L25).
///
/// L11/L28: the two skip reasons get dedicated, disjoint counters —
/// `peer_advertisement_replay_skipped_no_cache_total` (no advert emitted
/// yet, normal at boot) vs `peer_advertisement_replay_skipped_stale_total`
/// (advert cadence stalled) — so benign boot noise never masks the
/// degraded signal. Successful replays land on
/// `peer_advertisements_replayed_total`.
fn replay_peer_advertisement_to_new_peer(
    s: &RunnerState,
    peer: PubkeyThumbprint,
    now_ms: u64,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) {
    // Shared body; the PeerAdvertisement gate (STALE_PEER_AGE_MS) and
    // cache (`last_signed_advert`) are selected by the `kind` — see the
    // doc-comment above for why the gate is the wider STALE_PEER_AGE_MS
    // rather than the tight ROOT_TIMEOUT_MS.
    replay_cached_control_frame(
        s,
        peer,
        now_ms,
        JoinReplayKind::PeerAdvertisement,
        delivery,
        metrics,
    );
}

/// Which cached, hybrid-signed control frame an on-`PeerUp` join-replay
/// carries. Selects the cache field, the age gate, the frame constructor,
/// the send-failure [`crate::metrics::FrameKind`], and the three L11/L28
/// join-replay counters, so [`replay_root_announcement_to_new_peer`] and
/// [`replay_peer_advertisement_to_new_peer`] share one body
/// ([`replay_cached_control_frame`]) and cannot drift on the
/// send / age-gate / counter discipline. The one deliberate difference
/// between the two — the age-gate constant — lives in [`Self::max_age_ms`]
/// so both divergent constants sit side-by-side in a single `match`.
#[derive(Clone, Copy)]
enum JoinReplayKind {
    RootAnnouncement,
    PeerAdvertisement,
}

impl JoinReplayKind {
    /// Human-readable label for the trace/debug/warn lines.
    fn label(self) -> &'static str {
        match self {
            JoinReplayKind::RootAnnouncement => "RootAnnouncement",
            JoinReplayKind::PeerAdvertisement => "PeerAdvertisement",
        }
    }

    /// The cached `(envelope, cached_at_ms)` this kind replays.
    fn cached(self, s: &RunnerState) -> Option<&(HybridEnvelope44, u64)> {
        match self {
            JoinReplayKind::RootAnnouncement => s.last_root_ann.as_ref(),
            JoinReplayKind::PeerAdvertisement => s.last_signed_advert.as_ref(),
        }
    }

    /// The freshness gate this kind applies to its cache — the one
    /// deliberate difference between the two replays (see each caller's
    /// doc-comment for the rationale).
    fn max_age_ms(self) -> u64 {
        match self {
            JoinReplayKind::RootAnnouncement => crate::routing::election::ROOT_TIMEOUT_MS,
            JoinReplayKind::PeerAdvertisement => crate::peer::table::STALE_PEER_AGE_MS,
        }
    }

    /// Wrap the cached envelope in its routing frame.
    fn frame(self, env: HybridEnvelope44) -> RoutingFrame {
        match self {
            JoinReplayKind::RootAnnouncement => RoutingFrame::RootAnn(env),
            JoinReplayKind::PeerAdvertisement => RoutingFrame::PeerAd(env),
        }
    }

    /// The send-failure `FrameKind` for the L11/L28 send counter.
    fn frame_kind(self) -> crate::metrics::FrameKind {
        match self {
            JoinReplayKind::RootAnnouncement => crate::metrics::FrameKind::RootAnnouncement,
            JoinReplayKind::PeerAdvertisement => crate::metrics::FrameKind::PeerAdvertisement,
        }
    }

    /// Skip counter: no envelope cached yet (normal at boot).
    fn inc_skipped_no_cache(self, m: &crate::metrics::MeshMetrics) {
        match self {
            JoinReplayKind::RootAnnouncement => m.inc_root_announcement_replay_skipped_no_cache(),
            JoinReplayKind::PeerAdvertisement => m.inc_peer_advertisement_replay_skipped_no_cache(),
        }
    }

    /// Skip counter: cache past the age gate (a stalled cadence).
    fn inc_skipped_stale(self, m: &crate::metrics::MeshMetrics) {
        match self {
            JoinReplayKind::RootAnnouncement => m.inc_root_announcement_replay_skipped_stale(),
            JoinReplayKind::PeerAdvertisement => m.inc_peer_advertisement_replay_skipped_stale(),
        }
    }

    /// Success counter: envelope replayed to the joining peer.
    fn inc_replayed(self, m: &crate::metrics::MeshMetrics) {
        match self {
            JoinReplayKind::RootAnnouncement => m.inc_root_announcement_replayed(),
            JoinReplayKind::PeerAdvertisement => m.inc_peer_advertisement_replayed(),
        }
    }
}

/// Shared body of the two on-`PeerUp` join replays
/// ([`replay_root_announcement_to_new_peer`] and
/// [`replay_peer_advertisement_to_new_peer`]): replay a cached signed
/// control envelope to a newly-registered direct peer, or account for why
/// it was skipped. Extracting this keeps the two symmetric replays (which
/// ADR-0083 requires to stay in lockstep) from drifting on the send path,
/// the `saturating_sub` age math, or the L11/L28 skip-counter discipline.
///
/// The cache field and freshness gate are selected from `kind`
/// ([`JoinReplayKind::cached`] / [`JoinReplayKind::max_age_ms`]) — the
/// gate is deliberately different between the two callers (`ROOT_TIMEOUT_MS`
/// for the root path, the wider `STALE_PEER_AGE_MS` for the advert path;
/// see each caller's rationale). The gate compares the cache's local-clock
/// age against that bound: a fresher cache replays verbatim (the receiver
/// re-verifies the hybrid signature — L4 + L25), a staler one is skipped
/// and counted. L11/L28: the no-cache and stale skips land on disjoint
/// counters selected by `kind`; a successful replay lands on the success
/// counter.
fn replay_cached_control_frame(
    s: &RunnerState,
    peer: PubkeyThumbprint,
    now_ms: u64,
    kind: JoinReplayKind,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) {
    let (env, cached_at) = match kind.cached(s) {
        Some((env, cached_at)) => (env, *cached_at),
        None => {
            tracing::trace!(
                thumb = %s.self_thumb.short_hex(),
                peer = %peer.short_hex(),
                kind = kind.label(),
                "tree runner: no cached control frame to replay to joining peer (normal at boot)",
            );
            kind.inc_skipped_no_cache(metrics);
            return;
        }
    };
    if now_ms.saturating_sub(cached_at) > kind.max_age_ms() {
        tracing::debug!(
            thumb = %s.self_thumb.short_hex(),
            peer = %peer.short_hex(),
            kind = kind.label(),
            age_ms = now_ms.saturating_sub(cached_at),
            max_ms = kind.max_age_ms(),
            "tree runner: cached control frame too stale to replay to joining peer",
        );
        kind.inc_skipped_stale(metrics);
        return;
    }
    if let Err(send_err) = delivery.send_frame(peer, kind.frame(env.clone())) {
        tracing::warn!(
            thumb = %s.self_thumb.short_hex(),
            peer = %peer.short_hex(),
            kind = kind.label(),
            error = ?send_err,
            "tree runner: dropped control-frame join-replay",
        );
        metrics.inc_inter_peer_frame_send_failed(kind.frame_kind());
        return;
    }
    kind.inc_replayed(metrics);
}

/// ADR-0083 (issue #21): decide whether this tick emits a
/// [`PeerAdvertisement`], and emit if so.
///
/// Emits when either
/// - the routing-relevant content ([`AdvertContent`]) differs from the
///   last emitted advert (**expedited** — this is the path that keeps
///   `set_gateway` / `set_federated_prefixes` hot-reload propagation
///   at ~one tick), or
/// - the steady-state deadline has passed (`advert_interval` +
///   `advert_jitter_ms`, the latter clamped to
///   [`crate::routing::election::ADVERT_JITTER_MAX_MS`] per the L26
///   caller-supplied-jitter contract).
///
/// Every emission — expedited or periodic — resets the deadline: an
/// expedited advert refreshes peers just the same.
async fn maybe_emit_peer_advertisement(
    s: &mut RunnerState,
    now_ms: u64,
    advert_interval_ms: u64,
    advert_jitter_ms: u32,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) {
    let due = now_ms >= s.next_advert_deadline_ms;
    // Compute the expedited trigger by reference — the ~149-of-150
    // no-op ticks (200 ms tick vs ~30 s advert deadline) must not clone
    // `coord_path` / `federated_prefixes` into a throwaway AdvertContent.
    let content_changed = match &s.last_advert_content {
        // First-ever emission rides the 0-initialised deadline, not
        // the expedited path.
        None => false,
        Some(last) => advert_content_differs(last, s),
    };
    // ADR-0083: floor between consecutive expedited emissions so a
    // flapping input (gateway flag / neighbor_count oscillation) cannot
    // drive an unbounded signed-advert flood (see
    // [`MIN_EXPEDITED_ADVERT_INTERVAL_MS`]). The first change after a
    // quiet period always fires immediately; a within-floor storm is
    // suppressed and counted. The steady-state deadline path is never
    // throttled by this.
    let expedited = content_changed
        && (s.last_expedited_advert_ms == 0
            || now_ms.saturating_sub(s.last_expedited_advert_ms)
                >= MIN_EXPEDITED_ADVERT_INTERVAL_MS);
    if !expedited && !due {
        if content_changed {
            // A real content change throttled by the expedited floor,
            // with no periodic emit this tick to carry it — L11: the
            // suppression is a metric, not a silent drop. The content
            // still differs, so it emits on the next tick past the floor
            // (or the deadline, whichever comes first).
            metrics.inc_peer_advertisement_expedited_rate_limited();
        }
        return;
    }
    // Emitting: build the owned snapshot now — the only path that clones.
    let content = AdvertContent {
        network_gid: s.network_gid,
        coord_root: s.self_tree_coord.root_pubkey_thumbprint,
        coord_path: s.self_tree_coord.path.clone(),
        neighbor_count: s.direct_peers.len() as u32,
        is_gateway: s.is_gateway,
        federated_prefixes: s.federated_prefixes.clone(),
    };
    if !emit_peer_advertisement(s, now_ms, delivery, metrics).await {
        // Emission failed (address derivation — already logged inside);
        // leave deadline + content untouched so the next tick retries.
        return;
    }
    if expedited {
        metrics.inc_peer_advertisement_expedited();
        s.last_expedited_advert_ms = now_ms;
    }
    let jitter = (advert_jitter_ms as u64).min(crate::routing::election::ADVERT_JITTER_MAX_MS);
    s.next_advert_deadline_ms = now_ms
        .saturating_add(advert_interval_ms)
        .saturating_add(jitter);
    s.last_advert_content = Some(content);
}

/// ADR-0083: does the current runner state differ from `last` in any
/// routing-relevant [`AdvertContent`] field? Compared field-by-field
/// against live state so the no-op tick allocates nothing — the two
/// `Vec` fields (`coord_path`, `federated_prefixes`) are compared by
/// reference and only cloned on the emit path.
fn advert_content_differs(last: &AdvertContent, s: &RunnerState) -> bool {
    last.network_gid != s.network_gid
        || last.coord_root != s.self_tree_coord.root_pubkey_thumbprint
        || last.neighbor_count != s.direct_peers.len() as u32
        || last.is_gateway != s.is_gateway
        || last.coord_path != s.self_tree_coord.path
        || last.federated_prefixes != s.federated_prefixes
}

/// Phase 2B.2: emit a hybrid-signed [`PeerAdvertisement`] to every
/// direct peer. Carries this node's current [`TreeCoordinate`] +
/// the L25-domain-separated signature so receivers can populate
/// their [`PeerTable`] entries for this node.
///
/// Returns `false` iff emission was skipped because address
/// derivation failed (ADR-0083: the caller then leaves its cadence
/// state untouched so the next tick retries).
async fn emit_peer_advertisement(
    s: &mut RunnerState,
    now_ms: u64,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) -> bool {
    // Derive this node's mesh IPv6 address from its keyset (L15
    // mesh-side cross-binding via `prudent_core::address`). The
    // RFC-4193 form is the default v1 mode.
    let address = match prudent_core::address::derive_address_rfc4193(
        // The REAL network GID (set by the daemon via set_network_gid),
        // so the advertised `node_address` equals the node's actual
        // overlay / QuicPeerLinks address. This is load-bearing for
        // ADR-0077 gateway selection (which matches the advertised
        // address against peer_links) and for the receiver's
        // address→thumbprint index. (Was an all-zero placeholder, which
        // silently broke both.)
        s.network_gid,
        &s.self_keyset,
    ) {
        Ok(a) => a,
        Err(e) => {
            // Shouldn't happen post-derive — but L11 says every
            // silent-drop path is a metric or a log.
            tracing::warn!(
                thumb = %s.self_thumb.short_hex(),
                error = ?e,
                "tree runner: PeerAdvertisement emission skipped — address derivation failed",
            );
            return false;
        }
    };

    let adv = PeerAdvertisement {
        node_pubkey_thumbprint: s.self_thumb.0,
        node_keyset: s.self_keyset.clone(),
        node_address: address,
        tree_coord: s.self_tree_coord.clone(),
        neighbor_count: s.direct_peers.len() as u32,
        uptime_ms: 0,
        advertised_at: now_ms,
        is_gateway: s.is_gateway,
        // M5: host-supplied via `TreeRunner::set_federated_prefixes`
        // (bounded there by MAX_FEDERATED_PREFIXES, L7). Inside the
        // signing input, so the claim is covered by this node's hybrid
        // signature (L25).
        federated_prefixes: s.federated_prefixes.clone(),
    };
    if adv.is_gateway {
        metrics.inc_gateway_advertised();
    }
    if !adv.federated_prefixes.is_empty() {
        metrics.inc_federation_advertised();
    }
    let payload = adv.encode_payload();

    let env = match prudent_core::codec::cose::HybridEnvelope44::sign(
        payload,
        prudent_core::codec::CosePurpose::PeerAdvertisement,
        &s.secrets.ed25519,
        &s.secrets.mldsa,
    ) {
        Ok(envelope) => envelope,
        Err(error) => {
            tracing::warn!(error = %error, "routing artifact COSE signing rejected");
            return false;
        }
    };
    // ADR-0083 (issue #22): cache the signed envelope for targeted replay
    // to future joining peers. `adv.advertised_at == now_ms` is the age
    // key the replay gate compares against STALE_PEER_AGE_MS.
    s.last_signed_advert = Some((env.clone(), now_ms));
    metrics.inc_peer_advertisement_emitted();
    let frame = RoutingFrame::PeerAd(env);
    let peers: Vec<PubkeyThumbprint> = s.direct_peers.iter().copied().collect();
    for p in peers {
        if let Err(send_err) = delivery.send_frame(p, frame.clone()) {
            tracing::warn!(
                thumb = %s.self_thumb.short_hex(),
                peer = %p.short_hex(),
                error = ?send_err,
                "tree runner: dropped PeerAdvertisement emit frame",
            );
            metrics.inc_inter_peer_frame_send_failed(crate::metrics::FrameKind::PeerAdvertisement);
        }
    }
    true
}

fn publish_snapshot(s: &RunnerState, tx: &watch::Sender<RunnerSnapshot>) {
    let _ = tx.send(RunnerSnapshot {
        self_thumb: s.self_thumb,
        elected_root: s.election.current_root().cloned(),
        registered_peer_count: s.direct_peers.len(),
    });
}

/// Phase 3F (ADR-0066): dispatch an `AemOutput`.
///
/// Called from:
/// - The AEM tick task after `engine.step(Tick { .. })`.
/// - The event task after `engine.step(PeerAdvertisementNewThumb { .. })`,
///   `PinSketchReceived { .. }`, `NegentropyFrame { .. }`, etc.
///
/// 3F.2 wires the actionable variants — `InitiateBaseline`,
/// `InitiateExpedited`, `BeginNegentropyFallback`, `CycleCompleted` —
/// through to actual outbound frame emission via the runner's
/// registry. `DemeritPeer` / `DisconnectPeer` remain deferred to 3F.3
/// (production peer-kick path is not yet wired).
///
/// **Production convergence note (3F.2 scope gap, ROADMAP §4.3
/// follow-up).** The reconcilers' `ReconcilerStep::Done` does not
/// surface decoded diffs today (the sim works around this via the
/// `MembershipList` fallback, which ADR-0066 deliberately did not
/// port). Until diff extraction lands, the production runner's AEM
/// exchange completes the engine cycle but does not merge memberships
/// through PinSketch / Negentropy — wire frames flow, engine state
/// machines advance, counters bump, but `peer_table` is still grown
/// only by direct `PeerAdvertisement` reception. Frame plumbing is
/// the 3F.2 contribution.
fn execute_aem_output(
    out: crate::aem::AemOutput,
    s: &mut RunnerState,
    _now_ms: u64,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    snapshot_tx: &watch::Sender<RunnerSnapshot>,
    metrics: &crate::metrics::MeshMetrics,
) {
    use crate::aem::AemOutput;
    let self_thumb = s.self_thumb;
    match out {
        AemOutput::NoChange => {}
        AemOutput::Rejected(rej) => {
            tracing::trace!(
                thumb = %self_thumb.short_hex(),
                ?rej,
                "tree runner: AEM engine rejected input",
            );
        }
        AemOutput::InitiateBaseline { peer, cycle_id } => {
            tracing::trace!(
                thumb = %self_thumb.short_hex(),
                peer = %peer.short_hex(),
                cycle_id = ?cycle_id,
                "AEM: initiating baseline PinSketch cycle",
            );
            metrics.inc_aem_baseline_cycle_initiated();
            initiate_pinsketch(s, peer, delivery, metrics);
        }
        AemOutput::InitiateExpedited {
            peer,
            fire_at_ms,
            cycle_id,
        } => {
            // 3F.2: fire immediately. Honouring `fire_at_ms` jittered
            // scheduling is a 3F.4 polish concern — the tick task
            // already adds baseline jitter via
            // `NonceMaterial::aem_jitter_ms`; the additional
            // PeerAdvertisementNewThumb expedited-jitter is currently
            // collapsed to fire-now. The fire-now path is correct,
            // just less coalesced than the spec's 100–500 ms target.
            tracing::trace!(
                thumb = %self_thumb.short_hex(),
                peer = %peer.short_hex(),
                fire_at_ms,
                cycle_id = ?cycle_id,
                "AEM: initiating expedited PinSketch cycle (fire_at honored as fire-now in 3F.2)",
            );
            metrics.inc_aem_expedited_cycle_initiated();
            initiate_pinsketch(s, peer, delivery, metrics);
        }
        AemOutput::BeginNegentropyFallback {
            peer,
            cycle_id,
            reason,
        } => {
            tracing::trace!(
                thumb = %self_thumb.short_hex(),
                peer = %peer.short_hex(),
                cycle_id = ?cycle_id,
                ?reason,
                "AEM: PinSketch → Negentropy fallback",
            );
            metrics.inc_aem_negentropy_fallback();
            initiate_negentropy(s, peer, delivery, metrics);
        }
        AemOutput::CycleCompleted { peer, cycle_id } => {
            tracing::trace!(
                thumb = %self_thumb.short_hex(),
                peer = %peer.short_hex(),
                cycle_id = ?cycle_id,
                "AEM: cycle completed (membership-merge deferred until reconciler diff extraction lands)",
            );
            metrics.inc_aem_cycle_completed();
            publish_snapshot(s, snapshot_tx);
        }
        AemOutput::DemeritPeer { peer } => {
            // Phase 3F (ADR-0066) sub-batch 3F.3: bump the counter
            // inline — `TreeRunner::observe_peer_demerit` lives on
            // the runner handle, not on `RunnerState`, so we replicate
            // the metric bump here. The `tracing` line mirrors the
            // public method's output.
            metrics.inc_aem_peer_demerited();
            tracing::debug!(
                thumb = %self_thumb.short_hex(),
                peer = %peer.short_hex(),
                "AEM: peer demerited (forwarding-priority integration is a follow-up)",
            );
        }
        AemOutput::DisconnectPeer { peer } => {
            // LOAD-BEARING-AEM-DISCONNECT-ORDERING: mirror of
            // `TreeRunner::disconnect_peer`. Both paths funnel through
            // the same `aem_extract_conn_and_cleanup_under_lock` +
            // `aem_close_extracted_conn` helpers so the security ordering
            // (routing-state cleanup BEFORE QUIC close) cannot drift
            // between the operator-driven (`disconnect_peer`) path and
            // the engine-driven (this arm) path. ADR-0066 §3 invariant.
            //
            // The only structural difference is lock ownership: the
            // public `disconnect_peer` acquires `state.lock()` itself;
            // here `s` is already borrowed mutably by `execute_aem_output`'s
            // caller, so the cleanup happens within the existing
            // critical section and the close fires after `s` releases
            // (when this match arm + the outer scope return).
            let conn_to_close = aem_extract_conn_and_cleanup_under_lock(s, peer);
            aem_close_extracted_conn(conn_to_close, self_thumb, peer, metrics);
        }
    }
}

/// Phase 3F (ADR-0066) sub-batch 3F.3 — load-bearing security ordering.
///
/// Removes the peer's registered QUIC connection (if any), clears
/// routing state via [`cleanup_after_peer_down`], and returns the
/// extracted connection for the caller to close OUTSIDE the lock.
///
/// **LOAD-BEARING-AEM-DISCONNECT-ORDERING.** Both [`TreeRunner::disconnect_peer`]
/// (operator/AEM-output dispatch) and the [`execute_aem_output`]
/// `DisconnectPeer` arm (engine-internal dispatch) call this helper to
/// keep the security ordering identical between paths. ADR-0066 §3
/// names the invariant: routing-state cleanup MUST precede the QUIC
/// close, so an attacker re-connecting with the same `pubkey_thumbprint`
/// during the close window can never bypass ADR-0061's
/// re-verify-VC-on-reconnect cleanup.
///
/// Returns the extracted `quinn::Connection` so the caller can drop the
/// lock before invoking [`aem_close_extracted_conn`].
fn aem_extract_conn_and_cleanup_under_lock(
    s: &mut RunnerState,
    peer: PubkeyThumbprint,
) -> Option<quinn::Connection> {
    let conn = s.peer_connections.remove(&peer);
    cleanup_after_peer_down(s, peer);
    conn
}

/// Phase 3F (ADR-0066) sub-batch 3F.3 — closes a connection extracted
/// by [`aem_extract_conn_and_cleanup_under_lock`] and bumps the matching
/// metrics. Counters bumped:
///
/// - `aem_peer_disconnected_total` — every call (records intent
///   regardless of whether a connection was actually closed).
/// - `aem_disconnect_close_failed_total` — only when `conn_to_close`
///   is `None`. Sim path always bumps this; production bumps mean a
///   wiring gap.
fn aem_close_extracted_conn(
    conn_to_close: Option<quinn::Connection>,
    self_thumb: PubkeyThumbprint,
    peer: PubkeyThumbprint,
    metrics: &crate::metrics::MeshMetrics,
) {
    metrics.inc_aem_peer_disconnected();
    match conn_to_close {
        Some(conn) => {
            // Initiate quinn's close handshake. The
            // `quinn::Connection::close` call doesn't block on the
            // peer ack — it returns once the close-frame is queued.
            // Per `MESH_ROUTING.md §4.1` close code 0 + "aem-disconnect"
            // reason is the convention.
            conn.close(quinn::VarInt::from_u32(0), b"aem-disconnect");
        }
        None => {
            // No registered connection. In the actor-sim this is the
            // normal path (no QUIC ever wired). In production it
            // indicates a wiring bug (the operator skipped
            // `admit_quic_peer_with_vc` or the peer was already dropped
            // by a prior disconnect). L11 visibility: bump the
            // dedicated counter so the gap is observable on `/metrics`
            // rather than silently absorbed.
            metrics.inc_aem_disconnect_close_failed();
            tracing::debug!(
                thumb = %self_thumb.short_hex(),
                peer = %peer.short_hex(),
                "AEM disconnect: no QUIC connection registered (sim path \
                 or already-disconnected)",
            );
        }
    }
}

/// Phase 3C (ADR-0061) + Phase 3F (ADR-0066): clean up routing state
/// after a peer disconnects.
///
/// Removes the peer from `direct_peers` so it stops receiving
/// `RootAnnouncement` / `PeerAdvertisement` floods, and removes from
/// `authorized_roots` so a later re-connection MUST re-prove its
/// VC-attested authorization. The 1:1 mapping assumption (one
/// `authorized_roots` entry per directly-connected VC-verified peer)
/// is preserved by always running the two removals together.
///
/// Called from:
/// - The event-task's `TransportEvent::PeerDown` arm (natural peer
///   drops surfaced by the transport).
/// - [`TreeRunner::disconnect_peer`] (operator / AEM-driven kicks).
/// - The `AemOutput::DisconnectPeer` branch of `execute_aem_output`
///   (when AEM emits a disconnect from its own event-loop step).
///
/// Note: does NOT touch `peer_connections` — callers that hold the
/// QUIC handle remove it themselves so the `Connection::close` call
/// happens outside the lock-held critical section here.
fn cleanup_after_peer_down(s: &mut RunnerState, peer: PubkeyThumbprint) {
    s.direct_peers.remove(&peer);
    s.election.remove_authorized_root(peer);
    // ADR-0077 (L7 hygiene): drop the peer's gateway-authorization
    // record so the map stays bounded by the live direct-peer set.
    #[cfg(feature = "admission-trust")]
    s.vc_gateway_authorization.remove(&peer);
    // M5: same hygiene for the federation-authorization mirror map.
    #[cfg(feature = "admission-trust")]
    s.vc_federation_authorization.remove(&peer);
}

/// Phase 3F (ADR-0066) sub-batch 3F.3: insert `peer_thumb` into
/// `direct_peers` under the caller's existing lock guard. Returns
/// `true` if the insert succeeded; `false` if the `MAX_DIRECT_PEERS`
/// cap was reached. Used by [`TreeRunner::admit_direct_peer`] (lock-
/// acquiring entry) and [`TreeRunner::admit_direct_peer_with_quic`]
/// (atomic admit + QUIC registration to close the two-lock race in
/// `admit_quic_peer_with_vc`).
fn admit_direct_peer_under_lock(
    s: &mut RunnerState,
    peer_thumb: PubkeyThumbprint,
    self_thumb: PubkeyThumbprint,
    metrics: &crate::metrics::MeshMetrics,
) -> bool {
    if s.direct_peers.len() >= MAX_DIRECT_PEERS && !s.direct_peers.contains(&peer_thumb) {
        tracing::warn!(
            thumb = %self_thumb.short_hex(),
            new_peer = %peer_thumb.short_hex(),
            cap = MAX_DIRECT_PEERS,
            "tree runner: dropping QUIC PeerUp — direct-peer cap reached (L7)",
        );
        metrics.inc_direct_peer_cap_dropped();
        return false;
    }
    s.direct_peers.insert(peer_thumb);
    true
}

/// Outbound PinSketch initiator path. Reads the engine's per-peer
/// state, asks the reconciler for the initiator's first message, and
/// sends it via the delivery (or drops if the peer isn't currently
/// wired — the delivery returns `None` and the engine will retry on
/// next tick).
fn initiate_pinsketch(
    s: &mut RunnerState,
    peer: PubkeyThumbprint,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) {
    let peer_state = match s.aem_engine.peer_state(peer) {
        Some(ps) => ps.clone(),
        None => return,
    };
    let sketch = s.aem_pinsketch.initiate(&peer_state);
    // ADR-0066 belt-and-braces: PinSketch sketches at the
    // `MAX_PINSKETCH_BITS=10` reconciler cap are bounded at ~1.25 KiB,
    // far under the framing layer's 64 KiB body cap. If a future PR
    // bumps `MAX_PINSKETCH_BITS` past the framing cap, this debug-assert
    // surfaces the drift in CI before the silent "reconciler succeeds /
    // QUIC encode rejects" path lands in production.
    debug_assert!(
        sketch.len() <= prudent_core::routing::framing::MAX_FRAME_BODY_LEN,
        "PinSketch sketch size {} exceeds framing cap {} — reconciler cap drift",
        sketch.len(),
        prudent_core::routing::framing::MAX_FRAME_BODY_LEN,
    );
    send_aem_frame(
        delivery,
        peer,
        RoutingFrame::AemPinSketch(Bytes::from(sketch)),
        metrics,
        crate::metrics::FrameKind::AemPinSketch,
    );
}

/// Outbound Negentropy fallback path. Same shape as
/// [`initiate_pinsketch`] but uses the Negentropy reconciler.
fn initiate_negentropy(
    s: &mut RunnerState,
    peer: PubkeyThumbprint,
    delivery: &dyn PeerDelivery<RoutingFrame>,
    metrics: &crate::metrics::MeshMetrics,
) {
    let peer_state = match s.aem_engine.peer_state(peer) {
        Some(ps) => ps.clone(),
        None => return,
    };
    let frame = s.aem_negentropy.initiate(&peer_state);
    // ADR-0066 belt-and-braces: Negentropy v1 messages grow with the
    // number of in-flight IDs; `MAX_INSERT_BATCH=4096` × ~32 bytes/ID is
    // close to the 64 KiB framing cap. This debug-assert surfaces the
    // "reconciler produced more than framing accepts" gap in CI rather
    // than letting it manifest as a silent QUIC encode rejection.
    debug_assert!(
        frame.len() <= prudent_core::routing::framing::MAX_FRAME_BODY_LEN,
        "Negentropy message size {} exceeds framing cap {} — reconciler cap drift",
        frame.len(),
        prudent_core::routing::framing::MAX_FRAME_BODY_LEN,
    );
    send_aem_frame(
        delivery,
        peer,
        RoutingFrame::AemNegentropy(Bytes::from(frame)),
        metrics,
        crate::metrics::FrameKind::AemNegentropy,
    );
}

/// Per-peer fire-and-forget send of an AEM frame. Bumps the matching
/// `inter_peer_frame_*_sent` counter on success, or
/// `inter_peer_frame_*_send_failed` on `Err` (L11/L28: the
/// PeerDelivery `Err` was previously a silent drop — engine retries
/// on the next baseline tick, but the operator had no way to spot
/// chronic failures except via the `sent - received` differential).
fn send_aem_frame(
    delivery: &dyn PeerDelivery<RoutingFrame>,
    to: PubkeyThumbprint,
    frame: RoutingFrame,
    metrics: &crate::metrics::MeshMetrics,
    kind: crate::metrics::FrameKind,
) {
    match delivery.send_frame(to, frame) {
        Ok(()) => metrics.inc_inter_peer_frame_sent(kind),
        Err(send_err) => {
            tracing::warn!(
                peer = %to.short_hex(),
                ?kind,
                error = ?send_err,
                "tree runner: dropped AEM frame on send",
            );
            metrics.inc_inter_peer_frame_send_failed(kind);
        }
    }
}

#[cfg(test)]
mod rate_limit_tests {
    use super::*;

    #[test]
    fn rate_limiter_allows_up_to_cap_then_suppresses() {
        let self_thumb = PubkeyThumbprint([0xAA; 32]);
        let mut rl = RootAnnouncementRateLimiter::new(self_thumb);
        let attacker = PubkeyThumbprint([0x11; 32]);
        // First MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW must pass.
        for i in 0..MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW {
            let now = 1_000_000 + i as u64 * 100;
            assert!(
                rl.check_and_record(attacker, now),
                "permit #{i} within window should pass",
            );
        }
        // Next one within window suppressed.
        let now = 1_000_000 + MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW as u64 * 100;
        assert!(
            !rl.check_and_record(attacker, now),
            "permit past the cap within the same window must be suppressed",
        );
    }

    #[test]
    fn rate_limiter_window_rolls_over() {
        let self_thumb = PubkeyThumbprint([0xAA; 32]);
        let mut rl = RootAnnouncementRateLimiter::new(self_thumb);
        let src = PubkeyThumbprint([0x22; 32]);
        // Burn the cap at t0.
        for _ in 0..MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW {
            assert!(rl.check_and_record(src, 1_000_000));
        }
        assert!(!rl.check_and_record(src, 1_001_000));
        // After window expiry, fresh budget.
        let after = 1_000_000 + ROOT_ANNOUNCEMENT_RATE_WINDOW_MS;
        assert!(
            rl.check_and_record(src, after),
            "fresh window must reset the per-source budget",
        );
    }

    #[test]
    fn rate_limiter_keyed_by_root_thumb_not_source_peer() {
        // Two distinct roots get independent budgets — that's the
        // point of keying on the *claim* (the announced root thumb)
        // rather than the transport-hop source.
        let self_thumb = PubkeyThumbprint([0xAA; 32]);
        let mut rl = RootAnnouncementRateLimiter::new(self_thumb);
        let root_a = PubkeyThumbprint([0x11; 32]);
        let root_b = PubkeyThumbprint([0x22; 32]);
        for _ in 0..MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW {
            assert!(rl.check_and_record(root_a, 1_000_000));
        }
        assert!(!rl.check_and_record(root_a, 1_000_000));
        assert!(
            rl.check_and_record(root_b, 1_000_000),
            "a different root must have its own budget",
        );
    }

    #[test]
    fn rate_limiter_never_evicts_self_thumb() {
        let self_thumb = PubkeyThumbprint([0xFF; 32]); // lex-max
        let mut rl = RootAnnouncementRateLimiter::new(self_thumb);
        // Seed self with one accept at t0.
        assert!(rl.check_and_record(self_thumb, 1_000_000));
        // Pile in MAX+50 distinct roots with fresh windows past t0.
        for i in 0..(MAX_RATE_LIMITED_ROOTS as u64 + 50) {
            let mut t = [0u8; 32];
            t[0] = ((i >> 8) & 0xFF) as u8;
            t[1] = (i & 0xFF) as u8;
            t[31] = 0xEE;
            // Time advances per insert so self's window_start is
            // always the oldest — the naive "evict oldest" path
            // would target self.
            let now = 1_000_000 + (i + 1) * 100;
            let _ = rl.check_and_record(PubkeyThumbprint(t), now);
        }
        assert!(
            rl.entries.contains_key(&self_thumb),
            "self_thumb evicted by rate-limiter flood — invariant broken",
        );
        assert!(rl.entries.len() <= MAX_RATE_LIMITED_ROOTS);
    }
}
