//! Typed mesh-runtime metrics registry (Phase 2B.4, ADR-0045).
//!
//! Follows the same shape as
//! `prudent_admission::operations::metrics::MetricsRegistry` (Phase
//! 1D.5 / ADR-0036): each metric has its own `inc_*` / `get_*`
//! method on [`MeshMetrics`] (no stringly-typed key-value bag).
//! That keeps L11 visibility honest — a future metric requires a
//! code change rather than a magic string, and the text-format
//! emitter enumerates every metric at compile time.

use core::sync::atomic::{AtomicU64, Ordering};

/// Forwarding-decision outcome the runner records on every
/// `TreeRunner::pick_next_hop` call. Mirrors the
/// [`crate::routing::forward::ForwardingDecision`] discriminator
/// for the metrics side (L11).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardingOutcome {
    Local,
    Forward,
    Drop,
}

/// Rejection kind the runner records when the election state
/// machine refuses an inbound [`prudent_core::routing::RootAnnouncement`].
/// Mirrors [`crate::routing::election::ElectionRejection`] for the
/// metrics side; the explicit enum lives in `metrics` rather than
/// taking a `&ElectionRejection` so the metric surface can evolve
/// independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootAnnouncementRejectionKind {
    AnnouncementTooOld,
    AnnouncementInFuture,
    KeysetThumbprintMismatch,
    StaleSequence,
    WorseCandidate,
    EpochIdReplay,
    /// Phase 3C (ADR-0061): candidate not in `authorized_roots`
    /// under `ElectionMode::V2AdmissionAttested`.
    NotAuthorizedRoot,
}

/// Inter-peer frame family — discriminator for the per-frame-type
/// QUIC datagram counters (Phase 2C.4, ADR-0051). Mirrors the
/// leading-byte tags in [`prudent_core::routing::framing`]
/// (ADR-0048): `0x01` RootAnnouncement / `0x02` PeerAdvertisement /
/// `0x03` Data / `0x04` RevocationMutation (Phase 3B, ADR-0060) /
/// `0x05` AemPinSketch / `0x06` AemNegentropy (Phase 3F, ADR-0066) /
/// `0x07` Group (ADR-0078).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    RootAnnouncement,
    PeerAdvertisement,
    Data,
    /// Phase 3B (ADR-0060): admission-layer revocation mutation floods.
    RevocationMutation,
    /// Phase 3F (ADR-0066): AEM PinSketch reconciliation frame.
    AemPinSketch,
    /// Phase 3F (ADR-0066): AEM Negentropy v1 reconciliation frame.
    AemNegentropy,
    /// ADR-0078: MLS-keyed group-channel frame.
    Group,
}

/// Operator-metrics registry for `prudent-mesh`.
///
/// Construct one per node at spawn time; share across the
/// runner's event-loop + tick tasks via `Arc<MeshMetrics>`.
/// Counters use `AtomicU64` with `Relaxed` ordering — scrape
/// reads always reflect a recent-enough snapshot; we don't need
/// cross-thread happens-before.
#[derive(Debug, Default)]
pub struct MeshMetrics {
    production_connection_closed_rejected: AtomicU64,
    production_connection_missing_context: AtomicU64,
    production_credential_recipient_denied: AtomicU64,
    production_connection_policy_changed: AtomicU64,
    production_connection_replaced: AtomicU64,
    production_connection_duplicate_rejected: AtomicU64,
    production_connection_stale_cleanup: AtomicU64,
    production_connection_cap_rejected: AtomicU64,
    production_connection_conflict_rejected: AtomicU64,
    production_connection_retired_frame: AtomicU64,
    production_connection_authority_ended: AtomicU64,
    /// Existing cached gateway claims removed by a reduced current role.
    gateway_cached_role_withdrawn: AtomicU64,
    /// Existing cached federation claims removed by a reduced current role.
    federation_cached_role_withdrawn: AtomicU64,
    // Election + RootAnnouncement counters.
    root_elections_initiated: AtomicU64,
    root_announcements_accepted: AtomicU64,
    root_announcements_rejected_too_old: AtomicU64,
    root_announcements_rejected_future: AtomicU64,
    root_announcements_rejected_keyset_mismatch: AtomicU64,
    root_announcements_rejected_stale_sequence: AtomicU64,
    root_announcements_rejected_worse_candidate: AtomicU64,
    root_announcements_rejected_epoch_replay: AtomicU64,
    /// Phase 3C (ADR-0061): rejections from `authorized_roots`
    /// check in `V2AdmissionAttested` mode (L11 visibility).
    root_announcements_rejected_not_authorized: AtomicU64,
    /// Phase 3C review follow-up (ADR-0061): `add_authorized_root`
    /// calls dropped because the L7 cap `MAX_AUTHORIZED_ROOTS`
    /// was reached. A sustained climb signals either operator
    /// misconfiguration (too-large authorized set) or a hostile
    /// flood of spurious VC handshakes; either way must not be a
    /// silent drop (L11).
    authorized_roots_cap_dropped: AtomicU64,
    /// Counts how many times the per-root accept-and-flood
    /// rate-limit (`MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW`, ADR-0042
    /// §Implementation notes) suppressed a fanout flood.
    root_announcement_flood_rate_limited: AtomicU64,
    /// Counts how many times the root-grinding detector observed
    /// more than 10 re-elections per hour for a single claimed
    /// root and emitted an operator alert (`MESH_ROUTING §6.4`).
    root_grinding_alerts: AtomicU64,

    // PeerAdvertisement + peer-table counters.
    peer_advertisements_emitted: AtomicU64,
    /// ADR-0083: the subset of `peer_advertisements_emitted` triggered
    /// by a content change (gateway flag, federated prefixes, tree
    /// position, neighbor count, GID) rather than the steady-state
    /// `advert_interval` deadline. Steady state this stays near-flat;
    /// sustained growth means churn (or a flapping host role-manager).
    peer_advertisements_expedited: AtomicU64,
    /// ADR-0083 (L11): expedited (content-change) PeerAdvertisement
    /// emissions suppressed by the `MIN_EXPEDITED_ADVERT_INTERVAL_MS`
    /// floor. Steady state this stays flat; sustained growth means a
    /// flapping input (host role-manager toggling `is_gateway`, a lossy
    /// link oscillating `neighbor_count`) that the floor is bounding.
    peer_advertisement_expedited_rate_limited: AtomicU64,
    /// ADR-0083: cached RootAnnouncement envelopes replayed (targeted)
    /// to a newly-registered direct peer so join convergence does not
    /// wait out `root_refresh_interval`.
    root_announcements_replayed: AtomicU64,
    /// ADR-0083 (L11/L28): join-replays skipped because no envelope was
    /// cached yet — normal at boot. Dedicated counter (disjoint from the
    /// stale case) so this benign boot noise never masks the degraded
    /// `root_announcement_replay_skipped_stale` signal.
    root_announcement_replay_skipped_no_cache: AtomicU64,
    /// ADR-0083 (L11/L28): join-replays skipped because the cached
    /// envelope was past ROOT_TIMEOUT_MS (this node's freshness window)
    /// — a real degraded condition (the cache names a possibly-dead
    /// root and is not refreshing). Kept separate from the no-cache boot
    /// case so an operator can alert on it directly.
    root_announcement_replay_skipped_stale: AtomicU64,
    /// ADR-0083 (issue #22): cached PeerAdvertisement envelopes replayed
    /// (targeted) to a newly-registered direct peer so the joiner's
    /// peer-table / greedy-routing entry for this node is populated
    /// immediately, rather than waiting out the next `advert_interval`
    /// deadline on a same-tick reconnect that nets an unchanged
    /// `neighbor_count` (and so triggers no expedited emit).
    peer_advertisements_replayed: AtomicU64,
    /// ADR-0083 (issue #22, L11/L28): PeerAdvertisement join-replays
    /// skipped because no advert envelope was cached yet — normal at boot
    /// (this node has not emitted its first advert). Disjoint from the
    /// stale case so benign boot noise never masks the degraded signal.
    peer_advertisement_replay_skipped_no_cache: AtomicU64,
    /// ADR-0083 (issue #22, L11/L28): PeerAdvertisement join-replays
    /// skipped because the cached envelope was past [`STALE_PEER_AGE_MS`]
    /// (the peer-table freshness contract). Steady state this stays flat;
    /// sustained growth means this node's advert cadence has stalled (the
    /// tick loop is not refreshing the cache), a real degraded condition.
    ///
    /// [`STALE_PEER_AGE_MS`]: crate::peer::table::STALE_PEER_AGE_MS
    peer_advertisement_replay_skipped_stale: AtomicU64,
    peer_advertisements_accepted: AtomicU64,
    peer_table_inserted: AtomicU64,
    peer_table_refreshed: AtomicU64,
    /// Per ADR-0043 amendment: insert-time admission control
    /// refuses new thumbprints when the table is at MAX_PEERS.
    /// Sustained increment indicates either organic growth past
    /// MAX_PEERS or a flood attempt.
    peer_table_full_refused: AtomicU64,
    /// Entries removed by the runner's periodic `prune_stale`.
    peer_table_stale_pruned: AtomicU64,
    /// PeerUp events suppressed because `direct_peers` was at
    /// MAX_DIRECT_PEERS (2B.1 review followup, L7 cap).
    direct_peer_cap_dropped: AtomicU64,

    // Forwarding counters.
    forwarding_local: AtomicU64,
    forwarding_forward: AtomicU64,
    forwarding_drop: AtomicU64,
    /// Counts how many forwarding decisions resulted in snake
    /// (XOR-distance) rather than greedy (tree-distance). When
    /// this stays high relative to total Forwards, operators
    /// should suspect spanning-tree health (placeholder
    /// `self_tree_coord`, churn, or partition).
    forwarding_snake_fallback: AtomicU64,

    // Internet-gateway counters (ADR-0077). Each decision / failure
    // mode gets its own dedicated counter (L11 / L28) — no differential
    // or absence-of-increment signals.
    /// `PeerAdvertisement`s this node emitted carrying `is_gateway =
    /// true`. Lets an operator confirm the host role-manager actually
    /// flipped the gateway flag when it claimed an uplink.
    gateway_advertised: AtomicU64,
    /// Forwarding decisions that selected a gateway next-hop for a
    /// non-member (internet) destination — i.e. this node is a client
    /// routing toward someone else's uplink.
    gateway_selected: AtomicU64,
    /// Non-member packets this node (a gateway) handed to its own
    /// kernel for NAT egress (`NextHopDecision::Egress`).
    gateway_egress: AtomicU64,
    /// Non-member packets dropped because no gateway is known and this
    /// node is not itself a gateway. Distinct from the generic
    /// `forwarding_drop` so operators can tell "no route to a member"
    /// from "no gateway for the internet".
    gateway_no_gateway_known_drop: AtomicU64,
    /// Packets dropped because their destination is inside this mesh's
    /// own `fd[GID]::/48` ULA but we hold no route to it (a multi-hop or
    /// currently-unreachable member). Distinct from the gateway drops:
    /// these are in-mesh destinations that MUST NOT be egressed toward
    /// the internet uplink (ADR-0077; would otherwise leak the ULA and
    /// silently mis-deliver).
    mesh_no_route_drop: AtomicU64,
    /// Packets dropped because their IPv6 hop limit reached 0/1 on a
    /// Forward decision — the universal routing-loop backstop (ADR-0077
    /// loop guard 2).
    hop_limit_exceeded: AtomicU64,
    /// Gateway claims downgraded to `false` because the peer's VC
    /// `ScopeSet` lacked `mesh.gateway` (admission-trust path). The
    /// peer is NOT disconnected — this is a policy event.
    gateway_claim_unauthorized: AtomicU64,
    /// Times the running daemon applied a gateway-role change via SIGHUP
    /// hot-reload (ADR-0077) — the host role-manager flipped `gateway` in
    /// the config and signalled the daemon, which swapped the live flag
    /// (next-hop table + advertised `is_gateway`) with NO process restart
    /// and NO QUIC teardown. Counts only actual transitions (a no-op
    /// reload to the same value does not increment).
    gateway_reload_applied: AtomicU64,

    // Federation counters (M5, scoped federation adverts). Mirror of
    // the internet-gateway set above, per decision / failure mode
    // (L11 / L28).
    /// `PeerAdvertisement`s this node emitted carrying a non-empty
    /// `federated_prefixes`. Lets an operator confirm the host
    /// role-manager actually supplied the federation prefixes.
    federation_advertised: AtomicU64,
    /// Forwarding decisions that routed a federated (prefix-matched)
    /// destination toward a peer carrier — this node is a client of
    /// someone else's federation link.
    federation_selected: AtomicU64,
    /// Federated packets this node (a carrier) handed to its own
    /// kernel for the federated interface
    /// (`NextHopDecision::FederationEgress`). Distinct from
    /// `gateway_egress` (internet NAT egress).
    federation_egress: AtomicU64,
    /// Federated (prefix-matched) packets dropped because no
    /// advertising carrier is reachable over a live link. Distinct
    /// from `gateway_no_gateway_known_drop`: a federated destination
    /// never falls back to the internet gateway (a peer-network ULA is
    /// not internet-routable and must not leak toward the uplink).
    federation_no_carrier_drop: AtomicU64,
    /// ADR-0082: ULA-space (`fc00::/7`) packets dropped because NO
    /// federated prefix — self's or any peer's — covers them at all.
    /// Distinct from `federation_no_carrier_drop` (a covering carrier
    /// is advertised but its link is down) and from
    /// `mesh_no_route_drop` (this mesh's own `fd[GID]::/48`). A ULA is
    /// never internet-routable, so these MUST drop rather than egress
    /// toward the uplink; the typical source is a
    /// `FED_REMOTE_PREFIXES`-steered destination whose carrier
    /// withdrew its advert.
    ula_no_route_drop: AtomicU64,
    /// `federated_prefixes` claims cleared because the peer's VC
    /// `ScopeSet` lacked `mesh.federation` (admission-trust path). The
    /// peer is NOT disconnected — this is a policy event.
    federation_claim_unauthorized: AtomicU64,
    /// Times the running daemon applied a federated-prefix change via
    /// SIGHUP hot-reload (M5.1c) — the federation mirror of
    /// `gateway_reload_applied`: the host role-manager edited
    /// `federated_prefixes` in the config and signalled the daemon,
    /// which swapped the live set (next-hop table + advertised claim)
    /// with NO process restart and NO QUIC teardown. Counts only actual
    /// changes (a no-op reload to the same set does not increment).
    federation_reload_applied: AtomicU64,

    // Tick counters.
    /// Every timer-task iteration, regardless of election outcome.
    /// The canonical "election fired" counter is
    /// `root_elections_initiated`; `ticks_elapsed` counts all ticks
    /// so operators can correlate election rate against tick rate.
    ticks_elapsed: AtomicU64,
    ticks_rejected: AtomicU64,
    /// Phase 3F (ADR-0066): AEM tick task elapsed-tick counter.
    /// Mirrors `ticks_elapsed` for the third tick task. Operators can
    /// confirm the AEM cadence is firing at the configured rate; tests
    /// poll this counter to observe the AEM tick driver from outside.
    aem_ticks_elapsed: AtomicU64,
    /// Phase 3F (ADR-0066) sub-batch 3F.3: per-peer demerit
    /// observations dispatched by `TreeRunner::observe_peer_demerit`
    /// (driven by `AemOutput::DemeritPeer`). Sustained increment for
    /// a single peer indicates AEM-flagged misbehaviour; operators
    /// alert on this counter independently of the disconnect counter
    /// because forwarding-priority integration (deprioritise routes
    /// through demerited peers) is a separate follow-up.
    aem_peer_demerited: AtomicU64,
    /// Phase 3F (ADR-0066) sub-batch 3F.3: peer disconnects
    /// initiated by `TreeRunner::disconnect_peer` (driven by
    /// `AemOutput::DisconnectPeer` or operator tooling). Every call
    /// bumps this; pair with `aem_disconnect_close_failed_total` to
    /// distinguish "intent" from "no QUIC connection to actually
    /// close" (a wiring bug in production; expected in sim tests).
    ///
    /// **Counts disconnect *calls*, not unique peers.** A second
    /// `disconnect_peer(same_peer)` after the first is idempotent on
    /// routing state but still bumps this counter — operator intent is
    /// recorded each time. For "unique peers kicked this hour"
    /// dashboards, dedupe at the alert-rule layer (e.g. group by peer
    /// thumbprint, rate-limit identical adjacent observations).
    aem_peer_disconnected: AtomicU64,
    /// Phase 3F (ADR-0066) sub-batch 3F.3: `disconnect_peer` calls
    /// that found no registered `quinn::Connection` for the peer in
    /// `RunnerState::peer_connections`. Two normal causes: (1) the
    /// actor-sim path where QUIC is never wired, and (2) a peer that
    /// was already disconnected by a prior call. In production
    /// neither (1) nor (2) should fire often; a steady rise means
    /// either `admit_quic_peer_with_vc` is being skipped at the
    /// production boundary or AEM is firing `DisconnectPeer` on
    /// already-departed peers. L11 (visible-not-silent).
    ///
    /// **Sim semantics differ from production.** In the actor-sim,
    /// `peer_connections` is *always* empty (no QUIC) — so every
    /// `disconnect_peer` call bumps this counter alongside
    /// `aem_peer_disconnected`. Dashboards seeded from sim data will
    /// therefore see this metric track 1:1 with disconnects and must
    /// NOT be used to alert on "production wiring bug" without an
    /// environment filter. Set the alert source to a production
    /// scrape (e.g., `env="prod"` label) or use a non-zero rate
    /// threshold when reading from a sim source.
    aem_disconnect_close_failed: AtomicU64,
    /// Member-status evictions. The native daemon counts current connections
    /// retired and closed when a successful poll finds the checked credential
    /// revoked or expired (ADR-0114).
    peer_revocation_evicted: AtomicU64,

    /// Failed daemon status checks, poller registrations or registry reads.
    /// Each error may delay enforcement for one or more active connections.
    revocation_poll_failed: AtomicU64,
    revocation_poll_unavailable_buckets: AtomicU64,
    revocation_poll_invalid_references: AtomicU64,

    // QUIC + inter-peer framing counters (Phase 2C.4, ADR-0051).
    /// Successful inbound or outbound QUIC handshakes — i.e., a hybrid
    /// cert passed the L15 binding + delegation-signature check AND
    /// `X25519MLKEM768` was negotiated AND the TLS 1.3 1-RTT flight
    /// completed.
    quic_handshakes_succeeded: AtomicU64,
    /// Failed QUIC handshakes — any cause (cert mismatch, transport
    /// error, classical-only KX, peer disconnect mid-flight). Per
    /// ADR-0051's discipline this is a single counter, not a tagged
    /// distribution; operator logs surface the discriminated cause.
    quic_handshakes_failed: AtomicU64,
    /// Inbound datagrams whose leading tag was in the RESERVED range
    /// per `MESH_ROUTING §4.1` (ADR-0048's named counter
    /// `mesh_inter_peer_frame_unknown_tag_total`). Receivers drop the
    /// datagram and bump this counter.
    inter_peer_frame_unknown_tag: AtomicU64,
    /// Inbound datagrams that decoded as `RootAnnouncement` framing.
    inter_peer_frame_root_announcement_received: AtomicU64,
    /// Inbound datagrams that decoded as `PeerAdvertisement` framing.
    inter_peer_frame_peer_advertisement_received: AtomicU64,
    /// Inbound datagrams that decoded as `Data` framing.
    inter_peer_frame_data_received: AtomicU64,
    /// Outbound `RootAnnouncement` frames passed to the QUIC datagram
    /// channel (whether or not transport delivery succeeded — quinn
    /// drops on send_datagram return-error are not separately counted).
    inter_peer_frame_root_announcement_sent: AtomicU64,
    /// Outbound `PeerAdvertisement` frames.
    inter_peer_frame_peer_advertisement_sent: AtomicU64,
    /// Outbound `Data` frames.
    inter_peer_frame_data_sent: AtomicU64,
    /// Inbound `RevocationMutation` frames that decoded successfully (Phase 3B).
    inter_peer_frame_revocation_mutation_received: AtomicU64,
    /// Outbound `RevocationMutation` frames (Phase 3B).
    inter_peer_frame_revocation_mutation_sent: AtomicU64,
    /// Inbound AEM PinSketch frames (Phase 3F, ADR-0066). Counts the
    /// framing-layer decode only; the inner sketch-decode outcome is
    /// counted separately via the existing `aem_pinsketch_decode_failed`
    /// counter.
    inter_peer_frame_aem_pinsketch_received: AtomicU64,
    /// Outbound AEM PinSketch frames (Phase 3F, ADR-0066).
    inter_peer_frame_aem_pinsketch_sent: AtomicU64,
    /// Inbound AEM Negentropy v1 frames (Phase 3F, ADR-0066).
    inter_peer_frame_aem_negentropy_received: AtomicU64,
    /// Outbound AEM Negentropy v1 frames (Phase 3F, ADR-0066).
    inter_peer_frame_aem_negentropy_sent: AtomicU64,
    /// Inbound `GroupFrame` frames that decoded at the framing layer
    /// (ADR-0078). The inner dCBOR/MLS decode outcome is counted
    /// separately by the group-channel module.
    inter_peer_frame_group_received: AtomicU64,
    /// Outbound `GroupFrame` frames (ADR-0078).
    inter_peer_frame_group_sent: AtomicU64,
    /// L11 / L28 (ADR-0070 review followup): per-kind send-failure
    /// counters. Increment exactly once per `PeerDelivery::send_frame`
    /// error return (UnknownPeer / Backpressure / TransportSpecific).
    /// Reason discrimination is recoverable from the `tracing::warn!`
    /// log payload at the call site; this counter exists so operators
    /// don't have to detect failures via the `sent - received`
    /// differential (the L28 anti-pattern).
    inter_peer_frame_root_announcement_send_failed: AtomicU64,
    inter_peer_frame_peer_advertisement_send_failed: AtomicU64,
    inter_peer_frame_data_send_failed: AtomicU64,
    inter_peer_frame_revocation_mutation_send_failed: AtomicU64,
    inter_peer_frame_aem_pinsketch_send_failed: AtomicU64,
    inter_peer_frame_aem_negentropy_send_failed: AtomicU64,
    inter_peer_frame_group_send_failed: AtomicU64,
    /// L11 / L28: inbound `GroupFrame` frames that decoded at the framing
    /// layer (so `inter_peer_frame_group_received` was bumped) but were then
    /// dropped by the runner without being handed to the group engine —
    /// currently every inbound group frame, until the MLS group engine +
    /// payload IPC land in M3.3 (ADR-0078 §1/§2). A dedicated drop counter so
    /// the discard is visible as a drop rather than inferred from
    /// `group_received` having no downstream effect.
    inter_peer_frame_group_unhandled: AtomicU64,
    /// M3.4c/d (ADR-0078 §1/§2): daemon group-engine inbound outcomes. Each
    /// received `GroupFrame` handed to the group task resolves to exactly one
    /// of these (L11/L28 — the discard/deliver outcome is an explicit counter,
    /// never inferred from `group_received` minus the others).
    ///
    /// An application payload decrypted for a group this node hosts and
    /// forwarded to the local consumer seam (the cot-gateway IPC).
    group_payload_delivered: AtomicU64,
    /// An inbound Commit advanced this node's epoch for a group it hosts.
    group_membership_applied: AtomicU64,
    /// An inbound Commit **removed this node** from a group it hosted; the
    /// session was discarded (ADR-0078 §4 receiver-side eviction). Distinct
    /// from `group_membership_applied` (a roster change this node survives) so
    /// self-eviction is visible and not conflated with routine churn.
    group_evicted: AtomicU64,
    /// An inbound Welcome admitted this node to a new group.
    group_joined: AtomicU64,
    /// An inbound frame targeted a group this node does not host (dropped in the
    /// v0 broadcast-to-direct-peers delivery model; the tree-replication scaling
    /// form would relay it — ADR-0078 §2). Also covers a broadcast Welcome not
    /// addressed to this node (benign fan-out churn), so it is not miscounted as
    /// a route failure.
    group_inbound_not_member: AtomicU64,
    /// An inbound control frame MLS accepted but with no membership effect this
    /// node acts on — a duplicate Welcome for a group already joined, a bare
    /// Proposal, or a GroupInfo. Accept-and-ignore, counted so the outcome is
    /// explicit (the "exactly one counter per outcome" invariant, L11/L28)
    /// rather than an invisible trace-only path.
    group_ignored: AtomicU64,
    /// `route_inbound` (or the envelope decode preceding it) returned an error —
    /// a malformed frame, an AAD/sender-identity mismatch, or an MLS processing
    /// failure. The discriminated cause is in the `tracing::warn!` payload.
    /// Benign broadcast churn (a Welcome not for us, post-eviction traffic to a
    /// dropped session) is NOT counted here — it resolves to
    /// `group_inbound_not_member` — so this counter stays an attack/corruption
    /// signal (L28).
    group_route_failed: AtomicU64,
    /// An application payload was decrypted but the local consumer seam was full
    /// (backpressure), so the payload was dropped. A dedicated drop counter so
    /// the loss is visible rather than inferred (L28).
    group_payload_seam_dropped: AtomicU64,
    /// An application payload was decrypted but the local consumer seam was
    /// **closed** (the consumer — the cot-gateway IPC — is gone), so the payload
    /// was dropped. Distinct from `group_payload_seam_dropped` (transient
    /// backpressure) so a permanent consumer-loss condition is not misread as
    /// backpressure (L11/L28).
    group_payload_seam_closed: AtomicU64,
    /// Inbound datagrams that failed `decode_frame` for a reason
    /// OTHER than `UnknownTag` (Empty, BodyTooLarge,
    /// DataFrameTooShort). One bucket because the three are equally
    /// "malformed wire data" from the operator's point of view; the
    /// discriminated cause is in error logs.
    inter_peer_frame_decode_failed: AtomicU64,
    /// `Connection::send_datagram` failures — any frame kind (framing
    /// encode errors are caught before this point by `encode_*` helpers;
    /// this counter fires only when the QUIC transport itself rejects
    /// the send: datagram too large for negotiated max, connection
    /// closed, etc.). Discriminated cause is in error logs per L11.
    quic_datagram_send_failed: AtomicU64,
    /// Uni-stream control-frame send failures — `open_uni` /
    /// `write_all` / `finish` errors when shipping a hybrid-signed
    /// control frame (RootAnnouncement / PeerAdvertisement / AEM /
    /// RevocationMutation) over its reliable QUIC uni stream. Distinct
    /// from `quic_datagram_send_failed` (the data-plane carrier) so an
    /// operator can tell a control-plane transport fault from a
    /// data-plane one (L28). The per-FrameKind
    /// `inter_peer_frame_*_send_failed_total` also bumps alongside.
    quic_stream_send_failed: AtomicU64,

    /// `quinn::Endpoint::rebind` calls — i.e., local-side path
    /// changes (operator-driven socket swap, IP change, etc.). The
    /// counter is bumped once per successful rebind; QUIC's path-
    /// validation handshake on the wire is separate. Connection
    /// migration is the spec's `MESH_ROUTING.md §4.2` mandate
    /// ("QUIC's path validation moves inter-peer connections
    /// across interfaces under load or failure. No custom
    /// multihoming layer.").
    quic_endpoint_rebinds: AtomicU64,

    // TUN device counters (Phase 2C.5, ADR-0052).
    /// IPv6 packets read FROM the TUN device — i.e., outbound traffic
    /// originated by the local host. Bumped once per successful
    /// `TunDevice::read_packet` that returns a packet whose length is
    /// at least the IPv6 header floor.
    tun_packets_received: AtomicU64,
    /// IPv6 packets written TO the TUN device — i.e., inbound traffic
    /// delivered to the local host. Bumped once per successful
    /// `TunDevice::write_packet`.
    tun_packets_written: AtomicU64,
    /// Packets read FROM the TUN device that failed IPv6 header parsing
    /// (too short, wrong version nibble). Operator alert if this
    /// climbs — the kernel shouldn't normally hand us non-IPv6 packets,
    /// but a misconfigured TUN device or a kernel bug could.
    tun_invalid_packets: AtomicU64,
    /// QUIC `Data` frames received from a peer whose body failed IPv6
    /// header parsing. Distinct from `tun_invalid_packets` (which
    /// tracks kernel-TUN egress only). Sustained increment suggests
    /// a misbehaving or misconfigured peer sending non-IPv6 payloads.
    data_frames_malformed: AtomicU64,

    // Anti-entropy (aem) counters (Phase 2D.0, ADR-0055).
    /// Baseline reconciliation cycles initiated by the engine
    /// (one per 30±5s baseline tick per peer; ADR-0055 §6.3).
    aem_baseline_cycles_initiated: AtomicU64,
    /// Expedited reconciliation cycles initiated by the engine
    /// (response to a new-thumbprint PeerAdvertisement; 100–500 ms
    /// jittered per ADR-0055 §6.3).
    aem_expedited_cycles_initiated: AtomicU64,
    /// Local PinSketch decode failures in an in-flight reconciliation.
    aem_pinsketch_decode_failed: AtomicU64,
    /// Reconciliation cycles that transitioned from PinSketch to
    /// Negentropy fallback per ADR-0055 §6.2.
    aem_negentropy_fallback: AtomicU64,
    /// Reconciliation cycles that completed successfully (PinSketch
    /// decoded or Negentropy converged).
    aem_cycles_completed: AtomicU64,
    /// Reconciliation attempts retired at their deadline.
    aem_cycles_timed_out: AtomicU64,
    /// Inputs the engine rejected as out-of-phase (L11 visibility).
    aem_out_of_phase_inputs_rejected: AtomicU64,
    /// Peer-demerit observations the engine processed. Placeholder
    /// for full Phase 2D.5 demerit logic; bumped any time
    /// `PeerDemerit` is supplied to the engine.
    aem_demerit_observed: AtomicU64,

    // Scrape server errors (Phase 2F.0, ADR-0058).
    /// Infrastructure-level failures in the HTTP `/metrics` scrape
    /// server: accept() error, request read timeout, oversized request,
    /// response write timeout. 4xx outcomes from well-formed requests
    /// do NOT bump this counter (those are normal HTTP semantics).
    scrape_errors_total: AtomicU64,

    // Link quality (Phase 2F.1, ADR-0058).
    /// Samples of inter-peer RTT collected from QUIC path stats.
    link_rtt_samples_total: AtomicU64,
    /// Sum of RTT samples in milliseconds. Operators compute average
    /// RTT = link_rtt_sum_ms_total / link_rtt_samples_total.
    link_rtt_sum_ms_total: AtomicU64,

    // Tree depth (Phase 2F.1, ADR-0058).
    /// Current tree-coordinate depth of this node. Updated whenever
    /// `self_tree_coord` changes. Exposed as a gauge (value = depth).
    tree_depth_current: AtomicU64,

    // AEM round-trip latency (Phase 2F.1, ADR-0058).
    /// Sum of successful reconciliation cycle durations in milliseconds.
    /// Paired with `aem_cycles_completed_total` for average RTT.
    aem_cycle_duration_ms_sum_total: AtomicU64,

    // Admission-integrated trust (Phase 3, ADR-0059–ADR-0062).
    /// Post-handshake VC presentations that passed admission verification
    /// and were admitted to `PeerTable`. Bumped once per admitted peer
    /// connection, regardless of which trust mode is active.
    vc_presentations_accepted: AtomicU64,
    /// Post-handshake VC presentations that failed admission verification
    /// or were rejected by the peer. Per L11, both "we rejected them" and
    /// "they rejected us" map to this counter; operator logs carry the
    /// discriminated [`crate::trust::TrustError`] cause.
    vc_presentations_rejected: AtomicU64,
    /// `RevocationMutation` frames received from a direct peer and verified
    /// against the admission verifier (Phase 3B, ADR-0060).
    revocations_received: AtomicU64,
    /// `RevocationMutation` frames forwarded to other direct peers after
    /// local verification and deduplication (Phase 3B, ADR-0060).
    revocations_forwarded: AtomicU64,
    /// `RevocationMutation` frames dropped because their `mutation_id` was
    /// already in [`crate::trust::revocation::RevocationCache`]. Counts
    /// the silent path that L11 would otherwise hide — a sustained
    /// climb signals either a flood storm or topology where a single
    /// mutation traverses many redundant paths (Phase 3B follow-up).
    revocations_dedup_dropped: AtomicU64,
    /// `RevocationMutation` forwards attempted but rejected by
    /// `try_send` (peer mailbox saturated, transport backpressure).
    /// Distinct from `revocations_forwarded_total` — the success and
    /// failure paths are mutually exclusive per per-peer fan-out
    /// attempt. Sustained increment under load suggests mailbox sizing
    /// or topology paths cannot keep up with the flood.
    revocations_forward_dropped: AtomicU64,
    /// `RevocationMutation` frames refused by the per-source sliding-
    /// window rate limiter (`MAX_REVMUTS_PER_WINDOW` per source per
    /// `REVMUT_RATE_WINDOW_MS`). Defence-in-depth in front of the
    /// admission `Verifier` until Phase 3B production integration
    /// wires Rekor-inclusion verification into the QUIC receive path
    /// (Phase 3B follow-up).
    revocations_rate_limited: AtomicU64,
    /// Gauge: `1` when this node is in Disaster Mode (Phase 3D, ADR-0062),
    /// `0` otherwise. Updated on every `enter_disaster_mode` /
    /// `exit_disaster_mode` call. Operators alert if this stays `1` for
    /// more than 72 hours.
    disaster_mode_active: AtomicU64,
    /// Retroactive Rekor batch ingestions completed after exiting Disaster
    /// Mode (Phase 3D, ADR-0062). Each increment represents one completed
    /// batch-verify of a Disaster-issued credential against the recovered
    /// Rekor log.
    retroactive_ingestions_completed: AtomicU64,
    /// Retroactive Rekor batch submissions that returned an error from
    /// `ContentLogSubmitter::submit` on `exit_disaster_mode_with_batch`
    /// (Phase 3D, ADR-0062). Distinct from the absence of a
    /// `retroactive_ingestions_completed` increment — the failure path
    /// must be visible (L11), not inferred by diffing two counters.
    /// Sustained increment means Rekor recovery is incomplete and the
    /// operator should retry the batch externally.
    retroactive_ingestion_failures: AtomicU64,
    /// Phase 3E (ADR-0063): runner-initiated swaps that pushed a
    /// `TrustMode::Disaster {..}` to the attached
    /// [`crate::quic::endpoint::PeerEndpoint`] on
    /// `enter_disaster_mode_with_config`. Pairs with
    /// `endpoint_trust_mode_restored_total` on the exit path; the diff
    /// is a tripwire for "endpoint went into Disaster Mode and never
    /// came back out."
    endpoint_trust_mode_set_to_disaster: AtomicU64,
    /// Phase 3E (ADR-0063): runner-initiated swaps that restored the
    /// pre-disaster `TrustMode` on `exit_disaster_mode_with_batch`.
    /// `(set_to_disaster - restored) > 0` over time indicates a
    /// stuck-in-disaster endpoint.
    endpoint_trust_mode_restored: AtomicU64,
    /// Phase 3E (ADR-0063): `enter_disaster_mode_with_config` /
    /// `exit_disaster_mode_with_batch` invocations that ran the
    /// disaster state machine but had no attached
    /// [`crate::quic::endpoint::TrustModeHandle`], so the endpoint
    /// swap was a no-op (L11: visible rather than silent skip).
    /// Steady-state production deployments should expect this to be
    /// `0`; non-zero means a runner is running disaster bookkeeping
    /// without a real endpoint behind it.
    endpoint_trust_mode_switch_skipped: AtomicU64,
    /// Phase 3E (ADR-0063) review follow-up: `exit_disaster_mode*`
    /// found a handle attached but no captured prior — the "late
    /// attach" path. The runner deliberately declines the restore
    /// (clobbering would risk demoting a live `AdmissionGated` to a
    /// default). Bumped here so the operator can detect the
    /// misconfiguration directly, rather than diffing
    /// `(set_to_disaster - restored)` (which the late-attach case
    /// leaves at 0/0).
    endpoint_trust_mode_restore_declined: AtomicU64,

    // Daemon production runtime (3-D.3a, ADR-0069 §9).
    //
    // ADR-0069 §9 originally listed seven counters; the per-peer
    // outbound-loop error counter (`production_per_peer_outbound_
    // loop_errors_total`) is dropped because ADR-0070 replaces the
    // per-peer outbound task with sync dispatch from the runner's
    // event loop. Send failures are already counted per FrameKind in
    // `inter_peer_frame_*_send_failed_total`; a separate "loop error"
    // counter has no implementation to attach to.
    /// Iterations of the production accept loop in `daemon::runtime`
    /// (ADR-0069 §4). Bumped once per `endpoint.accept().await`
    /// return (success or transient error). Operators read this as
    /// a liveness signal — a stalled accept loop shows up as a flat
    /// counter, distinct from "no inbound connections happening to
    /// arrive" which leaves both this and `production_peer_connected
    /// _total` flat together.
    production_accept_loop_iterations: AtomicU64,
    /// Peer connections that completed setup (TLS hybrid handshake +
    /// runner registration), counting both directions: accept-side
    /// inbound and bootstrap-side outbound. Bumped exactly once per
    /// successful connection establishment by `daemon::runtime`
    /// (ADR-0069 §4 + §8). Pairs with `production_peer_disconnected
    /// _total`: the running gauge is the difference between the two.
    production_peer_connected: AtomicU64,
    /// Peer connections that ended (graceful close, transport error,
    /// or peer-side abort). Bumped exactly once per inbound-task
    /// return in `daemon::runtime`. Paired with the connect counter
    /// above for the running peer-count gauge (ADR-0069 §8).
    production_peer_disconnected: AtomicU64,
    /// Bootstrap connect attempts made by `daemon::runtime`'s
    /// `bootstrap_loop` (ADR-0069 §4). Bumped on every `connect()`
    /// call, success or failure, so the failure-rate is computable
    /// against attempts.
    production_bootstrap_connect_attempts: AtomicU64,
    /// Bootstrap connect attempts that returned an error (timeout,
    /// peer unreachable, TLS rejection, …). L11: operators must
    /// be able to alert on bootstrap failures directly, not infer
    /// them from `(attempts - peer_connected)`. Sustained increment
    /// with `production_peer_connected_total` flat signals either
    /// a stale bootstrap list or a network-side reachability
    /// problem.
    production_bootstrap_connect_failures: AtomicU64,
    /// Peers learned at runtime by mDNS neighbor discovery (Topology 2,
    /// `hardware/DESIGN.md` M1) and merged into `bootstrap_loop`'s
    /// eligible set. Bumped once per newly-learned peer-or-address
    /// (not per browse event). L11: lets an operator confirm
    /// self-assembly is finding neighbors, distinct from how many then
    /// connect (`production_peer_connected_total`).
    production_bootstrap_discovered: AtomicU64,
    /// 3-D.3c.3: post-handshake VC negotiation failed because the
    /// **remote peer** rejected our VC presentation
    /// (`TrustError::PeerRejected`). The remote ran its
    /// own admission verification against our `VcPresentation` and
    /// returned `VcResult { accepted: false }`. Operator-side
    /// reasons: our credential expired, was revoked, has wrong
    /// scope for the remote's required policy, or our cached
    /// status list is stale. Dedicated counter per L28 /
    /// `feedback_dedicated_failure_counters.md`: do NOT roll up
    /// with `peer_vc_invalid` — they identify different parties
    /// (us-rejected vs them-rejected) and require different
    /// operator responses.
    production_vc_negotiation_peer_rejected: AtomicU64,
    /// 3-D.3c.3: post-handshake VC negotiation failed because the
    /// **local verifier** rejected the peer's presented VC
    /// (`TrustError::PeerVcInvalid`). One of the 8 admission
    /// pipeline steps failed: envelope decode, hybrid signature,
    /// temporal validity, X-Site TC chain walk, status-list miss,
    /// Rekor inclusion proof, or capability-scope match. Dedicated
    /// counter — see `peer_rejected` doc for the disjunction.
    production_vc_negotiation_peer_vc_invalid: AtomicU64,
    /// 3-D.3c.3: post-handshake VC negotiation failed at the
    /// QUIC-stream-0 layer (`TrustError::Stream`) — open / write /
    /// read on the bidi negotiation stream errored. Distinct from
    /// the verifier-side failures above so operators can
    /// distinguish wire-layer trouble from admission-policy
    /// trouble.
    production_vc_negotiation_stream_failed: AtomicU64,
    /// 3-D.3c.3: post-handshake VC negotiation failed at the wire-
    /// format layer (`TrustError::Codec`) — `VcPresentation` /
    /// `VcResult` dCBOR decode failed or L7 cap exceeded. Distinct
    /// from `stream_failed` so an attacker spraying malformed
    /// presentations is visible separately from a flaky transport.
    production_vc_negotiation_codec_failed: AtomicU64,
    /// 3-D.3c.3: post-handshake VC negotiation exceeded
    /// `VC_NEGOTIATION_TIMEOUT_MS` (`TrustError::Timeout`).
    /// Typically a slow / wedged remote that completed the TLS
    /// handshake but did not progress the VC exchange — a DoS
    /// shape (resource pin) distinct from the rejection shapes
    /// above. Dedicated counter so the operator's alerting can
    /// fire on `_total > 0` independently.
    production_vc_negotiation_timeout: AtomicU64,
    /// 3-D.3c.3: post-handshake VC negotiation aborted because the
    /// QUIC connection closed mid-exchange
    /// (`TrustError::ConnectionClosed`). Distinct from `timeout`
    /// (which sees the connection still open) and `stream_failed`
    /// (which is a specific stream-IO error). Typically the remote
    /// dropped on purpose without sending a `VcResult`.
    production_vc_negotiation_connection_closed: AtomicU64,
    /// `QuicDelivery::send_frame` rejected an outbound envelope
    /// because its canonical-encode failed (`HybridEnvelope44::encode`
    /// returned `Err`). This is internal-bug territory — the runner
    /// just constructed a structurally invalid envelope — and must
    /// NOT be aggregated under the generic per-FrameKind
    /// `inter_peer_frame_*_send_failed_total` counters, which track
    /// transport-side failures. A separate counter keeps the two
    /// failure classes operator-distinguishable per
    /// `feedback_dedicated_failure_counters.md`. In practice should
    /// stay at zero; non-zero implies a runner regression.
    production_envelope_encode_failed: AtomicU64,
    /// Kernel RNG (`getrandom::fill`) failed inside the production
    /// `mint_nonce` closure used by `daemon::runtime`. A non-zero
    /// value indicates the kernel entropy source returned an error
    /// — a serious system-level fault. The daemon aborts on the
    /// first such failure rather than continuing with predictable
    /// nonce material (which would defeat `NonceMaterial`'s
    /// per-daemon distinctness across the mesh), so this counter
    /// is at most `1` per daemon lifetime; the increment lands
    /// before `process::abort()` so the bump is visible to any
    /// scrape that lands between the failure and the systemd
    /// restart. Dedicated counter per L28 /
    /// `feedback_dedicated_failure_counters.md`.
    production_nonce_mint_rng_failures: AtomicU64,

    /// 3-D.3b.3: per-peer inbound task's `on_control` callback
    /// (driving `inbound_loop_for_connection`) tried to push a
    /// translated `TransportEvent::Frame` into the runner mailbox
    /// via `try_send` and got `TrySendError::Full`. The frame is
    /// dropped — control frames are best-effort per
    /// `MESH_ROUTING §4.1`, and the runner will receive the
    /// retransmit / next-cycle equivalent. Bumped per dropped
    /// frame so operator dashboards see persistent under-
    /// provisioning of the runner mailbox (the default cap is
    /// [`crate::daemon::runtime::RUNNER_MAILBOX_CAPACITY`]).
    ///
    /// **Why try_send instead of await:** the callback signature
    /// of [`crate::data_plane::forwarder::inbound_loop_for_connection`]
    /// is sync (`FnMut(ReceivedFrame)`), so the async mailbox
    /// send must be non-blocking. Dropping on Full + counting is
    /// the L11-correct fallback; deeper "lossless on-control"
    /// semantics would require widening the callback signature
    /// to `async FnMut` (Rust feature-gated as of 2026) or
    /// channel-bridging the callback to a separate drain task
    /// (lose ordering). Neither is justified for v1.
    production_runner_mailbox_full: AtomicU64,

    /// 3-D.3b review followup (F1): per-peer inbound task's cleanup
    /// path tried to `mpsc::Sender::send(TransportEvent::PeerDown)`
    /// into the runner mailbox and got Err — the runner mailbox
    /// receiver has been dropped, i.e. the runner has already exited.
    /// The PeerDown is lost; the daemon's runtime shutdown will tear
    /// the per-peer task down shortly. Dedicated counter per
    /// `feedback_silent_drop_at_send_call_sites.md`: every
    /// `mpsc::Sender::send` Err on an outbound mailbox push gets its
    /// own counter so a `let _ = ...` doesn't hide the failure mode.
    /// A non-zero value indicates the runner shut down before the
    /// per-peer inbound task finished cleanup, which is normal at
    /// daemon exit but anomalous at any other time.
    production_peer_down_send_failed: AtomicU64,

    /// 3-D.3b review followup (F2): the data-plane forwarder's
    /// `dispatch` tried to write a packet to the local TUN
    /// (`NextHopDecision::Local`) and got an `Err` from
    /// `TunDevice::write_packet`. The packet is dropped, the
    /// per-peer inbound loop (or outbound loop) continues running —
    /// a transient kernel-TUN write failure should NOT cascade into
    /// a synchronous peer disconnect. Dedicated counter per L11 +
    /// `feedback_dedicated_failure_counters.md`. Distinct from
    /// `tun_packets_written_total` (success) and `tun_invalid_packets_total`
    /// (parse failure on egress); this is the I/O-failure case on
    /// inbound TUN write.
    tun_packets_write_failed: AtomicU64,
}

impl MeshMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn arc() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::new())
    }

    // --- election + RootAnnouncement ----------------------------------

    pub fn inc_root_election_initiated(&self) {
        self.root_elections_initiated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_root_announcement_accepted(&self) {
        self.root_announcements_accepted
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_root_announcement_rejected(&self, kind: RootAnnouncementRejectionKind) {
        let counter = match kind {
            RootAnnouncementRejectionKind::AnnouncementTooOld => {
                &self.root_announcements_rejected_too_old
            }
            RootAnnouncementRejectionKind::AnnouncementInFuture => {
                &self.root_announcements_rejected_future
            }
            RootAnnouncementRejectionKind::KeysetThumbprintMismatch => {
                &self.root_announcements_rejected_keyset_mismatch
            }
            RootAnnouncementRejectionKind::StaleSequence => {
                &self.root_announcements_rejected_stale_sequence
            }
            RootAnnouncementRejectionKind::WorseCandidate => {
                &self.root_announcements_rejected_worse_candidate
            }
            RootAnnouncementRejectionKind::EpochIdReplay => {
                &self.root_announcements_rejected_epoch_replay
            }
            RootAnnouncementRejectionKind::NotAuthorizedRoot => {
                &self.root_announcements_rejected_not_authorized
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_root_announcement_flood_rate_limited(&self) {
        self.root_announcement_flood_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_root_grinding_alert(&self) {
        self.root_grinding_alerts.fetch_add(1, Ordering::Relaxed);
    }

    /// Bumped when [`crate::routing::election::ElectionState::add_authorized_root`]
    /// returns `CapReached` (Phase 3C review follow-up, ADR-0061).
    pub fn inc_authorized_roots_cap_dropped(&self) {
        self.authorized_roots_cap_dropped
            .fetch_add(1, Ordering::Relaxed);
    }

    // --- PeerAdvertisement + peer-table -------------------------------

    pub fn inc_peer_advertisement_emitted(&self) {
        self.peer_advertisements_emitted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// ADR-0083: content-change-triggered (expedited) advert emission.
    pub fn inc_peer_advertisement_expedited(&self) {
        self.peer_advertisements_expedited
            .fetch_add(1, Ordering::Relaxed);
    }

    /// ADR-0083 (L11): expedited advert suppressed by the
    /// `MIN_EXPEDITED_ADVERT_INTERVAL_MS` flood floor.
    pub fn inc_peer_advertisement_expedited_rate_limited(&self) {
        self.peer_advertisement_expedited_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }

    /// ADR-0083: cached RootAnnouncement replayed to a joining peer.
    pub fn inc_root_announcement_replayed(&self) {
        self.root_announcements_replayed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// ADR-0083 (L11/L28): join-replay skipped — no envelope cached yet
    /// (normal at boot).
    pub fn inc_root_announcement_replay_skipped_no_cache(&self) {
        self.root_announcement_replay_skipped_no_cache
            .fetch_add(1, Ordering::Relaxed);
    }

    /// ADR-0083 (L11/L28): join-replay skipped — cached envelope past
    /// ROOT_TIMEOUT_MS (degraded: possibly-dead root, cache not
    /// refreshing).
    pub fn inc_root_announcement_replay_skipped_stale(&self) {
        self.root_announcement_replay_skipped_stale
            .fetch_add(1, Ordering::Relaxed);
    }

    /// ADR-0083 (issue #22): cached PeerAdvertisement replayed to a
    /// joining peer.
    pub fn inc_peer_advertisement_replayed(&self) {
        self.peer_advertisements_replayed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// ADR-0083 (issue #22, L11/L28): advert join-replay skipped — no
    /// envelope cached yet (normal at boot).
    pub fn inc_peer_advertisement_replay_skipped_no_cache(&self) {
        self.peer_advertisement_replay_skipped_no_cache
            .fetch_add(1, Ordering::Relaxed);
    }

    /// ADR-0083 (issue #22, L11/L28): advert join-replay skipped — cached
    /// envelope past STALE_PEER_AGE_MS (advert cadence stalled).
    pub fn inc_peer_advertisement_replay_skipped_stale(&self) {
        self.peer_advertisement_replay_skipped_stale
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_advertisement_accepted(&self) {
        self.peer_advertisements_accepted
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_table_inserted(&self) {
        self.peer_table_inserted.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_table_refreshed(&self) {
        self.peer_table_refreshed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_peer_table_full_refused(&self) {
        self.peer_table_full_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_peer_table_stale_pruned(&self, n: u64) {
        self.peer_table_stale_pruned.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_direct_peer_cap_dropped(&self) {
        self.direct_peer_cap_dropped.fetch_add(1, Ordering::Relaxed);
    }

    // --- forwarding ---------------------------------------------------

    pub fn inc_forwarding(&self, outcome: ForwardingOutcome) {
        let counter = match outcome {
            ForwardingOutcome::Local => &self.forwarding_local,
            ForwardingOutcome::Forward => &self.forwarding_forward,
            ForwardingOutcome::Drop => &self.forwarding_drop,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_forwarding_snake_fallback(&self) {
        self.forwarding_snake_fallback
            .fetch_add(1, Ordering::Relaxed);
    }

    // --- internet gateway (ADR-0077) ---------------------------------

    pub fn inc_gateway_advertised(&self) {
        self.gateway_advertised.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_gateway_selected(&self) {
        self.gateway_selected.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_gateway_egress(&self) {
        self.gateway_egress.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_gateway_no_gateway_known_drop(&self) {
        self.gateway_no_gateway_known_drop
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_mesh_no_route_drop(&self) {
        self.mesh_no_route_drop.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_hop_limit_exceeded(&self) {
        self.hop_limit_exceeded.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_gateway_claim_unauthorized(&self) {
        self.gateway_claim_unauthorized
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_gateway_reload_applied(&self) {
        self.gateway_reload_applied.fetch_add(1, Ordering::Relaxed);
    }

    // --- federation (M5, scoped federation adverts) -------------------

    pub fn inc_federation_advertised(&self) {
        self.federation_advertised.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_federation_selected(&self) {
        self.federation_selected.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_federation_egress(&self) {
        self.federation_egress.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_federation_no_carrier_drop(&self) {
        self.federation_no_carrier_drop
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_ula_no_route_drop(&self) {
        self.ula_no_route_drop.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_federation_claim_unauthorized(&self) {
        self.federation_claim_unauthorized
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_federation_reload_applied(&self) {
        self.federation_reload_applied
            .fetch_add(1, Ordering::Relaxed);
    }

    // --- ticks --------------------------------------------------------

    pub fn inc_tick_elapsed(&self) {
        self.ticks_elapsed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tick_rejected(&self) {
        self.ticks_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Phase 3F (ADR-0066): increment the AEM-tick counter. Called by
    /// the third tick task in `routing::runner` every
    /// `RunnerConfig::aem_tick_interval`.
    pub fn inc_aem_tick_elapsed(&self) {
        self.aem_ticks_elapsed.fetch_add(1, Ordering::Relaxed);
    }

    /// Phase 3F (ADR-0066) sub-batch 3F.3: bump on
    /// `TreeRunner::observe_peer_demerit` /
    /// `AemOutput::DemeritPeer` dispatch.
    pub fn inc_aem_peer_demerited(&self) {
        self.aem_peer_demerited.fetch_add(1, Ordering::Relaxed);
    }

    /// Phase 3F (ADR-0066) sub-batch 3F.3: bump on
    /// `TreeRunner::disconnect_peer` /
    /// `AemOutput::DisconnectPeer` dispatch (every call, regardless
    /// of whether a `quinn::Connection` was actually closed).
    pub fn inc_aem_peer_disconnected(&self) {
        self.aem_peer_disconnected.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an eviction due to member status.
    pub fn inc_peer_revocation_evicted(&self) {
        self.peer_revocation_evicted.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a native status poll, registration or registry read failure.
    pub fn inc_revocation_poll_failed(&self) {
        self.revocation_poll_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Record the scope of a partial native poll failure.
    pub fn record_revocation_poll_evidence_failures(
        &self,
        unavailable_buckets: usize,
        invalid_references: usize,
    ) {
        self.revocation_poll_unavailable_buckets
            .fetch_add(unavailable_buckets as u64, Ordering::Relaxed);
        self.revocation_poll_invalid_references
            .fetch_add(invalid_references as u64, Ordering::Relaxed);
    }

    /// Phase 3F (ADR-0066) sub-batch 3F.3: bump on
    /// `disconnect_peer` calls where no registered
    /// `quinn::Connection` was found for the peer. Sim path bumps
    /// this; production-with-bug also bumps this.
    pub fn inc_aem_disconnect_close_failed(&self) {
        self.aem_disconnect_close_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    // --- QUIC + inter-peer framing (Phase 2C.4) -----------------------

    pub fn inc_quic_handshake_succeeded(&self) {
        self.quic_handshakes_succeeded
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_quic_handshake_failed(&self) {
        self.quic_handshakes_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_inter_peer_frame_unknown_tag(&self) {
        self.inter_peer_frame_unknown_tag
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_inter_peer_frame_decode_failed(&self) {
        self.inter_peer_frame_decode_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_quic_datagram_send_failed(&self) {
        self.quic_datagram_send_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_quic_stream_send_failed(&self) {
        self.quic_stream_send_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_inter_peer_frame_received(&self, kind: FrameKind) {
        let counter = match kind {
            FrameKind::RootAnnouncement => &self.inter_peer_frame_root_announcement_received,
            FrameKind::PeerAdvertisement => &self.inter_peer_frame_peer_advertisement_received,
            FrameKind::Data => &self.inter_peer_frame_data_received,
            FrameKind::RevocationMutation => &self.inter_peer_frame_revocation_mutation_received,
            FrameKind::AemPinSketch => &self.inter_peer_frame_aem_pinsketch_received,
            FrameKind::AemNegentropy => &self.inter_peer_frame_aem_negentropy_received,
            FrameKind::Group => &self.inter_peer_frame_group_received,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_inter_peer_frame_sent(&self, kind: FrameKind) {
        let counter = match kind {
            FrameKind::RootAnnouncement => &self.inter_peer_frame_root_announcement_sent,
            FrameKind::PeerAdvertisement => &self.inter_peer_frame_peer_advertisement_sent,
            FrameKind::Data => &self.inter_peer_frame_data_sent,
            FrameKind::RevocationMutation => &self.inter_peer_frame_revocation_mutation_sent,
            FrameKind::AemPinSketch => &self.inter_peer_frame_aem_pinsketch_sent,
            FrameKind::AemNegentropy => &self.inter_peer_frame_aem_negentropy_sent,
            FrameKind::Group => &self.inter_peer_frame_group_sent,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// L11 / L28: bump the per-kind send-failure counter. Called by
    /// the runner on every `PeerDelivery::send_frame` `Err` return —
    /// closes the silent-drop gap the ADR-0070 review surfaced
    /// (operators previously had to derive failures from a `sent`
    /// vs `received` differential, which is the L28 anti-pattern).
    pub fn inc_inter_peer_frame_send_failed(&self, kind: FrameKind) {
        let counter = match kind {
            FrameKind::RootAnnouncement => &self.inter_peer_frame_root_announcement_send_failed,
            FrameKind::PeerAdvertisement => &self.inter_peer_frame_peer_advertisement_send_failed,
            FrameKind::Data => &self.inter_peer_frame_data_send_failed,
            FrameKind::RevocationMutation => &self.inter_peer_frame_revocation_mutation_send_failed,
            FrameKind::AemPinSketch => &self.inter_peer_frame_aem_pinsketch_send_failed,
            FrameKind::AemNegentropy => &self.inter_peer_frame_aem_negentropy_send_failed,
            FrameKind::Group => &self.inter_peer_frame_group_send_failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// L11 / L28: bump once per inbound `GroupFrame` the runner accepts at
    /// the framing layer but drops without handing to the group engine
    /// (M3.1 wire-plumbing stage; the engine + payload IPC land in M3.3).
    pub fn inc_inter_peer_frame_group_unhandled(&self) {
        self.inter_peer_frame_group_unhandled
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_group_payload_delivered(&self) {
        self.group_payload_delivered.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_group_membership_applied(&self) {
        self.group_membership_applied
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_group_evicted(&self) {
        self.group_evicted.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_group_joined(&self) {
        self.group_joined.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_group_inbound_not_member(&self) {
        self.group_inbound_not_member
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_group_ignored(&self) {
        self.group_ignored.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_group_route_failed(&self) {
        self.group_route_failed.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_group_payload_seam_dropped(&self) {
        self.group_payload_seam_dropped
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_group_payload_seam_closed(&self) {
        self.group_payload_seam_closed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_quic_endpoint_rebind(&self) {
        self.quic_endpoint_rebinds.fetch_add(1, Ordering::Relaxed);
    }

    // --- TUN device (Phase 2C.5) --------------------------------------

    pub fn inc_tun_packet_received(&self) {
        self.tun_packets_received.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tun_packet_written(&self) {
        self.tun_packets_written.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tun_invalid_packet(&self) {
        self.tun_invalid_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_data_frame_malformed(&self) {
        self.data_frames_malformed.fetch_add(1, Ordering::Relaxed);
    }

    // --- anti-entropy (Phase 2D.0, ADR-0055) --------------------------

    pub fn inc_aem_baseline_cycle_initiated(&self) {
        self.aem_baseline_cycles_initiated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_aem_expedited_cycle_initiated(&self) {
        self.aem_expedited_cycles_initiated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_aem_pinsketch_decode_failed(&self) {
        self.aem_pinsketch_decode_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_aem_negentropy_fallback(&self) {
        self.aem_negentropy_fallback.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_aem_cycle_completed(&self) {
        self.aem_cycles_completed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_aem_cycle_timed_out(&self) {
        self.aem_cycles_timed_out.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_aem_out_of_phase_input_rejected(&self) {
        self.aem_out_of_phase_inputs_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_aem_demerit_observed(&self) {
        self.aem_demerit_observed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_scrape_error(&self) {
        self.scrape_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_link_rtt_ms(&self, rtt_ms: u64) {
        self.link_rtt_samples_total.fetch_add(1, Ordering::Relaxed);
        self.link_rtt_sum_ms_total
            .fetch_add(rtt_ms, Ordering::Relaxed);
    }

    pub fn set_tree_depth(&self, depth: u64) {
        self.tree_depth_current.store(depth, Ordering::Relaxed);
    }

    pub fn record_aem_cycle_duration_ms(&self, duration_ms: u64) {
        self.aem_cycle_duration_ms_sum_total
            .fetch_add(duration_ms, Ordering::Relaxed);
    }

    // --- getters (alphabetised for the format renderer) ---------------

    pub fn authorized_roots_cap_dropped_total(&self) -> u64 {
        self.authorized_roots_cap_dropped.load(Ordering::Relaxed)
    }
    pub fn direct_peer_cap_dropped_total(&self) -> u64 {
        self.direct_peer_cap_dropped.load(Ordering::Relaxed)
    }
    pub fn forwarding_drop_total(&self) -> u64 {
        self.forwarding_drop.load(Ordering::Relaxed)
    }
    pub fn forwarding_forward_total(&self) -> u64 {
        self.forwarding_forward.load(Ordering::Relaxed)
    }
    pub fn forwarding_local_total(&self) -> u64 {
        self.forwarding_local.load(Ordering::Relaxed)
    }
    pub fn forwarding_snake_fallback_total(&self) -> u64 {
        self.forwarding_snake_fallback.load(Ordering::Relaxed)
    }
    pub fn gateway_advertised_total(&self) -> u64 {
        self.gateway_advertised.load(Ordering::Relaxed)
    }
    pub fn gateway_selected_total(&self) -> u64 {
        self.gateway_selected.load(Ordering::Relaxed)
    }
    pub fn gateway_egress_total(&self) -> u64 {
        self.gateway_egress.load(Ordering::Relaxed)
    }
    pub fn gateway_no_gateway_known_drop_total(&self) -> u64 {
        self.gateway_no_gateway_known_drop.load(Ordering::Relaxed)
    }
    pub fn mesh_no_route_drop_total(&self) -> u64 {
        self.mesh_no_route_drop.load(Ordering::Relaxed)
    }
    pub fn hop_limit_exceeded_total(&self) -> u64 {
        self.hop_limit_exceeded.load(Ordering::Relaxed)
    }
    pub fn gateway_claim_unauthorized_total(&self) -> u64 {
        self.gateway_claim_unauthorized.load(Ordering::Relaxed)
    }
    pub fn gateway_reload_applied_total(&self) -> u64 {
        self.gateway_reload_applied.load(Ordering::Relaxed)
    }
    pub fn federation_advertised_total(&self) -> u64 {
        self.federation_advertised.load(Ordering::Relaxed)
    }
    pub fn federation_selected_total(&self) -> u64 {
        self.federation_selected.load(Ordering::Relaxed)
    }
    pub fn federation_egress_total(&self) -> u64 {
        self.federation_egress.load(Ordering::Relaxed)
    }
    pub fn federation_no_carrier_drop_total(&self) -> u64 {
        self.federation_no_carrier_drop.load(Ordering::Relaxed)
    }
    pub fn ula_no_route_drop_total(&self) -> u64 {
        self.ula_no_route_drop.load(Ordering::Relaxed)
    }
    pub fn federation_claim_unauthorized_total(&self) -> u64 {
        self.federation_claim_unauthorized.load(Ordering::Relaxed)
    }
    pub fn federation_reload_applied_total(&self) -> u64 {
        self.federation_reload_applied.load(Ordering::Relaxed)
    }
    pub fn peer_advertisements_accepted_total(&self) -> u64 {
        self.peer_advertisements_accepted.load(Ordering::Relaxed)
    }
    pub fn peer_advertisements_emitted_total(&self) -> u64 {
        self.peer_advertisements_emitted.load(Ordering::Relaxed)
    }
    pub fn peer_advertisements_expedited_total(&self) -> u64 {
        self.peer_advertisements_expedited.load(Ordering::Relaxed)
    }
    pub fn peer_advertisement_expedited_rate_limited_total(&self) -> u64 {
        self.peer_advertisement_expedited_rate_limited
            .load(Ordering::Relaxed)
    }
    pub fn root_announcements_replayed_total(&self) -> u64 {
        self.root_announcements_replayed.load(Ordering::Relaxed)
    }
    pub fn root_announcement_replay_skipped_no_cache_total(&self) -> u64 {
        self.root_announcement_replay_skipped_no_cache
            .load(Ordering::Relaxed)
    }
    pub fn root_announcement_replay_skipped_stale_total(&self) -> u64 {
        self.root_announcement_replay_skipped_stale
            .load(Ordering::Relaxed)
    }
    pub fn peer_advertisements_replayed_total(&self) -> u64 {
        self.peer_advertisements_replayed.load(Ordering::Relaxed)
    }
    pub fn peer_advertisement_replay_skipped_no_cache_total(&self) -> u64 {
        self.peer_advertisement_replay_skipped_no_cache
            .load(Ordering::Relaxed)
    }
    pub fn peer_advertisement_replay_skipped_stale_total(&self) -> u64 {
        self.peer_advertisement_replay_skipped_stale
            .load(Ordering::Relaxed)
    }
    pub fn peer_table_full_refused_total(&self) -> u64 {
        self.peer_table_full_refused.load(Ordering::Relaxed)
    }
    pub fn peer_table_inserted_total(&self) -> u64 {
        self.peer_table_inserted.load(Ordering::Relaxed)
    }
    pub fn peer_table_refreshed_total(&self) -> u64 {
        self.peer_table_refreshed.load(Ordering::Relaxed)
    }
    pub fn peer_table_stale_pruned_total(&self) -> u64 {
        self.peer_table_stale_pruned.load(Ordering::Relaxed)
    }
    pub fn root_announcement_flood_rate_limited_total(&self) -> u64 {
        self.root_announcement_flood_rate_limited
            .load(Ordering::Relaxed)
    }
    pub fn root_announcements_accepted_total(&self) -> u64 {
        self.root_announcements_accepted.load(Ordering::Relaxed)
    }
    pub fn root_announcements_rejected_total(&self, kind: RootAnnouncementRejectionKind) -> u64 {
        let counter = match kind {
            RootAnnouncementRejectionKind::AnnouncementTooOld => {
                &self.root_announcements_rejected_too_old
            }
            RootAnnouncementRejectionKind::AnnouncementInFuture => {
                &self.root_announcements_rejected_future
            }
            RootAnnouncementRejectionKind::KeysetThumbprintMismatch => {
                &self.root_announcements_rejected_keyset_mismatch
            }
            RootAnnouncementRejectionKind::StaleSequence => {
                &self.root_announcements_rejected_stale_sequence
            }
            RootAnnouncementRejectionKind::WorseCandidate => {
                &self.root_announcements_rejected_worse_candidate
            }
            RootAnnouncementRejectionKind::EpochIdReplay => {
                &self.root_announcements_rejected_epoch_replay
            }
            RootAnnouncementRejectionKind::NotAuthorizedRoot => {
                &self.root_announcements_rejected_not_authorized
            }
        };
        counter.load(Ordering::Relaxed)
    }
    pub fn root_elections_initiated_total(&self) -> u64 {
        self.root_elections_initiated.load(Ordering::Relaxed)
    }
    pub fn root_grinding_alerts_total(&self) -> u64 {
        self.root_grinding_alerts.load(Ordering::Relaxed)
    }
    pub fn ticks_elapsed_total(&self) -> u64 {
        self.ticks_elapsed.load(Ordering::Relaxed)
    }
    /// Phase 3F (ADR-0066): cumulative AEM tick count.
    pub fn aem_ticks_elapsed_total(&self) -> u64 {
        self.aem_ticks_elapsed.load(Ordering::Relaxed)
    }
    /// Phase 3F (ADR-0066) 3F.3: cumulative `AemOutput::DemeritPeer`
    /// observations.
    pub fn aem_peer_demerited_total(&self) -> u64 {
        self.aem_peer_demerited.load(Ordering::Relaxed)
    }
    /// Cumulative member-status evictions.
    pub fn peer_revocation_evicted_total(&self) -> u64 {
        self.peer_revocation_evicted.load(Ordering::Relaxed)
    }
    /// Cumulative failures during native status polling or reconciliation.
    pub fn revocation_poll_failed_total(&self) -> u64 {
        self.revocation_poll_failed.load(Ordering::Relaxed)
    }

    pub fn revocation_poll_unavailable_buckets_total(&self) -> u64 {
        self.revocation_poll_unavailable_buckets
            .load(Ordering::Relaxed)
    }

    pub fn revocation_poll_invalid_references_total(&self) -> u64 {
        self.revocation_poll_invalid_references
            .load(Ordering::Relaxed)
    }
    /// Phase 3F (ADR-0066) 3F.3: cumulative `disconnect_peer` calls.
    pub fn aem_peer_disconnected_total(&self) -> u64 {
        self.aem_peer_disconnected.load(Ordering::Relaxed)
    }
    /// Phase 3F (ADR-0066) 3F.3: cumulative `disconnect_peer` calls
    /// that found no QUIC connection registered to close.
    pub fn aem_disconnect_close_failed_total(&self) -> u64 {
        self.aem_disconnect_close_failed.load(Ordering::Relaxed)
    }
    pub fn ticks_rejected_total(&self) -> u64 {
        self.ticks_rejected.load(Ordering::Relaxed)
    }
    pub fn quic_handshakes_succeeded_total(&self) -> u64 {
        self.quic_handshakes_succeeded.load(Ordering::Relaxed)
    }
    pub fn quic_datagram_send_failed_total(&self) -> u64 {
        self.quic_datagram_send_failed.load(Ordering::Relaxed)
    }
    pub fn quic_stream_send_failed_total(&self) -> u64 {
        self.quic_stream_send_failed.load(Ordering::Relaxed)
    }
    pub fn quic_handshakes_failed_total(&self) -> u64 {
        self.quic_handshakes_failed.load(Ordering::Relaxed)
    }
    pub fn inter_peer_frame_unknown_tag_total(&self) -> u64 {
        self.inter_peer_frame_unknown_tag.load(Ordering::Relaxed)
    }
    pub fn inter_peer_frame_decode_failed_total(&self) -> u64 {
        self.inter_peer_frame_decode_failed.load(Ordering::Relaxed)
    }
    pub fn inter_peer_frame_received_total(&self, kind: FrameKind) -> u64 {
        let counter = match kind {
            FrameKind::RootAnnouncement => &self.inter_peer_frame_root_announcement_received,
            FrameKind::PeerAdvertisement => &self.inter_peer_frame_peer_advertisement_received,
            FrameKind::Data => &self.inter_peer_frame_data_received,
            FrameKind::RevocationMutation => &self.inter_peer_frame_revocation_mutation_received,
            FrameKind::AemPinSketch => &self.inter_peer_frame_aem_pinsketch_received,
            FrameKind::AemNegentropy => &self.inter_peer_frame_aem_negentropy_received,
            FrameKind::Group => &self.inter_peer_frame_group_received,
        };
        counter.load(Ordering::Relaxed)
    }
    pub fn inter_peer_frame_sent_total(&self, kind: FrameKind) -> u64 {
        let counter = match kind {
            FrameKind::RootAnnouncement => &self.inter_peer_frame_root_announcement_sent,
            FrameKind::PeerAdvertisement => &self.inter_peer_frame_peer_advertisement_sent,
            FrameKind::Data => &self.inter_peer_frame_data_sent,
            FrameKind::RevocationMutation => &self.inter_peer_frame_revocation_mutation_sent,
            FrameKind::AemPinSketch => &self.inter_peer_frame_aem_pinsketch_sent,
            FrameKind::AemNegentropy => &self.inter_peer_frame_aem_negentropy_sent,
            FrameKind::Group => &self.inter_peer_frame_group_sent,
        };
        counter.load(Ordering::Relaxed)
    }
    pub fn inter_peer_frame_send_failed_total(&self, kind: FrameKind) -> u64 {
        let counter = match kind {
            FrameKind::RootAnnouncement => &self.inter_peer_frame_root_announcement_send_failed,
            FrameKind::PeerAdvertisement => &self.inter_peer_frame_peer_advertisement_send_failed,
            FrameKind::Data => &self.inter_peer_frame_data_send_failed,
            FrameKind::RevocationMutation => &self.inter_peer_frame_revocation_mutation_send_failed,
            FrameKind::AemPinSketch => &self.inter_peer_frame_aem_pinsketch_send_failed,
            FrameKind::AemNegentropy => &self.inter_peer_frame_aem_negentropy_send_failed,
            FrameKind::Group => &self.inter_peer_frame_group_send_failed,
        };
        counter.load(Ordering::Relaxed)
    }
    pub fn inter_peer_frame_group_unhandled_total(&self) -> u64 {
        self.inter_peer_frame_group_unhandled
            .load(Ordering::Relaxed)
    }
    pub fn group_payload_delivered_total(&self) -> u64 {
        self.group_payload_delivered.load(Ordering::Relaxed)
    }
    pub fn group_membership_applied_total(&self) -> u64 {
        self.group_membership_applied.load(Ordering::Relaxed)
    }
    pub fn group_evicted_total(&self) -> u64 {
        self.group_evicted.load(Ordering::Relaxed)
    }
    pub fn group_joined_total(&self) -> u64 {
        self.group_joined.load(Ordering::Relaxed)
    }
    pub fn group_inbound_not_member_total(&self) -> u64 {
        self.group_inbound_not_member.load(Ordering::Relaxed)
    }
    pub fn group_ignored_total(&self) -> u64 {
        self.group_ignored.load(Ordering::Relaxed)
    }
    pub fn group_route_failed_total(&self) -> u64 {
        self.group_route_failed.load(Ordering::Relaxed)
    }
    pub fn group_payload_seam_dropped_total(&self) -> u64 {
        self.group_payload_seam_dropped.load(Ordering::Relaxed)
    }
    pub fn group_payload_seam_closed_total(&self) -> u64 {
        self.group_payload_seam_closed.load(Ordering::Relaxed)
    }
    pub fn quic_endpoint_rebinds_total(&self) -> u64 {
        self.quic_endpoint_rebinds.load(Ordering::Relaxed)
    }
    pub fn tun_packets_received_total(&self) -> u64 {
        self.tun_packets_received.load(Ordering::Relaxed)
    }
    pub fn tun_packets_written_total(&self) -> u64 {
        self.tun_packets_written.load(Ordering::Relaxed)
    }
    pub fn tun_invalid_packets_total(&self) -> u64 {
        self.tun_invalid_packets.load(Ordering::Relaxed)
    }
    pub fn data_frames_malformed_total(&self) -> u64 {
        self.data_frames_malformed.load(Ordering::Relaxed)
    }
    pub fn aem_baseline_cycles_initiated_total(&self) -> u64 {
        self.aem_baseline_cycles_initiated.load(Ordering::Relaxed)
    }
    pub fn aem_expedited_cycles_initiated_total(&self) -> u64 {
        self.aem_expedited_cycles_initiated.load(Ordering::Relaxed)
    }
    pub fn aem_pinsketch_decode_failed_total(&self) -> u64 {
        self.aem_pinsketch_decode_failed.load(Ordering::Relaxed)
    }
    pub fn aem_negentropy_fallback_total(&self) -> u64 {
        self.aem_negentropy_fallback.load(Ordering::Relaxed)
    }
    pub fn aem_cycles_completed_total(&self) -> u64 {
        self.aem_cycles_completed.load(Ordering::Relaxed)
    }
    pub fn aem_cycles_timed_out_total(&self) -> u64 {
        self.aem_cycles_timed_out.load(Ordering::Relaxed)
    }
    pub fn aem_out_of_phase_inputs_rejected_total(&self) -> u64 {
        self.aem_out_of_phase_inputs_rejected
            .load(Ordering::Relaxed)
    }
    pub fn aem_demerit_observed_total(&self) -> u64 {
        self.aem_demerit_observed.load(Ordering::Relaxed)
    }
    pub fn scrape_errors_total(&self) -> u64 {
        self.scrape_errors_total.load(Ordering::Relaxed)
    }
    pub fn link_rtt_samples_total(&self) -> u64 {
        self.link_rtt_samples_total.load(Ordering::Relaxed)
    }
    pub fn link_rtt_sum_ms_total(&self) -> u64 {
        self.link_rtt_sum_ms_total.load(Ordering::Relaxed)
    }
    pub fn tree_depth_current(&self) -> u64 {
        self.tree_depth_current.load(Ordering::Relaxed)
    }
    pub fn aem_cycle_duration_ms_sum_total(&self) -> u64 {
        self.aem_cycle_duration_ms_sum_total.load(Ordering::Relaxed)
    }

    // --- Phase 3: admission-integrated trust --------------------------

    pub fn inc_vc_presentation_accepted(&self) {
        self.vc_presentations_accepted
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_vc_presentation_rejected(&self) {
        self.vc_presentations_rejected
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_revocation_received(&self) {
        self.revocations_received.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_revocation_forwarded(&self) {
        self.revocations_forwarded.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_revocation_dedup_dropped(&self) {
        self.revocations_dedup_dropped
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_revocation_forward_dropped(&self) {
        self.revocations_forward_dropped
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_revocation_rate_limited(&self) {
        self.revocations_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }
    /// Set the Disaster Mode gauge (`1` = active, `0` = not active).
    pub fn set_disaster_mode_active(&self, active: bool) {
        self.disaster_mode_active
            .store(if active { 1 } else { 0 }, Ordering::Relaxed);
    }
    pub fn inc_retroactive_ingestion_completed(&self) {
        self.retroactive_ingestions_completed
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_retroactive_ingestion_failure(&self) {
        self.retroactive_ingestion_failures
            .fetch_add(1, Ordering::Relaxed);
    }
    /// Phase 3E (ADR-0063): bumped each time the runner publishes
    /// `TrustMode::Disaster {..}` to the attached endpoint on
    /// `enter_disaster_mode_with_config`.
    pub fn inc_endpoint_trust_mode_set_to_disaster(&self) {
        self.endpoint_trust_mode_set_to_disaster
            .fetch_add(1, Ordering::Relaxed);
    }
    /// Phase 3E (ADR-0063): bumped each time the runner restores the
    /// pre-disaster `TrustMode` on `exit_disaster_mode_with_batch`.
    pub fn inc_endpoint_trust_mode_restored(&self) {
        self.endpoint_trust_mode_restored
            .fetch_add(1, Ordering::Relaxed);
    }
    /// Phase 3E (ADR-0063): bumped each time `enter_disaster_mode_with_config`
    /// or `exit_disaster_mode_with_batch` ran without an attached endpoint
    /// trust-mode handle (so the QUIC swap was a no-op). L11 — make the
    /// skipped path observable rather than silent.
    pub fn inc_endpoint_trust_mode_switch_skipped(&self) {
        self.endpoint_trust_mode_switch_skipped
            .fetch_add(1, Ordering::Relaxed);
    }
    /// Phase 3E (ADR-0063) review follow-up: bumped when
    /// `exit_disaster_mode*` finds a handle attached but no captured prior
    /// (the late-attach path) and declines the restore. Operators alert on
    /// any non-zero increment.
    pub fn inc_endpoint_trust_mode_restore_declined(&self) {
        self.endpoint_trust_mode_restore_declined
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn vc_presentations_accepted_total(&self) -> u64 {
        self.vc_presentations_accepted.load(Ordering::Relaxed)
    }
    pub fn vc_presentations_rejected_total(&self) -> u64 {
        self.vc_presentations_rejected.load(Ordering::Relaxed)
    }
    pub fn revocations_received_total(&self) -> u64 {
        self.revocations_received.load(Ordering::Relaxed)
    }
    pub fn revocations_forwarded_total(&self) -> u64 {
        self.revocations_forwarded.load(Ordering::Relaxed)
    }
    pub fn revocations_dedup_dropped_total(&self) -> u64 {
        self.revocations_dedup_dropped.load(Ordering::Relaxed)
    }
    pub fn revocations_forward_dropped_total(&self) -> u64 {
        self.revocations_forward_dropped.load(Ordering::Relaxed)
    }
    pub fn revocations_rate_limited_total(&self) -> u64 {
        self.revocations_rate_limited.load(Ordering::Relaxed)
    }
    pub fn disaster_mode_active_gauge(&self) -> u64 {
        self.disaster_mode_active.load(Ordering::Relaxed)
    }
    pub fn retroactive_ingestions_completed_total(&self) -> u64 {
        self.retroactive_ingestions_completed
            .load(Ordering::Relaxed)
    }
    pub fn retroactive_ingestion_failures_total(&self) -> u64 {
        self.retroactive_ingestion_failures.load(Ordering::Relaxed)
    }
    pub fn endpoint_trust_mode_set_to_disaster_total(&self) -> u64 {
        self.endpoint_trust_mode_set_to_disaster
            .load(Ordering::Relaxed)
    }
    pub fn endpoint_trust_mode_restored_total(&self) -> u64 {
        self.endpoint_trust_mode_restored.load(Ordering::Relaxed)
    }
    pub fn endpoint_trust_mode_switch_skipped_total(&self) -> u64 {
        self.endpoint_trust_mode_switch_skipped
            .load(Ordering::Relaxed)
    }
    pub fn endpoint_trust_mode_restore_declined_total(&self) -> u64 {
        self.endpoint_trust_mode_restore_declined
            .load(Ordering::Relaxed)
    }

    // --- daemon production runtime (3-D.3a, ADR-0069 §9) --------------

    pub fn inc_production_accept_loop_iterations(&self) {
        self.production_accept_loop_iterations
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_accept_loop_iterations_total(&self) -> u64 {
        self.production_accept_loop_iterations
            .load(Ordering::Relaxed)
    }

    pub fn inc_gateway_cached_role_withdrawn(&self) {
        self.gateway_cached_role_withdrawn
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn gateway_cached_role_withdrawn_total(&self) -> u64 {
        self.gateway_cached_role_withdrawn.load(Ordering::Relaxed)
    }
    pub fn inc_federation_cached_role_withdrawn(&self) {
        self.federation_cached_role_withdrawn
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn federation_cached_role_withdrawn_total(&self) -> u64 {
        self.federation_cached_role_withdrawn
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_connection_replaced(&self) {
        self.production_connection_replaced
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_replaced_total(&self) -> u64 {
        self.production_connection_replaced.load(Ordering::Relaxed)
    }
    pub fn inc_production_connection_duplicate_rejected(&self) {
        self.production_connection_duplicate_rejected
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_duplicate_rejected_total(&self) -> u64 {
        self.production_connection_duplicate_rejected
            .load(Ordering::Relaxed)
    }
    pub fn inc_production_connection_stale_cleanup(&self) {
        self.production_connection_stale_cleanup
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_stale_cleanup_total(&self) -> u64 {
        self.production_connection_stale_cleanup
            .load(Ordering::Relaxed)
    }
    pub fn inc_production_connection_cap_rejected(&self) {
        self.production_connection_cap_rejected
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_cap_rejected_total(&self) -> u64 {
        self.production_connection_cap_rejected
            .load(Ordering::Relaxed)
    }
    pub fn inc_production_connection_conflict_rejected(&self) {
        self.production_connection_conflict_rejected
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_conflict_rejected_total(&self) -> u64 {
        self.production_connection_conflict_rejected
            .load(Ordering::Relaxed)
    }
    /// Record a connection retired at its admission deadline or clock fault.
    pub fn inc_production_connection_authority_ended(&self) {
        self.production_connection_authority_ended
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn production_connection_authority_ended_total(&self) -> u64 {
        self.production_connection_authority_ended
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_connection_retired_frame(&self) {
        self.production_connection_retired_frame
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_retired_frame_total(&self) -> u64 {
        self.production_connection_retired_frame
            .load(Ordering::Relaxed)
    }
    pub fn inc_production_connection_closed_rejected(&self) {
        self.production_connection_closed_rejected
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_closed_rejected_total(&self) -> u64 {
        self.production_connection_closed_rejected
            .load(Ordering::Relaxed)
    }
    pub fn inc_production_credential_recipient_denied(&self) {
        self.production_credential_recipient_denied
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_credential_recipient_denied_total(&self) -> u64 {
        self.production_credential_recipient_denied
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_connection_missing_context(&self) {
        self.production_connection_missing_context
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_missing_context_total(&self) -> u64 {
        self.production_connection_missing_context
            .load(Ordering::Relaxed)
    }
    pub fn inc_production_connection_policy_changed(&self) {
        self.production_connection_policy_changed
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_connection_policy_changed_total(&self) -> u64 {
        self.production_connection_policy_changed
            .load(Ordering::Relaxed)
    }
    pub fn inc_production_peer_connected(&self) {
        self.production_peer_connected
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_peer_connected_total(&self) -> u64 {
        self.production_peer_connected.load(Ordering::Relaxed)
    }

    pub fn inc_production_peer_disconnected(&self) {
        self.production_peer_disconnected
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_peer_disconnected_total(&self) -> u64 {
        self.production_peer_disconnected.load(Ordering::Relaxed)
    }

    pub fn inc_production_bootstrap_connect_attempts(&self) {
        self.production_bootstrap_connect_attempts
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_bootstrap_connect_attempts_total(&self) -> u64 {
        self.production_bootstrap_connect_attempts
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_bootstrap_connect_failures(&self) {
        self.production_bootstrap_connect_failures
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_bootstrap_connect_failures_total(&self) -> u64 {
        self.production_bootstrap_connect_failures
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_bootstrap_discovered(&self) {
        self.production_bootstrap_discovered
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_bootstrap_discovered_total(&self) -> u64 {
        self.production_bootstrap_discovered.load(Ordering::Relaxed)
    }

    pub fn inc_production_vc_negotiation_peer_rejected(&self) {
        self.production_vc_negotiation_peer_rejected
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_vc_negotiation_peer_rejected_total(&self) -> u64 {
        self.production_vc_negotiation_peer_rejected
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_vc_negotiation_peer_vc_invalid(&self) {
        self.production_vc_negotiation_peer_vc_invalid
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_vc_negotiation_peer_vc_invalid_total(&self) -> u64 {
        self.production_vc_negotiation_peer_vc_invalid
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_vc_negotiation_stream_failed(&self) {
        self.production_vc_negotiation_stream_failed
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_vc_negotiation_stream_failed_total(&self) -> u64 {
        self.production_vc_negotiation_stream_failed
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_vc_negotiation_codec_failed(&self) {
        self.production_vc_negotiation_codec_failed
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_vc_negotiation_codec_failed_total(&self) -> u64 {
        self.production_vc_negotiation_codec_failed
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_vc_negotiation_timeout(&self) {
        self.production_vc_negotiation_timeout
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_vc_negotiation_timeout_total(&self) -> u64 {
        self.production_vc_negotiation_timeout
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_vc_negotiation_connection_closed(&self) {
        self.production_vc_negotiation_connection_closed
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_vc_negotiation_connection_closed_total(&self) -> u64 {
        self.production_vc_negotiation_connection_closed
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_envelope_encode_failed(&self) {
        self.production_envelope_encode_failed
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_envelope_encode_failed_total(&self) -> u64 {
        self.production_envelope_encode_failed
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_runner_mailbox_full(&self) {
        self.production_runner_mailbox_full
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn production_runner_mailbox_full_total(&self) -> u64 {
        self.production_runner_mailbox_full
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn inc_production_nonce_mint_rng_failures(&self) {
        self.production_nonce_mint_rng_failures
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_nonce_mint_rng_failures_total(&self) -> u64 {
        self.production_nonce_mint_rng_failures
            .load(Ordering::Relaxed)
    }

    pub fn inc_production_peer_down_send_failed(&self) {
        self.production_peer_down_send_failed
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn production_peer_down_send_failed_total(&self) -> u64 {
        self.production_peer_down_send_failed
            .load(Ordering::Relaxed)
    }

    pub fn inc_tun_packet_write_failed(&self) {
        self.tun_packets_write_failed
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn tun_packets_write_failed_total(&self) -> u64 {
        self.tun_packets_write_failed.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_zero() {
        let m = MeshMetrics::new();
        assert_eq!(m.root_elections_initiated_total(), 0);
        assert_eq!(m.forwarding_forward_total(), 0);
        assert_eq!(m.peer_table_full_refused_total(), 0);
    }

    #[test]
    fn increments_are_isolated_by_kind() {
        let m = MeshMetrics::new();
        m.inc_root_announcement_rejected(RootAnnouncementRejectionKind::StaleSequence);
        m.inc_root_announcement_rejected(RootAnnouncementRejectionKind::StaleSequence);
        m.inc_root_announcement_rejected(RootAnnouncementRejectionKind::EpochIdReplay);
        assert_eq!(
            m.root_announcements_rejected_total(RootAnnouncementRejectionKind::StaleSequence),
            2
        );
        assert_eq!(
            m.root_announcements_rejected_total(RootAnnouncementRejectionKind::EpochIdReplay),
            1
        );
        assert_eq!(
            m.root_announcements_rejected_total(RootAnnouncementRejectionKind::WorseCandidate),
            0
        );
    }

    #[test]
    fn forwarding_outcomes_are_isolated() {
        let m = MeshMetrics::new();
        m.inc_forwarding(ForwardingOutcome::Local);
        m.inc_forwarding(ForwardingOutcome::Forward);
        m.inc_forwarding(ForwardingOutcome::Forward);
        m.inc_forwarding(ForwardingOutcome::Drop);
        assert_eq!(m.forwarding_local_total(), 1);
        assert_eq!(m.forwarding_forward_total(), 2);
        assert_eq!(m.forwarding_drop_total(), 1);
    }

    #[test]
    fn add_peer_table_stale_pruned_accumulates() {
        let m = MeshMetrics::new();
        m.add_peer_table_stale_pruned(0);
        m.add_peer_table_stale_pruned(7);
        m.add_peer_table_stale_pruned(3);
        assert_eq!(m.peer_table_stale_pruned_total(), 10);
    }
}
