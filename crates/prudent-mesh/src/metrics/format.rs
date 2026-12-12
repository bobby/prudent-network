//! Prometheus text-format renderer for [`MeshMetrics`]
//! (Phase 2B.4, ADR-0045).
//!
//! Hand-rolled — same posture as
//! `prudent_admission::operations::metrics::format` (ADR-0036). No
//! `prometheus-client` / `metrics` crate dependency: the workspace
//! already takes the L7-cap discipline of preferring hand-rolled
//! text emission for surfaces this small, and the
//! `application/openmetrics-text` body Prometheus accepts is well
//! within spec for a 20-counter family.

use super::registry::{FrameKind, MeshMetrics, RootAnnouncementRejectionKind};

/// Render every counter into a Prometheus text-format
/// `application/openmetrics-text; version=1.0.0`-compatible body.
///
/// `metric_prefix` is prepended to every metric name (typically
/// `"prudent_mesh"`), so a deployment that scrapes both admission
/// and mesh metrics from the same node can disambiguate.
pub fn render(metrics: &MeshMetrics, metric_prefix: &str) -> String {
    use core::fmt::Write as _;
    let mut s = String::new();

    let emit = |s: &mut String, name: &str, help: &str, value: u64| {
        let _ = writeln!(s, "# HELP {metric_prefix}_{name} {help}");
        let _ = writeln!(s, "# TYPE {metric_prefix}_{name} counter");
        let _ = writeln!(s, "{metric_prefix}_{name} {value}");
    };

    emit(
        &mut s,
        "production_connection_replaced_total",
        "Open peer connections displaced by an eligible duplicate.",
        metrics.production_connection_replaced_total(),
    );
    emit(
        &mut s,
        "production_connection_duplicate_rejected_total",
        "Eligible duplicate connections rejected by the shared selection order.",
        metrics.production_connection_duplicate_rejected_total(),
    );
    emit(
        &mut s,
        "production_connection_stale_cleanup_total",
        "Retired connection tasks that could not remove the current owner.",
        metrics.production_connection_stale_cleanup_total(),
    );
    emit(
        &mut s,
        "production_connection_cap_rejected_total",
        "Native connection candidates rejected at the direct-peer cap.",
        metrics.production_connection_cap_rejected_total(),
    );
    emit(
        &mut s,
        "production_connection_conflict_rejected_total",
        "Native connection candidates rejected for a conflicting IPv6 owner.",
        metrics.production_connection_conflict_rejected_total(),
    );
    emit(
        &mut s,
        "production_connection_authority_ended_total",
        "Native connections retired at their admission deadline or after observed clock regression.",
        metrics.production_connection_authority_ended_total(),
    );
    emit(
        &mut s,
        "production_connection_retired_frame_total",
        "Frames discarded because their physical connection no longer owns the peer.",
        metrics.production_connection_retired_frame_total(),
    );
    emit(
        &mut s,
        "production_connection_closed_rejected_total",
        "Closed or retired connection candidates rejected before publication.",
        metrics.production_connection_closed_rejected_total(),
    );
    emit(
        &mut s,
        "production_credential_recipient_denied_total",
        "Connections closed before sending any admission credentials because the TLS peer is outside the configured recipient set.",
        metrics.production_credential_recipient_denied_total(),
    );
    emit(
        &mut s,
        "production_connection_missing_context_total",
        "Connections rejected because required admission context was absent.",
        metrics.production_connection_missing_context_total(),
    );
    emit(
        &mut s,
        "production_connection_policy_changed_total",
        "Connection candidates rejected after their captured admission policy changed.",
        metrics.production_connection_policy_changed_total(),
    );
    emit(
        &mut s,
        "gateway_cached_role_withdrawn_total",
        "Cached gateway claims removed by a reduced verified role; local projection events.",
        metrics.gateway_cached_role_withdrawn_total(),
    );
    emit(
        &mut s,
        "federation_cached_role_withdrawn_total",
        "Cached federation claims removed by a reduced verified role; local projection events.",
        metrics.federation_cached_role_withdrawn_total(),
    );
    // --- election + RootAnnouncement ---
    emit(
        &mut s,
        "root_elections_initiated_total",
        "Re-elections initiated by this node since process start.",
        metrics.root_elections_initiated_total(),
    );
    emit(
        &mut s,
        "root_announcements_accepted_total",
        "RootAnnouncements that passed the election state machine.",
        metrics.root_announcements_accepted_total(),
    );
    for (kind, suffix, help) in [
        (
            RootAnnouncementRejectionKind::AnnouncementTooOld,
            "rejected_too_old",
            "RootAnnouncements rejected for announced_at > MAX_AGE_MS in the past.",
        ),
        (
            RootAnnouncementRejectionKind::AnnouncementInFuture,
            "rejected_in_future",
            "RootAnnouncements rejected for announced_at > MAX_AGE_MS in the future.",
        ),
        (
            RootAnnouncementRejectionKind::KeysetThumbprintMismatch,
            "rejected_keyset_mismatch",
            "RootAnnouncements rejected for L15 keyset-thumbprint mismatch.",
        ),
        (
            RootAnnouncementRejectionKind::StaleSequence,
            "rejected_stale_sequence",
            "RootAnnouncements rejected for non-monotonic root_sequence (MESH_ROUTING §3.4 step 3).",
        ),
        (
            RootAnnouncementRejectionKind::WorseCandidate,
            "rejected_worse_candidate",
            "RootAnnouncements rejected because the announced root is larger than the current root and the current root has not timed out.",
        ),
        (
            RootAnnouncementRejectionKind::EpochIdReplay,
            "rejected_epoch_replay",
            "RootAnnouncements rejected for replay of a recently-seen epoch_id.",
        ),
        (
            RootAnnouncementRejectionKind::NotAuthorizedRoot,
            "rejected_not_authorized",
            "RootAnnouncements rejected because candidate is not in authorized_roots (V2AdmissionAttested mode, Phase 3C ADR-0061).",
        ),
    ] {
        emit(
            &mut s,
            &format!("root_announcements_{suffix}_total"),
            help,
            metrics.root_announcements_rejected_total(kind),
        );
    }
    emit(
        &mut s,
        "root_announcement_flood_rate_limited_total",
        "Accepted RootAnnouncement floods suppressed by the per-root rate limiter (ADR-0042).",
        metrics.root_announcement_flood_rate_limited_total(),
    );
    emit(
        &mut s,
        "root_grinding_alerts_total",
        "Operator alerts emitted by the root-grinding detector (>10 re-elections/hour for a single claimed root; MESH_ROUTING §6.4).",
        metrics.root_grinding_alerts_total(),
    );

    // --- PeerAdvertisement + peer-table ---
    emit(
        &mut s,
        "peer_advertisements_emitted_total",
        "PeerAdvertisements this node has signed and sent to direct peers.",
        metrics.peer_advertisements_emitted_total(),
    );
    emit(
        &mut s,
        "peer_advertisements_expedited_total",
        "Subset of emitted PeerAdvertisements triggered by a content change rather than the steady-state advert_interval deadline (ADR-0083).",
        metrics.peer_advertisements_expedited_total(),
    );
    emit(
        &mut s,
        "peer_advertisement_expedited_rate_limited_total",
        "Expedited (content-change) PeerAdvertisements suppressed by the MIN_EXPEDITED_ADVERT_INTERVAL_MS flood floor (ADR-0083, L11). Sustained growth indicates a flapping input (host role-manager toggling is_gateway, a lossy link oscillating neighbor_count).",
        metrics.peer_advertisement_expedited_rate_limited_total(),
    );
    emit(
        &mut s,
        "root_announcements_replayed_total",
        "Cached RootAnnouncement envelopes replayed (targeted) to a newly-registered direct peer (ADR-0083 join sync).",
        metrics.root_announcements_replayed_total(),
    );
    emit(
        &mut s,
        "root_announcement_replay_skipped_no_cache_total",
        "Join-replays skipped because no RootAnnouncement was cached yet — normal at boot (ADR-0083, L11/L28). Disjoint from the stale counter so boot noise never masks a real degraded cache.",
        metrics.root_announcement_replay_skipped_no_cache_total(),
    );
    emit(
        &mut s,
        "root_announcement_replay_skipped_stale_total",
        "Join-replays skipped because the cached RootAnnouncement was past ROOT_TIMEOUT_MS, this node's freshness window (ADR-0083, L11/L28). A real degraded condition: the cache names a possibly-dead root and is not refreshing — alert on this directly.",
        metrics.root_announcement_replay_skipped_stale_total(),
    );
    emit(
        &mut s,
        "peer_advertisements_replayed_total",
        "Cached PeerAdvertisement envelopes replayed (targeted) to a newly-registered direct peer (ADR-0083 / issue #22 join sync) so a same-tick reconnect populates the joiner's peer-table entry immediately instead of waiting out the advert_interval.",
        metrics.peer_advertisements_replayed_total(),
    );
    emit(
        &mut s,
        "peer_advertisement_replay_skipped_no_cache_total",
        "PeerAdvertisement join-replays skipped because no advert was cached yet — normal at boot (ADR-0083 / issue #22, L11/L28). Disjoint from the stale counter so boot noise never masks a stalled advert cadence.",
        metrics.peer_advertisement_replay_skipped_no_cache_total(),
    );
    emit(
        &mut s,
        "peer_advertisement_replay_skipped_stale_total",
        "PeerAdvertisement join-replays skipped because the cached advert was past STALE_PEER_AGE_MS, the peer-table freshness contract (ADR-0083 / issue #22, L11/L28). Sustained growth means this node's advert cadence has stalled — alert on this directly.",
        metrics.peer_advertisement_replay_skipped_stale_total(),
    );
    emit(
        &mut s,
        "peer_advertisements_accepted_total",
        "PeerAdvertisements this node has hybrid-verified and ingested.",
        metrics.peer_advertisements_accepted_total(),
    );
    emit(
        &mut s,
        "peer_table_inserted_total",
        "PeerTable inserts (new thumbprint).",
        metrics.peer_table_inserted_total(),
    );
    emit(
        &mut s,
        "peer_table_refreshed_total",
        "PeerTable refreshes (existing thumbprint).",
        metrics.peer_table_refreshed_total(),
    );
    emit(
        &mut s,
        "peer_table_full_refused_total",
        "PeerAdvertisements refused because the table is at MAX_PEERS and the thumbprint is new (ADR-0043).",
        metrics.peer_table_full_refused_total(),
    );
    emit(
        &mut s,
        "peer_table_stale_pruned_total",
        "Peer-table entries removed by periodic prune_stale.",
        metrics.peer_table_stale_pruned_total(),
    );
    emit(
        &mut s,
        "direct_peer_cap_dropped_total",
        "TransportEvent::PeerUp events dropped because direct_peers was at MAX_DIRECT_PEERS.",
        metrics.direct_peer_cap_dropped_total(),
    );
    emit(
        &mut s,
        "authorized_roots_cap_dropped_total",
        "add_authorized_root calls dropped because authorized_roots was at MAX_AUTHORIZED_ROOTS (Phase 3C, ADR-0061).",
        metrics.authorized_roots_cap_dropped_total(),
    );

    // --- forwarding ---
    emit(
        &mut s,
        "forwarding_local_total",
        "ForwardingDecision::Local outcomes.",
        metrics.forwarding_local_total(),
    );
    emit(
        &mut s,
        "forwarding_forward_total",
        "ForwardingDecision::Forward outcomes (any next-hop).",
        metrics.forwarding_forward_total(),
    );
    emit(
        &mut s,
        "forwarding_drop_total",
        "ForwardingDecision::Drop outcomes.",
        metrics.forwarding_drop_total(),
    );
    emit(
        &mut s,
        "forwarding_snake_fallback_total",
        "Forwards resolved via snake (XOR-distance) rather than greedy (tree-distance).",
        metrics.forwarding_snake_fallback_total(),
    );

    // --- internet gateway (ADR-0077) ---
    emit(
        &mut s,
        "gateway_advertised_total",
        "PeerAdvertisements this node emitted with is_gateway=true.",
        metrics.gateway_advertised_total(),
    );
    emit(
        &mut s,
        "gateway_selected_total",
        "Forwarding decisions that selected a gateway next-hop for a non-member destination.",
        metrics.gateway_selected_total(),
    );
    emit(
        &mut s,
        "gateway_egress_total",
        "Non-member packets handed to the local kernel for NAT egress (this node is a gateway).",
        metrics.gateway_egress_total(),
    );
    emit(
        &mut s,
        "gateway_no_gateway_known_drop_total",
        "Non-member packets dropped because no gateway is known and this node is not a gateway.",
        metrics.gateway_no_gateway_known_drop_total(),
    );
    emit(
        &mut s,
        "mesh_no_route_drop_total",
        "Packets dropped: destination is an in-mesh ULA with no route (never egressed to the uplink).",
        metrics.mesh_no_route_drop_total(),
    );
    emit(
        &mut s,
        "hop_limit_exceeded_total",
        "Packets dropped because the IPv6 hop limit reached 0/1 on a Forward (routing-loop backstop).",
        metrics.hop_limit_exceeded_total(),
    );
    emit(
        &mut s,
        "gateway_claim_unauthorized_total",
        "Gateway claims downgraded to false because the peer VC lacked the mesh.gateway scope.",
        metrics.gateway_claim_unauthorized_total(),
    );
    emit(
        &mut s,
        "gateway_reload_applied_total",
        "Gateway-role changes applied to the running daemon via SIGHUP hot-reload (no restart).",
        metrics.gateway_reload_applied_total(),
    );

    // --- federation (M5, scoped federation adverts) ---
    emit(
        &mut s,
        "federation_advertised_total",
        "PeerAdvertisements this node emitted with a non-empty federated_prefixes.",
        metrics.federation_advertised_total(),
    );
    emit(
        &mut s,
        "federation_selected_total",
        "Forwarding decisions that routed a federated (prefix-matched) destination toward a peer carrier.",
        metrics.federation_selected_total(),
    );
    emit(
        &mut s,
        "federation_egress_total",
        "Federated packets handed to the local kernel for the federated interface (this node is a carrier).",
        metrics.federation_egress_total(),
    );
    emit(
        &mut s,
        "federation_no_carrier_drop_total",
        "Federated packets dropped because no advertising carrier is reachable (never sent to the internet gateway).",
        metrics.federation_no_carrier_drop_total(),
    );
    emit(
        &mut s,
        "ula_no_route_drop_total",
        "ULA-space (fc00::/7) packets dropped because no federated prefix covers them at all (ADR-0082: a ULA never egresses toward the internet uplink).",
        metrics.ula_no_route_drop_total(),
    );
    emit(
        &mut s,
        "federation_claim_unauthorized_total",
        "federated_prefixes claims cleared because the peer VC lacked the mesh.federation scope.",
        metrics.federation_claim_unauthorized_total(),
    );
    emit(
        &mut s,
        "federation_reload_applied_total",
        "Federated-prefix changes applied to the running daemon via SIGHUP hot-reload (no restart).",
        metrics.federation_reload_applied_total(),
    );

    // --- ticks ---
    emit(
        &mut s,
        "ticks_elapsed_total",
        "Runner tick task iterations.",
        metrics.ticks_elapsed_total(),
    );
    emit(
        &mut s,
        "ticks_rejected_total",
        "Tick inputs that the election state machine rejected (e.g. caller-nonce replay).",
        metrics.ticks_rejected_total(),
    );
    emit(
        &mut s,
        "aem_ticks_elapsed_total",
        "AEM (anti-entropy) tick task iterations (Phase 3F, ADR-0066). Should grow at ~`RunnerConfig::aem_tick_interval` per second.",
        metrics.aem_ticks_elapsed_total(),
    );
    emit(
        &mut s,
        "aem_peer_demerited_total",
        "AEM `DemeritPeer` observations (Phase 3F, ADR-0066). Sustained increment for a single peer indicates AEM-flagged misbehaviour; alert independently of disconnects.",
        metrics.aem_peer_demerited_total(),
    );
    emit(
        &mut s,
        "aem_peer_disconnected_total",
        "AEM `disconnect_peer` calls (Phase 3F, ADR-0066). Every call bumps this regardless of whether a QUIC connection was actually closed; pair with `aem_disconnect_close_failed_total` to distinguish.",
        metrics.aem_peer_disconnected_total(),
    );
    emit(
        &mut s,
        "aem_disconnect_close_failed_total",
        "AEM `disconnect_peer` calls with no QUIC connection registered to close (Phase 3F, ADR-0066). Expected in actor-sim tests; non-zero in production indicates `admit_quic_peer_with_vc` is being skipped or AEM is firing on already-departed peers.",
        metrics.aem_disconnect_close_failed_total(),
    );
    emit(
        &mut s,
        "peer_revocation_evicted_total",
        "Member-status evictions. In the native daemon this counts current QUIC connections retired and closed after a successful poll finds the checked credential revoked or expired (ADR-0114).",
        metrics.peer_revocation_evicted_total(),
    );

    emit(
        &mut s,
        "revocation_poll_failed_total",
        "Native status polling or reconciliation failures, including partial polls.",
        metrics.revocation_poll_failed_total(),
    );
    emit(
        &mut s,
        "revocation_poll_unavailable_buckets_total",
        "Distinct unavailable status buckets summed across native polls.",
        metrics.revocation_poll_unavailable_buckets_total(),
    );
    emit(
        &mut s,
        "revocation_poll_invalid_references_total",
        "Individual invalid status reference reads summed across native polls.",
        metrics.revocation_poll_invalid_references_total(),
    );

    // --- QUIC + inter-peer framing (Phase 2C.4, ADR-0051) ---
    emit(
        &mut s,
        "quic_handshakes_succeeded_total",
        "Inter-peer QUIC handshakes that completed: hybrid cert verified, X25519MLKEM768 negotiated, 1-RTT flight done.",
        metrics.quic_handshakes_succeeded_total(),
    );
    emit(
        &mut s,
        "quic_handshakes_failed_total",
        "Inter-peer QUIC handshakes that failed (any cause; discriminated cause in error logs).",
        metrics.quic_handshakes_failed_total(),
    );
    emit(
        &mut s,
        "quic_datagram_send_failed_total",
        "send_datagram failures on established connections (datagram too large, connection closed, etc.; discriminated cause in error logs). Data-plane carrier only.",
        metrics.quic_datagram_send_failed_total(),
    );
    emit(
        &mut s,
        "quic_stream_send_failed_total",
        "Uni-stream control-frame send failures (open_uni/write_all/finish) for hybrid-signed RootAnnouncement/PeerAdvertisement/AEM/RevocationMutation frames. Control-plane carrier; distinct from the data-plane quic_datagram_send_failed_total.",
        metrics.quic_stream_send_failed_total(),
    );
    emit(
        &mut s,
        "inter_peer_frame_unknown_tag_total",
        "Inbound datagrams whose leading tag was in the RESERVED range per MESH_ROUTING §4.1.",
        metrics.inter_peer_frame_unknown_tag_total(),
    );
    emit(
        &mut s,
        "inter_peer_frame_decode_failed_total",
        "Inbound datagrams that failed decode_frame for Empty/BodyTooLarge/DataFrameTooShort.",
        metrics.inter_peer_frame_decode_failed_total(),
    );
    for (kind, suffix, help) in [
        (
            FrameKind::RootAnnouncement,
            "root_announcement",
            "RootAnnouncement-tagged frames (0x01)",
        ),
        (
            FrameKind::PeerAdvertisement,
            "peer_advertisement",
            "PeerAdvertisement-tagged frames (0x02)",
        ),
        (FrameKind::Data, "data", "Data-tagged frames (0x03)"),
        (
            FrameKind::RevocationMutation,
            "revocation_mutation",
            "RevocationMutation-tagged frames (0x04, Phase 3B)",
        ),
        (
            FrameKind::AemPinSketch,
            "aem_pinsketch",
            "AEM PinSketch reconciliation frames (0x05, Phase 3F)",
        ),
        (
            FrameKind::AemNegentropy,
            "aem_negentropy",
            "AEM Negentropy v1 reconciliation frames (0x06, Phase 3F)",
        ),
        (
            FrameKind::Group,
            "group",
            "MLS-keyed group-channel frames (0x07, ADR-0078)",
        ),
    ] {
        emit(
            &mut s,
            &format!("inter_peer_frame_{suffix}_sent_total"),
            &format!("Outbound {help}."),
            metrics.inter_peer_frame_sent_total(kind),
        );
        emit(
            &mut s,
            &format!("inter_peer_frame_{suffix}_received_total"),
            &format!("Inbound {help} that decoded successfully."),
            metrics.inter_peer_frame_received_total(kind),
        );
        emit(
            &mut s,
            &format!("inter_peer_frame_{suffix}_send_failed_total"),
            &format!(
                "Outbound {help} that PeerDelivery rejected \
                 (UnknownPeer/Backpressure/TransportSpecific). \
                 L11/L28 visibility on send-path silent drops."
            ),
            metrics.inter_peer_frame_send_failed_total(kind),
        );
    }

    emit(
        &mut s,
        "inter_peer_frame_group_unhandled_total",
        "Inbound GroupFrame frames (0x07, ADR-0078) accepted at the framing layer but dropped by the runner without being handed to the group engine (M3.1 wire-plumbing stage; engine + payload IPC land in M3.3). L11/L28 visibility on the receive-path silent drop.",
        metrics.inter_peer_frame_group_unhandled_total(),
    );
    emit(
        &mut s,
        "group_payload_delivered_total",
        "Application payloads decrypted for a hosted group and forwarded to the local consumer seam (cot-gateway IPC). ADR-0078 M3.4c/d.",
        metrics.group_payload_delivered_total(),
    );
    emit(
        &mut s,
        "group_membership_applied_total",
        "Inbound MLS Commits that advanced this node's epoch for a hosted group without removing this node (ADR-0078 §4 receiver-side convergence).",
        metrics.group_membership_applied_total(),
    );
    emit(
        &mut s,
        "group_evicted_total",
        "Inbound MLS Commits that removed this node from a hosted group; the session was discarded (ADR-0078 §4 receiver-side eviction). Distinct from group_membership_applied_total so self-eviction is not conflated with routine roster churn.",
        metrics.group_evicted_total(),
    );
    emit(
        &mut s,
        "group_joined_total",
        "Inbound MLS Welcomes that admitted this node to a new group (ADR-0078).",
        metrics.group_joined_total(),
    );
    emit(
        &mut s,
        "group_inbound_not_member_total",
        "Inbound GroupFrames targeting a group this node does not host, or a broadcast Welcome not addressed to this node — dropped in the v0 broadcast-to-direct-peers delivery model (tree-replication relay is the deferred scaling form, ADR-0078 §2). Benign fan-out churn, kept distinct from group_route_failed_total.",
        metrics.group_inbound_not_member_total(),
    );
    emit(
        &mut s,
        "group_ignored_total",
        "Inbound control frames MLS accepted but with no membership effect this node acts on — a duplicate Welcome for an already-joined group, a bare Proposal, or a GroupInfo. Accept-and-ignore, counted so every inbound outcome maps to exactly one counter (L11/L28).",
        metrics.group_ignored_total(),
    );
    emit(
        &mut s,
        "group_route_failed_total",
        "Inbound GroupFrames whose envelope decode or route_inbound (AAD/sender-identity/MLS) failed — malformed or adversarial frames. Benign broadcast churn (a Welcome not for us, post-eviction traffic) is excluded (it counts as group_inbound_not_member_total), keeping this an attack/corruption signal. L11/L28; discriminated cause in logs.",
        metrics.group_route_failed_total(),
    );
    emit(
        &mut s,
        "group_payload_seam_dropped_total",
        "Application payloads dropped because the local consumer seam was full (transient backpressure). Dedicated drop counter so the loss is visible, not inferred (L28).",
        metrics.group_payload_seam_dropped_total(),
    );
    emit(
        &mut s,
        "group_payload_seam_closed_total",
        "Application payloads dropped because the local consumer seam was closed (the consumer is gone). Distinct from group_payload_seam_dropped_total so a permanent consumer-loss condition is not misread as transient backpressure (L11/L28).",
        metrics.group_payload_seam_closed_total(),
    );
    emit(
        &mut s,
        "quic_endpoint_rebinds_total",
        "Successful local UDP socket rebinds (operator-driven path change; MESH_ROUTING §4.2 connection migration).",
        metrics.quic_endpoint_rebinds_total(),
    );

    // --- TUN device (Phase 2C.5, ADR-0052) ---
    emit(
        &mut s,
        "tun_packets_received_total",
        "IPv6 packets read from the TUN device (host-originated, outbound to mesh).",
        metrics.tun_packets_received_total(),
    );
    emit(
        &mut s,
        "tun_packets_written_total",
        "IPv6 packets written to the TUN device (mesh-delivered, inbound to host).",
        metrics.tun_packets_written_total(),
    );
    emit(
        &mut s,
        "tun_invalid_packets_total",
        "Packets read FROM the TUN device that failed IPv6 header parsing (too short or wrong version). Tracks kernel-TUN egress only; QUIC peer misbehaviour is tracked separately.",
        metrics.tun_invalid_packets_total(),
    );
    emit(
        &mut s,
        "tun_packets_write_failed_total",
        "Data-plane forwarder dispatch tried to write a Local-destined packet to the local TUN and got an I/O error from TunDevice::write_packet. The packet is dropped; the per-peer inbound loop (or outbound loop) continues — a transient TUN write failure does NOT cascade into a peer disconnect. Sustained increment indicates a host-level TUN problem (kernel pressure, namespace eviction).",
        metrics.tun_packets_write_failed_total(),
    );
    emit(
        &mut s,
        "data_frames_malformed_total",
        "QUIC Data frames received from a peer whose body failed IPv6 header parsing (distinct from tun_invalid_packets_total which tracks kernel-TUN reads). Sustained increment suggests a misbehaving peer.",
        metrics.data_frames_malformed_total(),
    );

    // --- anti-entropy (Phase 2D.0, ADR-0055) ---
    emit(
        &mut s,
        "aem_baseline_cycles_initiated_total",
        "Anti-entropy baseline reconciliation cycles initiated (30±5s per peer; MESH_ROUTING §6.3).",
        metrics.aem_baseline_cycles_initiated_total(),
    );
    emit(
        &mut s,
        "aem_expedited_cycles_initiated_total",
        "Anti-entropy expedited reconciliation cycles initiated (100–500 ms jittered response to new-thumbprint PeerAdvertisement; ADR-0055 §6.3).",
        metrics.aem_expedited_cycles_initiated_total(),
    );
    emit(
        &mut s,
        "aem_pinsketch_decode_failed_total",
        "Local PinSketch decode failures in an in-flight reconciliation.",
        metrics.aem_pinsketch_decode_failed_total(),
    );
    emit(
        &mut s,
        "aem_negentropy_fallback_total",
        "Reconciliation cycles that transitioned from PinSketch to Negentropy fallback per ADR-0055 §6.2.",
        metrics.aem_negentropy_fallback_total(),
    );
    emit(
        &mut s,
        "aem_cycles_completed_total",
        "Reconciliation cycles that completed successfully (PinSketch decoded or Negentropy converged).",
        metrics.aem_cycles_completed_total(),
    );
    emit(
        &mut s,
        "aem_cycles_timed_out_total",
        "Reconciliation attempts retired at their deadline.",
        metrics.aem_cycles_timed_out_total(),
    );
    emit(
        &mut s,
        "aem_out_of_phase_inputs_rejected_total",
        "Engine inputs rejected as out-of-phase (L11 visibility; e.g., NegentropyFrame for a peer in PinSketchInflight phase).",
        metrics.aem_out_of_phase_inputs_rejected_total(),
    );
    emit(
        &mut s,
        "aem_demerit_observed_total",
        "Peer-demerit observations processed by the engine (placeholder for the full Phase 2D.5 demerit logic).",
        metrics.aem_demerit_observed_total(),
    );
    emit(
        &mut s,
        "scrape_errors_total",
        "Infrastructure failures in the HTTP /metrics scrape server (accept/read/write/timeout errors). 4xx outcomes are NOT counted.",
        metrics.scrape_errors_total(),
    );

    // --- link quality (Phase 2F.1) ---
    emit(
        &mut s,
        "link_rtt_samples_total",
        "Samples of inter-peer RTT collected from QUIC path stats.",
        metrics.link_rtt_samples_total(),
    );
    emit(
        &mut s,
        "link_rtt_sum_ms_total",
        "Sum of RTT samples in milliseconds. Average RTT = sum / samples.",
        metrics.link_rtt_sum_ms_total(),
    );

    // --- tree depth (Phase 2F.1) ---
    emit(
        &mut s,
        "tree_depth_current",
        "Current tree-coordinate depth of this node (updated when self_tree_coord changes).",
        metrics.tree_depth_current(),
    );

    // --- aem round-trip latency (Phase 2F.1) ---
    emit(
        &mut s,
        "aem_cycle_duration_ms_sum_total",
        "Sum of successful reconciliation cycle durations in milliseconds. Paired with aem_cycles_completed_total for average RTT.",
        metrics.aem_cycle_duration_ms_sum_total(),
    );

    // --- admission-integrated trust (Phase 3, ADR-0059–ADR-0062) ---
    emit(
        &mut s,
        "vc_presentations_accepted_total",
        "Post-handshake VC presentations that passed admission verification and were admitted to PeerTable.",
        metrics.vc_presentations_accepted_total(),
    );
    emit(
        &mut s,
        "vc_presentations_rejected_total",
        "Post-handshake VC presentations that failed verification or were rejected by the peer.",
        metrics.vc_presentations_rejected_total(),
    );
    emit(
        &mut s,
        "revocations_received_total",
        "RevocationMutation frames received from a direct peer and verified (Phase 3B).",
        metrics.revocations_received_total(),
    );
    emit(
        &mut s,
        "revocations_forwarded_total",
        "RevocationMutation frames forwarded to other direct peers after local verification (Phase 3B).",
        metrics.revocations_forwarded_total(),
    );
    emit(
        &mut s,
        "revocations_dedup_dropped_total",
        "RevocationMutation frames dropped because their mutation_id was already in the RevocationCache (Phase 3B follow-up; L11 visibility on the silent dedup path).",
        metrics.revocations_dedup_dropped_total(),
    );
    emit(
        &mut s,
        "revocations_forward_dropped_total",
        "RevocationMutation forwards rejected by try_send (peer mailbox saturated). Distinct from revocations_forwarded_total — failure vs success on each per-peer fan-out attempt (Phase 3B follow-up).",
        metrics.revocations_forward_dropped_total(),
    );
    emit(
        &mut s,
        "revocations_rate_limited_total",
        "RevocationMutation frames refused by the per-source sliding-window rate limiter (defence-in-depth before admission Verifier wiring; Phase 3B follow-up).",
        metrics.revocations_rate_limited_total(),
    );
    // disaster_mode_active is a gauge, not a counter; override the TYPE line.
    {
        let name = "disaster_mode_active";
        let help = "1 when this node is in Disaster Mode (Phase 3D), 0 otherwise. Alert if sustained > 72 h.";
        let value = metrics.disaster_mode_active_gauge();
        let _ = writeln!(s, "# HELP {metric_prefix}_{name} {help}");
        let _ = writeln!(s, "# TYPE {metric_prefix}_{name} gauge");
        let _ = writeln!(s, "{metric_prefix}_{name} {value}");
    }
    emit(
        &mut s,
        "retroactive_ingestions_completed_total",
        "Retroactive Rekor batch ingestions completed after exiting Disaster Mode (Phase 3D).",
        metrics.retroactive_ingestions_completed_total(),
    );
    emit(
        &mut s,
        "retroactive_ingestion_failures_total",
        "Retroactive Rekor batch submissions that returned an error on exit_disaster_mode_with_batch (Phase 3D, L11). Sustained increment → Rekor recovery incomplete; operator must retry externally.",
        metrics.retroactive_ingestion_failures_total(),
    );
    emit(
        &mut s,
        "endpoint_trust_mode_set_to_disaster_total",
        "Runner-initiated QUIC endpoint TrustMode swaps to Disaster Mode (Phase 3E, ADR-0063). Pairs with restored_total — diff > 0 means an endpoint is still in Disaster Mode.",
        metrics.endpoint_trust_mode_set_to_disaster_total(),
    );
    emit(
        &mut s,
        "endpoint_trust_mode_restored_total",
        "Runner-initiated QUIC endpoint TrustMode swaps back to the pre-disaster mode on exit_disaster_mode_with_batch (Phase 3E, ADR-0063).",
        metrics.endpoint_trust_mode_restored_total(),
    );
    emit(
        &mut s,
        "endpoint_trust_mode_switch_skipped_total",
        "Disaster Mode enter/exit invocations on a runner with no attached QUIC endpoint trust-mode handle (Phase 3E, ADR-0063, L11). Non-zero on a production deployment indicates a runner running disaster bookkeeping without a real endpoint behind it.",
        metrics.endpoint_trust_mode_switch_skipped_total(),
    );
    emit(
        &mut s,
        "endpoint_trust_mode_restore_declined_total",
        "exit_disaster_mode* found a handle attached but no captured prior — the late-attach path (Phase 3E, ADR-0063 review follow-up). Restore declined to avoid demoting a live AdmissionGated to a default; non-zero indicates the handle was wired up after enter_disaster_mode_with_config and the operator should correct the bring-up order.",
        metrics.endpoint_trust_mode_restore_declined_total(),
    );

    // Daemon production runtime (3-D.3a, ADR-0069 §9).
    emit(
        &mut s,
        "production_accept_loop_iterations_total",
        "Iterations of daemon::runtime's QUIC accept loop (ADR-0069 §4). Bumped per endpoint.accept() return, success or transient error. Liveness signal — a stalled accept loop shows up as a flat counter while traffic counters keep moving.",
        metrics.production_accept_loop_iterations_total(),
    );
    emit(
        &mut s,
        "production_peer_connected_total",
        "Peer connections that completed setup (TLS hybrid handshake + runner registration), both directions (ADR-0069 §4 + §8). Pair with production_peer_disconnected_total for the running peer-count gauge.",
        metrics.production_peer_connected_total(),
    );
    emit(
        &mut s,
        "production_peer_disconnected_total",
        "Peer connections that ended (graceful close, transport error, peer-side abort). Bumped once per inbound-task return in daemon::runtime.",
        metrics.production_peer_disconnected_total(),
    );
    emit(
        &mut s,
        "production_bootstrap_connect_attempts_total",
        "Bootstrap connect attempts made by daemon::runtime's bootstrap_loop (ADR-0069 §4). Bumped per connect() call, success or failure.",
        metrics.production_bootstrap_connect_attempts_total(),
    );
    emit(
        &mut s,
        "production_bootstrap_connect_failures_total",
        "Bootstrap connect attempts that returned an error (timeout, peer unreachable, TLS rejection). L11: operator must alert on this directly, not infer from (attempts - peer_connected).",
        metrics.production_bootstrap_connect_failures_total(),
    );
    emit(
        &mut s,
        "production_bootstrap_discovered_total",
        "Bootstrap discovery candidates that merged a new peer or a new address for an existing peer into daemon::runtime's eligible set (merge_candidate returned true). Bumped once per newly discovered peer/address, after L7 caps.",
        metrics.production_bootstrap_discovered_total(),
    );
    emit(
        &mut s,
        "production_vc_negotiation_peer_rejected_total",
        "Post-handshake VC negotiation: remote peer rejected our VC (TrustError::PeerRejected). Operator response: check our credential's expiry, revocation, scope, or whether our cached status list is stale. Per-variant counter (L28).",
        metrics.production_vc_negotiation_peer_rejected_total(),
    );
    emit(
        &mut s,
        "production_vc_negotiation_peer_vc_invalid_total",
        "Post-handshake VC negotiation: local verifier rejected the peer's presented VC (TrustError::PeerVcInvalid). One of the 8 admission-pipeline steps failed. Per-variant counter (L28) — disjoint from peer_rejected (us-rejected vs them-rejected).",
        metrics.production_vc_negotiation_peer_vc_invalid_total(),
    );
    emit(
        &mut s,
        "production_vc_negotiation_stream_failed_total",
        "Post-handshake VC negotiation: QUIC stream-0 I/O error (TrustError::Stream). Wire-layer trouble — distinct from the verifier-side rejections so operators can route the alert correctly.",
        metrics.production_vc_negotiation_stream_failed_total(),
    );
    emit(
        &mut s,
        "production_vc_negotiation_codec_failed_total",
        "Post-handshake VC negotiation: wire-format decode error or L7 cap exceeded (TrustError::Codec). Sustained increment under low connection counts can indicate an attacker spraying malformed presentations.",
        metrics.production_vc_negotiation_codec_failed_total(),
    );
    emit(
        &mut s,
        "production_vc_negotiation_timeout_total",
        "Post-handshake VC negotiation: exceeded VC_NEGOTIATION_TIMEOUT_MS (TrustError::Timeout). DoS-shape (resource pin) — slow remote that completed TLS but did not progress the VC exchange.",
        metrics.production_vc_negotiation_timeout_total(),
    );
    emit(
        &mut s,
        "production_vc_negotiation_connection_closed_total",
        "Post-handshake VC negotiation: QUIC connection closed mid-exchange (TrustError::ConnectionClosed). Remote dropped on purpose without sending a VcResult.",
        metrics.production_vc_negotiation_connection_closed_total(),
    );
    emit(
        &mut s,
        "production_envelope_encode_failed_total",
        "Outbound HybridEnvelope44 canonical-encode failures in QuicDelivery::send_frame. Distinct from transport-side per-FrameKind *_send_failed_total counters: a non-zero value here signals a runner regression (a structurally invalid envelope handed to delivery), not a transport problem.",
        metrics.production_envelope_encode_failed_total(),
    );
    emit(
        &mut s,
        "production_nonce_mint_rng_failures_total",
        "Kernel RNG (getrandom::fill) failed inside the production mint_nonce closure used by daemon::runtime. The daemon process::abort()s on the first such failure rather than continuing with predictable nonces, so this counter is at most 1 per daemon lifetime; the increment lands before abort so a scrape between failure and systemd restart sees it. A non-zero value indicates a serious system-level fault (kernel entropy source unavailable).",
        metrics.production_nonce_mint_rng_failures_total(),
    );
    emit(
        &mut s,
        "production_runner_mailbox_full_total",
        "Per-peer inbound task tried to push a control TransportEvent::Frame into the runner mailbox via try_send and got Full. The frame was dropped (control frames are best-effort per MESH_ROUTING §4.1). Sustained increment signals the runner mailbox cap (RUNNER_MAILBOX_CAPACITY) is too small for the mesh's control-frame burst rate or the runner is slow to drain.",
        metrics.production_runner_mailbox_full_total(),
    );
    emit(
        &mut s,
        "production_peer_down_send_failed_total",
        "Per-peer inbound task's cleanup path tried to send TransportEvent::PeerDown into the runner mailbox and got an Err (mailbox closed — runner has exited). The PeerDown is lost. Expected at daemon shutdown; anomalous at any other time.",
        metrics.production_peer_down_send_failed_total(),
    );

    s
}

#[cfg(test)]
mod tests {
    use super::super::registry::ForwardingOutcome;
    use super::*;

    #[test]
    fn defaults_render_all_zeroes() {
        let m = MeshMetrics::new();
        let body = render(&m, "prudent_mesh");
        // Every counter line ends with " 0".
        for line in body.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            assert!(
                line.ends_with(" 0"),
                "non-zero line in default render: {line}",
            );
        }
    }

    #[test]
    fn body_carries_help_and_type_lines() {
        let m = MeshMetrics::new();
        let body = render(&m, "prudent_mesh");
        let help_count = body.lines().filter(|l| l.starts_with("# HELP ")).count();
        let type_count = body.lines().filter(|l| l.starts_with("# TYPE ")).count();
        assert_eq!(help_count, type_count, "every metric needs HELP + TYPE");
        // Sanity: we have at least the 6 RootAnnouncement
        // rejection variants + a handful of other counters.
        assert!(help_count >= 19, "expected >=19 metrics, got {help_count}");
    }

    #[test]
    fn after_increments_body_reflects_counts() {
        let m = MeshMetrics::new();
        m.inc_root_election_initiated();
        m.inc_root_election_initiated();
        m.inc_forwarding(ForwardingOutcome::Forward);
        let body = render(&m, "prudent_mesh");
        assert!(
            body.contains("prudent_mesh_root_elections_initiated_total 2"),
            "missing counter line: body = {body}",
        );
        assert!(
            body.contains("prudent_mesh_forwarding_forward_total 1"),
            "missing counter line: body = {body}",
        );
    }

    #[test]
    fn metric_prefix_is_applied() {
        let m = MeshMetrics::new();
        let body = render(&m, "node42_mesh");
        assert!(body.contains("node42_mesh_root_elections_initiated_total"));
        assert!(!body.contains("prudent_mesh_root_elections_initiated_total"));
    }
}
