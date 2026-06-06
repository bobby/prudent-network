# ADR-0076 — Carry PQ-signed control frames over QUIC uni streams, not datagrams (H1 hardware bench)

**Status:** Accepted
**Date:** 2026-06-06
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0051 (inter-peer QUIC transport — *amends its carrier choice*), ADR-0048 (inter-peer framing), ADR-0042 (root election / RootAnnouncement), ADR-0072 / ADR-0073 (`prudent-meshd` daemon track + H1 hardware bench); `MESH_ROUTING.md §4.1`; lessons **L29** (new), **L11**, **L28**

## Context

ADR-0051 wired the inter-peer transport so that **every** frame — control-plane
(`RootAnnouncement`, `PeerAdvertisement`, `RevocationMutation`, AEM `PinSketch` /
`Negentropy`) and data-plane (encapsulated IPv6) — is sent via
`quinn::Connection::send_datagram`, with `recv_frame` pulling `read_datagram`. The
leading-byte tag (ADR-0048) is the only discriminator; the carrier was uniform.

The H1 hardware bench (ADR-0072/0073, 2× Radxa ROCK 2A over Ethernet, 2026-06-06)
exposed that this is wrong for control frames. A two-node mesh **peered** (hybrid
TLS 1.3 QUIC handshake + TOFU, `production_peer_connected_total` rose) but never
**converged**: the overlay `ping6` returned `Network unreachable`, no root election
ran, no routes installed. The daemon log showed every control frame failing:

```
tree runner: dropped self-root announcement frame … source: SendDatagram(TooLarge)
tree runner: dropped PeerAdvertisement emit frame …  source: SendDatagram(TooLarge)
```

with `quic_datagram_send_failed_total` climbing continuously and
`inter_peer_frame_peer_advertisement_sent_total = 0` despite
`peer_advertisements_emitted_total` in the hundreds.

**Root cause.** Control frames are **hybrid-signed** (Ed25519 **+ ML-DSA**, per the
L15 binding). An ML-DSA-44 signature alone is ~2.4 KB; a full `RootAnnouncement` /
`PeerAdvertisement` envelope runs ~2.4–3.3 KB. A QUIC DATAGRAM **cannot be
fragmented** (RFC 9221) and so cannot exceed the path MTU — ~1452 bytes on a
1500-byte Ethernet link. Every control frame is therefore `TooLarge` and dropped at
the transport. Data-plane `ping6` packets are small and fit, which is why peering
(handshake) worked but routing (control frames) did not.

**Why Phase 0 missed it.** The "two-node TOFU peering proven over loopback"
milestone ran over loopback, whose MTU is ~64 KB — large enough to carry the
oversized datagrams. Loopback-only validation is structurally blind to this class
of bug (now captured as lesson **L29**).

## Decision

**Carry control-plane frames over reliable QUIC unidirectional streams; keep the
data plane on datagrams.** The wire framing (ADR-0048 tag + body) is byte-identical
on both carriers — only the QUIC transport mechanism changes.

- **Control frames** (`RootAnnouncement`, `PeerAdvertisement`,
  `RevocationMutation`, AEM `PinSketch` / `Negentropy`): one frame per uni stream
  (`open_uni` → `write_all` → `finish`). Streams segment across packets, so
  arbitrary-size PQ-signed frames are carried losslessly. Reliable delivery is an
  acceptable upgrade for control traffic (the routing layer was already
  self-healing via periodic re-announcement; reliability only removes spurious
  loss).
- **Data frames** (encapsulated IPv6): stay datagrams. Lossy, UDP-like semantics
  are correct for forwarded IP packets (retransmission is the end-to-end
  transport's job, not the overlay's), and they fit the path MTU once the overlay
  MTU is set below the link MTU (companion change, separate ADR/commit).

### Send path

`QuicDelivery::send_frame` (synchronous, best-effort per ADR-0070) is unchanged;
the five `PeerConnection::send_*` control methods now encode the frame
synchronously (so an `EncodeFailure` still returns inline) and **spawn** the async
uni-stream send. The per-`FrameKind` `inter_peer_frame_*_sent_total` bumps on
success; on failure the new dedicated `quic_stream_send_failed_total` **and** the
per-`FrameKind` `inter_peer_frame_*_send_failed_total` bump and the cause is logged
(L11 / L28 — no silent drop). `send_data` is untouched.

### Receive path

`inbound_loop_for_connection` (`data_plane/forwarder.rs`) now `tokio::select!`s
over `recv_frame` (datagram) **and** `accept_control_stream` (uni). Cancel-safety
is load-bearing here: `accept_uni` is the **only** await inside the select arm
(cancel-safe to drop), and the stream read (`read_control_frame`) runs in the arm
body *after* accept wins — a combined accept-then-read future would lose an
accepted stream if the datagram branch cancelled it mid-read. Inbound stream reads
are capped at `MAX_CONTROL_FRAME_BYTES = 64 KiB` (L7).

## Consequences

- **Wire format / CDDL / conformance vectors are unchanged.** The change is
  carrier-only; `prudent_core::routing::framing` is untouched, so the byte-equality
  conformance suite (and the future Go second-implementation gate) is unaffected.
- **The madsim determinism lane is unaffected.** Simulation uses `VirtualTransport`
  / `RegistryDelivery` (in-process mpsc), not the QUIC carrier, so the
  datagram-vs-stream split never executes under `--cfg madsim`.
- **New counter `quic_stream_send_failed_total`** — control-plane carrier faults,
  distinct from the data-plane `quic_datagram_send_failed_total` (L28). Wired into
  the daemon stats `get`/`list` and the metrics scrape.
- **One uni stream per control frame.** Steady-state control cadence is low
  (periodic announcements + AEM rounds) and quinn's per-connection concurrent-uni
  flow control bounds the outstanding count; the spawned-send tasks are bounded in
  practice. If a future high-rate control path makes per-frame streams costly, a
  per-peer persistent-stream + length-delimited writer is the next step (noted, not
  needed now).
- **Companion change (separate commit):** the overlay TUN is assigned the network
  `/48` rather than a host `/64` (`MESH_TUN_PREFIX_LEN`), installing the covering
  `fd<gid>::/48 dev tun0` route so the kernel can reach peers in other `/64`s of
  the shared network. Without it the control frames flow but the kernel still
  `Network unreachable`s peer addresses before they reach the daemon. (Bench-config
  companion: the from-scratch OpenWrt firewall re-adds the stock ICMPv6-input allow
  so IPv6 neighbor discovery works on the zoned `wan` interface.)
- **Validated end-to-end** on 2× ROCK 2A: peer advertisements flow symmetrically,
  tree converges (one root, one child), overlay `ping6` 0% loss both directions.

## Alternatives considered

- **Raise the QUIC `max_datagram_frame_size` transport parameter.** Does not help:
  a DATAGRAM still cannot exceed the path MTU (RFC 9221 — no fragmentation), and
  the path MTU on Ethernet is 1500. Rejected.
- **Enable jumbo frames (MTU 9000) on the link.** Would let the oversized
  datagrams fit, confirming the diagnosis, but requires switch + NIC support and is
  not a property the protocol can assume on arbitrary deployments. A bench hack,
  not a fix. Rejected.
- **Fragment control frames at the application layer over datagrams.** Re-invents
  what QUIC streams already do correctly (segmentation, reassembly, flow control,
  retransmission). Rejected — more code, more bugs, no benefit.
- **Send all frames (including data) over streams.** Wrong for the data plane:
  reliable in-order streams impose head-of-line blocking on forwarded IP traffic,
  which should be lossy/UDP-like. Rejected — split the carrier by frame class.
- **Per-peer persistent uni stream with length-delimited records.** Preserves
  ordering and avoids per-frame stream setup, but adds a per-peer writer task +
  channel and a length-prefix framing layer. Deferred — per-frame uni streams are
  simpler and adequate at the steady-state control cadence; revisit if a high-rate
  control path emerges.

## References

- RFC 9221 — An Unreliable Datagram Extension to QUIC (datagrams are not
  fragmented; bounded by path MTU)
- ADR-0051 — inter-peer QUIC transport (carrier amended here)
- ADR-0048 — inter-peer framing (unchanged by this ADR)
- ADR-0072 / ADR-0073 — `prudent-meshd` daemon track + H1 hardware bench
- ROADMAP §2 **L29** — validate the transport at real link MTU; PQ-signed control
  frames ride streams, not datagrams
