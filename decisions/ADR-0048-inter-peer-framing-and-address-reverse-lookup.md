# ADR-0048 — Inter-peer datagram framing + address-thumbprint reverse lookup (Phase 2C.0 + 2C.1)

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0047 (Yggdrasil-class IP-overlay architecture), ADR-0043 (`PeerTable`); `MESH_ROUTING.md §4.1` (inter-peer framing) + `MESH_ROUTING.md §4.4` (TUN integration); lessons **L1** (CDDL first), **L7** (size caps), **L11** (discriminated outcomes)

## Context

ADR-0047 landed the architectural decision: Prudent Mesh is a Yggdrasil-class IPv6 overlay where QUIC is the inter-peer link, not the application session abstraction. That left two pre-flight items before the QUIC integration in 2C.2:

1. **Inter-peer datagram framing** — how do receivers distinguish a `RootAnnouncement` envelope from a `PeerAdvertisement` envelope from a raw IPv6 data datagram, when all three ride the same QUIC datagram channel? Without a discriminator, the receive path has to attempt-parse each type — wasteful + ambiguous.
2. **Address-thumbprint reverse lookup** — the TUN ingress path (`outbound IPv6 packet → which peer thumbprint?`) needs to translate an IPv6 destination address into the corresponding `PubkeyThumbprint` so the §3.5 forwarding decision can fire. `PeerTable` indexes by thumbprint; the reverse direction needs an explicit index.

Both are small, tightly-coupled deliverables. This ADR records the design decisions for both as a single ADR (Phase 2C's first two sub-batches).

## Decision

### 2C.0 — Inter-peer datagram framing

One leading byte on every QUIC datagram identifies the frame family:

| Tag | Body | Family |
|-----|------|--------|
| `0x01` | canonical-CBOR `HybridEnvelope44(RootAnnouncement)` | Control |
| `0x02` | canonical-CBOR `HybridEnvelope44(PeerAdvertisement)` | Control |
| `0x03` | raw IPv6 datagram bytes | Data |

Other leading-byte values (`0x00`, `0x04..=0xFF`) are RESERVED. Receivers MUST drop on RESERVED tags and increment a counter (per `MESH_ROUTING §4.1`; the counter lands as `mesh_inter_peer_frame_unknown_tag_total` in `MeshMetrics` when 2C.4's QUIC integration lands).

Implementation:

- `prudent_core::routing::framing` module: `encode_root_announcement_frame`, `encode_peer_advertisement_frame`, `encode_data_frame` + `decode_frame -> Result<InterPeerDatagram<'_>, FramingError>`.
- `InterPeerDatagram<'a>` enum borrows from the input buffer (no copy on decode).
- `FramingError::{Empty, UnknownTag, BodyTooLarge, DataFrameTooShort}` — every silent-drop path is a discriminated variant (L11).
- L7 caps: `MAX_FRAME_BODY_LEN = 64 * 1024` (generous IPv6-MTU upper bound; real QUIC negotiates 1200–1500 in practice). `IPV6_HEADER_MIN_LEN = 40` (RFC 8200 §3 floor) enforced on encode + decode.
- CDDL at `spec/cddl/routing/datagram.cddl` — informative for the control-frame bodies (which ARE CBOR); the leading-byte framing itself is not CBOR-encoded and is documented by prose in the CDDL comments.

### 2C.1 — Address-thumbprint reverse lookup

`PeerEntry` gains a `node_address: Ipv6Address` field (cached from the `PeerAdvertisement.node_address` per `MESH_ROUTING §3.3`). `PeerTable` maintains a parallel `address_to_thumb: BTreeMap<Ipv6Address, PubkeyThumbprint>` index in lock-step with the primary thumbprint-keyed map.

New methods:

- `PeerTable::find_by_address(addr: Ipv6Address) -> Option<PubkeyThumbprint>` — O(log N) via the index.

Existing methods (`update_from_advert`, `remove`, `prune_stale`) are updated to maintain both maps atomically under the existing `RwLock<PeerTableInner>` critical section. `update_from_advert`'s "changed address on refresh" edge re-keys the reverse index; the spec's §2.1 derivation makes this case impossible in production (addresses derive deterministically from keysets) but the code path is exercised by the `refresh_with_changed_address_rekeys_index` test for completeness.

`Ipv6Address` gains `Ord + PartialOrd` derives (lex order on the inner `[u8; 16]` = standard big-endian IPv6 address comparison) so it can be a `BTreeMap` key.

## Consequences

**Positive.**

- The framing is L1-CDDL-first (the wire byte format is documented + the encode/decode helpers are L7+L11 disciplined). Phase 2C.4's QUIC integration consumes the helpers verbatim; no per-frame guesswork on the receive path.
- The reverse-lookup index is O(log N) at any operational scale (`MAX_PEERS = 4096`). The TUN ingress path (which fires once per outbound IPv6 packet) will not be a forwarding-engine bottleneck.
- Both surfaces are isolated from QUIC + TUN code that lands in 2C.2–2C.5. Phase 2C.0 + 2C.1 are pure-data-layer additions that don't depend on transport or platform integration.
- `InterPeerDatagram<'a>` borrows from the input buffer — no allocation on decode (the existing `RootAnnouncement::decode_payload` and `PeerAdvertisement::decode_payload` already accept `&[u8]`, so the borrowed body is consumable directly).

**Negative.**

- Two parallel maps in `PeerTable` introduce a maintenance discipline: every mutation must touch both. Caught by the test `find_by_address_after_remove_returns_none` and `find_by_address_after_prune_returns_none` (both new in 2C.1). A `HashMap<Ipv6Address, PubkeyThumbprint>` alternative was rejected to keep the L18-determinism posture (sort-on-iteration is the same `BTreeMap` story we already use).
- The framing's leading byte is a tag that doesn't survive past the QUIC datagram boundary — it's not stored in any persistent artifact and doesn't enter any signing input. So no domain-tag / L25 concern; the byte is pure dispatch.
- The `MAX_FRAME_BODY_LEN = 64 KiB` cap is generous; real QUIC datagrams will be 1200–1500 bytes after transport negotiation. The 64 KiB cap is a defence-in-depth boundary above the transport negotiation; documented so future review doesn't tighten it without considering the IPv6-jumbogram (RFC 2675) case if Prudent ever wants to ship `Jumbo Payload` support.

**Neutral / discipline.**

- No new domain tags. The framing's one-byte tag is a transport-layer dispatch byte, not a signing input.
- No relitigation of any security discipline. L9 (no truncation in security comparisons) is unaffected (the framing tag is dispatch, not identity). L7 caps apply (`MAX_FRAME_BODY_LEN`, `IPV6_HEADER_MIN_LEN`). L11 visibility holds via `FramingError::{Empty, UnknownTag, BodyTooLarge, DataFrameTooShort}`.

## Alternatives considered

### CBOR-wrap data frames too (single CBOR-decode path for all frames)

Reject. The data-plane hot path will be the dominant call frequency in production (one decode per IPv6 datagram). Adding a CBOR-decode pass — even a strict-subset dCBOR one — adds latency per packet for no semantic benefit. The leading-byte dispatch is one branch on a `u8`.

### Use separate QUIC streams for control vs. data (no leading-byte tag)

Reject. QUIC streams add ordering + reliability that the data plane doesn't want (`MESH_ROUTING §4.1`: "The mesh data plane stays datagram-based"). Streams for control would also lose the §4.1 statement that control frames ride QUIC datagrams (so packet loss is acceptable; receivers re-derive state from later announcements). Mixing control + data over QUIC datagrams needs the tag dispatch.

### HashMap for `address_to_thumb` instead of BTreeMap

Reject. `BTreeMap` matches the `entries` map's discipline (L18: HashMap iteration order is non-deterministic across builds; BTreeMap is sorted-order). The reverse index's iteration isn't currently consumed, but if it ever feeds a Prometheus scrape or test snapshot, BTreeMap is the cheaper guarantee.

### Promote `address_to_thumb` to a separate `Arc<RwLock<...>>` rather than nest under `PeerTableInner`

Reject. Splitting the locks would create the "what if a reader holds an `address_to_thumb` snapshot while `update_from_advert` is mid-flight on `entries`" race. The nested struct keeps both maps under one critical section — atomic by construction.

### Defer 2C.1 until 2C.5's TUN integration actually consumes it

Reject. The reverse-lookup index is small (~80 lines including tests) and adds no maintenance burden if 2C.5 is delayed. Building it now means 2C.5's TUN crate can immediately consume a stable API.

## Implementation notes

### `Ipv6Address` `Ord` derive

`Ipv6Address` is now `Ord + PartialOrd` over the inner `[u8; 16]`. Lex byte order matches big-endian numeric comparison, which is the IETF-standard way to compare IPv6 addresses. Future operator dashboards / debug formatters that want to sort address lists by numeric value get this for free.

### `find_by_address` returns `Option<PubkeyThumbprint>`, not `Option<PeerEntry>`

Two-step API: the reverse index returns the thumbprint, and the caller calls `peer_table.get(thumb)` if they want the full entry. This avoids cloning the entry on every reverse lookup (callers of `find_by_address` typically just want to pass the thumbprint into `pick_next_hop`).

### Address-changed refresh: not expected, but handled

`MESH_ROUTING §2.1` mandates that addresses derive deterministically from keysets. A `PeerAdvertisement` refresh from a known thumbprint should never change `node_address`. But the code path handles the edge: re-key the reverse index, replace the primary entry. Covered by the `refresh_with_changed_address_rekeys_index` test. The test is doctrinal (the "shouldn't happen" branch is implemented + tested) not because we expect production traffic to exercise it.

### `RoutingFrame::Data` is NOT added in this ADR

The runner's `RoutingFrame::{RootAnn, PeerAd}` enum in `prudent-mesh::routing::runner` stays unchanged in 2C.0. The `Data` variant lands when 2C.4 (`PeerTransport` over QUIC) wires the inter-peer transport — that's where the encoded frame bytes leave the prudent-core encoder and meet the QUIC datagram channel. Today's 2C.0 deliverable is just the encode/decode helpers + the wire-format spec.

### MESH_ROUTING.md v0.3 trigger restated

ADR-0047 said the v0.3 publication should land "alongside this ADR's first 2C code commit". This is that commit. The §4.1 framing-table addition (`0x01` / `0x02` / `0x03` discriminator) is the substantive normative change beyond the §4 rewrite from ADR-0047; both bundle together into v0.3 when the version-bump commit lands (probably at 2C close-out per the existing pattern).

## References

- `MESH_ROUTING.md §4.1` (payload-framing table — added in this commit)
- `MESH_ROUTING.md §4.4` (TUN integration; consumer of the 2C.1 reverse lookup)
- ADR-0047 — IP-overlay architecture (the parent decision)
- ADR-0043 — `PeerTable` (the existing table; 2C.1 extends it)
- L1 — CDDL first (here: `spec/cddl/routing/datagram.cddl` + the `framing` module)
- L7 — size caps (here: `MAX_FRAME_BODY_LEN`, `IPV6_HEADER_MIN_LEN`)
- L11 — discriminated outcomes (here: `FramingError::{Empty, UnknownTag, BodyTooLarge, DataFrameTooShort}` + `UpdateOutcome::{Inserted, Refreshed, FullRefusedNew}` extended for address-index maintenance)
