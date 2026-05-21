# ADR-0041 — Routing wire types (Phase 2B.0)

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0003 (single-crate L15 anchor), ADR-0033 (cross-credential L25), ADR-0035 (L25 day-one for new artifacts), ADR-0039 (mesh-side L15 lock via `prudent_core::address`), ADR-0040 (project-wide `domain_separated_digest` + `four_pubkey_ikm` structural lock); `MESH_ROUTING.md §3.2–§3.4`; lessons **L7**, **L11**, **L25**

## Context

Phase 2B per ROADMAP §6.1 is the routing primitive (Yggdrasil-style tree + snake fallback). It splits into 6 sub-batches; 2B.0 lands the **wire types only** so the runtime work (2B.1+) consumes a stable byte format.

The mesh side now has:

- ADR-0039 — `prudent_core::address` for IPv6 address derivation
- ADR-0040 — `four_pubkey_ikm` structural lock + `domain_separated_digest` helper

This ADR builds on both: every routing wire type's signing input routes through `domain_separated_digest`, and `PeerAdvertisement.node_address` is the `Ipv6Address` newtype from ADR-0039.

## Decision

### 1. Three wire types in `prudent_core::routing`

Per `MESH_ROUTING.md §3.2–§3.4`:

- `TreeCoordinate` — root thumbprint + root sequence + `Vec<u16>` path. Embedded in `PeerAdvertisement` as a nested map field. NOT signed alone.
- `RootAnnouncement` — wrapped in `HybridEnvelope44`; signed by the Site root hybrid key.
- `PeerAdvertisement` — wrapped in `HybridEnvelope44`; signed by the node's hybrid key. Embeds a `TreeCoordinate`.

Located in `prudent_core` (sibling of `credentials`, `address`, `disaster`, …) because the wire types are L15-load-bearing + byte-equality-gated. The mesh runtime ships in `prudent-mesh` from 2B.1 onward.

### 2. L7 caps locked at module top

```rust
pub const MAX_TREE_DEPTH:              usize = 32;
pub const MAX_PORT_NUMBER:               u16 = u16::MAX;
pub const MAX_TREE_COORDINATE_PAYLOAD: usize = 4 * 1024;
pub const MAX_ROOT_ANNOUNCEMENT_PAYLOAD: usize = 16 * 1024;
pub const MAX_PEER_ADVERTISEMENT_PAYLOAD: usize = 32 * 1024;
```

- `MAX_TREE_DEPTH = 32` — 32 levels at branching factor 8 ≈ 10²⁹ nodes; operationally implausible to need more.
- `MAX_PORT_NUMBER = u16::MAX` — A node with > 65535 directly-connected peers is implausible + saturates the selection-policy memory.
- Payload caps generous w.r.t. measured fixture sizes (5.3 KiB for hybrid-signed envelopes; the caps allow for future growth).

### 3. L25 day-one via `domain_separated_digest`

Both signed wire types use:

```rust
pub const ROOT_ANNOUNCEMENT_DOMAIN_TAG:  &[u8] = b"prudent-root-announcement-v1\0";
pub const PEER_ADVERTISEMENT_DOMAIN_TAG: &[u8] = b"prudent-peer-advertisement-v1\0";

pub fn root_announcement_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    domain_separated_digest(ROOT_ANNOUNCEMENT_DOMAIN_TAG, canonical_payload)
}
pub fn peer_advertisement_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    domain_separated_digest(PEER_ADVERTISEMENT_DOMAIN_TAG, canonical_payload)
}
```

Both go through `prudent_core::codec::domain_separated::domain_separated_digest` per ADR-0040 — single code path, single regression guard.

### 4. Project-wide pin table extended

The two new tags landed as entries 14 + 15 in the `project_wide_tag_and_length_prefix_pin` table:

```rust
(ROOT_ANNOUNCEMENT_DOMAIN_TAG,   "prudent-root-announcement-v1\0",
 "b8c465c8daeda19cb07ad27022b86d32d7c550e86e8be50ddeb939c58e921016"),
(PEER_ADVERTISEMENT_DOMAIN_TAG,  "prudent-peer-advertisement-v1\0",
 "ddb5b260355200844012eb1ee547f13d544c657cf91876bf1aca28a12a7c20d3"),
```

Externally-witnessed via the same `python3 -c "import hashlib; …"` one-liner the existing entries use. Adding a new tag is now a visible event — the table must be extended in the same commit, and the witness digest catches any drift in the tag bytes, the `u32 BE` length prefix shape, or the SHA-256 implementation.

### 5. `node_address: Ipv6Address` field

`PeerAdvertisement.node_address` is the 16-byte IPv6 address derived per ADR-0039 (RFC 4193 IID or ORCHIDv2 per the network's address mode). On the wire it's a `bstr .size 16`; the typed struct carries the `Ipv6Address` newtype.

Receivers MAY verify `addr == expected_address(mode, &keyset)` — the **L15 cross-binding check on the mesh side**. This is what ADR-0039 set up; this is the wire-level entry-point where it gets exercised.

The verification itself is runtime (2B.1+); the wire field is locked here.

### 6. `Eq + PartialEq` NOT derived on `RoutingWireError`

The variant `Credential(#[from] CredentialError)` wraps `CredentialError`, which doesn't implement `Eq + PartialEq` (its `Cbor`, `Scope`, `Dcbor` arms wrap third-party error types). Tests use `matches!` for variant checks. Minor inconvenience; the alternative would be forking the shared decode error type which is worse.

### 7. Shared keyset encode/decode helpers in `root_announcement.rs`

`keyset_to_map` + `decode_keyset_field_named` live in `routing::root_announcement` as `pub(super)` helpers; `peer_advertisement.rs` imports them. The fourth caller (Phase 2C's QUIC TLS extension) will follow. Splitting the `keyset` CDDL into a shared `spec/cddl/common/keyset.cddl` is deferred — the routing CDDL stubs inline the rule for now (consistent with `spec/cddl/credentials/x-site-tc.cddl`, the original use-site).

## Consequences

**Positive:**

- The Phase 2B runtime work (2B.1+) consumes a stable byte format. Adding a new field to any of the three types is a wire-spec change with a corresponding pin-table refresh and locked-corpus respin — visible, gated by L24 cadence.
- The two new pin entries make 15 total in the project-wide L25 table. The pattern that ADR-0040 introduced is doing exactly what it was designed to: every new signed artifact extends the table by one entry, and a new test failure surfaces if the canonical signing-input shape drifts.
- 12 inline tests + 6 conformance tests + the pin-table test catch wire-format drift across multiple layers (L1: CDDL ↔ Rust; L5: locked bytes; L25: signing-input shape).
- 582 passing tests (up from 564 — 18 new: 12 inline + 6 conformance).
- Zero downstream code changes: `prudent-admission` is untouched.

**Negative:**

- The `Vec<u16>` decode for `path` is hand-rolled (extract `Vec<u64>`, then per-entry u16 range check) because dCBOR doesn't have a native u16 type. Mirrors the existing `Vec<DidUri>` pattern in `federation_group.rs::decode_payload`. ~10 LoC per call site; documented inline.
- No `prudent-mesh` crate yet. The wire types are usable today only by direct `prudent-core` consumers; the runtime that produces / consumes them at scale lands in 2B.1. Acceptable per the L24 cadence — wire types first.

**Residual risk** — none load-bearing. Wire types are deterministic; the L25 pin lock catches signing-input drift; the conformance vectors catch shape drift.

## Alternatives considered

- **Land `TreeCoordinate` + `RootAnnouncement` + `PeerAdvertisement` + state machine + forwarding in one batch.** Rejected — that's 6 sub-batches worth of work atomically. The Phase 1D L24 cadence pattern (small sub-batch, review, follow-up, advance) is the right shape here.
- **Skip the project-wide pin extension; rely on the inline `l25_domain_tag_is_load_bearing` guards.** Rejected — the pin table from ADR-0040 is the **process-bug-catch** for "new tag without an entry." Skipping the extension would erode the very pattern that made ADR-0040 worth landing.
- **Put routing types in a new `prudent-mesh-core` crate (separate from `prudent-core`).** Rejected — ADR-0003 explicitly consolidated the L15 wire types into one crate so drift between admission and mesh is a compile-time impossibility. Routing wire types are L15-anchor-adjacent (the keyset + thumbprint + address all participate); they belong in `prudent-core`.
- **`Path` as a `Vec<NonZeroU16>` or a typed `Vec<PortNumber>` newtype.** Considered. Rejected for v1 — port numbers start at 0 (the root's children's port indices) and the typed newtype adds friction without catching new bugs. The `MAX_PORT_NUMBER = u16::MAX` cap is enforced at decode + the encoder casts from `u16` so there's no path to drift.

## Implementation notes

- 5 modules + ~700 LoC under `crates/prudent-core/src/routing/`
- 1 module entry in `crates/prudent-core/src/lib.rs::pub mod routing` (`feature = "crypto"` gated — uses `HybridSignature44`)
- 2 new pin-table entries in `crates/prudent-core/src/codec/domain_separated.rs::tests`
- 1 generator at `crates/prudent-core/examples/gen-routing-vectors.rs` (~180 LoC)
- 15 positive + 3 negative locked fixtures under `spec/vectors/routing/`
- 3 CDDL stubs at `spec/cddl/routing/`
- 1 conformance test at `crates/prudent-conformance/tests/routing_vectors.rs` (6 tests)
- No new workspace dependencies (`sha2`, `hkdf` already pinned)
- All three CI lanes green; 582 passing tests (up from 564)

## Open issues

1. **Re-election freshness signal (`MESH_ROUTING §3.4` open spec-clarification).** Three options on the table: (1) only `RootAnnouncement` resets the timer; (2) `PeerAdvertisement` embeds the most recent `RootAnnouncement` sig + timestamp; (3) Yggdrasil v0.5 direct citation. Lands as the first ADR in 2B.1 (the root election state machine) — needs to be decided before any state machine consumes these wire types.
2. **Shared `keyset` CDDL.** Three use-sites now (`x-site-tc.cddl`, `root-announcement.cddl`, `peer-advertisement.cddl`); splitting into `spec/cddl/common/keyset.cddl` is the obvious move when adding a fourth (Phase 2C QUIC TLS extension).
3. **L15 cross-binding test consuming routing fixtures.** Today the `address_vectors.rs` harness walks the Phase 1D credential corpus for the mesh-side L15 lock. A future routing-side L15 test could decode a `PeerAdvertisement`, derive the expected address from `node_keyset`, and assert equality with `node_address`. Lands when the 2B.1 verifier runtime consumes `PeerAdvertisement` end-to-end.

## References

- `MESH_ROUTING.md §3.2` — TreeCoordinate wire format
- `MESH_ROUTING.md §3.3` — PeerAdvertisement wire format
- `MESH_ROUTING.md §3.4` — RootAnnouncement + election rule + open freshness-signal clarification
- ADR-0033 — cross-credential L25 (the discipline this ADR follows)
- ADR-0035 — L25 day-one for new artifacts (the pattern this ADR mirrors)
- ADR-0039 — `prudent_core::address` (`Ipv6Address` consumed by `PeerAdvertisement.node_address`)
- ADR-0040 — `domain_separated_digest` + project-wide pin table (the helper + regression guard this ADR extends)
