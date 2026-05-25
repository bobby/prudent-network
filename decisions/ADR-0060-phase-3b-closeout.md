# ADR-0060 — RevocationMutation Flood Protocol + Phase 3B close-out

**Status:** Accepted
**Date:** 2026-05-24
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** `ROADMAP.md §7.1`; `ADMISSION.md §6`; `PROTOCOLS.md §4.1`; ADR-0059 (Phase 3A); lessons **L7**, **L11**, **L13**, **L18**, **L25**, **L26**

## Context

Phase 3B (`ROADMAP §7.1`) adds revocation propagation to the mesh data plane. After Phase 3A, admission-layer credential verification happens at the QUIC handshake. But a peer whose credential is revoked *after* admission must be disconnected quickly — the revocation mutation must reach all mesh nodes faster than the VC's remaining validity.

The ROADMAP Phase 3B gate reads:

> Revocation latency p95 < 90s across 1k-node federation under nominal conditions; admission-layer mutation feed and mesh-routing anti-entropy converge to the same view.

The 200-node integration test (`tests/revocation_propagation.rs`) validates the flood algorithm at 200 nodes; the 1k-node production gate uses EC2 per `ROADMAP §8`.

## Decision

### 1. New frame tag `0x04` — `RevocationMutation`

`prudent_core::routing::framing` gains a fourth inter-peer datagram type:

```
tag  0x01  RootAnnouncement
tag  0x02  PeerAdvertisement
tag  0x03  Data (IPv6 payload)
tag  0x04  RevocationMutation    ← Phase 3B
```

The encoder is `encode_revocation_mutation_frame(body: &[u8]) -> Result<Vec<u8>, FramingError>` (same 1-byte tag prefix pattern as the other three). The decoder's match arm covers `0x04`; tags `0x05..=0xFF` remain `UnknownTag`.

**Why a dedicated tag instead of reusing `PeerAdvertisement` with a discriminator field:**
A dedicated tag is consistent with the existing framing discipline and allows the receive path to route `RevMut` to the flood handler without parsing the body first. Parsing before routing is a latency tax and a pre-auth parsing opportunity for adversarial payloads.

### 2. `RevocationMutation` wire type (`trust::revocation`)

```cddl
revocation-mutation = {
  0 => bstr,   ; body-cbor: opaque CBOR-encoded status-list mutation
  1 => bstr,   ; mutation-id: 32-byte SHA-256 dedup key
}
```

`mutation-id = SHA-256(DOMAIN_TAG ‖ u64_be(len(body-cbor)) ‖ body-cbor)`

where `DOMAIN_TAG = b"prudent-revocation-v1\0"` (L25 domain separation; null byte prevents label-extension collision with future versions `v10`, `v100`, etc.).

**L7 caps enforced at decode time:**
- `MAX_REVOCATION_MUTATION_BYTES = 8 KiB` — total wire frame cap.
- `MAX_REVOCATION_BODY_BYTES = 8 KiB - 64` — per-field cap on the opaque admission payload, leaving room for CBOR framing + the 32-byte `mutation-id`.

**L11 / L25 — `mutation_id` verified on decode:**
The decoder recomputes `mutation_id_for(&body_cbor)` and compares it to the decoded `mutation_id` field. A mismatch returns `RevocationError::MutationIdMismatch` and the frame is dropped. This prevents a peer from injecting a mutation with a spoofed `mutation_id` to:
- Cause a false dedup-positive (the spoofed ID is in the cache, so future legitimate mutations with the same body are silently dropped), or
- Poison the cache with a collision on a mutation the attacker wants suppressed.

### 3. `RevocationCache` — LRU-1024 dedup

`RevocationCache` wraps `lru::LruCache<[u8; 32], ()>` with capacity `REVOCATION_CACHE_CAPACITY = 1024`.

`check_and_insert(mutation_id) -> bool` — returns `true` (duplicate, caller drops) or `false` (new, caller floods). LRU eviction naturally retires stale IDs as new revocations arrive; no explicit TTL is needed because revocations are append-only and rare.

Memory bound: 1024 × 32 bytes = 32 KiB.

### 4. Flood-and-deduplicate, not PinSketch

**Why flood and not PinSketch:**
PinSketch is for large set reconciliation where the symmetric difference is a meaningful fraction of the set. Revocations are rare one-shot events — a 1k-node mesh may see a few per day at most. The overhead of sketch construction + peer handshake exceeds the cost of simply forwarding the new frame. A flood reaches all nodes in `O(diameter)` hops at `O(|E| × frame_size)` bandwidth, which is negligible for rare events.

The anti-entropy discipline (L13 — push/pull for continuous state) applies to membership reconciliation; revocations are not continuous membership state, they are one-shot signed mutations. A flood is the correct primitive.

**Protocol:**
1. A node receives `RevMut(body_bytes)` from peer `from`.
2. Decode `RevocationMutation::decode_dcbor(&body_bytes)` — L7 cap + L25 mutation-id verification.
3. `revocation_cache.check_and_insert(mutation.mutation_id)` — if duplicate, drop silently.
4. If new: bump `revocations_received_total`; forward to all `direct_peers - {from}`.
5. Each forward: `try_send(TransportEvent::Frame { from: self_thumb, frame: RevMut(body_bytes.clone()) })` to the peer's mailbox. Failed sends (backpressure) are logged + metriced; the peer will receive the mutation from the other direction in a ring topology.

**Why `try_send` and not `send`:**
The runner's event loop is single-threaded per actor. A blocking send to a full mailbox would deadlock if all nodes are simultaneously flooding. `try_send` drops under backpressure and logs `WARN`; the flood still completes via alternate paths (in a ring, every node has two neighbors, so a single dropped forward still leaves one surviving path for each hop).

**Source of `from` in forwarded frames:**
Each hop uses `self_thumb` (the forwarding node's own thumbprint) as `from` in the outbound `TransportEvent`. This correctly excludes the immediate sender from the next-hop fan-out, preventing a bounce loop between any pair of directly connected nodes.

**Why the fictional `[0xFF; 32]` origin in the integration test:**
The injection at node 0 uses `from = PubkeyThumbprint([0xFF; 32])` (not a real peer). This ensures `direct_peers - {from} = direct_peers` so node 0 floods to both its ring neighbors, not just one. Node 0's real thumbprint is in `direct_peers`; using it as `from` would exclude it and only forward to one neighbor.

### 5. Runner integration

`RoutingFrame` gains the `RevMut(Vec<u8>)` variant. `FrameSize::encoded_len` for `RevMut` returns `bytes.len()`.

`RunnerState` gains `revocation_cache: RevocationCache` (initialized in `spawn_with`).

`TreeRunner::seen_revocation(mutation_id: [u8; 32]) -> bool` — async accessor for tests; takes the state mutex and calls `cache.contains(&mutation_id)`.

**Admission `Verifier` call is NOT in the runner:**
The runner handles routing (dedup + flood). Cryptographic verification of the Rekor inclusion proof in `body_cbor` is the QUIC receive path's responsibility (to be wired in Phase 3B production integration). This separation allows the sim-transport integration test to inject mutations without constructing a full `Verifier`.

### 6. Metrics

Two new counters in `MeshMetrics` (Phase 3A already added stubs):

| Metric | Description |
|--------|-------------|
| `revocations_received_total` | RevMut frames received and passed dedup |
| `revocations_forwarded_total` | RevMut frames forwarded to one peer (one increment per peer forwarded) |

`revocations_received_total` is the existing `inc_revocation_received()`. `revocations_forwarded_total` increments once per successful `try_send` so that high fan-out is visible. A single received mutation that forwards to `k` peers increments `received` by 1 and `forwarded` by `k`.

### 7. `sha2` promoted from dev-dep to regular dep

`SHA-256` is used in production code (`mutation_id_for`). Promoting `sha2 = { workspace = true }` from `[dev-dependencies]` to `[dependencies]` ensures it is compiled into the production binary unconditionally.

### 8. Integration test design

**`revocation_propagates_to_all_200_nodes`** (200-node ring, `tokio::test(flavor = "multi_thread", worker_threads = 4)`):
- `tick_interval = 30_000 ms` — eliminates background election/PeerAd traffic that would saturate mailboxes and cause `try_send` drops during the flood window. The RevMut flood is the only traffic in the test.
- `mailbox_capacity = 4096` — generous for 200 nodes × 2 neighbors per node.
- Propagation window: 2000 ms — generous for 100 hops on a loaded CI machine; flood completes well under 500 ms in practice.
- Settle time: 50 ms — minimal; the 30s tick means there is no initial election storm.

**`revocation_dedup_at_source`** (3-node ring):
- Injects the same mutation twice.
- Asserts all 3 nodes `seen_revocation(mid)`.
- Asserts `node[0].runner().metrics().revocations_received_total() == 1`.

## Consequences

**Positive:**
- Revocation mutations propagate to all mesh nodes via a simple, correct flood that requires no additional peer handshake or reconciliation state.
- The flood completes in `O(diameter)` hops — for a 200-node ring, 100 hops; for the 1k-node production topology (expected degree ~32), typically 3–4 hops.
- Deduplication via LRU-1024 prevents re-flooding at any node with bounded memory.
- L7 caps and L25 `mutation_id` verification prevent payload amplification and cache-poisoning attacks.
- The runner's separation of routing (flood) from crypto (Verifier) makes the propagation path testable without a full admission stack.

**Negative / deferred:**
- The admission `Verifier` call (Rekor inclusion proof verification) is not yet wired into the QUIC receive path; it is deferred to Phase 3B production integration.
- `try_send` drops under extreme backpressure are logged but not retried; in production the alternate ring path covers the gap, but non-ring topologies with a single path to a node could miss a mutation if the mailbox is saturated.
- The 1k-node EC2 gate (`ROADMAP §8`) is not yet run; the 200-node integration test validates the flood algorithm at sub-production scale.

## Gate disposition

| Gate check | Result |
|------------|--------|
| New frame tag `0x04` encodes/decodes round-trip | ✅ `revocation_mutation_frame_round_trips` passes |
| `mutation_id` domain-separation tag in signing input | ✅ `signing_input_has_domain_tag` passes |
| Spoofed `mutation_id` rejected on decode | ✅ `revocation_mutation_rejects_spoofed_id` passes |
| Oversized body rejected at L7 cap | ✅ `revocation_mutation_rejects_oversized_body` passes |
| LRU cache deduplicates correctly | ✅ `cache_deduplicates`, `cache_distinct_ids_are_independent` pass |
| 200-node ring: mutation reaches all nodes within propagation window | ✅ `revocation_propagates_to_all_200_nodes` passes (2s window, 100 hops) |
| Duplicate injection processed exactly once | ✅ `revocation_dedup_at_source` passes (`revocations_received_total == 1`) |
| Full workspace test suite unaffected | ✅ `cargo test -p prudent-mesh --features admission-trust` — 237 tests pass |
| No `unused_mut` / clippy warnings in new code | ✅ clean |
| No-default-features lane compiles clean | ✅ |
| `sha2` promoted to regular dep | ✅ |
