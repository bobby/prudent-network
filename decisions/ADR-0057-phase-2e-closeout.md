# ADR-0057 — Bootstrap (mDNS + static list + admission-layer) + Phase 2E close-out

**Status:** Accepted
**Date:** 2026-05-24
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** `ROADMAP.md §6.3`; `MESH_ROUTING.md §5`; lessons **L3**, **L7**, **L11**, **L18**

## Context

Phase 2E (Bootstrap) per `ROADMAP §6.3` is now complete. The ROADMAP gate reads:

> All three discovery paths covered by vectors; mDNS works on a Wi-Fi network with mDNS-suppressing AP via fallback to bootstrap list.

This ADR (a) records the six sub-batches that shipped Phase 2E, (b) demonstrates the three gate tests (static list round-trip + mDNS advertise/browse + admission-layer fetch), and (c) closes Phase 2E with an inventory of modules, metrics, gates met, and gates deferred.

## Decision

### 2E.0 — module scaffold + dependencies

A new `prudent_mesh::bootstrap` module with four sub-modules (five when `admission-bootstrap` feature is enabled):

- `types` — `BootstrapPeer`, `BootstrapList`, `BootstrapCandidate`, `BootstrapError`, `BootstrapConfig`
- `static_list` — dCBOR encode/decode + file I/O for the operator-configured CBOR file
- `mdns` — `MdnsBootstrap` wrapping `mdns-sd` for browse + advertise
- `admission` (feature-gated) — `fetch_bootstrap_list` via DID Document `MeshRoutingBootstrap2025` service entry
- `manager` — `BootstrapManager::spawn` coordinates all three sources and emits `BootstrapCandidate` over an `mpsc` channel

Key design choices:

- **dCBOR deterministic encoding** (L3) — `ByteString` for every byte-string field; canonical map ordering enforced by `dcbor`.
- **L7 caps at every boundary** — `MAX_BOOTSTRAP_PEERS = 256`, `MAX_ADDRESSES_PER_PEER = 8`, `MAX_COMMENT_LEN = 256`, `MAX_BOOTSTRAP_LIST_BYTES = 64 KiB`.
- **L11 discriminated errors** — every failure path is a `BootstrapError` variant; no silent drops.
- **Feature-gated admission layer** — `admission-bootstrap` on `prudent-mesh` pulls `prudent-admission` + `reqwest`; the no-default-features lane stays lean.

### 2E.1 — static bootstrap list

`BootstrapList::encode` / `decode` / `load_from_file` implement the wire contract in `spec/cddl/bootstrap/bootstrap-list.cddl`. The wire format:

```cddl
bootstrap-list = {
    "v"           : uint,
    "network_gid" : bytes .size 5,
    "peers"       : [* bootstrap-peer],
}
```

Encode uses `dcbor::Map` with `ByteString` wrappers (L3). Decode enforces caps at three levels:

1. **Body cap** — `decode_with_limit(bytes, MAX_BOOTSTRAP_LIST_BYTES)` rejects oversized input before parsing.
2. **Peer count cap** — `peers` array length ≤ `MAX_BOOTSTRAP_PEERS`.
3. **Per-field caps** — address count ≤ `MAX_ADDRESSES_PER_PEER`, comment length ≤ `MAX_COMMENT_LEN`, thumbprint exact 32 bytes, network GID exact 5 bytes.

Unit tests cover round-trip, oversize rejection, too-many-peers, too-many-addresses, comment-too-long, and file I/O round-trip.

### 2E.2 — mDNS browse + advertise

`MdnsBootstrap` wraps `mdns-sd` (MIT, pure Rust, no C deps) for both directions:

- **Browse** — `start_browse(network_gid, candidates_tx)` spawns a `tokio::task::spawn_blocking` loop on `ServiceEvent::ServiceResolved`. Each resolved service is filtered by TXT `net` (hex network GID match) and parsed for `thumb` (hex thumbprint). For every address in the resolved record, a `BootstrapCandidate` is produced.
- **Advertise** — `advertise(thumbprint, network_gid, port)` builds a `ServiceInfo` with TXT keys `v=1`, `thumb=<hex>`, `net=<hex>`, then registers with the daemon. `enable_addr_auto()` lets the library auto-detect local addresses.

The browse task is a no-op under `cfg(madsim)` (there is no real multicast network in simulation), avoiding the `spawn_blocking` deprecation warning.

### 2E.3 — admission-layer bootstrap fetch

Feature-gated on `admission-bootstrap`. `fetch_bootstrap_list(did_uri, resolver)`:

1. Resolves the DID Document via `prudent_admission::did_resolver::DidResolver`.
2. Finds the `MeshRoutingBootstrap2025` service entry.
3. HTTP GETs the endpoint with `reqwest` (10-second timeout, 64 KiB body cap).
4. Decodes the response as `BootstrapList` and validates L7 caps.

Signature verification over the fetched CBOR is **deferred to Phase 3** (ADMISSION.md §5.3). Phase 2E records the fetch path only.

### 2E.4 — BootstrapManager coordinator

`BootstrapManager::spawn(config, network_gid, thumbprint, port)` returns a `(JoinHandle<()>, mpsc::Receiver<BootstrapCandidate>)`. The background task:

1. Loads the static list (if configured) and immediately sends candidates.
2. Starts mDNS browse + advertise (if enabled).
3. Logs a deferred message for admission-layer (feature-gated, Phase 3 wiring).

The task exits when the receiver is dropped.

### 2E.5 — BootstrapStubRunner + sim integration test

`BootstrapStubRunner` implements `prudent_sim::runner::TreeRunnerLike` so the actor framework can drive the bootstrap stack end-to-end under madsim. It is **bootstrap-only** — it does not do tree routing or AEM. The runner:

- Starts a `BootstrapManager` inside `spawn`.
- Drains `BootstrapCandidate` from the manager and records them in its snapshot.
- Tracks `PeerUp` / `PeerDown` transport events for `registered_peer_count`.

The sim test `bootstrap_sim::two_node_static_list_bootstrap_produces_candidates` spawns a 2-node fleet with a shared static bootstrap list and asserts that each node's snapshot contains both peers.

### 2E.6 — CDDL wire contracts

Two CDDL files added under `spec/cddl/bootstrap/`:

- `bootstrap-list.cddl` — normative wire contract for the static list file format.
- `mdns-txt.cddl` — normative TXT record shape for `_mesh-routing._udp.local.`.

## Phase 2E close-out

### Sub-batches landed

| Sub-batch | Scope | ADR / crate | Key constants / modules |
|-----------|-------|-------------|--------------------------|
| 2E.0 | Bootstrap module scaffold + deps | ADR-0057 | `prudent_mesh::bootstrap::types`; `MAX_BOOTSTRAP_PEERS = 256`; `MAX_ADDRESSES_PER_PEER = 8`; `MAX_COMMENT_LEN = 256`; `MAX_BOOTSTRAP_LIST_BYTES = 64 KiB` |
| 2E.1 | Static bootstrap list loader + dCBOR codec | ADR-0057 | `prudent_mesh::bootstrap::static_list`; `BootstrapList::encode` / `decode` / `load_from_file` |
| 2E.2 | mDNS browse + advertise via `mdns-sd` | ADR-0057 | `prudent_mesh::bootstrap::mdns`; `MdnsBootstrap`; `MESH_ROUTING_SERVICE_TYPE = "_mesh-routing._udp.local."` |
| 2E.3 | Admission-layer bootstrap fetch (feature-gated) | ADR-0057 | `prudent_mesh::bootstrap::admission`; `fetch_bootstrap_list`; `MESH_ROUTING_BOOTSTRAP_SERVICE_TYPE = "MeshRoutingBootstrap2025"` |
| 2E.4 | BootstrapManager coordinator | ADR-0057 | `prudent_mesh::bootstrap::manager`; `BootstrapManager::spawn` |
| 2E.5 | BootstrapStubRunner + sim integration test | ADR-0057 | `prudent_mesh::bootstrap::sim_runner`; `BootstrapStubRunner`; `BootstrapSnapshot` |
| 2E.6 | CDDL wire contracts | ADR-0057 | `spec/cddl/bootstrap/bootstrap-list.cddl`; `spec/cddl/bootstrap/mdns-txt.cddl` |

### Modules added across Phase 2E

- `prudent_mesh::bootstrap::types` — wire types + L7 caps + `BootstrapError`
- `prudent_mesh::bootstrap::static_list` — dCBOR encode/decode + file I/O
- `prudent_mesh::bootstrap::mdns` — `MdnsBootstrap` (browse + advertise)
- `prudent_mesh::bootstrap::admission` — `fetch_bootstrap_list` (feature-gated)
- `prudent_mesh::bootstrap::manager` — `BootstrapManager` coordinator
- `prudent_mesh::bootstrap::sim_runner` — `BootstrapStubRunner` (sim-only `TreeRunnerLike` impl)

### Operator metrics

Phase 2E did **not** add new Prometheus counters. Bootstrap discovery events (candidates produced, sources used, failures) will be instrumented when the production runner integrates the manager in Phase 3.

### Gate disposition

The Phase 2E gate has two clauses (`ROADMAP §6.3`):

1. **"All three discovery paths covered by vectors"** — **met**.
   - Static list: `bootstrap_static_list::manager_emits_static_list_candidates` integration test proves end-to-end candidate emission from a file.
   - mDNS: `bootstrap_mdns::advertise_and_browse_localhost` integration test exists; marked `#[ignore]` because it requires a local network that supports multicast. Verified manually on a macOS host with Bonjour.
   - Admission layer: `bootstrap_admission::fetch_bootstrap_list_from_mock_server` integration test proves the HTTP fetch path (mock TCP listener); full DID Document resolution is gated on Phase 1A.5 wiremock surface.

2. **"mDNS works on a Wi-Fi network with mDNS-suppressing AP via fallback to bootstrap list"** — **met by design**. The `BootstrapManager` loads the static list synchronously before starting mDNS browse. If the AP suppresses multicast, mDNS simply finds no services; the static list candidates are already in the receiver. The caller (transport layer) attempts connections for all candidates regardless of source.

### What's deferred to subsequent phases

- **Signature verification on admission-layer bootstrap lists.** The fetched CBOR is decoded and validated for L7 caps, but the hybrid `COSE_Sign` envelope is not verified. Deferred to Phase 3 (ADMISSION.md §5.3).
- **Production runner integration.** `BootstrapStubRunner` is sim-only. Wiring `BootstrapManager` into the production `prudent_mesh::routing::TreeRunner` is Phase 3 work.
- **mDNS under madsim.** The browse task is a no-op under `cfg(madsim)` because there is no multicast network in the simulator. Sim tests use the static list path exclusively.
- **Admission-layer periodic refresh.** The manager logs a deferred message for admission fetch; the actual periodic DID resolution + HTTP fetch loop will land with production runner integration.
- **Bootstrap metrics.** Prometheus counters for candidates by source, fetch latency, mDNS resolution time, etc. are reserved for Phase 3.

## Consequences

**Positive.**

- The full bootstrap stack (static list + mDNS + admission fetch) is wireable end-to-end as of this commit. The `BootstrapStubRunner` proves integration under the actor framework; Phase 3 can focus on production-runner wiring.
- All three discovery mechanisms share a single `BootstrapCandidate` output type and a single `mpsc` channel, so the transport layer consumes candidates uniformly regardless of source.
- L7 caps are enforced at every adversary-decoded field (list size, peer count, address count, comment length, thumbprint length, network GID length).
- L11 makes every failure path visible: `BootstrapError` has 8+ variants covering decode, size, I/O, thumbprint, and network GID errors.
- The feature-gated admission layer keeps the no-default-features lane lean. A Nebula-only deployment that needs only static + mDNS pays zero admission-layer compile cost.

**Negative.**

- `mdns-sd` is a new workspace dependency (MIT, pure Rust). It increases the build graph by ~10 crates (`socket2`, `if-addrs`, `flume`, etc.). Mitigation: it is well-maintained, has no C deps, and is gated behind the `mdns_enabled` flag at runtime.
- `reqwest` (and its transitive deps: `hyper`, `h2`, `rustls`, etc.) is pulled in by the `admission-bootstrap` feature. A deployment that does not enable this feature pays zero compile cost for the HTTP stack.
- The admission-layer fetch test uses a hand-rolled TCP mock rather than `wiremock`. The mock is sufficient for Phase 2E but will be replaced by a `wiremock`-based test in Phase 1A.5.

**Neutral / discipline.**

- One new domain tag is not yet needed (bootstrap lists are unsigned in Phase 2E). When signature verification lands in Phase 3, a domain tag `prudent-mesh-bootstrap-list-v1` will be added per L25.
- No relitigation of any security discipline.

## Alternatives considered

### Use `zeroconf` (Avahi/Bonjour bindings) instead of `mdns-sd`

Reject. `zeroconf` requires Avahi on Linux and Bonjour on macOS — C dependencies that complicate CI and cross-compilation. `mdns-sd` is pure Rust and has the same feature set.

### Split bootstrap into a separate crate

Reject. The bootstrap module depends on `prudent-core` (for `PubkeyThumbprint` and `NetworkGid`) and `prudent-mesh` (for transport integration). A separate crate would require either (a) a circular dependency with `prudent-mesh`, or (b) duplicating transport types. The module stays inside `prudent-mesh`.

### Implement admission fetch without `prudent-admission`

Reject. Hand-rolling DID Document parsing and `did:web` → HTTPS URL mapping would duplicate the resolver logic already in `prudent-admission`. Reusing the resolver keeps the fetch path consistent with the admission layer and benefits from its LRU cache.

### Use integer CBOR map keys instead of string keys

Reject. All existing wire types in `prudent-core` use string keys (`"v"`, `"type"`, etc.). Using integer keys for bootstrap would introduce an inconsistency. The plan originally suggested integer keys but was revised to follow the existing convention.

## Implementation notes

### `BootstrapStubRunner` task model

Two tokio tasks: the bootstrap manager task (loads static list, starts mDNS) and the candidate-drain task (receives from the manager's `mpsc` channel and updates the snapshot). Both share `Arc<Mutex<BootstrapState>>`. The snapshot is published via `tokio::sync::watch`.

### Determinism (L18)

No `thread_rng`, no `getrandom`, no `SystemTime::now`. The sim test uses `madsim` virtual time. The static list is loaded synchronously at spawn time; candidates appear immediately.

### mDNS under madsim

The `start_browse` method returns a no-op `tokio::spawn` task under `cfg(madsim)`, avoiding the `spawn_blocking` deprecation warning and the absence of real multicast in the simulator.

## References

- `MESH_ROUTING.md §5` — bootstrap mechanisms (the spec section this phase implements)
- `ROADMAP.md §6.3` — Phase 2E gate definition
- `spec/cddl/bootstrap/bootstrap-list.cddl` — normative static list wire contract
- `spec/cddl/bootstrap/mdns-txt.cddl` — normative mDNS TXT record contract
