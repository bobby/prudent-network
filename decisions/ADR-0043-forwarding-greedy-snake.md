# ADR-0043 — Forwarding decision: greedy + snake fallback (Phase 2B.2)

**Status:** Accepted
**Date:** 2026-05-21
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0041 (routing wire types), ADR-0042 (re-election freshness signal); `MESH_ROUTING.md §3.5`; lessons **L7**, **L9**, **L11**

## Context

`MESH_ROUTING.md §3.5` specifies the per-hop forwarding decision as **greedy step (primary), snake fallback**. The wire types (`TreeCoordinate`, `RootAnnouncement`, `PeerAdvertisement`) landed in 2B.0 (ADR-0041); the root election state machine + runner landed in 2B.1 (ADR-0042). What's missing for a working data plane is the actual forwarding decision + the peer-table state it reads from.

## Decision

### Module layout

Phase 2B.2 adds:

- `prudent_mesh::peer::table::PeerTable` — concurrent `Arc<RwLock<BTreeMap<PubkeyThumbprint, PeerEntry>>>` populated from accepted `PeerAdvertisement`s. Bounded at `MAX_PEERS = 4096` with stalest-first eviction; `STALE_PEER_AGE_MS = 5 minutes` for periodic pruning.
- `prudent_mesh::routing::distance::{tree_distance, xor_distance}` — the two metrics greedy and snake use respectively.
- `prudent_mesh::routing::forward::pick_next_hop` — pure function taking `ForwardingInputs` and returning `ForwardingDecision`. Implements the §3.5 algorithm in five steps (local / direct neighbour / greedy / snake / drop).
- `TreeRunner::pick_next_hop(dest_thumb)` + `TreeRunner::peer_table()` — public forwarding API on the runner. The runner also now emits a hybrid-signed `PeerAdvertisement` every tick so direct peers populate each other's tables.

### Algorithm

```text
pick_next_hop(inputs):
  1. if dest_thumb == self_thumb            → Local
  2. if dest_thumb in candidates            → Forward(dest_thumb)
  3. if candidates is empty                 → Drop
  4. if dest_coord known and same root:
       greedy_pick = min-by tree_distance over
                     peers whose distance < self's distance
       if greedy_pick is some              → Forward(greedy_pick)
  5. snake_pick = min-by xor_distance(thumb, dest_thumb) over candidates
                  (tie-break by lex-min thumbprint)
     return Forward(snake_pick) or Drop if no candidates
```

### `tree_distance`

```text
tree_distance(a, b) =
    if a.root != b.root: None
    else: (a.path.len() - common_prefix_len) + (b.path.len() - common_prefix_len)
```

Returns `None` for cross-root pairs (the caller treats this as "skip greedy, go to snake") because tree distance is undefined across distinct spanning trees.

### `xor_distance`

```text
xor_distance(a, b) = [ a.0[i] ^ b.0[i] for i in 0..32 ]
```

Compared via lexicographic order on `[u8; 32]` (big-endian magnitude). Kademlia-style XOR distance is symmetric, satisfies a triangle inequality, and has a unique zero — sufficient for greedy progress and tie-breaking.

### Snake comparison: XOR (not absolute difference)

§3.5 calls for "the neighbour whose `node_pubkey_thumbprint` is numerically closest to `coord_D`'s associated thumbprint". The spec doesn't pin a specific "closest" metric. We pick **XOR** because:

- XOR is the standard metric for prefix-balanced peer-to-peer routing (Kademlia, IPFS Bitswap, BitTorrent Mainline DHT). Network operators reading the spec recognise it.
- XOR has the symmetric + zero properties absolute difference doesn't (`|a - b|` on 32-byte big-endian integers requires expensive overflow-safe arithmetic, and the wrap-around semantics are unclear).
- XOR computes in O(32) byte operations — no carry propagation, no `BigUint` allocation.

The alternative (absolute difference on 256-bit big-endian unsigned) would also work and produces similar routing decisions on uniformly-distributed thumbprints, but the XOR choice keeps the implementation small + matches operator intuition. Documented here so a future sub-phase doesn't switch the metric silently.

### Why `pick_next_hop` is a pure function

The forwarding decision has no internal state — it's a function of (self, dest, peer-table snapshot, dest-coord lookup). The runner takes the lock on `RunnerState`, snapshots `self_tree_coord`, releases, calls the pure function against a `PeerTable::snapshot()`. The forwarding decision itself never touches the mutex.

This:

- Keeps unit tests trivial (no actor sim, no clock, no tokio runtime).
- Lets the future packet-forwarding hot path read the peer table under the `RwLock` (not the runner's outer `Mutex<RunnerState>`), so forwarding doesn't contend with election + tick.
- Matches the verifier + election state-machine pattern (pure-function step) established earlier in the project.

## Consequences

**Positive.**

- Greedy + snake forwarding decisions are testable in isolation. The pure-function shape covers every §3.5 branch (local, direct, greedy, snake-fallback, drop, cross-root) with 8 unit tests.
- The runner integration is a thin layer: `TreeRunner::pick_next_hop` is ~12 LOC plus the existing helpers. The hot path on packet forwarding (which doesn't exist yet — lands in 2C+ with QUIC) will read the same peer table and call the same pure function.
- The 5-node ring forwarding integration test verifies the full pipeline: PeerAdvertisement emission → mailbox → decode → verify (L25 domain-tag) → peer-table update → `pick_next_hop` returns a usable next-hop.

**Negative.**

- `self_tree_coord.path` is a placeholder (`Vec::new()`) for non-root self until the spanning-tree-build sub-phase lands. Naively running greedy with this placeholder would NOT just degrade to snake — it would *miscue* greedy: `tree_distance(self_coord, dest_coord)` would report `dest_coord.path.len()` regardless of subtree, admitting any peer whose `path.len() < dest_coord.path.len()`. Greedy would collapse into "pick the peer closer to the root", which is actively wrong. `pick_next_hop` detects the placeholder (`self_coord.path.is_empty() && self_coord.root_pubkey_thumbprint != self_thumb`) and **skips Step 3 entirely**, falling through to snake. Confirmed by the `non_root_placeholder_skips_greedy_falls_through_to_snake` test in `routing/forward.rs::tests`. Once spanning-tree-build lands, the guard becomes inactive (non-root self has a populated `path`) and greedy is enabled organically.
- The peer-table flood is currently 1-hop only (direct peers receive `PeerAdvertisement`; no multi-hop forwarding). A node's view of non-neighbour peers is therefore initially empty + populated indirectly via `RootAnnouncement` flood-on-accept (which carries the root's identity but not other peers'). This is correct for 2B.2 — a node forwards based on what it knows, and the routing-table density grows as anti-entropy (Phase 2C+) reconciles peer state across the mesh.
- Tree-distance breaks down across re-election epochs: a peer whose `tree_coord.root_pubkey_thumbprint` doesn't match this node's current root returns `tree_distance = None`, falling back to snake. This is the correct behaviour during partition / re-election, but operator dashboards should surface "fraction of forwarding decisions that fell back to snake" as a health metric. Deferred to 2B.4's metrics work.

**Neutral / discipline.**

- No new wire-format changes. The runner consumes the existing 2B.0 wire types via the existing 2B.1 envelope-verification path.
- No new domain tags. ADR-0040's `project_wide_tag_and_length_prefix_pin` test still has the two routing tags from 2B.0; this ADR adds no new ones.
- No security-discipline relitigation. The L7 cap on `MAX_PEERS` follows the existing pattern. L9 (full-32-byte identifiers in security comparisons) is satisfied by the implementation: `xor_distance` operates on the full 32-byte thumbprint; lex tiebreaks compare full `PubkeyThumbprint` values; nowhere does the forwarding path key off a truncated identifier. (Per `feedback_no_security_rule_relitigation.md`: we do not argue L9 "doesn't apply to forwarding" — it does, and the implementation complies.)

## Alternatives considered

### Track every announced peer in the runner state (no separate table)

Reject. The runner state is held under a `Mutex` for serialisation between event + tick tasks. Reading the peer set under that mutex for every forwarding decision would contend with election + tick — high-frequency forwarding (eventual packet path) would block low-frequency state-machine work and vice versa. The `Arc<RwLock<PeerTable>>` lets reads (forwarding decisions) parallelise with the rare writes (PeerAdvertisement accepts).

### Use absolute u256 difference instead of XOR for snake

Reject (rationale above). XOR has stronger properties + a smaller implementation surface.

### Forward `PeerAdvertisement` on accept (multi-hop flood)

Defer. 2B.2 emits `PeerAdvertisement` to direct peers; receivers do NOT re-flood. Multi-hop peer awareness arrives via anti-entropy in 2C+ (`MESH_ROUTING §6.1`: "the membership state Prudent Mesh reconciles between peers is the set of `(pubkey_thumbprint, tree_coordinate, last_seen)` tuples for all known nodes"). Flood-forwarding `PeerAdvertisement` would inflate bandwidth (every 30s, every peer, fan-out N) for marginal routing-table coverage benefit.

### Use a separate spanning-tree-build module to populate `self_tree_coord`

Defer. The spanning-tree-build (parent selection + port assignment) is a non-trivial state machine in its own right and benefits from being designed alongside snake-routing correctness and root-grinding detection. Splitting it across 2B.2 (forwarding API), 2B.3 (selection policy impls), and 2B.4 (root grinding) is the natural sub-phasing per the ROADMAP §6.1 outline.

## Implementation notes

### Step 2 sources from link-state, not the peer table

`pick_next_hop`'s Step 2 ("direct neighbour") consults `ForwardingInputs::link_neighbours` — the runner's `direct_peers` set, populated by `TransportEvent::PeerUp`/`PeerDown`. It does NOT consult the peer-table snapshot. The peer table holds every peer this node has accepted a `PeerAdvertisement` from, which, once 2C+ anti-entropy reconciles multi-hop peer state, includes peers we have no transport link to. Short-circuiting on peer-table membership alone would silently mis-deliver a destination we *know about* but cannot *reach* in one hop, with no transport-layer fallback (the transport returns "no peer" rather than retrying via snake/greedy). The integration test `non_neighbour_in_peer_table_does_not_short_circuit_step_2` in `routing/forward.rs::tests` is the regression guard.

### `SelectionPolicy` is held for 2B.3 integration, not orphaned

Phase 2B.1's `SelectionPolicy` trait + `PeerTier` enum + `RoundRobin` reference impl (L14 day-one) are NOT consumed by `pick_next_hop` in 2B.2. The greedy + snake decision is deterministic and policy-independent — every peer is treated identically by the metrics. `SelectionPolicy` is the tier-aware tie-break filter 2B.3 layers on top: when greedy or snake produces multiple candidates at equal distance, the active policy picks among them. The `SelectionFailure` discriminator (added in this sub-batch) anticipates the 2B.3 surface so the production impls (`RandomReachable`, `SignalStrengthTopK`) can surface "no candidates" vs. "all filtered" without a follow-up API break.

### Per-source rate-limit on PeerAdvertisement is deferred to 2B.4

2B.2's peer-table flood-resistance is enforced by `MAX_PEERS` admission control (`UpdateOutcome::FullRefusedNew` rather than displacing existing entries) + periodic `prune_stale` from the runner tick. A per-source insert rate-limit (preventing an attacker from filling the table during boot before legitimate peers arrive) belongs in 2B.4 alongside the root-grinding detector — that work is the natural place for cross-source-rate-correlation analysis.

### `NodeActor::runner()` accessor

This sub-batch adds a `pub fn runner(&self) -> &R` accessor on `prudent_sim::actor::NodeActor` so integration tests can call runner-specific APIs (`TreeRunner::pick_next_hop`) without going through the narrow `snapshot()` surface. The accessor is general (works for any `TreeRunnerLike` impl, including the existing `StubTreeRunner` if a test needs it).

### Tick-driven `PeerAdvertisement` emission

The runner now emits a hybrid-signed `PeerAdvertisement` on every tick (in addition to the existing `RootAnnouncement` self-refresh when this node is root). The advertisement uses:

- `node_pubkey_thumbprint = self_thumb`
- `node_keyset = self_keyset`
- `node_address = derive_address_rfc4193(NetworkGid([0;5]), &self_keyset)` — the v1 default address mode (ADR-0039). The network GID is a placeholder (`[0; 5]`); operator-configured GIDs land in Phase 2E bootstrap.
- `tree_coord = self_tree_coord`
- `neighbor_count = direct_peers.len()`
- `uptime_ms = 0` — placeholder; real uptime tracking lands with 2B.4 metrics.

The signature routes through `peer_advertisement_signing_input` per L25.

### Tick interval

The runner's `tick_interval` is unchanged (default 200ms; tests use 20ms). `PeerAdvertisement` emits every tick, so under default cadence each node advertises ~5 times per second. The spec's "30s ± 5s jitter" cadence is a future operator-tunable; 2B.2's high-frequency emission accelerates test convergence and is bounded to direct peers (no multi-hop flood).

## References

- `MESH_ROUTING.md §3.5` Forwarding decisions
- ADR-0041 — routing wire types
- ADR-0042 — re-election freshness signal
- Lesson L7 — adversary size caps (here: `MAX_PEERS`)
- Lesson L9 — no truncation in security comparisons (here: full-32-byte XOR)
- Lesson L11 — discriminated decisions (here: `ForwardingDecision::{Local, Forward, Drop}`)
- Kademlia: `https://en.wikipedia.org/wiki/Kademlia` (XOR-distance rationale)
- Yggdrasil v0.5 — snake routing inspiration
