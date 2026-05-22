# ADR-0042 — Re-election freshness signal: only `RootAnnouncement` resets the timer (Phase 2B.1)

**Status:** Accepted
**Date:** 2026-05-21
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0041 (routing wire types, Phase 2B.0); `MESH_ROUTING.md §3.4` "Open spec-clarification"; lessons **L7**, **L11**, **L14**, **L18**, **L25**, **L26**

## Context

`MESH_ROUTING.md §3.4` defines root election as lowest-thumbprint-wins with a 30-second re-election timeout + 60-second hysteresis on re-election initiation. The wire types (`RootAnnouncement`, `PeerAdvertisement`, `TreeCoordinate`) landed in Phase 2B.0 under ADR-0041 with L25 domain-separated signing inputs. There is no state machine consuming them yet.

The spec also names an **open spec-clarification** (`MESH_ROUTING §3.4` lines 135–140) that must be resolved before any state machine ships:

> The rule above admits PeerAdvertisements (signed by the peer, not by the root) as freshness signals for the re-election timer. This creates a ghost-root cascade risk: after a root dies, live peers continue sending PeerAdvertisements that reference the dead root, indefinitely resetting each other's re-election timers. Three resolutions are on the table (decision deferred to the first `mesh-routing-core` ADR):
>
> 1. Only RootAnnouncements reset the timer; peers forward RootAnnouncements through the tree (signature + monotonic root_sequence + 60s freshness cap intact), Yggdrasil v0.5 style.
> 2. PeerAdvertisements embed the most recent RootAnnouncement signature + timestamp; receivers verify the embedded signed timestamp.
> 3. Adopt Yggdrasil v0.5's forwarding semantics by direct citation with a normative reference.

The ghost-root cascade is the concrete failure mode: a dead root's `PeerAdvertisement` echoes continue circulating among survivors, each peer refreshing the freshness timer for every other peer, and no node ever times out the dead root long enough to initiate re-election. The same failure mode was surfaced by Phase 0.B of the actor sim (sylvan `decisions/ADR-0002` Phase 0.B amendment + `prudent-sim`'s `StubTreeRunner` known-dead Goodbye flooding); production cannot rely on Goodbye-equivalent gossip because Goodbye is not a cryptographically-attested signal.

## Decision

**Option 1.** Only `RootAnnouncement` resets the re-election freshness timer. `PeerAdvertisement` updates routing-table state (in the future 2B.2 `routing::forward` module) but does NOT affect the re-election clock.

In the Phase 2B.1 state machine `prudent_mesh::routing::election::ElectionState`:

- `ElectionInput::RootAnnouncement` accepted ⇒ sets `last_root_announcement_at_ms = now_ms`.
- `ElectionInput::PeerAdvertisement` accepted ⇒ does NOT touch `last_root_announcement_at_ms`; returns `ElectionOutput::NoChange` (routing-table state update is delegated to the 2B.2 routing-table module, which lives outside the election state machine).
- `ElectionInput::Tick { nonce }` checks `now_ms - last_root_announcement_at_ms > ROOT_TIMEOUT_MS (30s)` AND the 60s hysteresis window has elapsed; if so, returns `InitiateReElection`.

Peers forward `RootAnnouncement` through the tree (re-broadcast on accept), subject to the existing forwarding rule from `MESH_ROUTING §3.4` steps 1–4 (smaller-thumbprint takeover, monotonic sequence, 60s freshness cap, unknown-epoch-id check). Re-broadcast is the simple "flood on accept" path in 2B.1; 2B.2 will refine forwarding once greedy + snake land.

## Consequences

**Positive.**

- The ghost-root cascade goes away. A dead root cannot mint fresh `RootAnnouncement`s; live peers exchanging `PeerAdvertisement`s do not refresh the freshness timer; the 30-second timeout fires on every survivor.
- `PeerAdvertisement` stays cheap. The advertisement is sent every 30s ± 5s per peer; not inflating it with an embedded `RootAnnouncement` signature avoids ~3 KiB extra payload + a hybrid-verify on the hot path.
- Verification surface is narrow. Only `RootAnnouncement` is verified for freshness; `PeerAdvertisement` verification stays where it is (sender-attested routing state, no freshness obligation).
- Aligned with Yggdrasil v0.5's working approach without locking us to their evolution. We implement the same semantic, but on our own wire types — future Yggdrasil revisions are not Prudent spec events.

**Negative.**

- `RootAnnouncement` must propagate through the tree on accept, not only on origination. The 2B.1 runner ships a "flood on accept" path that is correct but not optimal; bandwidth is bounded by the existing `MESH_ROUTING §3.4` step 4 freshness cap (60s) + the monotonic-sequence rejection (only one announcement per `(root_thumb, sequence)` survives flooding).
- A node that has never seen the current root's `RootAnnouncement` (only `PeerAdvertisement`s referencing it) will time out and initiate re-election even if the root is alive. This is correct behaviour — the node lacks a cryptographically-attested freshness signal — but does mean re-election can fire on a slow-convergence edge case where `RootAnnouncement` propagation is faster via the routing tree than the underlying flood. 2B.2's greedy forwarding will reduce this; 2B.4's root-grinding detector will surface persistent re-election storms as an operator alert (>10 re-elections/hour per `MESH_ROUTING §6.4`).
- **DoS amplification on accept-and-flood.** Option 1 trades per-`PeerAdvertisement` verify cost for per-accepted-`RootAnnouncement` fanout cost. A peer holding the lex-min thumbprint in the connected component can mint a fast-incrementing stream of `RootAnnouncement(seq=N)`, each of which is structurally valid (monotonic sequence advance, intact L4 hybrid sig, intact L25 domain tag) and each of which triggers a full N-1 fanout flood. Monotonic-sequence dedup does NOT bound a *fast-incrementing* attacker. Implementations MUST rate-limit accepted-and-flooded `RootAnnouncement`s per claimed `root_pubkey_thumbprint`; see the **Per-root accept-and-flood rate-limit** implementation note below. The 2B.4 root-grinding detector surfaces this as an operator alert but is detection, not prevention, and is not a substitute for runtime rate-limiting.

**Neutral / discipline.**

- Does NOT change the wire types (option 2 would have added a field to `PeerAdvertisement`). 2B.0 byte-equality vectors remain valid.
- Does NOT relitigate any project security discipline. The L7/L9/L11/L25/L26 rules apply unchanged; this ADR chooses between three architecturally distinct freshness-signal designs, all of which preserve the existing signing + L7 cap + freshness rules. Per the no-security-rule-relitigation meta-rule, no paragraph in this ADR argues that any discipline "doesn't apply".

## Alternatives considered

### Option 2 — embed signed timestamp in `PeerAdvertisement`

Add a `last_root_ann_sig` + `last_root_ann_at` pair to `PeerAdvertisement`; receivers verify the embedded hybrid signature + timestamp before refreshing the freshness timer.

Rejected:

- Inflates every `PeerAdvertisement` (sent every 30s per peer) by an Ed25519 (64 bytes) + ML-DSA-44 (2420 bytes) signature ≈ ~2.5 KiB additional payload. At 100-node fleets with multi-hop propagation this multiplies bandwidth meaningfully.
- L4-style hybrid verification of the embedded signature on every advertisement is a per-advertisement verify cost on the hot path. ML-DSA-44 verify is ~0.3ms in pure Rust on modern hardware — manageable per-advertisement but a real DoS surface if a node is wired to many peers.
- Wire-format change: requires a 2B.0 fixture re-spin (the locked byte-equality vectors change). The byte-equality gate (L5/L6) makes this expensive: every Rust + Go round-trip vector regenerates.

### Option 3 — direct citation of Yggdrasil v0.5 forwarding semantics

`MESH_ROUTING.md §3.4` would carry a normative reference to Yggdrasil v0.5's RootAnnouncement forwarding section; Prudent inherits those semantics by reference.

Rejected:

- Locks Prudent to Yggdrasil's evolution. Every Yggdrasil revision becomes a Prudent spec event; the two-implementation byte-equality gate makes this *worse* (every drift in Yggdrasil's evolution requires a Prudent conformance-vector update).
- Citation-by-reference is fragile for security-sensitive flows. Future Yggdrasil revisions could (in principle) relax invariants that Prudent depends on, with no Prudent spec change to signal the regression.
- Doesn't actually answer the question — Yggdrasil v0.5's text says "only RootAnnouncements reset the timer", which is option 1. Adopting the rule directly (option 1) is clearer than adopting the rule by citation (option 3).

## Implementation notes

### `Clock` trait promoted to `prudent-core`

The `Clock` trait, `SystemClock`, and `FixedClock` originally lived at `prudent_admission::agents::common::clock` (Phase 1C.0). They are promoted to `prudent_core::clock` in this sub-batch so the mesh-side runtime (`prudent-mesh`) can consume the same trait without inverting the admission/mesh layering (admission is the control plane; mesh is the data plane; data-plane crates must not depend on control-plane crates).

The original `prudent_admission::agents::common::clock` module is now a one-line `pub use prudent_core::clock::*;` re-export — existing call sites in `prudent-admission` continue to resolve unchanged.

The `SystemClock` impl is gated behind the `std` feature (it reads `std::time::SystemTime`). `Clock` + `FixedClock` compile under `no_std + alloc` so embedded targets (LoRa gateways via MeshCore per `CLAUDE.md` "What Prudent does not do") can adopt the trait with their own platform-clock impl.

### `VerifiedRootAnnouncement` / `VerifiedPeerAdvertisement` witness types

The election state machine takes already-verified inputs via `VerifiedRootAnnouncement<'a>` / `VerifiedPeerAdvertisement<'a>` witness types constructed only by `new_verified_root_announcement` / `new_verified_peer_advertisement`. The runner calls these constructors immediately after `verify_hybrid_44_bytes` succeeds against the canonical `*_signing_input` digest (ADR-0041 + ADR-0040). The witness type is a discipline anchor (and a documentation surface), not a cryptographic enforcement boundary — the constructors are `pub` because the runner sometimes lives in a different crate.

### `MAX_KNOWN_ROOT_SEQUENCES` eviction policy

The `seen_sequences` map is bounded at `MAX_KNOWN_ROOT_SEQUENCES = 1024` entries. On overflow, the highest-thumbprint entry is evicted (worse-candidate first) — we keep the more interesting low-thumbprint candidates. The current node's own thumbprint is never evicted; this protects the self-announcement sequence from being clobbered by attacker-controlled candidate flooding.

### `MAX_RECENT_EPOCH_IDS` LRU

The `recent_epoch_ids` LRU caps replay-defence memory at 256 distinct epochs. The operator-alert threshold for re-election storms is >10 / hour (`MESH_ROUTING §6.4`); 256 distinct epochs over the LRU lifetime is two orders of magnitude headroom over that bound. Tunable in future sub-phases if monitoring data argues for a different size.

### Forwarding-on-accept is a 2B.1 stub

The 2B.1 runner re-broadcasts an accepted `RootAnnouncement` to every connected peer except the source. 2B.2 keeps the flood path for `RootAnnouncement` (control plane); greedy + snake under `prudent_mesh::routing::forward` is for data-packet forwarding only.

### Per-root accept-and-flood rate-limit

Implementations MUST cap accepted-and-flooded `RootAnnouncement`s per claimed `root_pubkey_thumbprint` per sliding window. The reference impl in `prudent_mesh::routing::runner` enforces:

| Constant                                 | Default value | Source              |
|------------------------------------------|--------------:|---------------------|
| `MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW`      | 10            | matches `CLAUDE.md`'s QUIC handshake rate-limit of 10 / minute / source IP |
| `ROOT_ANNOUNCEMENT_RATE_WINDOW_MS`       | 60_000 ms     | matches `ROOT_ANNOUNCEMENT_MAX_AGE_MS` |
| `MAX_RATE_LIMITED_ROOTS`                 | 256           | L7 cap on the rate-limiter map |

The rate-limiter:

- is keyed by the announcement's **claimed** `root_pubkey_thumbprint` (not the transport-peer source), so the same announcement bounced via many transport peers cannot multiply the accepted-and-flooded rate;
- evicts the entry with the oldest `window_start_ms` on overflow, and **NEVER** evicts the runner's own `self_thumb` entry (the self-announcement path is never starved by attacker-controlled candidate flooding);
- when the cap is hit, the runner still **accepts** the announcement into the election state machine (so the lowest-thumbprint-wins comparison continues to function) but **suppresses the fanout flood** and emits a `tracing::warn!` with the source thumbprint + claimed root thumbprint + cap + window — this is the L11 visible-failure path. Future operator dashboards (2B.4) can metric these warnings to detect the attack.

Tests in `prudent_mesh::routing::runner::tests` exercise the cap; the L18 madsim multi-seed lane re-runs them under 10 different runtime seeds (ADR-0009) so the suppression is determinism-stable.

### State machine is testable in isolation

The state machine is pure: no I/O, no internal clock, no internal randomness. Tests construct one with `ElectionState::new(self_thumb, self_keyset)` and feed `ElectionInput`s with explicit `now_ms` values + caller-minted `NonceMaterial`. The pure-function shape lets us drive every code path deterministically; the unit tests in `prudent_mesh::routing::election::tests` cover the §3.4 forwarding-rule branches (smaller-thumb takeover, monotonic-sequence rejection, freshness-cap rejection, future-skew rejection, keyset/thumbprint mismatch, epoch-id-replay), the tick-driven timeout + hysteresis logic, the L7 cap on `seen_sequences`, and the ADR-0042 anchor (`peer_advertisement_does_not_reset_freshness`).

### `SelectionPolicy` trait skeleton (L14 day-one)

Phase 2B.1 also ships `prudent_mesh::peer::{SelectionPolicy, PeerTier, PeerCandidate, RoundRobin}` per L14 ("the trait shape goes in early; retrofitting per-tier policies after the fact is painful"). The `RoundRobin` reference impl is the only one in 2B.1; `RandomReachable` and `SignalStrengthTopK` land in 2B.3 with the forwarding engine. `PeerTier` has one variant (`Single`) in v1 per `CLAUDE.md` "What Prudent does not do", but the enum lives in the public API today so future tier additions are an additive change rather than a refactor of every consumer.

## References

- `MESH_ROUTING.md §3.4` "Open spec-clarification" (lines 135–140)
- ADR-0041 — routing wire types (Phase 2B.0)
- ADR-0040 — `domain_separated_digest` + `four_pubkey_ikm` structural lock
- ADR-0009 — madsim multi-seed determinism check
- ADR-0007 — cfg(madsim) per-crate tokio swap
- Lesson L14 — tier-aware peer selection policy
- Lesson L18 — actor-based simulation: madsim for determinism, tokio for scale
- Lesson L25 — explicit domain-separation on every signing input
- Lesson L26 — non-deterministic library inputs are caller-supplied
- Yggdrasil v0.5 — `https://github.com/yggdrasil-network/yggdrasil-go` (RootAnnouncement forwarding model that informed option 1)
