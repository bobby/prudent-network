# ADR-0044 — `SelectionPolicy` production impls + policy-aware forwarding (Phase 2B.3)

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0042 (`prudent-mesh` scaffold + `SelectionPolicy` skeleton), ADR-0043 (greedy + snake forwarding); `MESH_ROUTING.md §3.5`; lessons **L14**, **L18**, **L26**

## Context

ADR-0042 landed the `SelectionPolicy` trait + `PeerTier` enum + `RoundRobin` reference impl per L14 day-one. ADR-0043 specified that the trait was held for 2B.3 integration: "the tier-aware tie-break filter that 2B.3 will layer on top: when greedy or snake produces multiple candidates at equal distance, the active policy chooses among them". This ADR lands that integration: the two production impls (`RandomReachable`, `SignalStrengthTopK`) plus a policy-aware variant of `pick_next_hop` plus runner-side wiring.

## Decision

### Production impls

**`RandomReachable`** (`crates/prudent-mesh/src/peer/selection.rs`):

- Filters candidates by recency: a peer whose `last_seen_ms` is more than `window_ms` in the past relative to `clock.now_ms()` is rejected.
- From the surviving set, picks uniformly at random via a caller-seeded `ChaCha20Rng`.
- Sorts the surviving set by `PubkeyThumbprint` before indexing so the pick is deterministic given (seed, surviving-set). HashMap/BTreeMap iteration order on the caller's side cannot perturb the choice.
- L26: the RNG is seeded at construction by the caller (`from_seed(seed, clock, window_ms)` or `with_default_window(seed, clock)`); production callers derive the seed from any entropy source they trust at the admission-layer boundary; tests pass `[0x42; 32]`-style fixed seeds so madsim multi-seed runs reproduce byte-identically.
- `DEFAULT_REACHABLE_WINDOW_MS = 90_000` (3 advertisement intervals at the spec's 30s ± 5s cadence — drops a peer after ~3 missed adverts).

**`SignalStrengthTopK`** (same module):

- Filters to candidates with `signal_strength = Some(_)`.
- Sorts by signal-strength desc, secondary by lex-min thumbprint (so the top-K set is stable across runs).
- Within the top `k`, picks the lex-min thumbprint.
- Stateless + deterministic — no RNG needed.
- `DEFAULT_SIGNAL_STRENGTH_K = 3`. Constructor clamps `k = 0` to `1` so callers who pass `0` get the "single-best-link" semantics they probably meant.

Both impls return discriminated `SelectionFailure::{NoCandidates, AllFiltered}` on the empty-vs-all-rejected boundary, matching the 2B.1 review-followup's L11 sharpening.

### Policy-aware forwarding

New free function `pick_next_hop_with_policy(inputs, policy)` in `routing/forward.rs`. Same 5-step algorithm as `pick_next_hop` but Steps 3 (greedy) and 4 (snake) collect the **tie set** at the minimum distance and hand it to the policy:

```text
pick_next_hop_with_policy(inputs, policy):
  1. if dest == self                           -> Local
  2. if dest in candidates                     -> Forward(dest)
  3. if candidates is empty                    -> Drop
  4. greedy (with placeholder guard from 2B.2):
       collect strictly-closer peers; find min distance;
       collect tie set at that distance;
       match policy.pick_next_hop(tie_set, dest):
         Ok(t)                  -> Forward(t)
         Err(AllFiltered)       -> advance to step 5 (snake)
         Err(NoCandidates)      -> fallback: deterministic XOR/lex pick from tie set
  5. snake:
       compute min XOR distance; collect tie set;
       match policy.pick_next_hop(tie_set, dest):
         Ok(t)                  -> Forward(t)
         Err(_)                 -> fallback: deterministic lex-min thumb from tie set
```

`AllFiltered` from greedy advances to snake; `AllFiltered` from snake falls back to a deterministic in-tie-set pick (lex-min thumb). The fallback exists so a strict policy (e.g., a `SignalStrengthTopK` against a candidate set with no signal-strength data) cannot strand traffic.

Existing `pick_next_hop` (no policy) is unchanged — the deterministic baseline stays for tests + as the "no policy" runtime default.

### Runner integration

`RunnerConfig` gains an `Option<Arc<dyn SelectionPolicy>>` `policy` field. `TreeRunner::pick_next_hop`:

- `None` → routes through `pick_next_hop` (deterministic baseline; preserves 2B.2 behaviour).
- `Some(p)` → routes through `pick_next_hop_with_policy(&inputs, p.as_ref())`.

This keeps the policy entirely runtime-configurable; tests that don't care about policy pass `policy: None`, tests that exercise the integration construct an `Arc<dyn SelectionPolicy>` and pass it in.

## Consequences

**Positive.**

- L14 trait + production impls land before the forwarding hot path comes online (Phase 2C+ QUIC), matching the lesson's "trait shape goes in early; retrofitting per-tier policies after the fact is painful".
- Policy-aware forwarding is opt-in. Existing callers (election convergence tests, forwarding_ring) pass `policy: None` and see no behavioural change.
- `SelectionFailure::AllFiltered` from greedy falls through to snake, so a strict policy doesn't strand traffic on a node where every link-neighbour is filtered out.
- Both production impls compose with the deterministic baseline: `RandomReachable` adds reachability filtering on top, `SignalStrengthTopK` adds link-quality filtering. Operators can mix per-deploy.
- L18 / L26 friendly. `RandomReachable`'s RNG is caller-seeded so the madsim multi-seed lane reproduces. `SignalStrengthTopK` is stateless.

**Negative.**

- XOR ties on the snake step are impossible for distinct 32-byte thumbprints (`xor_distance(a, dest) == xor_distance(b, dest) => a == b`). The policy fires on snake only with a 1-element tie set, where it can either pick or reject (and we fall back). The realistic tie case is greedy, where multiple peers at the same tree-distance from dest can coexist. Documented in the `policy_breaks_greedy_tie_via_signal_strength` test.
- Policy invocation is per-forwarding-decision. With ML-DSA-44 verification already dominating per-packet cost in Phase 2C+, the policy's O(n log n) sort (RandomReachable + SignalStrengthTopK) is in the noise. Worth re-measuring once the QUIC hot path lands.
- A poorly-designed policy that always returns `AllFiltered` degrades forwarding to "deterministic pick from the unfiltered tie set" — strictly weaker than the no-policy baseline, since the policy still gets called per decision. The runner config makes this opt-in; operators who don't need filtering pass `None`.

**Neutral / discipline.**

- No new wire-format changes.
- No new domain tags.
- No relitigation of any project security discipline. L9 (full-32-byte comparisons) holds: `SignalStrengthTopK`'s secondary sort uses `PubkeyThumbprint::cmp` (full 32 bytes); `RandomReachable`'s deterministic-sort step similarly compares full thumbprints.

## Alternatives considered

### Make the policy the primary algorithm (replace pick_next_hop)

Reject. `pick_next_hop` has structural decisions (`Local`, `Drop`, direct-neighbour short-circuit) that aren't policy concerns. Inverting the layering would force `RoundRobin` etc. to re-implement those branches. Keeping policy as a tiebreaker within Steps 3+4 preserves the existing algorithm's correctness invariants.

### Pre-filter candidates before the algorithm (rather than post-tiebreak)

Reject. Pre-filtering would mean a strict policy could rule out the only available link-neighbour, leaving a Drop where a deterministic pick would have moved the packet. The post-tiebreak design + AllFiltered fallback preserves liveness.

### Add a `filter_candidates` method to `SelectionPolicy` (separate from `pick_next_hop`)

Defer. Two-method traits encourage impls that only fill in one — and we'd want pre-filtering to compose with tiebreaking anyway. Today's single-method trait is sufficient for the two production impls + `RoundRobin`. Re-evaluate if a future tier wants both (e.g., a hybrid signal-strength filter + round-robin tiebreak).

### Use `rand` directly instead of `rand_chacha`

Reject. `rand`'s default `ThreadRng` reads from `OsRng`, which is the exact non-determinism L26 forbids in library code exercised by the madsim lane. `rand_chacha::ChaCha20Rng` with a caller-supplied seed is the canonical seeded RNG pattern across the workspace (the OID4VCI nonce factory, the election state machine's nonce_factory).

## Implementation notes

### `rand_chacha` is a regular dep (not dev-only)

Moved from `[dev-dependencies]` to `[dependencies]` because `RandomReachable` carries a `ChaCha20Rng` at construction. The workspace pin is `rand_chacha 0.10` (same as `prudent-admission`'s MeshCore agent and the existing convergence test fixtures).

### `Mutex<ChaCha20Rng>` rather than `RwLock` or atomic

`ChaCha20Rng::next_u32` takes `&mut self`. The trait method `SelectionPolicy::pick_next_hop` takes `&self`. `Mutex` is the simplest reconciliation; the critical section is the time to draw 4 bytes of RNG output — negligible.

### Determinism-sort inside `RandomReachable`

The impl sorts the surviving candidate slice by `PubkeyThumbprint` before indexing. This makes the pick deterministic given (seed, surviving-set). Without it, the caller's iteration order over `candidates` would leak into the choice — operationally fine but breaks the L18 determinism check (ADR-0009).

### `SignalStrengthTopK::new(0)` clamps to 1

Constructor clamps `k = 0` to `1`. The alternative ("return AllFiltered if `k == 0`") would silently degrade callers who passed `0` thinking "the best single link". The clamp makes the off-by-one obvious + corresponds to the most-likely operator intent.

### Runner's `pick_next_hop` matches against `Option<Arc<dyn SelectionPolicy>>`

Branch is one `match` per call; the indirect call cost is bounded by the dyn-dispatch through `&dyn SelectionPolicy`. Cheaper than always going through the policy path with a `Box<dyn ...>` `NoopPolicy`-style impl, and keeps the deterministic baseline visible in the call graph.

### XOR ties don't exist; greedy is where policy actually fires

Two distinct 32-byte thumbprints cannot produce the same XOR distance to any third thumbprint (the byte-by-byte XOR distinguishes them). So the snake step's tie set is always 1 element; the policy gets a single-candidate input and can pick / reject. Greedy is where multiple peers at the same tree-distance from dest realistically coexist; that's where `RandomReachable` randomly distributes load + `SignalStrengthTopK` prefers higher-quality links.

### Existing call sites updated

`RunnerConfig`'s new `policy: Option<Arc<dyn SelectionPolicy>>` field broke the two existing test-side construction sites in `tests/election_convergence.rs` and `tests/forwarding_ring.rs`. Both updated to pass `policy: None` (preserving the 2B.1/2B.2 deterministic behaviour). A new `tests/policy_routing.rs` integration test exercises the `Some(RandomReachable)` path on a 3-node ring.

## References

- `MESH_ROUTING.md §3.5` Forwarding decisions
- ADR-0042 — `SelectionPolicy` trait + `SelectionFailure` discriminator + `RoundRobin` reference impl
- ADR-0043 — greedy + snake forwarding
- Lesson L14 — tier-aware peer selection policy (day-one trait shape)
- Lesson L18 — actor-based simulation: madsim multi-seed determinism
- Lesson L26 — non-deterministic library inputs are caller-supplied
- Kademlia — `https://en.wikipedia.org/wiki/Kademlia` (XOR-distance, RandomReachable inspiration)
- Yggdrasil v0.5 — `https://github.com/yggdrasil-network/yggdrasil-go` (snake-routing inspiration)
