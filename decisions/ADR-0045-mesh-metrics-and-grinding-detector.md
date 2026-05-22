# ADR-0045 — Mesh-runtime operator metrics + root-grinding detector (Phase 2B.4)

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0036 (admission-side metrics, Phase 1D.5); ADR-0042 (per-root accept-and-flood rate-limiter); ADR-0043 (greedy + snake forwarding, peer-table admission control); ADR-0044 (`SelectionPolicy` production impls); `MESH_ROUTING.md §6.4`; lessons **L7**, **L11**

## Context

`MESH_ROUTING.md §6.4` ("DoS surface and rate limits") prescribes operator alerting on root-election storms:

> Re-elections are logged for operator review; **>10 re-elections in an hour triggers an alert**.

Phases 2B.1–2B.3 wired the load-bearing decision points into the runner (election, RootAnnouncement flood + accept, peer-table admission control, forwarding) and each path already emits a `tracing::warn!` on every L11-visible silent-drop-class event (rate-limit hit, peer-table full, address-derivation failure, tick rejection, malformed/badly-signed envelope). What was missing:

1. A typed counter surface so operator dashboards can graph the *rate* of those events (the warn-line is per-event; metrics give the curves).
2. The §6.4 root-grinding alert specifically — distinct from the rate-limiter (prevention) in that it surfaces sustained re-election activity even when the rate-limiter is keeping flood fanout in check.

Phase 1D.5 (ADR-0036) shipped the admission-side equivalent (`prudent_admission::operations::metrics`). The mesh side wants the same shape — typed counters, no stringly-typed labels, hand-rolled Prometheus text-format renderer — applied to the routing runtime's decision points.

## Decision

### `prudent_mesh::metrics::MeshMetrics`

Typed `AtomicU64` counter registry mirroring the ADR-0036 pattern. Each metric has its own `inc_*` / `get_*` method; rejection-kind / forwarding-outcome / signal multiplexing goes through small enums (`RootAnnouncementRejectionKind`, `ForwardingOutcome`) rather than label strings. Counters use `Relaxed` ordering — scrape reads always reflect a recent-enough snapshot; cross-thread happens-before isn't needed.

Coverage (18 counters):

- **Election + RootAnnouncement:** `root_elections_initiated`, `root_announcements_accepted`, six per-kind rejection counters (too-old, future, keyset-mismatch, stale-sequence, worse-candidate, epoch-replay), `root_announcement_flood_rate_limited` (ADR-0042 rate-limiter hits), `root_grinding_alerts` (this ADR).
- **PeerAdvertisement + peer-table:** `peer_advertisements_emitted`, `peer_advertisements_accepted`, `peer_table_inserted`, `peer_table_refreshed`, `peer_table_full_refused` (ADR-0043 admission-control hits), `peer_table_stale_pruned` (`prune_stale` count), `direct_peer_cap_dropped` (MAX_DIRECT_PEERS hits).
- **Forwarding:** `forwarding_local`, `forwarding_forward`, `forwarding_drop`, `forwarding_snake_fallback` (Forward outcomes where greedy didn't engage).
- **Ticks:** `ticks_elapsed`, `ticks_rejected` (degenerate-nonce path).

### `prudent_mesh::metrics::render(metrics, prefix)`

Hand-rolled Prometheus text-format renderer. Emits `# HELP` + `# TYPE counter` + the value line for each counter. `prefix` defaults to `"prudent_mesh"` so a node scraping both admission and mesh from the same process can disambiguate (`prudent_admission_*` vs. `prudent_mesh_*`). No HTTP server lives in this crate — operators compose `Arc<MeshMetrics>` with `prudent-admission`'s scrape endpoint or their own.

### `prudent_mesh::metrics::RootGrindingDetector`

Per-claimed-root sliding-window counter. `BTreeMap<PubkeyThumbprint, VecDeque<u64>>` keyed by claimed root thumbprint; each value holds the timestamps (ms) of recent re-election observations within `ROOT_GRINDING_WINDOW_MS = 60 * 60 * 1000` (1 hour). On `observe(root, now_ms)`:

1. Append `now_ms` to the deque.
2. Drop timestamps older than `now_ms - ROOT_GRINDING_WINDOW_MS`.
3. Return `true` if the deque now holds `> MAX_REELECTIONS_PER_HOUR = 10` observations (the operator alert condition).

The alert is **non-deduping**: subsequent observations within the same hour re-fire so persistent grinding stays visible. Dashboards dedupe at the alert-pipeline layer. Bounded at `MAX_TRACKED_ROOTS = 256` (matches the ADR-0042 rate-limiter map cap); on overflow, evict the root with the oldest most-recent observation. Never evicts `self_thumb`.

### Runner integration

`RunnerConfig` gains an `Option<Arc<MeshMetrics>>` `metrics` field. `None` constructs a default registry; `Some` lets the caller share its own. The runner exposes the metrics via `TreeRunner::metrics() -> Arc<MeshMetrics>` so operator scrape endpoints can clone the `Arc` and read counters without taking the runner mutex.

Increment sites in the runner (chosen at the load-bearing decision boundaries — L11):

- **Event loop / `handle_frame`:** `peer_advertisements_accepted` + `peer_table_{inserted,refreshed,full_refused}` per PeerAdvertisement outcome; `root_announcements_accepted` + per-kind rejection counters per RootAnnouncement outcome; `root_announcement_flood_rate_limited` when the ADR-0042 limiter suppresses; `root_grinding_alert` + `tracing::warn!` when the detector crosses threshold for the accepted root.
- **PeerUp handler:** `direct_peer_cap_dropped` when MAX_DIRECT_PEERS is hit.
- **Tick task:** `ticks_elapsed` every tick; `root_elections_initiated` + `root_grinding_alert` (for self-thumb) on `InitiateReElection`; `ticks_rejected` on the degenerate-nonce branch; `peer_advertisements_emitted` per emit; `peer_table_stale_pruned` per pruned entry batch.
- **`TreeRunner::pick_next_hop`:** `forwarding_{local,forward,drop}` per outcome; `forwarding_snake_fallback` when the Forward came from snake rather than greedy (detected by the runner: `dest_coord` missing, root mismatch, or placeholder self all imply snake fired).

## Consequences

**Positive.**

- The §6.4 operator alert ("`>10 re-elections in an hour`") is implemented end-to-end. Operator dashboards see both the per-event `tracing::warn!` log line AND the `prudent_mesh_root_grinding_alerts_total` counter.
- The metrics surface gives operators rates for every L11-visible silent-drop / rejection / cap-hit path that 2B.0–2B.3 added warn-logs for. No need for log-derivation scripts.
- `MeshMetrics` is intentionally `Send + Sync` and shared via `Arc`. Operators can read counters from any task without contending with the runner mutex (which holds `RunnerState`, peer set, election state machine).
- Mirrors ADR-0036's admission-side metrics shape, so a deploy that runs both an admission daemon + a mesh node uses one scrape endpoint pattern with two namespaces (`prudent_admission_*` + `prudent_mesh_*`).

**Negative.**

- 18 counters per node × `AtomicU64` = ~144 bytes of cold counter state per `MeshMetrics`. Trivial at any operational scale; mentioned for completeness.
- Snake-fallback detection inside `TreeRunner::pick_next_hop` reconstructs the greedy-eligibility predicate (`dest_coord` known, same root, not placeholder, not Step-2 direct) outside `forward::pick_next_hop`. Duplicate logic between the algorithm + the metric. A future refactor could lift this into `ForwardingDecision` itself (e.g., `Forward { thumb, via_greedy: bool }`), but that's a wire-internal change and not load-bearing for 2B.4.
- The grinding detector is per-claimed-root. A coordinated grinding attack across many claimed roots would not trigger any *one* root's threshold — but each root would still increment the per-root rate-limiter (ADR-0042), and operators see the rate-limiter hits as `root_announcement_flood_rate_limited_total`. Documented here as the layered defence: ADR-0042 caps fanout per root; ADR-0045 alerts on volume per root. Cross-root coordinated grinding is detected via the rate-limiter metric, not the grinding-detector metric.

**Neutral / discipline.**

- No new wire-format changes.
- No new domain tags.
- No security-discipline relitigation. L7 caps (`MAX_TRACKED_ROOTS = 256`, `MAX_REELECTIONS_PER_HOUR` boundary) follow the existing pattern; L11 visibility is *sharpened* (every previously-warn-only path now has a counter).

## Alternatives considered

### Use a `metrics` / `prometheus-client` crate

Reject. ADR-0036 already chose hand-rolled emission for the admission side. Same rationale applies: the counter surface is small enough that a 200-line `format.rs` is easier to audit than a dependency. Workspace pin discipline matters here — adding a deps for ~18 counters isn't justified.

### Make `RunnerConfig.metrics` non-optional

Reject. `None` constructs a default registry, which preserves the 2B.1/2B.2/2B.3 test-side construction sites (they didn't carry metrics). Operators who care plumb their own `Arc<MeshMetrics>`; operators who don't get the default and can still scrape via `TreeRunner::metrics()`. Cheaper transition than touching every test.

### Combine the grinding detector with the rate-limiter

Reject. They have different roles + different observation windows:

- Rate-limiter (ADR-0042): per-claimed-root, 1-minute sliding window, cap `10` flood fanouts per window. Prevention.
- Grinding detector (this ADR): per-claimed-root, 1-hour sliding window, alert at `>10` re-election observations per hour. Detection.

Sharing state would conflate "this root is being announced too fast" (prevention loop) with "this root is being re-elected too often" (detection loop). They observe related but distinct phenomena.

### Per-source rate-limit on PeerAdvertisement

Defer. ADR-0043's "Implementation notes" §"Per-source rate-limit on PeerAdvertisement is deferred to 2B.4" anticipated this. Re-reading: the per-source guard adds complexity disproportionate to the threat in v1 — the peer-table admission control (`FullRefusedNew`) already bounds the table size, and the periodic `prune_stale` reclaims slots. A per-source insert rate-limit would matter most for the boot-time flooding window before legitimate peers' PeerAdvertisements arrive; operators can monitor that via `peer_table_full_refused_total` curves. Re-evaluate if production data argues for it.

## Implementation notes

### Snake-fallback detection in `pick_next_hop`

The runner's `TreeRunner::pick_next_hop` recomputes the greedy-eligibility predicate after the pure `forward::pick_next_hop` returns. The duplication is intentional + tightly scoped — the alternative (adding a `via_greedy: bool` to `ForwardingDecision`) would propagate through every test that pattern-matches against the enum. Documented as a known minor duplication; the `forwarding_snake_fallback_total` counter is correct because the predicate IS the same one `forward.rs` consults.

### Grinding detector fires from two paths

The detector observes re-elections from both the tick path (this node initiates → observe `self_thumb`) AND the event-loop path (a peer-originated `RootAnnouncement` is accepted as a different-thumb-than-current root → observe the new claimed root thumb). Both paths emit the same `tracing::warn!` + `inc_root_grinding_alert`. A future refactor could centralise this in a single observer helper; today the duplication is two ~6-line blocks, kept inline for visibility.

### `MeshMetrics::arc()`

Convenience that allocates `Arc::new(MeshMetrics::default())`. Mirrors `PeerTable::arc()` from ADR-0043. Saves callers two characters; the `Default` impl is `derive`d.

### `render` returns `String`, not a buffer

Returning a `String` matches `prudent_admission`'s format renderer + lets callers pipe directly into `axum::body::Body::from(string)` / `hyper::Body::from(string)` / similar. The body is small (~2 KiB) so the allocation is fine.

### `MAX_TRACKED_ROOTS = 256` matches the rate-limiter

The grinding-detector map cap matches `ADR-0042`'s `MAX_RATE_LIMITED_ROOTS = 256` so the two cooperating tables consume comparable memory + have the same "what does the runner remember" coverage.

### `MAX_REELECTIONS_PER_HOUR = 10` matches §6.4 verbatim

The spec says "10". The detector fires on the 11th observation (`> MAX_REELECTIONS_PER_HOUR`), matching "an alert when more than 10 occur".

## References

- `MESH_ROUTING.md §6.4` (DoS surface and rate limits)
- ADR-0036 — admission-side typed metrics (Phase 1D.5)
- ADR-0042 — per-root accept-and-flood rate-limiter
- ADR-0043 — peer-table admission control + `FullRefusedNew`
- Lesson L7 — adversary size caps (here: `MAX_TRACKED_ROOTS`)
- Lesson L11 — discriminated decisions + visible drop paths (here: every silent-drop path becomes a counter)
