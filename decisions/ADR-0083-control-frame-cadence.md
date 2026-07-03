# ADR-0083 — Control-frame cadence decoupled from the election tick

- **Status:** Accepted
- **Date:** 2026-07-02
- **Refines:** ADR-0042 (root-election freshness signal), ADR-0066 (AEM tick
  cadence + the `NonceMaterial` jitter entry point), ADR-0055 (expedited
  coalescing posture).
- **Context:** [issue #21](https://github.com/bobby/prudent-network/issues/21);
  found on the 2026-07-02 two-node hardware bench (2× ROCK 2A over 802.11ah).
- **Amended:** 2026-07-03 — added decision point 6 (on-join targeted
  `PeerAdvertisement` replay) resolving
  [issue #22](https://github.com/bobby/prudent-network/issues/22), the
  same-tick-reconnect peer-table gap deferred from the original review.

## Context

The runner's election tick (`RunnerConfig::tick_interval`, 200 ms in
production) drove **three** unrelated cadences:

1. **Election state-machine `Tick`** — the intended consumer. 200 ms is
   correct: the 30 s root-freshness window (`ROOT_TIMEOUT_MS`) is checked
   >100 times before it can fire.
2. **`PeerAdvertisement` emission** — `emit_peer_advertisement` ran on
   *every* tick. `MESH_ROUTING §3.3` specifies **30 s + jitter** steady
   state; the bench measured 15,849 adverts in ~40 min (≈5/s, ~150× over).
   Each advert is a ~2.5 KB hybrid-signed envelope: ~12.5 KB/s and 5 hybrid
   signs/s per node — significant against a ~150 kbps-class HaLow link and
   the RK3528's signing budget, and it distorted every advert-driven
   counter on operator dashboards.
3. **Self-root `RootAnnouncement` refresh** — the elected root re-minted
   (bumping `root_sequence`) and flooded on *every* tick. Same ~2.5 KB
   hybrid-signed cost at 5/s, but flooded **mesh-wide** (peers forward
   accepted announcements), and 300 accepts/min per root hammered the
   per-root flood rate limiter (`MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW` = 10
   per 60 s) — so beyond the first hop, refresh forwarding was mostly
   *suppressed*, meaning multi-hop root freshness silently rode the
   suppressed-flood exemption of whichever announcements got through. The
   grinding-detector comment at advert ingest already assumed "~30 s
   cadence" — the code documented the intent and the tick loop violated it.

Two load-bearing behaviours were *hiding inside* the fast cadence and must
be preserved explicitly when it slows:

- **Hot-reload propagation.** `set_gateway` / `set_federated_prefixes`
  (SIGHUP path, ADR-0077/M5) only mutate state; the wire only learns via
  the next advert. At 200 ms that was invisible; at 30 s it would be a
  regression the hardware bench explicitly validates against (~8 s e2e
  budgets).
- **QUIC idle keepalive.** No transport config is set anywhere, so links
  run on quinn 0.11 defaults: `max_idle_timeout = 30 s`,
  `keep_alive_interval = None`. The 200 ms control chatter was the only
  thing keeping quiet links alive. A 30 s + jitter advert cadence (worst
  case 35 s) exceeds the idle timeout — quiet links would flap.

And one behaviour *would newly regress*: a **joining peer** (or a healing
partition) learns the current root today within one 200 ms tick via the
root's per-tick refresh. With refresh at 10 s, a joiner would believe
itself root for up to 10 s (wrong tree coordinate, degraded forwarding,
brief false-root adverts) — unacceptable for bench-observable convergence
and for partition-merge behaviour.

## Decision

**1. Advert cadence: `RunnerConfig::advert_interval` (production 30 s) +
additive jitter `0..=ADVERT_JITTER_MAX_MS` (5 000 ms).** Emission stays in
the election tick task (single time source, no new task) but is
deadline-gated on the caller-supplied clock: after each emission the next
deadline is `now + advert_interval + min(advert_jitter_ms, 5 000)`. The
jitter is caller-supplied per tick via a new
`NonceMaterial::advert_jitter_ms` field — the exact ADR-0066
`aem_jitter_ms` shape (L26: no internal randomness; deterministic under
madsim). The additive interpretation of the spec's "30 s ± 5 s" matches
the AEM engine's existing interpretation of the same phrase. Cadence
granularity is `tick_interval` (200 ms), which is noise against 30 s.

**2. Expedited emission on content change.** Each tick the runner compares
the advert's *routing-relevant content* against the last emitted copy and
emits immediately on any difference:
`(network_gid, tree_coord.root_pubkey_thumbprint, tree_coord.path,
neighbor_count, is_gateway, federated_prefixes)`.

- This is what keeps SIGHUP hot-reload propagation at ≤ one tick (~200 ms)
  with **zero setter plumbing**: `set_gateway` / `set_federated_prefixes` /
  `set_network_gid` keep their mutate-only contract; the next tick detects
  and emits. It also expedites genuine topology events (root change, peer
  add/remove) mesh-observably fast.
- **`tree_coord.root_sequence` is deliberately excluded** from the
  comparison. The root's 10 s refresh bumps every node's stored sequence;
  including it would cascade every root refresh into a mesh-wide advert
  burst at 3× the spec rate. The sequence still rides the advert whenever
  one is emitted — it just doesn't *trigger* one.
- Changes within one tick coalesce (ADR-0055 posture).
- **Expedited emission is floored at `MIN_EXPEDITED_ADVERT_INTERVAL_MS`
  (1 s)** between consecutive expedited emissions (review finding [0]).
  The first content change after a quiet period always fires within ~one
  tick (hot-reload stays fast); the floor only bounds a *storm* — a
  flapping host role-manager toggling `is_gateway`, or a lossy link
  oscillating `neighbor_count` — from driving an unbounded flood of ~KB
  hybrid-signed adverts at the 200 ms tick rate, which is exactly the
  burst this ADR removes. Without the floor, sustained per-tick flapping
  re-admits the old behaviour. A suppressed expedite is not lost: the
  content still differs, so the next tick past the floor (or the
  steady-state deadline, whichever is first) emits it. The steady-state
  deadline path is never throttled by the floor.
- Observability: `peer_advertisement_expedited_total` counts
  change-triggered emissions (periodic ones are
  `peer_advertisements_emitted_total` minus these);
  `peer_advertisement_expedited_rate_limited_total` (L11) counts
  floor-suppressed changes so a flapping input is visible, not silent.

**3. Self-root refresh: `RunnerConfig::root_refresh_interval` (production
10 s), deadline-gated in the same tick task.** 10 s = `ROOT_TIMEOUT_MS`/3:
two consecutive refresh losses still leave the freshness window intact,
and 6 accepts/min sits under the 10-per-60 s flood limiter — so multi-hop
refresh forwarding now actually *works* instead of being rate-suppressed.
No jitter (a single root per tree has no thundering-herd partner). The
spec pins only the 30 s timeout, not the refresh cadence; timeout/3 is the
implementation choice, recorded here. Election *events* (re-election,
bootstrap, takeover) still emit immediately — only the steady-state
refresh is gated. Every emission (and every accepted inbound
announcement) resets the deadline and caches the signed envelope (see 4).

**4. On-join targeted root replay.** The runner caches the last
accepted-or-self-minted `RootAnnouncement` **envelope** (signed, verbatim)
plus its `announced_at`. When a *new* direct peer registers (`PeerUp`),
the runner replays the cached envelope to that peer only, gated on
envelope age ≤ `ROOT_TIMEOUT_MS` (30 s — the **receiver's** freshness
window, review finding [1]). The wider acceptance bound
`ROOT_ANNOUNCEMENT_MAX_AGE_MS` (60 s) would be wrong here: a 30–60 s-old
cached announcement is still *accepted* by the receiver, but the root it
names may already be dead, and replaying it arms a fresh 30 s freshness
timer on the joiner pointing at that dead root — delaying, not
accelerating, convergence to the live root. A stale replay is worse than
no replay, so the gate matches the freshness window, not the acceptance
bound.

- The replay fires on **any** non-cap-dropped `PeerUp`, not only when the
  peer was newly inserted into `direct_peers` (review finding [2]): a
  reconnect racing its own not-yet-processed `PeerDown` would see
  `insert()` return false and skip the replay — the exact case the
  mechanism exists for. `insert` stays idempotent; the replay is
  unconditional on admit.
- **Trust posture: unchanged.** Peers already forward accepted
  announcements verbatim (flood); replay-to-one-peer is the same signed
  artifact over the same channel, verified by the receiver identically.
  No new wire format, no new signing input.
- This is what keeps join convergence and partition-merge at ~one tick:
  the joiner hears the real root in ~1 RTT instead of waiting ≤ 10 s for
  the next refresh flood.
- Observability (L11/L28): `root_announcement_replayed_total` on success;
  and two *dedicated* skip counters so benign boot noise never masks a
  degraded condition — `root_announcement_replay_skipped_no_cache_total`
  (empty cache, normal at boot) vs
  `root_announcement_replay_skipped_stale_total` (cache older than the
  gate — a real signal the local root view has gone stale).

**5. Explicit QUIC keepalive.** `PeerEndpoint::bind` sets a shared
transport config on both directions: `keep_alive_interval = 5 s`,
`max_idle_timeout = 30 s` (pinning quinn's default explicitly rather than
inheriting it silently). QUIC PING frames are padding-sized — negligible
against the ~25 KB/s of hybrid-signed control traffic this ADR removes —
and 5 s also holds typical NAT UDP bindings open. Idle-link liveness is
now a transport property, not an accident of control-plane chatter.

**6. On-join targeted advert replay (amendment 2026-07-03, issue #22).**
Symmetric to point 4: the runner caches its last emitted `PeerAdvertisement`
**envelope** (signed, verbatim) plus its `advertised_at`, and replays it to
a newly-registered direct peer on the **same** any-non-cap-dropped `PeerUp`
condition. This closes a gap the original ADR left: a same-tick
`PeerDown`+`PeerUp` that nets an unchanged `neighbor_count` produces no
`AdvertContent` change, so `maybe_emit_peer_advertisement` emits nothing to
the rejoiner, leaving it without a peer-table entry for this node until the
next `advert_interval` (~30 s). Snake fallback preserves *reachability*
throughout; only greedy-routing efficiency degrades — so this was filed low
severity (#22) and fixed as an ADR amendment, not an inline review patch,
because it adds a mechanism.

- **Age gate differs deliberately from point 4.** RootAnnouncement replay
  gates at the tight `ROOT_TIMEOUT_MS` because a stale cached announcement
  can name a *dead* root — actively misleading. A `PeerAdvertisement` is
  about *self*, which is demonstrably alive (a peer just connected to it),
  and the receiver stamps `last_seen_ms` at receipt
  (`PeerTable::update_from_advert`), so a within-window replay yields a
  *fresh* entry regardless of the cached `advertised_at`. Its content is
  current by construction — any change to the advertised fields already
  refreshes the cache via the expedited path. The only thing left to guard
  is a *stalled advert cadence*, so the gate is `STALE_PEER_AGE_MS` (the
  peer-table's own freshness horizon), not a liveness window.
- **Trust posture: unchanged**, identical to point 4 — same signed
  artifact, same channel, receiver re-verifies (L4 + L25). No new wire
  format, no new signing input.
- Observability (L11/L28), mirroring point 4:
  `peer_advertisements_replayed_total` on success, plus dedicated disjoint
  skip counters `peer_advertisement_replay_skipped_no_cache_total` (empty
  cache, normal at boot) and `peer_advertisement_replay_skipped_stale_total`
  (cache past `STALE_PEER_AGE_MS` — advert cadence stalled).

## Consequences

- Per-link steady-state control overhead drops from ~12.5–25 KB/s to
  ~2.5 KB per 30 s per advert direction + ~2.5 KB per 10 s on
  root-refresh-carrying links + PING frames: **>98% reduction**, and
  hybrid-sign CPU on the RK3528 drops in proportion.
- Advert-driven counters become meaningful at operator timescales
  (`federation_advertised_total` grows ~2/min, not ~300/min).
- **Test migration.** Existing `RunnerConfig` sites set the two new fields
  `= tick_interval` to preserve their historical per-tick behaviour;
  tests that specifically exercise the new cadence set them explicitly.
  The `runtime_ping6` e2e trio (startup gateway advert, gateway
  hot-reload, federation hot-reload) is covered by first-tick emission
  (deadline initialises to 0) + expedited-on-change, unmodified.
- The `NonceMaterial` literal sweep (+`advert_jitter_ms`) touches every
  construction site; tests pass `0` (deterministic), production draws
  from the kernel RNG in the existing abort-on-failure mint closure.
- A node whose advert content is *stable* and whose links are quiet now
  emits exactly 2 adverts/min — the bench runbook's counter-progression
  expectations change accordingly.
- Not changed: `prudent-sim`'s `StubTreeRunner` (a Phase-0.B root-view
  stub with its own `advert_interval`), and the AEM cadence (already
  independent per ADR-0066).
