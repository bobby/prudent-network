# ADR-0055 — Anti-entropy architecture: §6.2 transition, §6.3 expedited trigger, §6.4 demerit observation (Phase 2D.0)

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0042 (Phase 2B.1 routing freshness-signal decision — pattern this ADR mirrors); ADR-0040 (project-wide L25 tag pin); ADR-0048 (inter-peer datagram framing, the channel `PinSketchFailure` rides); ADR-0049 / 0050 (hybrid TLS, the per-connection auth this ADR relies on); `MESH_ROUTING.md §6`; NEGENTROPY.md; lessons **L7**, **L11**, **L14**, **L18**, **L25**, **L26**, **L27**

The planned PinSketch failure wire message and preparatory signing input
were retired by [ADR-0145](ADR-0145-retire-unused-aem-failure-message.md).

## Context

`MESH_ROUTING.md §6` defines a two-tier anti-entropy stack: PinSketch primary (§6.1), Negentropy fallback (§6.2), schedule + backoff (§6.3), cuckoo-filter FPR demerit (§6.4). The spec text leaves **three load-bearing questions unresolved**. Each affects wire format and state-machine semantics, so they MUST be decided in an ADR before any algorithm code lands (Phase 2D.1 PinSketch, 2D.3 Negentropy, 2D.4 schedule, 2D.5 demerit).

### Question 1 — §6.2 PinSketch → Negentropy transition

The spec reads:

> Both peers begin with PinSketch. If PinSketch decoder fails after one exchange, both transition to Negentropy for *this* reconciliation cycle. Future cycles begin again with PinSketch.

"After one exchange" is imprecise:

- **(a) Signalled:** the receiver of a sketch that fails to decode emits an explicit reply signal that triggers both sides to switch.
- **(b) Independently detected:** both sides recognise failure from the same observable inside the sketch bytes themselves.
- Disagreement handling under (b) is undefined.

### Question 2 — §6.3 expedited-anti-entropy trigger

The spec reads:

> On receipt of `PeerAdvertisement` referencing unknown thumbprint, schedule expedited anti-entropy with the advertising peer.

"Schedule" is undefined:

- **(a) Immediate** (sub-second).
- **(b) Jittered** within a small window (e.g., 100–500 ms) to coalesce bursty advertisements.
- **(c) Folded into the next baseline tick** (up to 35 s delay).
- Per-thumbprint scheduling vs. per-message coalescing also TBD.

### Question 3 — §6.4 demerit observation

The cuckoo-filter FPR is protocol-fixed (1% target, 8 entries/bucket per CLAUDE.md Key Constants). The 5% demerit threshold acts on observed behaviour. The spec doesn't specify:

- Granularity (per destination IP vs. per peer vs. per round-trip bucket).
- Whether admission-layer VCs grant any exemption from demerit.

## Decision

### 1. §6.2 transition — signalled via explicit `PinSketchFailure` reply

A new wire artifact, `PinSketchFailure`, carries `(reason, cycle_id)`:

```cddl
pinsketch-failure = {
  ? "v": uint .eq 1,
    "type": "pinsketch_failure",
    "reason": pinsketch-failure-reason,
    "cycle_id": bstr .size 16,
}

pinsketch-failure-reason = uint .eq 1   ; CapacityExceeded
                         / uint .eq 2   ; DecodeError
                         / uint .eq 3   ; InvalidSketchSize
```

The receiver of a sketch that fails to decode emits this reply; both sides transition to Negentropy for the remainder of the cycle. The `cycle_id` is the same 16-byte opaque identifier the initiator stamped on the originating PinSketch round, so the failure signal correlates to its cycle unambiguously.

**Authentication.** v1 `PinSketchFailure` rides the inter-peer TLS channel (ADR-0049 hybrid TLS 1.3) and inherits per-connection authentication. The artifact does NOT carry an independent signature in v1. The signing-input helper `prudent_core::aem::pinsketch_failure_signing_input` is preparatory infrastructure for a future protocol revision that supports relayed delivery (signal traverses a third node); it follows the project-wide L25 tag-and-length-prefix discipline (`prudent-mesh-aem-pinsketch-failure-v1\0` is added to the project-wide pin alongside the existing 16 tags).

**Why over (b) independently-detected:**
- **Disagreement handling.** Sketch decode is non-deterministic in failure mode — one side may decode partially, the other not at all. An independent-detection design requires both sides to converge on the same failure observable, which is harder to specify precisely.
- **Wire-format separation.** The `PinSketchFailure` reply is one new CDDL artifact (~30 bytes on the wire); independent detection requires both sides to agree on the failure threshold encoding inside the sketch itself, which complicates §6.1's wire types.
- **Operator metric.** A signalled failure is a clear counter bump (`aem_pinsketch_decode_failed_total`); independent detection is harder to observe externally.

### 2. §6.3 expedited trigger — jittered 100–500 ms window per peer, per-peer coalesce

A new `PeerAdvertisement` referencing unknown thumbprints triggers an expedited anti-entropy cycle within the next **100–500 ms** (uniform jitter, caller-supplied per L26). Multiple unknown thumbprints observed in that window for the same peer **coalesce into a single expedited cycle** — the engine de-duplicates on a per-peer basis, not per-thumbprint.

The engine clamps caller-supplied `jitter_ms` to the `[100, 500]` range to enforce the policy without requiring callers to track the bounds.

**Why over (a) immediate:** floods the link on bursty membership advertisements (e.g., a fresh peer batch-advertising 50 newly-seen thumbprints). Per-peer coalesce avoids the storm.

**Why over (c) next-baseline-tick:** leaves up to 35 s of stale membership state — too slow for the 30 s root-election timeout (`MESH_ROUTING §3.4`) to feel "live".

**Why jittered (b):** balances responsiveness against load; matches the L7-cap discipline of bounding per-event work.

### 3. §6.4 demerit observation — per-peer per-60 s sliding window, no admission exemption

- **Granularity:** per-peer per-60-second sliding window of "destination unreachable" replies. NOT per destination IP — an attacker peer advertising 1000 unreachable destinations would underflow a per-IP window by spreading the failures.
- **Threshold:** ≥5% of replies in the window OR `DEMERIT_ABSOLUTE_THRESHOLD = 50` absolute unreachable replies, whichever fires first. The absolute count guards against low-volume amplification (an attacker producing 49 unreachable replies + 0 successes would underflow the 5% threshold).
- **No admission-VC exemption.** Misbehaviour is misbehaviour regardless of admission status. The admission layer (Prudent Admission) gates **membership**, not **forwarding behaviour**.
- **Demerit consequence:** the peer's cuckoo filter is marked "suspect" and the §3.5 forwarding decision deprioritises it (snake fallback prefers non-demerited peers). Sustained demerit (≥`SUSTAINED_DEMERIT_WINDOWS = 5` consecutive 60-second windows = 5 minutes) triggers TLS-layer disconnect via `quinn::Connection::close`.

The engine's `PeerDemerit` input takes `unreachable_replies_in_window: u32` — the caller (the §3.5 forwarding layer in 2D.5) computes both the absolute count and the per-window percentage; the engine consumes the absolute count for the disconnect-after-N-windows logic. Below-threshold observations reset the sustained-demerit counter.

## Consequences

**Positive.**

- Three loaded spec ambiguities resolved before any algorithm code lands. PinSketch (2D.1) + Negentropy (2D.3) + schedule (2D.4) + demerit (2D.5) plug in against the decided semantics.
- The signalled-transition design (decision 1) preserves operator-visible cause via `aem_pinsketch_decode_failed_total` and the discriminated `PinSketchFailureReason` enum. An attacker forcing fallbacks is observable.
- The per-peer coalesce (decision 2) keeps the engine's work bounded regardless of bursty PeerAdvertisement patterns.
- The absolute-count floor (decision 3) closes the low-volume DoS amplification hole that pure-percentage thresholds leave open.

**Negative.**

- One new wire artifact (`PinSketchFailure`) means one more spec entry to maintain + one more conformance vector to capture during the v1 freeze. Mitigation: the artifact is small (~30 bytes), uses the standard string-keyed CBOR layout, and follows the existing L25 + project-pin pattern.
- The jitter clamp (decision 2) silently corrects caller-supplied values outside `[100, 500]`. A caller passing `jitter_ms = 10` doesn't get an error; it gets clamped to 100 ms. Documented in the engine impl; the contract is "engine prefers to take the work over surfacing an error for what's arguably a configuration choice."
- Decision 3 doesn't define how the percentage side of the threshold interacts with the absolute count when they disagree. The engine uses ≥`DEMERIT_ABSOLUTE_THRESHOLD` as its trigger; the percentage side is computed by the §3.5 forwarding layer in 2D.5 and only the resulting `unreachable_replies_in_window` value is supplied to the engine. The split is documented; if 2D.5 finds the engine needs both, the input variant widens.

**Neutral / discipline.**

- No relitigation of security disciplines. The three decisions are architecturally distinct designs all consistent with L7 (caps, including the new `MAX_TRACKED_PEERS = 4096` engine cap), L11 (every silent-drop path is a discriminated `AemRejection` variant), L14 (the `Reconciler` trait shape lands day-one ahead of the algorithm impls), L18 (engine compiles + tests under both tokio and madsim), L25 (the new domain tag is added to the project-wide pin), L26 (engine takes `now_ms: u64` + `jitter_ms` as caller-supplied parameters).
- L27 is exercised: every positive engine-output assertion in `crates/prudent-mesh/tests/aem_engine.rs` is paired with a negative-invariant check (no spurious `Rejected` events, counters that should stay zero are asserted).

## Alternatives considered

### §6.2 — independent failure detection inside the sketch

Reject. Requires both peers to agree on the failure observable; sketch decode is non-deterministic in its failure-mode characteristics. The disagreement-handling complexity (one peer succeeds, the other fails) means the engine would need a separate "we disagree" reconciliation step, which essentially is the signalled design — just with an inferior wire format.

### §6.2 — defer the transition decision to 2D.1

Reject. The PinSketch implementation must know whether to emit a failure signal or not; the wire type's existence is a precondition. The 2B.1 / 2C.2 / 2C.3 pattern is that the ADR ships with the scaffold so subsequent algorithm sub-batches plug in against a decided wire format.

### §6.3 — immediate (sub-second) expedited

Reject. Fresh peers batch-advertising 50 thumbprints would force 50 expedited cycles inside the per-peer event loop. Per-peer coalesce bounded by a 100–500 ms window solves the burst problem; immediate scheduling doesn't.

### §6.3 — fold into next baseline tick

Reject. 30±5 s baseline interval means up to 35 s before the expedited cycle fires, which is in the same neighbourhood as the root-election timeout (30 s per `MESH_ROUTING §3.4`). New membership state should feel live within a second, not within a minute.

### §6.4 — per-destination-IP demerit window

Reject. An attacker controlling a peer can advertise 1000 destinations that don't exist; each per-IP window sees only one unreachable reply. The per-peer aggregation closes this amplification.

### §6.4 — admission-VC exemption ("trust this peer's filter")

Reject. The admission layer gates membership, not forwarding behaviour. A node with a valid VC can still misbehave (compromised host, software bug, intentional attack from a malicious operator). Demerit is a behavioural signal, not a trust signal.

## Implementation notes

### Engine boundary

`prudent_mesh::aem::engine::ReconciliationEngine` is a pure state machine — no I/O, no clock, no async. The runner layer (post-2D.4) drives it via:

- `AemInput::Tick { now_ms }` — periodic heartbeat (no-op in 2D.0; 2D.4's schedule layer drives baseline/expedited fires).
- `AemInput::PeerAdvertisementNewThumb { peer, jitter_ms }` — caller-supplied jitter per L26.
- `AemInput::PinSketchReceived { from, sketch_bytes }` / `NegentropyFrame { from, frame }` — algorithm-layer inputs; 2D.0 validates phase only.
- `AemInput::PinSketchFailure { from, reason }` — the §6.2 signal.
- `AemInput::PeerDemerit { peer, unreachable_replies_in_window }` — the §6.4 observation; 2D.0 implements absolute-threshold + sustained-disconnect, 2D.5 plugs in the §3.5 forwarding-side computation.

### Where the wire type lives

`PinSketchFailure` lives in `prudent-core::aem::pinsketch_failure` (matching the routing-module pattern: wire types in core, engine in mesh). The mesh-side `aem::transition` is a thin re-export shim so engine + tests use `crate::aem::transition::*` ergonomically.

### Why `PinSketchFailure` isn't signed in v1

The inter-peer link is TLS-authenticated post-handshake (ADR-0049 hybrid X25519MLKEM768 KEX + ADR-0050 hybrid cert + delegation). Every byte that flows over the link is per-connection-authenticated. Adding an independent signature on `PinSketchFailure` would duplicate authentication.

The signing-input helper exists for a future relayed-delivery scenario: if a future protocol revision allows `PinSketchFailure` to traverse a third node (e.g., for partition-tolerance during link flap), the helper is ready. The L25 tag is project-wide-pinned so cross-version drift is caught structurally.

### What the 2D.0 engine doesn't do

- Algorithm-side processing of `PinSketchReceived` / `NegentropyFrame` — 2D.1 + 2D.3 plug in.
- Baseline-tick scheduling — 2D.4's schedule + backoff state machine.
- Cuckoo-filter percentage computation — 2D.5's §3.5 integration computes the percentage and supplies the absolute count.
- Cycle-completion algorithm hooks — `force_complete_cycle` is the test-side helper; 2D.1 / 2D.3 will replace it with algorithm-driven completion events.

### MESH_ROUTING.md spec updates

The three open paragraphs in §6.2, §6.3, and §6.4 get inline annotations citing this ADR. The spec doesn't repeat the decision rationale — that lives here.

## References

- `MESH_ROUTING.md §6` — the spec sections this ADR resolves
- ADR-0042 — Phase 2B.1 (routing freshness-signal) — the prior-art pattern this ADR mirrors
- ADR-0040 — project-wide L25 tag pin (extended by one row in this commit)
- ADR-0048 / 0049 / 0050 — the inter-peer link `PinSketchFailure` rides
- NEGENTROPY.md — the Phase 2D.2 / 2D.3 `rbsr` crate scoping that consumes this engine's transition decision
- `CLAUDE.md` Key Constants — PinSketch capacity (128 init, 1,024 cap), cuckoo-filter parameters (1% FPR, 8 entries/bucket), anti-entropy interval (30 s ± 5 s)
- RFC 9000 — QUIC (the transport `PinSketchFailure` rides)
