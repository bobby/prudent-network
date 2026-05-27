# ADR-0070 — `PeerDelivery` trait + sync outbound dispatch; relocate transport types into `prudent-mesh`

**Status:** Accepted
**Date:** 2026-05-27
**Author:** Bobby Calderwood
**Partially supersedes:** ADR-0069 (decisions D1 and D3). All other
ADR-0069 decisions (D2, D4–D9) stand unchanged.

## Context

ADR-0069 was accepted on 2026-05-26 (24 hours before this ADR). It
pinned the production-runtime-glue design ahead of 3-D.3a implementation.
Before any code landed, a pre-implementation review surfaced a load-
bearing factual error in two of its decisions:

- **D1 ("Bridge `TreeRunner` to QUIC via the existing
  `TransportRegistry`")** assumed the production daemon needed an
  mpsc-based decoupling between the runner's event loop and the
  per-peer QUIC outbound path, mirroring the sim's actor-mailbox
  shape.
- **D3 ("Two tokio tasks per peer connection")** specified a
  per-peer outbound task to drain that mpsc and call the
  `PeerConnection::send_*` methods. The premise was that an outbound
  task is required to avoid head-of-line blocking: if a slow peer's
  send blocks the runner's event loop, every other peer suffers.

Both decisions are premised on an assumption that `PeerConnection`'s
send-path is asynchronous. **It isn't.** All five
`PeerConnection::send_*` methods
(`send_root_announcement`, `send_peer_advertisement`, `send_data`,
`send_aem_pinsketch`, `send_aem_negentropy`,
`crates/prudent-mesh/src/quic/transport.rs:100,112,126,142,158`) are
declared `pub fn`, not `pub async fn`. Each calls
`quinn::Connection::send_datagram`, which is a synchronous,
non-blocking enqueue into quinn's per-connection datagram buffer:
the call returns immediately with `Ok(())` on success or
`Err(SendDatagramError::TooLarge | ...)` if quinn can't buffer the
datagram. There is no `.await` anywhere on the send path.

With sync sends, the per-peer outbound task and its backing mpsc
solve a problem that doesn't exist (head-of-line blocking), at the
cost of forcing production into the sim's specific delivery shape
(events flow through an `mpsc::Sender<TransportEvent<RoutingFrame>>`
because that's what the sim's actor framework uses). The cost
shows up as:

1. **Per-N-peer overhead.** Every connected peer requires a backing
   `mpsc::channel` + a long-lived tokio task whose sole job is to
   drain the channel and call a sync send method. At expected
   per-node scale (10–100 direct peers per `MESH_ROUTING §5.4`)
   that's 10–100 wasted tasks per node.
2. **Layering inversion.** `prudent-mesh` (runtime crate) takes a
   runtime dependency on `prudent-sim` (dev/test framework crate)
   because the runner's outbound abstraction (`TransportRegistry<F>`)
   lives in sim. Production-depends-on-sim is structurally wrong;
   it'll trip every new reader of the dep graph.
3. **Production complexity.** The daemon's runtime module would
   spawn 2N tasks per N peers (1 inbound + 1 outbound), each with
   shutdown / cleanup paths, just to do what could be a direct
   synchronous call from the runner's existing event loop.

This ADR supersedes ADR-0069's D1 and D3 with a smaller, more direct
shape: a `PeerDelivery` trait that lets each impl (sim, production)
express its natural send path. Production gets sync direct dispatch
with no outbound mpsc. Sim keeps its mpsc-based delivery
because that's what the actor framework genuinely needs. Both impls
live behind the same interface, so `TreeRunner` doesn't care which
one is in use. The layering arrow flips: `prudent-sim` depends on
`prudent-mesh`, never the reverse.

## Decisions

### New D1 (supersedes ADR-0069 D1) — `PeerDelivery` trait in `prudent-mesh::transport`

Define a new trait in a new module `prudent-mesh::transport`:

```rust
pub trait PeerDelivery: Send + Sync + 'static {
    /// Best-effort synchronous send of a routing frame to `peer`.
    ///
    /// - Returns `Ok(())` if the frame was accepted by the
    ///   underlying transport (sim: mailbox try_send; production:
    ///   quinn::Connection::send_datagram).
    /// - Returns `Err(DeliveryError::UnknownPeer)` if `peer` is not
    ///   in the delivery's connected-peer table.
    /// - Returns `Err(DeliveryError::Backpressure)` if the underlying
    ///   transport refused due to capacity (mailbox full in sim,
    ///   datagram buffer full in production). Caller treats this as
    ///   a drop, not retry — routing frames are best-effort.
    ///
    /// Implementations are responsible for L11-visible counters on
    /// both error paths.
    fn send_frame(&self, peer: PubkeyThumbprint, frame: RoutingFrame)
        -> Result<(), DeliveryError>;
}
```

`TreeRunner` holds `Arc<dyn PeerDelivery>` (object-safe; no generic
parameter spillage). Both `spawn` and `spawn_with` signatures change
to take `Arc<dyn PeerDelivery>` in place of
`Arc<TransportRegistry<RoutingFrame>>`. The trait is intentionally
narrow: only `send_frame`. Peer-lifecycle operations (register,
unregister, lookup) are not part of the trait — they're owned by
each impl because their shapes differ (sim registers an mpsc
sender; production registers a `PeerConnection`).

### New D3 (supersedes ADR-0069 D3) — One inbound task per peer; outbound is synchronous from the runner's event loop

Per connected peer:

- **One inbound task** polls `PeerConnection::recv_frame()` (which IS
  async — quinn's incoming-datagram path is poll-based) and pushes
  events into the runner's mailbox. On Data frames: into the
  data-plane forwarder. On control frames: into the runner via
  `TransportEvent::Frame { from: peer_thumb, frame }`. On connection
  close: emit `TransportEvent::PeerDown(peer_thumb)`, deregister the
  peer from the production `PeerDelivery` impl, return.

- **No outbound task.** The runner's existing event loop calls
  `delivery.send_frame(peer, frame)` directly. Sync semantics mean
  the call returns immediately whether or not the peer's datagram
  buffer accepted. If it didn't, the production impl bumps
  `quic_datagram_send_failed_total` (existing counter) and returns
  `Err(Backpressure)`; the runner already drops these as best-effort.

Per-N-peer task count is **N** (down from 2N in the superseded D3).

### Layering fix (resolves ADR-0069 §"Context" item 1)

The following types move from `prudent-sim` into `prudent-mesh`:

| Old location | New location |
|---|---|
| `prudent_sim::peer::TransportRegistry<F>` | `prudent_mesh::transport::TransportRegistry<F>` (kept generic; sim continues to use it for `StubFrame` + `RoutingFrame`) |
| `prudent_sim::peer::TransportEvent<F>` | `prudent_mesh::transport::TransportEvent<F>` |
| `prudent_sim::peer::PeerTransport`* | `prudent_mesh::transport::*` |
| `prudent_sim::runner::TreeRunnerLike` | `prudent_mesh::routing::runner_traits::TreeRunnerLike` |
| `prudent_sim::runner::TreeSnapshotLike` | `prudent_mesh::routing::runner_traits::TreeSnapshotLike` |
| `prudent_sim::runner::StubTreeRunner`* | stays in `prudent-sim` (dev/test fixture; not used in production) |

`prudent-sim` then depends on `prudent-mesh` (correct direction —
the actor framework wraps the mesh runtime). `prudent-mesh` drops
its runtime dependency on `prudent-sim`; it becomes a dev-dep only
(for tests that use the actor-sim framework).

The production-side `PeerDelivery` impl lives in
`prudent-mesh::daemon::runtime` (gated by the `daemon` feature) and
holds an `Arc<RwLock<HashMap<PubkeyThumbprint, PeerConnection>>>`
internally. Its `send_frame` matches on the frame variant and
dispatches to the appropriate `PeerConnection::send_*` method.

The sim-side `PeerDelivery` impl lives in `prudent-sim::peer` (or
moves to a new submodule); it wraps the existing
`TransportRegistry<RoutingFrame>` and translates `send_frame(peer,
frame)` to `registry.get(peer)?.try_send(TransportEvent::Frame {
from: self_thumb, frame })`. Sim's actor framework continues to
operate exactly as it does today — only the trait wrapper is new.

### What ADR-0069 preserves unchanged

ADR-0069's other decisions stand:

- **D2** — `daemon::runtime` module owns the production task graph.
- **D4** — accept loop is one tokio task; bootstrap connect parallel
  ≤32 concurrent with 5s timeout; periodic retry 60s ± 10s jitter.
- **D5** — TUN integration in 3-D.3b.
- **D6** — VC negotiation post-handshake, pre-PeerUp, gated by
  `admission-trust` feature; lands in 3-D.3c.
- **D7** — shutdown ordering: endpoint.close → inbound tasks return
  → registry deregister → broadcast shutdown → runner last → 5s
  join budget. (Updated implicitly: no outbound tasks to drain
  before broadcast shutdown.)
- **D8** — startup failures fatal; per-peer runtime failures isolated.
- **D9** — seven new metrics counters, reflected in `stats list`.
  (Updated implicitly: `production_per_peer_outbound_loop_errors_total`
  is removed from the list since there's no outbound task; the
  existing `quic_datagram_send_failed_total` covers the same
  surface.)

## Consequences

- **`prudent-mesh::transport` is a new public module.** Trait +
  relocated types + `DeliveryError` enum.
- **`prudent-mesh::routing::runner_traits` is a new public module.**
  Just the two traits relocated from sim.
- **`TreeRunner::spawn` + `spawn_with` signatures change.** Every
  caller (sim's `NodeActor::spawn`, every test that constructs a
  TreeRunner directly) updates from `Arc<TransportRegistry<...>>` to
  `Arc<dyn PeerDelivery>`.
- **~10 source files + ~10 test files touched** across prudent-mesh
  and prudent-sim. Mostly mechanical import updates; the semantic
  diff is concentrated in the new trait + the two impls.
- **Production task count drops from O(2N) to O(N)** per N
  connected peers.
- **Production code path simplifies materially.** No per-peer mpsc
  channel allocation; no per-peer outbound task spawn / supervise /
  shutdown; the runtime module's task graph shrinks proportionally.
- **L18 determinism lane unchanged.** Sim's `PeerDelivery` impl uses
  `try_send` (the same primitive as today); behaviour is identical
  to the current registry-based code path. The madsim multi-seed
  determinism gate stays green.

## Related

- ADR-0069 — production runtime glue design; this ADR partially
  supersedes D1 + D3 of that ADR.
- ADR-0042 — `TreeRunner` + `Clock` trait + runner control-plane
  semantics. The runner's event-loop shape is unchanged; only the
  outbound delivery handle's type changes.
- ADR-0007 — sim's tokio/madsim cfg-split. The sim impl of
  `PeerDelivery` uses the same primitives sim uses today; the
  cfg-split is unchanged.
- Lessons: L11 (per-error visibility via dedicated counters), L18
  (deterministic sim lane unaffected — the trait's sync semantics
  are identical to today's `try_send` shape).
