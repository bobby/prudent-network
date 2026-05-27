# ADR-0069 — `prudent-meshd` production runtime: TreeRunner ↔ QUIC ↔ data plane wiring

**Status:** Accepted; D1 and D3 superseded by ADR-0070 (2026-05-27).
**Date:** 2026-05-26
**Author:** Bobby Calderwood
**Supplements:** ADR-0068 (config + key + signals + stats); does not supersede.

> **Partial supersession (2026-05-27).** D1 and D3 below are superseded by
> [ADR-0070](ADR-0070-peer-delivery-trait-and-sync-outbound.md). The
> superseded decisions were premised on the assumption that
> `PeerConnection`'s send-path is async; it isn't (all five
> `send_*` methods are sync, calling `quinn::Connection::send_datagram`
> which is non-blocking). ADR-0070 replaces D1 + D3 with a
> `PeerDelivery` trait + sync-outbound dispatch from the runner's
> event loop, dropping per-peer task count from 2N to N and flipping
> the `prudent-mesh`/`prudent-sim` dep arrow into the correct
> direction. The remaining decisions (D2, D4–D9) stand. Read this
> ADR for context + the non-superseded decisions; read ADR-0070 for
> the corrected outbound-delivery + layering picture.

## Context

ADR-0068 locked the daemon's outer surface — config schema, key file
layout, signals, observability. Sub-batch 3-D.2 (commit `33f0527`) shipped
the matching binary: `prudent-meshd` loads keys, builds a hybrid cert,
binds a `PeerEndpoint`, exposes stats over a local UDS, and exits on
`SIGTERM`/`SIGINT`. What it does NOT yet do is participate in the mesh
— there is no `TreeRunner` spawn, no QUIC accept loop, no
connect-on-demand, no TUN device, no data-plane forwarder integration.

3-D.3 was originally planned as "wire the TreeRunner." On investigation,
the work is much larger:

1. **`TreeRunner` is hard-wired to the actor-sim's `TransportRegistry`**.
   Both `TreeRunner::spawn` and `spawn_with`
   (`crates/prudent-mesh/src/routing/runner.rs`) take
   `Arc<prudent_sim::peer::TransportRegistry<RoutingFrame>>`. There is
   no abstract trait. Production has to either route through the
   sim registry or refactor the runner.
2. **The data-plane forwarder's `on_control` callback is unwired**.
   `crates/prudent-mesh/src/data_plane/forwarder.rs` doc literally says
   *"the routing-protocol → data-plane wiring is post-Phase-2C."* The
   `three_node_ping6.rs` integration test discards control frames; it
   works for ping6 because no protocol activity is happening, not
   because routing-→-data-plane integration exists.
3. **TUN integration is required for the H1 ping6 demo.** A daemon
   that binds QUIC without a TUN means user-space pings cannot
   traverse the mesh.
4. **Per-peer task topology decisions are sticky.** Whether we use 1,
   2, or 3 tokio tasks per peer connection; whether the inbound loop
   pushes directly into a runner mailbox or routes through a shim;
   how shutdown propagates across N concurrent loops — these shape
   how the daemon behaves under disconnect storms.

This ADR pins the architectural decisions for the production runtime
glue before any code lands. Implementation splits into three sub-batches
per the L24 cadence: 3-D.3a (runtime glue + accept/connect loops, no
data plane), 3-D.3b (TUN + forwarder integration; ping6 works), 3-D.3c
(VC negotiation + admission-trust mode integration).

## Decisions

### 1. Bridge `TreeRunner` to QUIC via the existing `TransportRegistry`, do not refactor

For each connected peer, the daemon creates an `mpsc::channel`,
registers the sender side in the runner's `TransportRegistry` keyed
by the peer's `PubkeyThumbprint`, and spawns an outbound task that
drains the receiver side and writes frames over the QUIC
`PeerConnection`. The runner publishes outbound frames by calling
`registry.get(peer_thumb)` exactly as it does today in the sim.

**Rationale.** Refactoring `TreeRunner` to take `Arc<dyn OutboundChannel>`
would touch every sim test (`200-node revocation prop`,
`aem_converge_1k`, the AEM test suite, the actor-sim convergence tests
…) and introduce a generic-vs-trait-object decision that pulls more
abstractions into the hot path than we want. The `TransportRegistry`
already IS the abstraction — `HashMap<PubkeyThumbprint, mpsc::Sender>`
is exactly the indirection we need; the sim happens to hand the
sender side to other in-process actors, but nothing about the design
demands that. Treating registry-as-bridge keeps sim semantics
unchanged AND production semantics deterministic at the boundary.

The per-peer mpsc indirection costs one extra task per peer plus a
heap-allocated channel. At expected scale (10–100 direct peers per
node per `MESH_ROUTING §5.4`) this is negligible.

### 2. One `daemon::runtime` module owns the production accept/connect/forward orchestration

A new `prudent_mesh::daemon::runtime` submodule contains the
production task graph. Public surface: `pub async fn run_runtime(cfg:
DaemonConfig, secrets: SecretKeyBundle, endpoint: PeerEndpoint,
metrics: Arc<MeshMetrics>) -> Result<(), DaemonError>`. The 3-D.2
`run_daemon` is refactored to construct the SecretKeyBundle +
PeerEndpoint + metrics, then delegate to `run_runtime`.

`runtime` is `cfg(all(unix, not(madsim)))` — production-only, like
`signals` and `stats`. The actor-sim tests continue to use NodeActor
+ TransportRegistry as before; nothing in the sim path takes a dep
on the runtime module.

### 3. Per-peer connection task topology: two tasks per peer

Each successful inbound `accept` or outbound `connect` spawns
exactly two tokio tasks for the lifetime of the connection:

1. **Inbound task** — polls `PeerConnection::recv_frame()`. On `Data`,
   passes to the data-plane forwarder's per-connection logic (3-D.3b).
   On any control frame (`RootAnnouncement`, `PeerAdvertisement`,
   `RevocationMutation`, `AemPinSketch`, `AemNegentropy`), pushes
   `TransportEvent::Frame { from: peer_thumb, frame: ... }` into the
   runner's mailbox. On connection close → emit `PeerDown(peer_thumb)`
   into the runner's mailbox, deregister from the TransportRegistry,
   return.
2. **Outbound task** — drains the per-peer mpsc receiver, dispatches
   each `TransportEvent::Frame { frame, .. }` to the appropriate
   `PeerConnection::send_*` method.

No third "connection-lifetime" task; the inbound task is responsible
for cleanup-on-close, and the outbound task exits when its mpsc
sender side is dropped (which happens when the registry deregisters
the entry).

### 4. Accept loop = one tokio task; bootstrap connect = parallel up to N

A single `accept_loop` task runs `accept(&endpoint)` forever, spawning
the two per-peer tasks on each successful connection. A separate
`bootstrap_loop` runs at startup: reads the signed bootstrap list
(per ADR-0064), spawns parallel `connect` attempts (capped at
**32 concurrent** to bound socket usage on a starting node), each
with a **5-second timeout**. Connect failures bump
`production_bootstrap_connect_failures_total` and log at WARN
(L11); they do not fail the daemon.

After the initial pass, `bootstrap_loop` retries unconnected
bootstrap peers every **60 seconds ± 10s jitter** (matching the
spec's anti-entropy interval). Once a bootstrap peer has connected
once, peer churn flows through the runner's normal disconnect/
reconnect path — we don't re-attempt that specific peer from the
bootstrap list again.

### 5. TUN integration: required for the data path, separated into 3-D.3b

`prudent_mesh::tun::kernel` (ADR-0052) wraps `tappers` and provides
the `TunDevice` impl. The runtime opens one TUN device per daemon at
startup using the IPv6 ULA derived from the local four-pubkey
thumbprint (per L15 — same derivation used for the cert's
SubjectCN). `outbound_loop` + `inbound_loop_for_connection` per
peer wire TUN packets ↔ QUIC.

TUN open is gated `cfg(any(target_os = "linux", target_os = "macos"))`
mirroring `tun::kernel`'s gating. On other targets (currently none —
we don't have a Windows port and don't plan one for v1), the daemon
exits at startup with a discriminated `DaemonError` — no silent
"daemon runs but ping6 fails."

TUN landing in 3-D.3b (not 3-D.3a) keeps the first sub-batch focused
on control-plane integration; ping6 doesn't work until 3-D.3b but
TreeRunner is observably running after 3-D.3a (peer counts +
election state visible via `prudent-meshd stats`).

### 6. VC negotiation: runs post-handshake, pre-`PeerUp`, gated by `admission-trust` feature

When the `admission-trust` feature is on (ADR-0059 / Phase 3A),
the inbound task runs `PeerConnection::vc_negotiate` *before*
pushing `PeerUp` into the runner mailbox. If negotiation fails,
the connection is closed and no `PeerUp` ever fires — the peer never
appears in the runner's view. `production_vc_negotiation_failed_total`
bumps for visibility (L11).

When the feature is off, every TLS-successful handshake produces
a `PeerUp` (the existing `TrustMode::TofuOpen` path).

This lands in 3-D.3c to keep 3-D.3a focused on the runtime structure.
Until 3-D.3c, the daemon ships with `admission-trust` off and behaves
as TOFU.

### 7. Shutdown ordering: explicit, deterministic, broadcast-driven

`run_runtime` owns a `tokio::sync::broadcast::Sender<()>`. Every
spawned task subscribes at spawn time. On `SIGTERM`/`SIGINT` (delivered
by `run_daemon`):

1. `runtime` calls `endpoint.close(0, b"...")` — drives every in-flight
   QUIC connection to close.
2. Inbound tasks return on the next `recv_frame()` which sees a closed
   connection.
3. As each inbound task returns, it deregisters from the
   TransportRegistry. Dropping the registry entry drops the mpsc
   sender; the matching outbound task drains and exits.
4. After endpoint close, `runtime` fires the broadcast shutdown
   signal. `accept_loop` and `bootstrap_loop` exit. TUN forwarder
   `outbound_loop` exits (its TUN read returns a closed-device
   error after the runtime drops its TUN handle).
5. The runner's own shutdown channel fires last; the runner drains
   its mailbox and exits.
6. `run_runtime` joins every task with a 5-second budget, logs any
   stragglers (L11), and returns.

Joining with a budget rather than `await`-ing every task is
deliberate: a wedged peer connection shouldn't prevent daemon exit.
After the budget elapses, `tokio::task::JoinHandle::abort` cleans up.

### 8. Error propagation: fatal at startup, per-peer at runtime

| Phase | Failure | Outcome |
|---|---|---|
| Startup | Key load, cert build, endpoint bind, TUN open, bootstrap parse | `DaemonError` → `run_daemon` returns `Err`; binary exits non-zero |
| Bootstrap | One bootstrap peer connect fails | Log + counter; daemon continues + retries periodically |
| Bootstrap | All bootstrap peers fail | Log + counter; daemon continues; mesh stays at 0 peers until something arrives |
| Runtime | One inbound/outbound task fails | Close that peer, emit PeerDown, log; daemon continues |
| Runtime | Accept loop errors (transient EMFILE etc.) | Log; continue. Repeated errors → no shed (the OS will recover or the operator will notice via counters) |
| Runtime | TUN device closes unexpectedly | Treat as fatal; `run_runtime` returns Err; binary exits non-zero (TUN is the data-plane anchor) |

### 9. New metrics counters

Added to `MeshMetrics` in 3-D.3a:

- `production_accept_loop_iterations_total` — heartbeat; ops can
  derive accept-loop liveness from a non-stalled gauge.
- `production_peer_connected_total` — increments per successful
  accept or connect.
- `production_peer_disconnected_total` — increments per inbound
  task return.
- `production_bootstrap_connect_attempts_total`
- `production_bootstrap_connect_failures_total`
- `production_per_peer_outbound_loop_errors_total`
- `production_vc_negotiation_failed_total` (gated by admission-trust)

Each name also added to `daemon::stats::COUNTER_NAMES` so `stats
list` reflects the new surface.

## Implementation split

| Sub-batch | Scope | Deliverable |
|---|---|---|
| **3-D.3a** | `daemon::runtime` skeleton + TransportRegistry adapter + accept + connect + per-peer tasks + bootstrap loop + new counters. NO data plane (TUN, forwarder) wiring yet. NO VC negotiation. Integration test: spawn two daemons in-process, observe PeerUp in each runner's snapshot. | TreeRunner runs in production; peers appear in each other's view; ping6 still doesn't work. |
| **3-D.3b** | TUN open at startup. `outbound_loop` + per-peer `inbound_loop_for_connection` integrated. Control-frame callback pushes to runner mailbox via 3-D.3a's adapter. Integration test: spawn two daemons, ping6 succeeds over the mesh. | H1's *software* equivalent works. The H1 demo's hardware-bench layer becomes orthogonal cross-compile + OpenWrt work, not "build the daemon." |
| **3-D.3c** | Wire `admission-trust` feature on the daemon binary path. Inbound task runs `vc_negotiate` post-handshake. Trust anchors loaded from `site_root_pubkey_path` + `member_vc_paths`. Integration test: peer with bad VC is rejected; peer with good VC connects + can ping6. | Production-grade admission gating; the demo can claim "Prudent Mesh ≠ TOFU mesh." |

## What this ADR rules out (v1)

- **Live config reload** — deferred from ADR-0068; still deferred. Adding a
  SIGHUP reload path to the runtime would require teaching every
  per-peer task to swap config mid-stream. Not v1.
- **Multi-VC presentation** — daemon presents exactly one Member VC
  per session. Multi-VC negotiation (presenting two simultaneously,
  one per scope) is a future spec extension.
- **Peer-table eviction policy in the daemon** — TreeRunner's existing
  policy (lex-min, cap-enforced) is the only one. The runtime doesn't
  layer additional admission policy on top.
- **Dynamic bootstrap-list refresh** — the bootstrap list is read once
  at startup. Changing it requires a restart (per ADR-0068 decision 3).
- **Remote/IPC config updates** — no external API beyond the read-only
  stats UDS. Updates go through file edits + restart.
- **Connection pooling/multiplexing beyond what QUIC provides** —
  one QUIC connection per peer; no parallel paths, no multipath.
  Multi-path mesh is multiple peers, not multiple connections per
  peer.

## Consequences

- One new module (`prudent_mesh::daemon::runtime`) and a handful of new
  metrics counters. No existing surfaces refactored.
- TreeRunner remains tied to `TransportRegistry`; sim tests unchanged.
- The L18 determinism lane stays clean — `daemon::runtime` is
  `cfg(not(madsim))` throughout, the sim path is untouched.
- H1 demo unblocks after 3-D.3b. H1's hardware track (cross-compile +
  OpenWrt + HaLow runbook) can proceed in parallel with 3-D.3a/b
  since it's mechanical packaging work.

## Related

- ADR-0042 — `Clock` trait + runner control-plane semantics.
- ADR-0049/0050/0051 — TLS hybrid + cert + QUIC endpoint.
- ADR-0052 — `tappers`-backed TUN device.
- ADR-0054 — outbound/inbound forwarder loops (the unfinished wiring
  this ADR completes).
- ADR-0059 — admission-integrated trust modes (consumed by 3-D.3c).
- ADR-0064 — signed bootstrap list (consumed by 3-D.3a).
- ADR-0067 — Phase 3F closeout (AEM production integration the new
  runtime drives).
- ADR-0068 — daemon config + keyfile + signals + stats (the outer
  ring this runtime fills in).
- Lessons: L11 (visible failures via counters), L14 (per-tier peer
  selection — single-tier in Prudent), L18 (production code is
  `cfg(not(madsim))`; sim path stays deterministic), L22 (the
  `daemon` feature is opt-in).
