# ADR-0077 — Internet gateway: a signed `is_gateway` advertisement + a mesh default route

**Status:** Proposed — refined by ADR-0082 (federation routing bounded to ULA
space: `fc00::/7` destinations are decided by the M5 federation path — routed
federated or dropped — and never reach this ADR's non-member Egress; the
Egress semantics here apply to globally-routable destinations)
**Lifecycle amendment:** the separate native role-event publication is superseded
by ADR-0111's atomic `PeerReady` ownership commit; gateway authorization semantics
remain unchanged. ADR-0112 additionally withdraws previously cached
gateway/federation claims when a new verified role decision denies them.
**Date:** 2026-06-27
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** `MESH_ROUTING.md §3.3` (`PeerAdvertisement`), `§3.5` (forwarding), ADR-0041 (peer-advertisement wire format), ADR-0043/0044 (greedy + snake forwarding), ADR-0047 (Yggdrasil-class overlay; QUIC is the inter-peer link), ADR-0048 (address ↔ thumbprint index), ADR-0054 (data-plane next-hop); lessons **L1** (CDDL first), **L4** (hybrid `COSE_Sign`), **L7** (size caps), **L11** (visible failures → dedicated counters), **L15** (cross-protocol identity binding), **L25** (domain separation)

## Context

The H1 hardware bench wants a node that holds an uplink (Ethernet / Wi-Fi STA) to share its internet to the rest of the mesh. Today this is impossible by construction:

`prudent-meshd`'s forwarding decision (`crates/prudent-mesh/src/data_plane/next_hop.rs`, ADR-0054) only routes to an IPv6 address that reverse-derives (via the ADR-0048 address↔thumbprint index) to a **known member's** hybrid-key-derived IID. The routing layer (`routing::forward::pick_next_hop`, ADR-0043) is thumbprint-keyed: every next hop is a member. Any destination that is not a mesh member — i.e. the entire internet — has no thumbprint, never matches a peer, and resolves to `Drop`.

There is no default route in the data plane, and the `mesh.gateway` capability that exists in `prudent-admission` is **never consumed** by the runtime. So "share the uplink to the mesh" is not host configuration — `iptables`/`nft` on the gateway can NAT its own egress, but no mesh peer will ever *send* it an internet-destined packet, because every peer drops those packets locally.

**User decisions (locked):** internet-to-mesh sharing = **full IPv4 + IPv6 via NAT64** (host layer, separate); gateway model = **dynamic — any node with a live uplink**; mechanism = **a real default route in the protocol**, not a host workaround.

## Decision

Add a single boolean to the already-hybrid-signed `PeerAdvertisement` and teach the forwarder a default-route path toward an advertised gateway.

### Wire format (L1, L4, L7, L25)

`PeerAdvertisement` gains one **required** field:

```cddl
"is_gateway": bool
```

- **Required, not optional.** dCBOR is deterministic; an optional field would create two valid encodings of "not a gateway" (absent vs `false`) and split the conformance corpus. A decoder that sees the field absent returns the discriminated `MissingField("is_gateway")` error (L11). This regenerates the five existing positive `peer-advertisement-00{1..5}` vectors — the one-time cost of dCBOR determinism, paid once.
- The field sits **inside** the existing `peer_advertisement_signing_input` digest (`b"prudent-peer-advertisement-v1\0" ‖ payload`, ADR-0041). It is therefore covered by the node's hybrid signature with no new domain tag (L25 — the field is one more byte-range under the existing tag, not a new signing context). Flipping the flag changes the digest, so a gateway claim cannot be stripped or forged off a legitimately-signed advert.

### Forwarding (two surfaces)

The daemon runs the one-hop `DirectPeersNextHopTable` today; the multi-hop `routing::forward::pick_next_hop` is not yet wired into the daemon (it drives sim + future multi-hop). **Both** get the gateway signal from the shared `PeerTable`, and both gain a gateway path:

- **`NextHopDecision::Egress`** (new, data plane) — "this packet is for the internet and *I* am a gateway." The forwarder writes it back to the local TUN; the host kernel, which on a gateway has its real default route via the uplink (never via `prdt0`), routes it out + NATs it. Egress does **not** decrement the hop limit (the kernel does that when it forwards).
- **`ForwardingDecision::ToGateway(thumb)`** (new, routing layer) — `pick_gateway_next_hop` selects the nearest advertised gateway by tree distance (reusing the greedy metric + the XOR/lex tiebreaks) and then routes toward that gateway's thumbprint via the ordinary greedy/snake recursion. `pick_next_hop` takes a new `dest_is_member: bool`; when false it routes to a gateway.

On `DirectPeersNextHopTable` (the bench's one-hop surface), `lookup` resolves:

1. `dest == self` → `Local`
2. `dest` is a direct peer → `Forward(dest)`
3. `dest` unknown **and self is a gateway** → `Egress`
4. `dest` unknown **and a direct-peer gateway is known** → `Forward(gateway_ipv6)`
5. else → `Drop` + `gateway_no_gateway_known_drop_total`

### Three loop guards (the design is provably loop-free)

1. **A dead-uplink gateway does not forward.** A node advertises `is_gateway = true` only while the host role-manager has a live uplink; the instant it loses the uplink it re-advertises `false`. A gateway that receives an unknown-dest packet returns `Egress` (to its own kernel), **never** `Forward` to another gateway — so two gateways can never ping-pong an internet packet. Cross-gateway relay (gateway A's uplink dies, it relays to gateway B) is explicitly **v2**; in v1 a client re-homes to another advertised gateway via its peer table.
2. **A universal hop-limit backstop.** Every `Forward` (relay) decrements the IPv6 hop limit and drops at 0/1 (`hop_limit_exceeded_total`). This is the catch-all for *any* transient routing loop, gateway or not — it was missing entirely before this ADR.
3. **The `/48` connected route shadows mesh-internal traffic.** The gateway default `::/0 dev prdt0` is installed at metric 1024 on non-gateway nodes; the mesh's own `/48` is more-specific, so only true non-members ever match the default. A node that *is* a gateway never installs `::/0 dev prdt0` (it keeps its uplink default).

### Trust (L15, feature-gated)

The unconditionally-compiled routing core is VC-free (TOFU trusts the signed flag as-is — the advert is hybrid-signed, so the claim is at least authentic to the keyset). When the `admission-trust` feature is on, the advert-ingest path checks the peer's exchanged VC `ScopeSet`; if it lacks `Scope::Admission("mesh.gateway")` the runtime **downgrades** the claim to `is_gateway = false` + `gateway_claim_unauthorized_total` — it does **not** disconnect the peer (an unauthorized gateway claim is a policy event, not a transport attack).

### Daemon ownership / host ownership

- A config flag `gateway: bool` (`#[serde(default)]`, default false). The daemon **never probes interfaces** (L26 — no host introspection in library/daemon code); the host role-manager owns the uplink decision and flips the flag in the config.
- **The flag is hot-reloaded via SIGHUP — no daemon restart** (refinement adopted during implementation; the original ADR noted "a SIGHUP hot-reload is a possible refinement"). The host `prudent-netmgr` rewrites `gateway` in `config.toml` and sends SIGHUP (`systemctl reload`); the daemon's existing read-only reload path (`handle_sighup_reload`) re-parses the config and, on an actual change, applies the new role to the **running** runtime: an `Arc<AtomicBool>` inside the live `DirectPeersNextHopTable` (so the very next forwarding lookup egresses vs forwards-to-gateway) **and** `TreeRunner::set_gateway` (so the next `PeerAdvertisement` carries the new `is_gateway`). **No QUIC peering is torn down and no routing re-convergence is forced** — an uplink appearing/disappearing is now seamless rather than a full-mesh bounce. The change is delivered to the runtime over a `tokio::sync::watch<bool>` the signal loop owns; the runtime guards on the live value so a no-op reload neither re-advertises nor counts. Each applied transition bumps the dedicated `gateway_reload_applied_total` (L11). Restart still works (the flag is read at startup too); SIGHUP is simply the non-disruptive path the host now uses.
- **The `::/0 dev prdt0` default-route lifecycle is host-owned, not daemon-owned** (refined during implementation). The original plan put an edge-triggered `GatewayRouteManager` in the daemon, but the production daemon is a static aarch64-musl binary that deliberately avoids rtnetlink (the `/48` connected route is created implicitly by TUN address assignment, not by explicit route code — there is no route-mutation path to extend), and a daemon that blackholes the host's own default route on a mis-timed edge is a sharp operational hazard. Instead the host `prudent-netmgr` (Part B) installs `::/0 dev prdt0` at metric 1024 whenever the node is **not** a gateway, and removes it when the node **becomes** a gateway (keeping its uplink default). This keeps the daemon out of host routing-table mutation (consistent with L26) and co-locates the route with the NAT/nftables/NAT64 config netmgr already owns. The `/48` connected route still shadows mesh-internal traffic, so only true non-members hit the default; a node with the route but no advertised gateway simply has its packets `Drop`ped by the daemon (the dead-gateway case), which is correct.

### Metrics (L11 — each failure/decision its own dedicated counter)

`gateway_advertised_total`, `gateway_selected_total`, `gateway_egress_total`, `gateway_no_gateway_known_drop_total`, `hop_limit_exceeded_total`, `gateway_claim_unauthorized_total`, `gateway_reload_applied_total` (gateway-role changes hot-applied via SIGHUP, no restart).

## Consequences

**Positive.** A node with an uplink shares it to the whole mesh with one signed bit; the decision is dynamic (any node, any time); the loop guards are explicit and the hop-limit backstop closes a pre-existing gap; the routing core stays VC-free while admission-trust can still gate the capability.

**Negative / deferred.** Cross-gateway relay is v2 (a client whose chosen gateway's uplink dies must re-home, which costs a peer-table refresh interval). The wire change regenerates the five positive peer-advertisement vectors. The Go second implementation does not exist yet, so the new vectors are Rust-only for now (the two-implementation gate inherits this debt, tracked with the rest of the corpus).

**Neutral.** `is_gateway` is a boolean, not a prefix list — a gateway egresses `::/0`, not a chosen subset. Per-gateway prefix advertisement (so two gateways can split the address space) is a possible v2 refinement and is a strict superset of this wire field.

## Follow-up (2026-06-29) — federated-backhaul uplink trigger

Surfaced by the Prudent × Haven merge analysis (`hardware/DESIGN.md §6` + Appendix A.3). That analysis compared this ADR's gateway election against BATMAN-adv's native `batctl gw_mode` and confirmed Prudent's is the strictly stronger mechanism for a merged "robust, secure mesh": BATMAN-adv's election is **unsigned** (rogue-gateway blackhole risk) and **bandwidth-only** (no notion of a federated uplink), whereas this ADR's `is_gateway` is hybrid-signed and `admission-trust`-gated on the `mesh.gateway` capability. In a Prudent-over-Haven deployment, gateway election should therefore be **owned by this overlay mechanism with BATMAN-adv `gw_mode` left off** — one gateway authority, not two fighting across layers.

One enhancement is implied, and it is deliberately recorded here as **host-side only, not a protocol change**:

- **Today:** the host `prudent-netmgr` role-manager raises `gateway = true` (→ signed `is_gateway`) when it has a live **internet** uplink (Ethernet / Wi-Fi STA), and clears it on uplink loss.
- **Enhancement:** also raise the flag when the node has a live **federated backhaul** — reachability to another Site / the wider Prudent network — so a node that bridges the local mesh to the federation (without a plain internet uplink) advertises as a gateway too. This is a new *trigger condition* inside `prudent-netmgr`'s uplink detection; the wire field (`is_gateway`), the routing (`pick_gateway_next_hop`), the SIGHUP hot-reload path, and the `admission-trust` capability gate are all unchanged and already shipped. The `mesh.gateway` capability already authorizes *whether* a node may be a gateway; this only broadens *when* the role-manager decides it currently is one.

The two prior deferrals remain the relevant v2 work for this area: **cross-gateway failover relay** (a client whose chosen gateway's uplink/backhaul dies re-homes on the peer-table refresh interval rather than via instant relay) and **per-gateway prefix advertisement** (which would let an internet-gateway and a federation-backhaul-gateway advertise distinct destination scopes instead of both claiming `::/0`).
