# ADR-0082 — Federation routing is bounded to ULA space; unrouted ULA destinations never egress

- **Status:** Accepted
- **Date:** 2026-07-02
- **Refines:** ADR-0077 (internet gateway / default route) — carves ULA space
  out of its non-member egress semantics.
- **Context commits:** `38d58df` (M5.1b federation routing core), `2f3b0a7`
  (M5.1c config + hot-reload), `037aea9` (xhigh review: the `::/0`-advert
  hijack fix), this ADR's implementation commit (the unrouted-ULA drop).

## Context

M5's scoped federation adverts let a node advertise `federated_prefixes` —
peer-network prefixes it can reach across a federation boundary — and the
forwarding path routes a matching non-member destination toward that carrier
instead of the ADR-0077 internet gateway.

The xhigh review of the M5 series surfaced two related holes in how the
federation path composed with ADR-0077's non-member egress:

1. **Internet-egress hijack (fixed in `037aea9`).** `federated_prefixes` is
   count-capped (L7) but its entries were never *breadth*-bounded, and
   federation ran before the gateway branch (correct LPM intent, no floor).
   `::/0` is a canonically valid `Ipv6Prefix`, so a single advert from any
   peer — unauthenticated in TOFU; gated only at the *role* level (the
   `mesh.federation` scope), never per-prefix, under admission-trust —
   captured every internet-bound packet on every node that heard it:
   forwarding the mesh's whole internet egress to the advertiser, or silently
   blackholing it once the advertiser's link dropped.

2. **Foreign-ULA leak toward the uplink.** A ULA destination *steered into
   the mesh* (e.g. via the host's `FED_REMOTE_PREFIXES` route) whose covering
   advert had been withdrawn — or a foreign ULA the mesh never carried — fell
   through the federation path into ADR-0077's non-member handling and was
   **egressed toward the internet uplink** on a gateway. This contradicted the
   federation code's own documented rule ("a federated destination never
   falls back to the internet gateway") while a unit test simultaneously
   pinned the egress behaviour — a doc/test contradiction that had to be
   resolved deliberately rather than patched either way silently. The pinned
   behaviour was *inherited*, not designed: ADR-0077's Egress semantics were
   conceived for globally-routable destinations; the test froze what the code
   happened to do to ULAs before federation existed.

## Decision

**1. Federation routing owns exactly RFC 4193 ULA space (`fc00::/7`) —
bounded on both sides.**

- A **non-ULA** destination can never be captured by a federated-prefix
  advert, however broad. It always takes the ADR-0077 internet-gateway path.
  This is the breadth bound that closes the `::/0` hijack: a federated peer
  network legitimately lives in ULA space; the internet does not. (A `::/0`
  or `fc00::/7` advert can still attract *federated* traffic mesh-wide —
  bounded blast radius, and the `mesh.federation` role gate applies under
  admission-trust; per-prefix authorization remains Cross-Site Trust policy
  at the admission layer, out of scope here.)
- A **ULA** destination that is not this mesh's own `fd[GID]::/48` is decided
  *finally* by the federation path: `FederationEgress` (own prefix covers
  it), `Forward` toward a live advertising carrier, or **`Drop`** — never a
  fall-through to the internet gateway. A ULA is by construction not
  internet-routable (RFC 4193 §4.3): egressing it is simultaneously a silent
  delivery failure and an information leak (foreign-network topology +
  masqueraded sources handed to the uplink).

**2. The unrouted-ULA drop is observable, per failure mode (L11/L28):**

| Counter | Meaning |
|---|---|
| `mesh_no_route_drop` | own `fd[GID]::/48`, no route (pre-existing, ADR-0077) |
| `federation_no_carrier_drop` | a covering carrier is advertised but its link is not live |
| `ula_no_route_drop` | **new** — ULA with no federated coverage at all (typical source: a `FED_REMOTE_PREFIXES`-steered destination whose carrier withdrew its advert) |

**3. The routing-core mirror (`routing::forward::route_to_federation`) is
kept, with a pinned parity contract** — resolving the review's "dead +
divergent" finding by *retention*, not deletion:

- The pure `forward.rs` non-member path (gateway **and** federation) is
  presently unreachable from the runner's thumbprint-keyed API — by the same
  design as ADR-0077, whose `route_to_gateway` has the identical status. It
  is the routing-core form that becomes live when the spanning-tree output is
  wired into a dynamic `NextHopTable` (the planned 3-D.3b follow-up).
  Deleting the federation half while keeping the gateway half would be
  incoherent; deleting both abandons that integration path.
- **Parity contract** (must hold between the routing-core non-member path
  reached through `pick_next_hop` and the data-plane
  `DirectPeersNextHopTable::lookup`): the own `fd[GID]::/48` mesh-local drop
  precedes federation (an in-mesh ULA with no route drops, never federates or
  egresses); ULA-bounded; own-prefix egress precedes carrier forwarding (loop
  guard); longest-prefix-match first; deterministic total order; a
  matched-or-ULA destination never falls back to the internet path. The
  contract is **executable** as of `crates/prudent-mesh/tests/federation_parity.rs`
  (a differential test running both implementations over the same scenarios —
  the differential oracle is the other implementation, plus the ADR-0082
  absolute invariants), which resolved
  [issue #20](https://github.com/bobby/prudent-network/issues/20). The **final tie key deliberately differs by
  layer-available data** — tree distance then lex-min *thumbprint* in the
  routing core (which has coordinates), lex-min *address* in the data-plane
  table (which has addresses) — exactly the split ADR-0077 already ships
  between `route_to_gateway` and `direct_gateway_ipv6`. Tie-key divergence
  affects only which of several equally-specific live carriers is chosen;
  both orders are deterministic (L18).

**4. Host-layer note.** The daemon-side drop protects mesh-transiting
packets. On a gateway *host*, locally-originated / phone traffic is routed by
the kernel before the daemon ever sees it, so `FED_REMOTE_PREFIXES` (an
explicit `route → prdt0`) remains necessary there — the kernel's uplink
default would otherwise swallow ULA traffic at a layer this ADR cannot reach.

## Consequences

- No advert can affect non-ULA routing: internet egress is structurally out
  of federation's reach (regression-tested with a `::/0` advert at both
  layers).
- **Migration note — uplinks that legitimately route ULAs.** RFC 4193 bars
  *global* routability, but a private upstream (e.g. a corporate LAN using
  `fd00::` space internally as the gateway's "uplink") can and does route
  ULAs within its own domain. Such a deployment previously reached those
  hosts implicitly via the ADR-0077 Egress + NAT66; under this ADR that
  traffic drops (`ula_no_route_drop`) unless declared. The supported path is
  to declare the upstream's ULA prefixes explicitly: `FED_PREFIXES` on the
  gateway node (self-coverage → `FederationEgress`, which hands the packet
  to the kernel exactly as `Egress` did, and the `oifname`-keyed uplink
  masquerade still applies) plus `FED_REMOTE_PREFIXES` on any *other*
  gateway nodes whose kernel default would otherwise swallow the traffic.
  This converts an implicit default into an explicit, advertised, revocable
  claim — the same posture as every other federated prefix.
- Withdrawal behaviour changes observably: after a carrier withdraws its
  prefixes, traffic to the peer network **drops at the first hop** with
  `ula_no_route_drop` (or `federation_no_carrier_drop` during the stale-
  advert window) instead of dying silently at the uplink. The bench runbook's
  M5 withdrawal test asserts the new shape.
- A future federation with a *non-ULA* peer network (e.g. Yggdrasil's
  `0200::/7`) is consciously out of v1 scope: admitting it requires revisiting
  this bound (most likely an explicit allow-list of non-ULA federated spaces),
  not silently widening `is_unique_local`.
- `Ipv6Address::is_unique_local()` (prudent-core) is the single source of
  truth for the bound, shared by both layers.
