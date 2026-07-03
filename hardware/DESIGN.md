# Prudent Hardware Mesh — design & vision

**Status:** design (living), 2026-06-29. Build-oriented design doc for the Prudent hardware-radio
mesh track. Consolidates the prior `dev/hardware-bench/COMPETITIVE-LANDSCAPE.md` and
`ATAK-INTEGRATION.md` analyses (now superseded by this file) and extends them with the full
dynamic-gateway / federation vision. Not a normative spec — the four spec docs
(`ADMISSION.md`, `MESH_ROUTING.md`, `PROTOCOLS.md`, `ROADMAP.md`) remain source of truth; this
doc is the *system design* that composes them onto hardware.

---

## 1. Vision

**A Prudent Admission–governed, low/zero-config mesh over commodity hardware radios, carrying ATAK
as its primary traffic, with dynamic gateways to other networks — the public internet *or* a
federated peer network (MeshCore, Yggdrasil, another Prudent Mesh).**

Concretely: you flash N small radio nodes, power them on, and they self-assemble into one
encrypted mesh whose membership is governed by Prudent Admission (or TOFU on the bench). Phones,
laptops, and tablets connect to any node's Wi-Fi and run ATAK with **no special configuration** —
they see each other across the mesh. Whichever node currently holds an uplink — an internet
connection *or* a live link into a federated peer network — automatically becomes the gateway for
that destination class, and that role moves dynamically as uplinks come and go.

This takes the architecture Haven MANET proved — a HaLow-SBC mesh with a transparent ATAK CoT
bridge — and replaces its two weakest layers with Prudent's. Haven routes at L2 with **BATMAN-adv**
and secures with **Reticulum** (Curve25519 + AES-128, static identities, no admission); Prudent
routes at L3 with its own **crypto-addressed tree routing** and secures with a **post-quantum,
federated-admission-governed overlay**. We keep Haven's RF bring-up know-how and its `cot_bridge.py`
ATAK pattern; we **diverge on routing and trust**. The result is a single authenticated routing
plane that scales — in exchange for BATMAN's L2 transparency and sub-second mobility (the **Topology
decision** in §3, full analysis in Appendix A). Both projects are open source (Haven is MIT). (Full
competitive rationale: Appendix B.)

---

## 2. Goals & non-goals

### Goals

- **G1 — A 3+ node ATAK mesh.** Build a network of three or more ATAK-enabled mesh radio nodes.
- **G2 — EUD clients talk across the mesh.** iPhones / laptops / tablets running ATAK (iTAK /
  ATAK-CIV / WinTAK) connect to any node's Wi-Fi and exchange SA + chat with clients on *other*
  nodes, multi-hop, with no per-client config.
- **G3 — Dynamic internet gateway.** Any node with a live internet uplink advertises itself as a
  gateway; EUDs reach the internet through whichever node currently holds one. The role moves
  automatically when an uplink appears/disappears.
- **G4 — Dynamic federation gateway.** Any node with a live link into a **federated peer network**
  (MeshCore / Yggdrasil / another Prudent Site) advertises itself as a gateway for that network;
  EUDs reach nodes/clients on the peer network through it, governed by admission federation policy.
- **G5 — Admission-governed, low/zero-config.** Membership is gated by Prudent Admission (or TOFU
  on the bench); nodes self-assemble on boot; revocation evicts a member without re-keying the net.
- **G6 — Post-quantum secure overlay.** All inter-node traffic rides Prudent's hybrid-PQ overlay.

### Non-goals

- **Not a Haven competitor.** We reuse Haven's RF bring-up and ATAK-bridge pattern; we diverge on
  routing (Prudent L3, not BATMAN-adv) and trust (PQ federated admission, not Reticulum).
- **No large file / video / imagery over the radio mesh.** Pre-stage map tiles and data packages
  off-network (HaLow bandwidth + the field consensus both forbid it).
- **No phone↔phone IP routing across the mesh in v1.** EUDs reach each other via the per-node
  CoT bridge, not via L3 prefix routing (ADR-0047); this is by design, see §5.
- **No new crypto, no new radio.** Compose FIPS PQ + dCBOR + QUIC + commodity HaLow.

---

## 3. Architecture — the merged stack

> **Decision (2026-06-29): Topology 2 — 802.11s at L2, Prudent tree routing as the *sole* L3 router.
> No BATMAN-adv.** The bench already runs this and validates multi-hop overlay forwarding
> (`forwarding_forward_total` > 22k on a relay node). Rationale below; full comparison in Appendix A.

One node, bottom to top. The lower layers reuse Haven's RF bring-up know-how; routing and up are
**Prudent's**:

```
        EUD: ATAK on iPhone / laptop / tablet
              │  (Wi-Fi AP, per node; default multicast SA — stays on the local link)
              ▼
  ┌──────────────────────────────────────────────────────────────┐
  │  MESH NODE  (SBC + MM8108 HaLow + Wi-Fi AP)                   │
  │                                                              │
  │  app      cot-gateway   ATAK SA/Chat multicast ⇄ group ch.   │  ← Prudent (port of Haven cot_bridge.py)
  │  overlay  prudent-meshd  QUIC + hybrid-PQ TLS + admission     │  ← Prudent (REPLACES Reticulum)
  │  routing  prudent-meshd  tree routing (L3) — SOLE router,     │  ← Prudent (REPLACES BATMAN-adv)
  │                          multi-hop, crypto-addressed, signed; │
  │                          signed is_gateway; group ch (ADR-0078)│
  │  link     802.11s mesh point (single-hop links, mesh_fwding=0)│  ← Haven RF know-how
  │  PHY      HaLow 902–928 MHz (MM8108, up to 26 dBm)           │  ← Haven RF / firmware know-how
  └──────────────────────────────────────────────────────────────┘
```

| Layer | What runs | Source | Why |
|---|---|---|---|
| **App / SA** | `cot-gateway` — terminates ATAK multicast locally, relays CoT over the overlay group channel | Prudent (ports Haven's `cot_bridge.py`) | ATAK unmodified; SA now PQ + admission-gated |
| **Encrypted overlay** | `prudent-meshd` — QUIC + hybrid-PQ TLS (ML-KEM-768/X25519, ML-DSA/Ed25519); admission or TOFU | **Prudent** | replaces Reticulum: PQ + federated admission + revocation |
| **Routing** | `prudent-meshd` — crypto-addressed **tree routing at L3**, the sole router; multi-hop hop-by-hop over direct-neighbor QUIC links; signed control frames; signed `is_gateway` | **Prudent** | replaces BATMAN-adv: one authenticated routing plane, scales to thousands |
| **Link** | 802.11s mesh point, single-hop links (`mesh_fwding=0`); WPA3-SAE or open (TOFU is the real gate) | Haven RF know-how | dumb links — Prudent does all multi-hop |
| **PHY / firmware** | MM8108 HaLow, 902–928 MHz, up to 26 dBm | Haven RF / firmware know-how | the bring-up Haven solved (morse driver, BCF, antenna) |

**Why Prudent L3, not BATMAN-adv?** The earlier draft kept BATMAN to *ride on Haven's existing
stack*. But on our Radxa build BATMAN isn't there — we would be **adding and maintaining it from
scratch**, getting none of the "reuse Haven's mature stack" benefit, only its costs:

- **It's redundant.** Prudent's tree routing already does multi-hop forwarding at L3 (proven on the
  bench). A node only needs QUIC links to its *radio-adjacent* neighbors; the overlay forwards
  `A→C` hop-by-hop through B. 802.11s only has to provide single-hop links — no L2 multi-hop
  (HWMP or BATMAN) is needed.
- **Its headline win is moot.** BATMAN's value is a *transparent flat L2 segment* (DHCP/mDNS/any
  protocol just works mesh-wide). Prudent deliberately rejects that — it is an L3 overlay with no
  multicast, per-member IIDs, and MLS for groups; the cot-gateway handles ATAK's multicast at the
  app layer (multicast stays on the local AP link, never the backhaul — §5).
- **It would cap us and weaken security.** BATMAN bites at ~50 nodes (capping Prudent's
  thousand-node design) and its OGM routing is *unsigned* — an unauthenticated routing plane
  *beneath* the authenticated one, which an L2 attacker could poison/blackhole.

So the sole routing plane is Prudent's signed, crypto-addressed L3. **The costs we accept:** peering
must track radio adjacency (handled by neighbor discovery, §4), and reconvergence is Prudent-speed
(60 s hysteresis), not BATMAN's sub-second — fine unless the deployment is *highly mobile*, in which
case revisit Appendix A. Adopting Haven's Pi 5 / OpenWrt-Morse firmware *wholesale* (where BATMAN
comes free) is the one scenario that flips this back.

---

## 4. The admission-governed, low/zero-config mesh

**Identity.** Each node has one hybrid keypair set (Ed25519 + ML-DSA, X25519 + ML-KEM); the
SHA-256 over the four pubkeys is its `pubkey_thumbprint`, which is simultaneously the admission VC
subject, the mesh IPv6 interface ID, and the peer/root-election identifier (the L15 cross-binding).
A verifier holding a node's VC can derive its expected overlay address without further information.

**Two trust modes:**

- **TOFU (bench today).** `TrustMode::TofuOpen` — nodes trust peers on first sight; a stub
  site-root satisfies the decodable-anchor invariant but is not a real trust anchor. This is what
  the H1 bench runs; it already self-assembles zero-touch on reflash (`HALOW-MESH-HANDOFF.md`).
- **Admission-governed (product).** `admission-trust` — membership is gated by a Member VC issued
  by a Site; cross-Site trust, revocation, transparency log, Disaster Mode all apply. Revocation
  evicts a connected peer (ADR-0075) without re-keying the rest of the net.

**Low/zero-config join.**

1. Flash a node with its credential material (Member VC under admission, or just keys + a bootstrap
   list under TOFU) baked into the image seed.
2. On boot it derives its identity, brings up HaLow 802.11s and `prudent-meshd`, and peers with its
   **radio-adjacent neighbors** — via the baked bootstrap list (fixed mesh) or **mDNS neighbor
   discovery** over the single-hop 802.11s link (3+ nodes / mobility); Prudent tree routing carries
   everything multi-hop from there.
3. The mesh self-assembles. No post-boot manual steps — the bench already demonstrates this end to
   end.

**Low-config for EUDs.** A phone/laptop/tablet joins a node's Wi-Fi AP, opens ATAK with default
multicast SA, and is on the shared picture — the Haven "no special ATAK configuration" property,
inherited.

---

## 5. ATAK over the mesh

ATAK is the **primary traffic use-case**. It decomposes into five patterns; the SA-critical ones
are all *group* traffic, and group traffic is where Prudent's design choices bite.

| ATAK traffic | Native transport | Group? | Size | Notes |
|---|---|---|---|---|
| **SA / PLI** | UDP multicast `239.2.3.1:6969` (CoT XML / TAK-proto-v1) | **group** | ~300–340 B | the core picture |
| **Chat** (GeoChat) | UDP multicast `224.10.10.1:17012` | **group** | ~700–800 B | |
| **Map overlays** (markers, drawings, routes) | multicast / DataSync | group | small | CoT |
| **Data packages** (imagery, tiles, files) | TCP → TAK Server | sync | **MB** | **pre-stage off-network** |
| **PTT voice** (Vx plugin) | multicast *or* Mumble | group | low-bitrate | Opus NB / Codec2 |

### Two structural collisions, and how each closes

- **C1 — ATAK is multicast-native; Prudent has no IP multicast** (`MESH_ROUTING §4`). Resolved by a
  per-node **`cot-gateway`** that terminates ATAK's localhost multicast (both groups) and relays CoT
  over the overlay as **unicast** — re-injecting it as multicast on the far side. ATAK is unmodified.
  **This is a direct port of Haven's working `cot_bridge.py`**, with the encrypted hop swapped from
  Reticulum to the Prudent overlay. **Key consequence: ATAK never requires IP multicast *in*
  prudent-mesh** — the multicast lives only on each node's local AP link; only unicast crosses the
  backhaul. So ATAK support stands on **plain per-peer unicast fan-out over `prdt0`** (the M2
  stopgap, code-complete). The **group channel (ADR-0078)** — MLS-keyed, tree-replicated — is a
  *general-purpose, application-agnostic* primitive (admission group-messaging, any group app); ATAK
  is **one eventual consumer** whose cot-gateway later swaps its fan-out onto it for keying / scale /
  per-member revocation. **ATAK support is therefore decoupled from, and not blocked on, the group
  channel** (decoupling recorded 2026-06-30; M3 builds + validates the primitive in-workspace).
- **C2 — EUDs are phones behind nodes; Prudent routes per-member IID, not prefixes** (ADR-0047).
  Resolved by C1's shape: the gateway runs **on each node**, every EUD talks only **localhost
  multicast to its own node**, and cross-mesh SA is *node↔node* over the group channel — never
  EUD↔EUD IP routing. (Haven works identically.)

### `cot-gateway` (port of `cot_bridge.py`)

Keep verbatim from Haven: dual-multicast socket join, CoT/CHAT type detection, the live dashboard,
the per-node persistent-identity + init.d service shape. Change only the transport: Haven uses an
`RNS.Link` to a peer hash (hub-and-spoke through the gate) with zlib + 400-byte fragmentation for
Reticulum's 500-byte MTU; Prudent uses the **ADR-0078 group channel** — hybrid-PQ,
admission-gated, **true group** (all members, not hub-and-spoke), large frames over QUIC streams
(no 400-byte fragmentation). Admission's Member VC admits a unit into the SA group and drives MLS
Add/Remove + key rotation — so an SA picture can be **federated across organizations with
per-member revocation**, which Haven's static-hash trust cannot do.

Reuse for the rest: `pytak`/`takproto` (CoT), `taky`/FreeTAKServer/OpenTAKServer (TCP clients),
Mumble + Vx (voice), Haven `integrations/adsb/` (ADS-B→CoT aircraft tracks).

---

## 6. Dynamic gateways — internet **and** federated peer networks

This is the heart of the vision and the largest extension beyond the bench. A **gateway** is *any
node that egresses non-local destinations on the mesh's behalf* — and the destination can be the
public internet **or** a federated peer network. One mechanism, several targets.

### 6.1 One mechanism: signed, capability-gated, dynamic election (ADR-0077)

- A node sets **`is_gateway = true`** inside its hybrid-signed `PeerAdvertisement` *only while its
  host role-manager (`prudent-netmgr`) has a live uplink* — and re-advertises `false` the instant
  the uplink drops. The flag is **unforgeable** (signed) and **hot-reloaded via SIGHUP** (no QUIC
  teardown, no re-convergence — `fe51ad2`).
- Peers route a packet whose destination is non-local toward the **nearest advertised gateway**
  (greedy/snake to the gateway's thumbprint); the gateway hands it to its host kernel for egress.
- Under `admission-trust`, a gateway claim from a peer whose Member VC lacks the `mesh.gateway`
  capability is **downgraded to false** — admission says *"you MAY be a gateway,"* the role-manager
  says *"you currently ARE one."* This is the federation gate.
- **Gateway election lives entirely at the overlay** — under Topology 2 there is no L2 router to
  contend with. For contrast, BATMAN-adv's native `gw_mode` election is unsigned (blackhole risk)
  and bandwidth-only with no notion of federation (Appendix A.3) — one reason we don't want it under
  us.

### 6.2 Several targets: a gateway taxonomy

| Egress target | Mechanism | Admission governance | What crosses | Status |
|---|---|---|---|---|
| **Public internet** | NAT64 + DNS64, `::/0 dev prdt0` default route | `mesh.gateway` capability | full IPv4+IPv6 (via NAT64) | **shipped** (ADR-0077, `fe51ad2`) |
| **Another Prudent Site** | native overlay peering across the Site boundary | **Cross-Site Trust Credential** | full overlay IP + SA groups | admission federation (spec) |
| **Yggdrasil network** | `agent-yggdrasil` bridge | Cross-Site Trust → Yggdrasil peering allowlist | IPv6 overlay traffic | consumer agent (planned) |
| **MeshCore network** | `agent-meshcore` bridge | Cross-Site Trust → MeshCore group key | **CoT/SA + text** (LoRa-bandwidth-limited) | consumer agent (planned) |

The internet case is the degenerate "egress to the public network" instance of the general pattern;
the federated cases differ in (a) the bridge that speaks the peer network's protocol and (b) the
admission federation policy that authorizes the crossing. All four use the **same signed
`is_gateway` election** — the role-manager simply recognizes "live internet uplink" *or* "live
federated backhaul" as the trigger.

### 6.3 The federated-backhaul trigger (the one new piece)

Today `prudent-netmgr` raises `is_gateway` on an **internet** uplink (Ethernet / Wi-Fi STA). To
make a **federated backhaul** (reachability to a peer network) a second trigger is a **role-manager
enhancement, not a protocol change** — the signed bit, the routing, the SIGHUP hot-reload, and the
`mesh.gateway` capability gate are all already shipped (ADR-0077 + its 2026-06-29 follow-up). The
role-manager learns to treat "I can currently reach federated peer network X" as a kind of uplink.

### 6.4 What an EUD actually gets

- **EUD → internet:** ATAK/phone traffic for a public address routes to the nearest internet
  gateway and egresses via NAT64. Move the uplink to a different node → the gateway re-elects (hot
  SIGHUP), traffic continues.
- **EUD → federated IP network** (Yggdrasil / another Prudent Site): traffic for the peer network's
  address space routes to the federation gateway, which bridges it — full IP where the peer network
  supports it.
- **EUD → federated SA picture** (MeshCore, or cross-Site ATAK): the **CoT group is federated**. The
  federation gateway is a member of the shared MLS SA group (ADR-0078) and relays group frames
  between networks, so SA from a MeshCore-side or Site-B client appears on our ATAK clients,
  subject to the Cross-Site Trust policy. For MeshCore (LoRa, low bandwidth) this is realistically
  **SA/text only**, not full IP — an honest constraint of that peer medium.

### 6.5 Network picture (the target build)

```
   iPhone (iTAK)        laptop (WinTAK)            tablet (ATAK-CIV)
       │ Wi-Fi                │ Wi-Fi                    │ Wi-Fi
   ┌───┴────┐  HaLow    ┌─────┴────┐  HaLow       ┌──────┴───┐
   │ Node A │~~~~~~~~~~~│  Node B   │~~~~~~~~~~~~~~│  Node C   │
   └───┬────┘           └──────────┘              └─────┬─────┘
       │ eth0 / LTE uplink                              │ link into MeshCore (LoRa) — or Yggdrasil
       ▼  dynamic INTERNET gateway                      ▼  dynamic FEDERATION gateway
   ┌─────────┐                                     ┌──────────────────────┐
   │Internet │  (NAT64/DNS64)                      │ MeshCore peer network│  (CoT/SA federated
   └─────────┘                                     └──────────────────────┘   via Cross-Site Trust)

   All three nodes: HaLow 802.11s + prudent-meshd (tree routing L3 + PQ/admission overlay) + cot-gateway.
   Gateways are NOT fixed: if A's internet uplink dies and B gains one, B becomes the internet
   gateway automatically (signed is_gateway, SIGHUP hot-reload). Same for the federation gateway.
```

---

## 7. Target build — the 3-node ATAK network

### 7.1 Bill of materials (per node)

- **SBC:** Radxa ROCK 2A (RK3528) — the working Topology-2 bench (Armbian/Debian, raw 802.11s, the
  full overlay + gateway + NAT64 stack validated). Raspberry Pi 5 + `openwrt-morse-rpi5` is an
  alternative, but its appeal was Haven's bundled BATMAN-adv, which Topology 2 drops — so Radxa is
  the build platform unless we adopt Haven firmware wholesale.
- **HaLow radio:** Morse Micro **MM8108** (USB) — GW16167 on the bench; Haven 2's onboard module on
  Pi 5. 902–928 MHz, up to 26 dBm.
- **Antenna:** 900 MHz S1G antenna with the correct **SMA-male** polarity (W1063M-class — the bench
  RP-SMA mismatch is the lesson; see `HALOW-MESH-HANDOFF.md`).
- **Client Wi-Fi:** onboard or a RT5370-class USB AP adapter for EUD access.
- **Uplinks (≥1 across the fleet):** an Ethernet/LTE internet uplink on at least one node; a
  link into a federated peer network (a MeshCore LoRa radio, or a Yggdrasil/Prudent-Site backhaul)
  on at least one node.
- **EUDs:** ≥3 — an iPhone (iTAK), a laptop (WinTAK or iTAK), a tablet (ATAK-CIV).

### 7.2 What each node runs

Every node runs the full §3 stack. Roles are **not** statically assigned — gateway roles are
elected dynamically (§6). A practical initial assignment:

- **Node A** — holds the internet uplink → becomes the internet gateway (dynamic; moves if the
  uplink does).
- **Node C** — holds the federated backhaul (e.g., a MeshCore radio) → becomes the federation
  gateway (dynamic).
- **Node B** — pure mesh relay + client AP (and a hot standby for either gateway role).

### 7.3 Acceptance criteria (the demo)

1. **G2 — cross-mesh SA:** an ATAK client on Node A and one on Node C see each other's SA + chat,
   multi-hop through B.
2. **G3 — dynamic internet egress:** a client reaches the internet via whichever node holds the
   uplink; move the uplink A→B and traffic continues after the SIGHUP re-election (no manual step).
3. **G4 — federation:** a client's SA picture includes a node/client on the MeshCore peer network
   (CoT federated across the boundary), and/or a client reaches a Yggdrasil/Site-B IP address via
   the federation gateway.
4. **G5 — admission:** revoke a member's VC → it is evicted from the SA group + the mesh, without
   re-keying the others.
5. **Zero-touch:** all of the above comes up from a cold flash + power-on, no post-boot config.

---

## 8. Build plan / phasing

Topology-2 milestones (detailed execution plan: `/.claude/plans/…`). Each is independently demoable;
they build on the **already-working** Prudent-native 802.11s bench, not a Haven re-platform.

1. **cot-gateway (stopgap) on the working 802.11s bench.** Port `cot_bridge.py` → unicast CoT over
   `prdt0` (per-peer fan-out, no MLS) — SA over Prudent end to end, no BATMAN, no daemon change.
   *(Code complete; pending hardware G2.)*
2. **Multi-hop peering & neighbor discovery.** mDNS over the single-hop 802.11s link (and/or N-node
   static bootstrap respecting radio adjacency) so 3+ nodes self-peer with their neighbors; Prudent
   tree routing carries the rest. *(This is the work that replaces the dropped BATMAN milestone.)*
3. **Group channel (ADR-0078).** MLS-keyed, tree-replicated unicast; the cot-gateway swaps its
   fan-out onto it — SA keyed, scalable, revocable.
4. **Admission.** Stand up the verifier infra (DID/Rekor/STH/status); flip to `admission-trust`;
   per-role scopes; group-membership capability; revocation eviction e2e.
5. **Dynamic gateways + federation.** Confirm internet gateway election (ADR-0077) on the 3-node
   fleet; extend `prudent-netmgr` with the **federated-backhaul trigger**; stand up a MeshCore (or
   Yggdrasil) federation bridge over `prdt0`.
6. **Scale + voice + acceptance.** 3rd node; Mumble/Vx PTT; iPhone + laptop + tablet; run the §7.3
   acceptance criteria cold-flash zero-touch.

---

## 9. Open decisions

**Resolved (this session, 2026-06-29):**

- **Topology 2 — L2 = 802.11s single-hop links, L3 = Prudent tree routing as the sole router; no
  BATMAN-adv** (§3). Security (one authenticated routing plane), scale (no ~50-node cap), and
  cleanliness over BATMAN's L2 transparency/mobility, which is moot for an L3 overlay.
- **cot-gateway = Python port** of `cot_bridge.py` over `prdt0` (fastest; reuses the TAK Python
  ecosystem). *(Done — M2.)*
- **SBC = Radxa ROCK 2A** (the working Topology-2 platform). Pi 5 only if we adopt Haven firmware
  wholesale (which re-introduces BATMAN — §3).
- **Admission: wire full `admission-trust` now**, not TOFU-only.

**Still open:**

- **MLS now vs. fast-follow — clarified 2026-06-30 (decoupled).** ATAK ships on the M2 stopgap
  unicast fan-out *regardless* of MLS; the group channel (ADR-0078) is a general primitive on its own
  timeline, not on ATAK's critical path (§5 C1). So "MLS now vs. fast-follow" is no longer an ATAK
  blocker — M3 proceeds as the standalone primitive, validated in-workspace, and the cot-gateway
  adopts it later as an integration step.
- **First federation target:** MeshCore (CoT/SA, dramatic interop story, LoRa-limited) vs.
  Yggdrasil/another Prudent Site (full IP, cleaner) for the §7.3 G4 demo.
- **Capture this design (incl. the Topology-2 decision) as an ADR** so future sessions don't
  re-litigate routing-substrate / "layer on Haven vs. Prudent-native." *(Recommended.)*

---

## Appendix A — BATMAN-adv vs. Prudent tree routing (reference)

### A.1 Axis by axis

| Axis | **BATMAN-adv (BATMAN V, 2025.4)** | **Prudent tree routing** |
|---|---|---|
| OSI layer | **L2** — Ethernet frames (`0x4305`); transparent bridge | **L3** — IPv6 overlay over QUIC |
| Topology model | Distance-vector; best next-hop per originator | Spanning tree; tree coordinate (path from root) |
| Control traffic | Proactive flood: OGMv2 network-wide + ELP probes | RootAnnouncement through tree; membership via anti-entropy, **not flood** (L13) |
| Metric | Throughput-based (driver-fed); min-throughput path | Tree distance (greedy) + thumbprint proximity (snake) |
| Addressing | MAC; any L3 rides transparently (DHCP/mDNS just work) | Cryptographic IPv6 IID = `HKDF(pubkey_thumbprint)` (L15) |
| Routing-layer auth | **None** — OGMs unsigned; security = WPA3 PSK | **Hybrid-signed** control frames; signed `is_gateway` |
| Mobility | **Excellent** — sub-second reconverge | Re-parent + re-elect under 60 s hysteresis (stability-tuned) |
| Scale | Broadcast bites at ~50 nodes / 100 clients | Few-thousand nodes |
| Path optimality | Genuine best-throughput path | Greedy tree path can be stretched |
| Transparency | Full L2 segment, any protocol | IPv6-only, no multicast; per-member IID, no prefix routing |

### A.2 The honest read

At *Haven's* operating point (dozens of mobile nodes, transparent L2) BATMAN-adv is the better
*general* router — fast reconvergence, true best-throughput paths, hardened (Freifunk, DARPA SubT).
But for **this** stack it is the wrong choice (§3): Prudent's L3 tree routing already does multi-hop,
so BATMAN is redundant; BATMAN's transparency win is moot for an L3 overlay that rejects flat-L2;
and adding it on Radxa caps scale at ~50 nodes and inserts an *unsigned* routing plane beneath the
signed one. So the product stack uses **Prudent tree routing as the sole router over single-hop
802.11s links** (Topology 2). The one BATMAN advantage that survives is **sub-second L2
reconvergence under high mobility** — the trigger to revisit this only if the deployment churns fast.
(Riding on Haven's *existing* BATMAN — adopting their firmware wholesale — is the other scenario
where BATMAN returns, for free.)

### A.3 Gateway election: Prudent ADR-0077 vs. BATMAN-adv `gw_mode`

| Property | BATMAN-adv `gw_mode` | **Prudent ADR-0077** |
|---|---|---|
| Dynamic by uplink presence | ✅ | ✅ `prudent-netmgr` flips the flag on uplink up/down |
| Authenticated | ❌ unsigned OGM (blackhole risk) | ✅ signed `is_gateway` in `PeerAdvertisement` |
| Credential / federation gated | ❌ bandwidth-only | ✅ `admission-trust` downgrades a claim lacking `mesh.gateway` |
| Hot-reload, no teardown | n/a (L2) | ✅ SIGHUP (`Arc<AtomicBool>` + watch + `set_gateway`) |
| Egress lifecycle | DHCP/L2, gate-owned | ✅ host-owned `::/0 dev prdt0` + NAT64/DNS64 |

→ Under Topology 2 there is no `gw_mode` to disable — gateway election lives solely at the overlay;
the table shows why Prudent's is the stronger mechanism regardless.

---

## Appendix B — Competitive landscape (reference)

The merged stack's nearest twin is Haven; the other classes are different missions:

| Product | Class | Radio | Routing | Security | Maturity |
|---|---|---|---|---|---|
| **Haven MANET** | HaLow SBC | MM6108/MM8108 802.11ah | BATMAN-adv L2 | WPA3-SAE PSK + **Reticulum** (Curve25519+AES, no admission) | shipping, MIT, ~$106 BOM |
| **Prudent (this design)** | HaLow SBC | MM8108 | **Prudent tree routing (L3)** over 802.11s | **hybrid-PQ + federated admission** | bench working (`fe51ad2`) |
| goTenna Pro X2 | Narrowband | VHF/UHF | Aspen Grove (~6 hop) | AES + app-layer, closed | shipping, ATAK incumbent |
| Beartooth MK II+ | Narrowband ISM | license-free ISM | proprietary (~100 dev) | AES-256 E2E | shipping prosumer |
| Meshtastic / RNode | LoRa | LoRa 900 MHz | flood/managed | PSK / Reticulum | mature OSS, kbps |
| Silvus / Persistent / TrellisWare | High-end MANET | MIMO SDR | proprietary MANET | NSA-suite | $5k–15k+, military |

Haven and Prudent **converge on the RF/PHY and the transparent ATAK-bridge pattern**, and **diverge
on routing (Prudent L3 vs. BATMAN L2) and trust (PQ federated admission vs. Reticulum)**. That trust
layer — federated, cross-org, PQ-aware admission — is shipped by **none** of the six; it is the
differentiation, and §3 shows Prudent supplies it with a *single authenticated routing plane* rather
than layering over Haven's L2.

---

## References

- **Haven source (vendored submodule):** `research/haven-manet-ip-mesh-radio/` — `README.md`,
  `AGENTS.md`, `docs/reference/halow-reference.md` (MM6108/MM8108 MCS + sensitivity + TX tables,
  BATMAN-adv 2025.4, OpenMANET 24.10, Reticulum 1.1.3), `integrations/reticulum/README.md`,
  `integrations/atak/{README.md,cot_bridge.py}`, `integrations/adsb/`
- **Prudent internal:** ADR-0077 (signed dynamic gateway + federated-backhaul follow-up), **ADR-0078**
  (group-transport primitive), ADR-0076 (QUIC stream carrier), ADR-0075 (revocation eviction),
  ADR-0047 (IP-overlay architecture / per-member IID), `MESH_ROUTING §3/§4` (tree routing,
  no-multicast boundary), `ADMISSION.md` (federation, Cross-Site Trust, revocation),
  `dev/hardware-bench/HALOW-MESH-HANDOFF.md` (bench state), `CLAUDE.md` (admission-first;
  consumer-agent model for Nebula/Yggdrasil/MeshCore/Tor)
- **External:** BATMAN V — <https://www.open-mesh.org/projects/batman-adv/wiki/BATMAN_V>; `gw_mode` —
  <https://www.open-mesh.org/doc/batman-adv/Gateways.html>; TAK protocol / Mesh SA —
  <https://www.ballantyne.online/de-mystifying-the-tak-protocol/>; taky/FreeTAKServer/OpenTAKServer —
  <https://github.com/brian7704/OpenTAKServer>; Reticulum — <https://reticulum.network/>
