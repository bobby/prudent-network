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

This is the **merge of Haven MANET's field-proven radio/L2/firmware/ATAK stack with Prudent's one
differentiated layer**: a post-quantum, federated-admission-governed encrypted overlay. Haven and
Prudent independently converged on the same architecture and differ at exactly one layer (Haven's
overlay is Reticulum — Curve25519 + AES-128, static identities, no admission); Prudent replaces
that layer with PQ + federated admission + revocation. Both are open source (Haven is MIT), so this
is a real integration, not an analogy. (Full competitive rationale: Appendix B.)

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

- **Not a Haven competitor.** We adopt Haven's RF/L2/firmware/ATAK bridge; we don't out-engineer it.
- **No large file / video / imagery over the radio mesh.** Pre-stage map tiles and data packages
  off-network (HaLow bandwidth + the field consensus both forbid it).
- **No phone↔phone IP routing across the mesh in v1.** EUDs reach each other via the per-node
  CoT bridge, not via L3 prefix routing (ADR-0047); this is by design, see §5.
- **No new crypto, no new radio.** Compose FIPS PQ + dCBOR + QUIC + commodity HaLow.

---

## 3. Architecture — the merged stack

One node, bottom to top. The lower layers are **adopted from Haven**; the overlay and app layers
are **Prudent's contribution**:

```
        EUD: ATAK on iPhone / laptop / tablet
              │  (Wi-Fi AP, per node; default multicast SA)
              ▼
  ┌──────────────────────────────────────────────────────────────┐
  │  MESH NODE  (SBC + MM8108 HaLow + Wi-Fi AP)                   │
  │                                                              │
  │  app      cot-gateway   ATAK SA/Chat multicast ⇄ group ch.   │  ← Prudent (port of Haven cot_bridge.py)
  │  overlay  prudent-meshd  QUIC + hybrid-PQ TLS + admission;    │  ← Prudent (REPLACES Reticulum)
  │                          signed is_gateway election; group   │
  │                          channel (ADR-0078) for SA           │
  │  L2       BATMAN-adv      bat0 ∈ br-ahwlan (transparent)      │  ← Haven (adopt as-is)
  │  link     802.11s + WPA3-SAE                                  │  ← Haven
  │  PHY      HaLow 902–928 MHz (MM8108, up to 26 dBm)           │  ← Haven firmware/RF
  └──────────────────────────────────────────────────────────────┘
```

| Layer | What runs | Source | Why |
|---|---|---|---|
| **App / SA** | `cot-gateway` — terminates ATAK multicast, relays CoT over the overlay group channel | Prudent (ports Haven's `cot_bridge.py`) | ATAK unmodified; SA now PQ + admission-gated |
| **Encrypted overlay** | `prudent-meshd` — QUIC + hybrid-PQ TLS (ML-KEM-768/X25519, ML-DSA/Ed25519); admission or TOFU; signed gateway election; group channel | **Prudent** | the one layer we uniquely own; replaces Reticulum |
| **Mesh routing (L2)** | BATMAN-adv 2025.4 — transparent L2 bridge, `bat0`∈`br-ahwlan`, DHCP | **Haven** | mature, transparent, mobility-tested; wins at our scale |
| **Link** | 802.11s + WPA3-SAE | Haven | commodity |
| **PHY / firmware** | MM8108 HaLow on OpenWrt/Morse (OpenMANET / `openwrt-morse-rpi5`) | **Haven** | they solved the bring-up we fought for weeks |

**Why keep BATMAN-adv at L2 instead of Prudent tree routing?** At our operating point (dozens of
mobile nodes, transparent L2 so DHCP/mDNS/any app just works) BATMAN-adv is the better router and
is hardened (Freifunk, DARPA SubT). Prudent tree routing's wins (thousand-node scale,
crypto-addressing) don't pay off at this scale. The two **compose**: BATMAN-adv yields a flat L2
segment; the Prudent overlay runs over it exactly as over raw 802.11s. The thing BATMAN-adv
delegates away — authenticated identity + admission — is precisely what the Prudent overlay
supplies. (Full BATMAN-adv vs. tree-routing analysis: Appendix A. Prudent-native tree routing over
802.11s remains the crypto-addressing/scale **research** track — the current bench — not the
product path.)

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
2. On boot it derives its identity, brings up HaLow + BATMAN-adv (Haven layer) and `prudent-meshd`
   (overlay), and auto-peers via the baked bootstrap list (mDNS discovery is a later option).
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
  over the overlay's **group channel** (ADR-0078, MLS-keyed, tree-replicated unicast) — re-injecting
  it as multicast on the far side. ATAK is unmodified. **This is a direct port of Haven's working
  `cot_bridge.py`, with the encrypted hop swapped from Reticulum to the Prudent group channel.**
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
- **Run this at the overlay; leave BATMAN-adv `gw_mode` off.** BATMAN-adv's native election is
  unsigned (blackhole risk) and bandwidth-only (no notion of federation). One gateway authority,
  not two fighting across layers. (Comparison: Appendix A.3.)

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

   All three nodes: HaLow + BATMAN-adv L2 + prudent-meshd overlay (PQ + admission) + cot-gateway.
   Gateways are NOT fixed: if A's internet uplink dies and B gains one, B becomes the internet
   gateway automatically (signed is_gateway, SIGHUP hot-reload). Same for the federation gateway.
```

---

## 7. Target build — the 3-node ATAK network

### 7.1 Bill of materials (per node)

- **SBC:** Raspberry Pi 5 (Haven 2 pattern) **or** the bench's Radxa ROCK 2A (RK3528). Pi 5 is the
  recommended path — it runs Haven's `openwrt-morse-rpi5` firmware directly and uses the same
  MM8108 radio as the bench.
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

Consolidated from the two prior roadmaps. Each phase is independently demoable.

1. **Baseline on Haven, unchanged.** Run Haven's stack (OpenMANET / `openwrt-morse-rpi5` +
   BATMAN-adv + `cot_bridge.py` over Reticulum) on the hardware; prove ATAK SA+Chat between two
   EUDs. *A working ATAK demo on day one, and the baseline we improve.*
2. **Prudent overlay over the Haven L2 segment.** Run `prudent-meshd` peering over `br-ahwlan`/`bat0`;
   prove the overlay composes on hardware (Appendix A.2 claim).
3. **Stopgap `cot-gateway`.** Port `cot_bridge.py` to relay CoT over a plain overlay unicast fan-out
   on `prudent-meshd` (no MLS yet) — SA-over-Prudent end to end, reusing Haven's intercept code.
4. **Group channel (ADR-0078).** Build the MLS-keyed, tree-replicated group channel; replace the
   fan-out. SA now keyed, scalable, revocable.
5. **Admission.** Wire Member VC → group membership + key rotation, and the `admission-trust`
   gateway-capability gate. The federation story becomes real.
6. **Dynamic gateways.** Confirm internet gateway election (ADR-0077) on the 3-node fleet; extend
   `prudent-netmgr` with the **federated-backhaul trigger**; stand up a MeshCore (or Yggdrasil)
   federation gateway via the relevant consumer agent.
7. **Voice + 3rd node + EUD matrix.** Mumble/Vx PTT; scale to 3 nodes; iPhone + laptop + tablet;
   run the §7.3 acceptance criteria.

---

## 9. Open decisions

- **`cot-gateway` language: Python port vs. Rust in-process.** Haven's bridge is Python (`RNS` +
  sockets). A Python port over a `prudent-meshd` socket is the fastest route and keeps the whole
  TAK Python ecosystem; a Rust in-process gateway is the tighter long-term integration. *Lean:
  Python port first.*
- **MLS now vs. fast-follow.** Stopgap unicast fan-out first (de-risk on hardware), MLS as the
  immediate fast-follow ADR-0078 specifies. *Lean: stopgap first.*
- **SBC for the build:** standardize on Pi 5 (Haven 2 firmware path) vs. continue Radxa ROCK 2A
  (bench investment, hand-built image). *Lean: Pi 5 for the product build; keep Radxa as the
  research bench.*
- **First federation target:** MeshCore (CoT/SA, dramatic interop story, LoRa-limited) vs.
  Yggdrasil/another Prudent Site (full IP, cleaner) for the §7.3 G4 demo.
- **Capture the merge thesis + this design as an ADR?** So future sessions don't re-litigate "build
  a router device vs. layer on Haven." (Recommended.)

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

At our scale (dozens of mobile nodes, transparent L2), BATMAN-adv is the better router and is
hardened (Freifunk, DARPA SubT); Prudent tree routing's wins don't pay off there. **They compose** —
BATMAN-adv yields a flat L2 segment, the Prudent overlay runs over it, and the overlay supplies the
authenticated identity + admission BATMAN-adv structurally lacks. So the product stack **keeps
BATMAN-adv at L2** with the Prudent overlay on top; Prudent-native tree routing over 802.11s stays
the crypto-addressing/scale research track.

### A.3 Gateway election: Prudent ADR-0077 vs. BATMAN-adv `gw_mode`

| Property | BATMAN-adv `gw_mode` | **Prudent ADR-0077** |
|---|---|---|
| Dynamic by uplink presence | ✅ | ✅ `prudent-netmgr` flips the flag on uplink up/down |
| Authenticated | ❌ unsigned OGM (blackhole risk) | ✅ signed `is_gateway` in `PeerAdvertisement` |
| Credential / federation gated | ❌ bandwidth-only | ✅ `admission-trust` downgrades a claim lacking `mesh.gateway` |
| Hot-reload, no teardown | n/a (L2) | ✅ SIGHUP (`Arc<AtomicBool>` + watch + `set_gateway`) |
| Egress lifecycle | DHCP/L2, gate-owned | ✅ host-owned `::/0 dev prdt0` + NAT64/DNS64 |

→ Own gateway election at the overlay; leave `gw_mode` off.

---

## Appendix B — Competitive landscape (reference)

The merged stack's nearest twin is Haven; the other classes are different missions:

| Product | Class | Radio | Routing | Security | Maturity |
|---|---|---|---|---|---|
| **Haven MANET** | HaLow SBC | MM6108/MM8108 802.11ah | BATMAN-adv L2 | WPA3-SAE PSK + **Reticulum** (Curve25519+AES, no admission) | shipping, MIT, ~$106 BOM |
| **Prudent (this design)** | HaLow SBC | MM8108 | BATMAN-adv L2 + Prudent overlay | **hybrid-PQ + federated admission** | bench working (`fe51ad2`) |
| goTenna Pro X2 | Narrowband | VHF/UHF | Aspen Grove (~6 hop) | AES + app-layer, closed | shipping, ATAK incumbent |
| Beartooth MK II+ | Narrowband ISM | license-free ISM | proprietary (~100 dev) | AES-256 E2E | shipping prosumer |
| Meshtastic / RNode | LoRa | LoRa 900 MHz | flood/managed | PSK / Reticulum | mature OSS, kbps |
| Silvus / Persistent / TrellisWare | High-end MANET | MIMO SDR | proprietary MANET | NSA-suite | $5k–15k+, military |

**Haven and Prudent converge at every layer but one** (the encrypted overlay), and that one layer —
federated, cross-org, PQ-aware admission — is shipped by **none** of the six. That is the entire
differentiation, and §3 shows it slots straight into Haven's stack.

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
