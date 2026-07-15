# ADR-0084 — batman-adv L2 data plane + `prudent-l2` end-to-end payload encryption

**Status:** Proposed
**Date:** 2026-07-06
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0027 (KEM-then-DEM envelope — reused twice here), ADR-0025/0026 (consumer-agent pattern), ADR-0074 (cross-protocol substrate sim — extended), ADR-0078 (MLS group transport — the doctrinal v2 target for group keys), ADR-0079 (kernel-vs-userspace data-path precedent), ADR-0083 (debounce cadence — reused for epoch bumps), `ADMISSION.md §10`, `MESH_ROUTING.md §1`, CLAUDE.md ("no new crypto primitives", "group communication uses MLS at the application layer"), lessons L11, L15, L22, L25, L26.

> **Consolidation note.** This document consolidates two uncommitted drafts that briefly circulated as "ADR-0084" (*batman-adv data plane with WPA3 encryption underlay*, 2026-07-04) and "ADR-0085" (*prudent-l2*, 2026-07-06). Neither was ever committed or implemented, so the consolidated decision takes the next number after ADR-0083 and the draft numbers are void — 0085 remains available for the next decision. The WPA3-underlay draft's context, admission-tier analysis, Reticulum positioning, and open questions are absorbed below; its per-hop-plaintext security model is superseded by the `prudent-l2` design.

> **Status note.** Proposed, not Accepted. The design contains genuinely novel protocol surface (no deployed prior art for payload-E2E at L2 over a multi-hop mesh — BMX7 stopped at signed routing; MACsec is hop/segment-scoped; cjdns/Yggdrasil did key-bound addressing at L3 because L3 addresses are wide enough). Novelty is risk. Verification gates at the end are blocking; do not treat any component as buildable until its blocking gate is closed.

> **Implementation status (2026-07-07).** The core-first, host-testable scope has landed in four phases; `agent-batman-adv` (the SAE hygiene rotation, §5) is deferred, and epoch authority is fixed to the single-distributor model (§9.6). What shipped:
> - **L2.0** — `PROTOCOLS.md §9` registry; `spec/cddl/l2/`; the four control-frame wire types + four L25 domain tags in `prudent_core::l2`; the X25519+ML-KEM-768 combiner promoted to `prudent_core::crypto::hybrid_kem` (mesh adapter delegates, byte-identity pinned); 11 positive + 9 negative conformance vectors.
> - **L2.1** — `agent-l2-shim` in `prudent-admission`: the pairwise SA state machine, the group-DEK epoch manager, the HKDF key schedule (D3), the KEM-then-DEM DEK wrap.
> - **L2.2** — the ADR-0074 sim gains prudent-l2 as a fifth projection, and **Gate Q1 is simulated and passing** (`crates/prudent-interop/tests/l2_epoch_partition.rs`): the six-node partition/revoke/heal/flap scenario meets exit assertions A1–A7 — revoked node excluded from every post-revocation epoch, ahead-epoch frames dropped (no plaintext fallback), partition-B convergence within one heal round, the grace-window exposure stated precisely (revoked node's old-epoch traffic accepted only < 60 s after the bump, then dropped), immediate unicast teardown, and a reproducible trace. The single-distributor model makes the same-epoch/different-DEK merge collision impossible by construction, which is what Q1 validates. Q1's design concern is thereby retired **for the single-distributor model**; a future multi-distributor (Disaster-Mode split) variant re-opens it.
> - **L2.3** — the plane-tier `prudent-l2` crate: packed frame codec + AEAD seal/open + 1024-frame replay window + `L2Device`/`SubstrateResolver` traits + L28 counters + the `prudent-l2d` daemon skeleton (config/signals/stats; the kernel bridge is Gate V2/V4). In-memory E2E green.
>
> Underspecified points this implementation resolved (now normative in `PROTOCOLS.md §9`): nonce salt derived not wire-carried; replay window 1024; single-distributor epoch authority; u16 epoch wrap = full re-establishment; boot-nonce monotonic replay guard; hybrid-signed + hybrid-KEM epoch envelope; addition = current-epoch envelope, removal = bump; flags bit0 group-keyed, bits 1–3 MBZ; lower-thumbprint simultaneous-init tiebreak; 1 h / 2⁴⁸-frame rekey + 60 s grace tunables.
>
> **Open before Accepted:** the hardware gates (V1 CPU crypto extensions, V6 two-node bench, V3/V5/V7/V8 measurements). The `aarch64-unknown-linux-musl` cross-compile blocker — `prudent-admission` pulled `openssl-sys` non-optionally via `ssi → ssi-status → reqwest` (native-tls) — is **RESOLVED (2026-07-07)**. The fix was simpler than the two options anticipated (feature-gate `ssi` / split the shim into a lean crate): `ssi` was a **dead dependency**, declared in the Phase 1A.0 scaffold (`5a7bcf1`) but never imported — did:web is hand-rolled on `did-web` + `ed25519-dalek` — so it was removed outright. `openssl-sys` no longer appears in the musl dependency graph for either `prudent-admission` or `prudent-l2`; both now reach dependency-parity with the already-board-buildable `prudent-meshd` (a local musl cross-build stops only at the missing `aarch64-linux-musl-gcc`, identically to meshd). The two now-orphaned advisory ignores it carried (`RUSTSEC-2021-0127` serde_cbor, `RUSTSEC-2024-0388` derivative) were trimmed from `deny.toml` + `.cargo/audit.toml`. Host builds, tests, and every CI lane are green.

> **Update (2026-07-10) — Gate V2 daemon software complete.** The daemon is no longer a skeleton: the kernel-TAP `L2Device`, the egress/ingress seal-open loops, control-frame verify+dispatch against a member directory, the distributor emit tick (with **join-triggered** targeted replay — a peer's boot announcement is the join signal, no batman genl event needed — and benign-duplicate suppression), and **unicast** pairwise initiation on egress all landed. **Group and unicast are wired host-side**, verified via the `aarch64-musl` cross-build + madsim + host integration tests. `prudent-l2d export-pubkeys` builds a `peers.toml`, and a two-node batman-adv bench script (`dev/hardware-bench/bench-batman-l2.sh` + `BENCH-L2.md`) is ready for the Gate V6 run. The `PairwiseInit` per-initiator anti-replay window (§3, the bounded rekey-DoS gate) is now **implemented** (#43, #52): `PairwiseSaManager` enforces strictly-monotonic per-initiator `issued_at_ms`, with a dedicated `pairwise_init_replay_dropped` counter — mirroring the boot-nonce guard.
>
> **Deferred, tracked as issues:** Gate V4 — batman-adv translation-table resolver for **client-behind-node** unicast (§6; unicast is otherwise node-to-node only) → **#49**; replacing the static `peers.toml` membership source with the **live admission feed** (§3/§10) → **#50**. On-hardware validation remains the open Gate V6 (**#30**); Gate V4 is missing from that checklist and is tracked in #49.
>
> **Update (2026-07-14) — #49 TT resolver + #50 live admission feed landed (software).**
> - **#49 (TT resolver, code-complete):** `BatmanTtResolver` reads the batman-adv translation table via a `batctl meshif <iface> transglobal` shell-out (v1; no new deps, musl-clean), caching client-MAC→owning-originator in a capped map refreshed by a dedicated loop. Egress resolves the dst-client-MAC to its originator before the SA lookup, keeping the client MAC as AEAD AAD (§6). The **live-roam TT convergence on real `bat0` is the remaining Gate V4** hardware check (#49 stays open as its tracker); the parser + resolution + fallback are host-fixture-tested.
> - **#50 (live admission feed):** the static `peers.toml` is no longer the only membership source. A new `[admission]` config table names a **roster** (`[[member]]` TOML: the four pubkeys + issuer + status-list ref + expiry) and a file-backed **status snapshot** (ADR-0080) with pinned status-signer keys. The daemon drives a `RevocationPoller` (the same one meshd uses) off these; an `admission_feed_loop` rebuilds and **hot-swaps** the member directory (`arc-swap`, lock-free on the egress hot path) on each fresh `AgentState`. A revoked/expired member is **evicted**: its control frames then drop as `ctrl_unknown_sender` and it is absent from the distributor's epoch recipients — no restart. `peers_file` and `[admission]` are mutually exclusive (validated at parse time); `peers_file` is retained as the bench bridge. New operator counters: `admission_members_active` (gauge), `admission_members_evicted`, `admission_register_failed`, `admission_member_key_invalid` (L11/L28). **Live revocation propagation into the running l2 control plane is a bench exercise** (folds into the Gate V6 run); the feed rebuild/evict logic and the egress-sees-swap path are host-tested.
> - **Generation model + clock-seed assumption (#56 review fix, commit `52fa443`).** The admission `generation` is a **membership epoch**, not a tick counter: the `RevocationPoller` advances it only when the active member set actually changes, and the l2 shim establishes pairwise SAs at the live generation (`L2ShimAgent::{membership_generation,set_membership_generation}`) so a stable membership never churns SAs. Because the generation is **not persisted across a daemon restart**, the poller **seeds it from the injected clock** (`now_ms`), not 0 — a fresh process's generation then exceeds any value a prior process reached (uptime-ms ≫ membership-change count), so a restarted distributor's `(generation, epoch)` group-epoch envelopes are not rejected as non-increasing by still-running peers. **Load-bearing assumption:** every generation comparison is either distributor-value-vs-distributor-value (group epochs — a peer's baseline is the distributor's own prior value) or node-local (each direction of a pairwise SA is swept against that node's own live generation), so **cross-board time-sync is NOT required for a same-distributor restart** — the only requirement is that the **distributor's own wall clock does not regress across its restart**. Cross-board skew matters only for **distributor handover** (a *different* node becoming the authorized distributor), bounded by the Roughtime ±60 s tolerance; the current design has a single static roster-named distributor, so handover is not yet a live path. **Residual failure mode:** a distributor that cold-boots with a regressed RTC (no battery-backed clock) and seeds `generation` *before* time-sync corrects the clock would emit a lower generation and have its epochs rejected until the next membership change climbs past. **Mitigation (operational, not code):** order the daemon `After=time-sync.target` (or the Roughtime unit) under systemd so the clock is corrected before `generation` is seeded — see the bench runbook footgun. If a no-RTC board ever surfaces, the clean hardening is `generation = max(clock_now_ms, persisted + 1)` (clock primary, an on-disk floor as backstop; keep it deterministic by injecting the read) — a per-node disk floor would *not* help handover, so the clock remains the general primitive. Tracked: the generation-persistence upgrade path is **#58** and the poller's per-bucket fetch fail-open/closed isolation decision is **#57**.

## Context

### Motivating use case

The concrete driver is running **ATAK over WiFi HaLow (802.11s)** across a set of GW16167 modules. ATAK's Mesh SA mode sends Cursor-on-Target (CoT) to UDP **multicast `239.2.3.1:6969`** and relies on multicast for zero-config peer discovery and situational-awareness sharing.

`prudent-mesh` and Yggdrasil are both **L3 IPv6 overlays that deliberately do not route multicast** (`MESH_ROUTING.md`, CLAUDE.md "No IPv6 multicast. Group communication uses MLS at the application layer"). Running ATAK over either today therefore requires a custom **cot-bridge** that translates multicast SA into something the overlay can carry.

**batman-adv is a Layer 2 protocol.** It emulates a single flat Ethernet broadcast domain (`bat0`) across every node and is transparent to all higher-layer protocols, so ATAK's multicast frames traverse the mesh natively — no cot-bridge. This is an architectural property of operating at L2, not a feature that could be retrofitted into an L3 overlay. The GW16167 modules already run **802.11s** (currently under `prudent-mesh`), so the link-layer substrate exists, and the mesh kernel builds already carry `CONFIG_BATMAN_ADV=m`.

### The gap batman-adv leaves

batman-adv provides **no confidentiality and no admission** — it is a plaintext L2 mesh. For a "secure, low-config" deployment, both must come from elsewhere. Prudent already ships four consumer agents (Nebula, Yggdrasil, MeshCore, Tor); admission-as-a-substrate (ADR-0074) is squarely Prudent's thesis.

### Why link-layer admission alone is insufficient

The WPA3-underlay draft analysed the 802.11/802.1 option space for per-node admission and revocation. Summary, preserved because the tier taxonomy still names real mechanisms:

| Tier | Where | Granularity | Revocation | Buildable now? |
|------|-------|-------------|------------|----------------|
| A — group SAE + Prudent-rotated mesh password (ADR-0027 pattern) | Mesh backbone | Group | Rotate + redistribute; latency = rotation interval; O(N) RF disruption (PLINK teardown, multicast outage) | Yes |
| B — WPA3-Enterprise EAP-TLS/RADIUS or per-station SAE password | AP↔client edges only | Per-node | `Access-Reject` / stop issuing key; near-instant | Yes (standard hostapd) |
| C — per-peer EAP on the mesh backbone, or MACsec+MKA above the radio | Mesh backbone | Per-peer | De-authorize peer | No — `wpa_supplicant` mesh mode is practically SAE-only; MACsec over multipoint mesh unverified on this hardware |

Every one of these leaves the confidentiality boundary at **per-hop plaintext**: 802.11s CCMP/GCMP decrypts and re-encrypts at each mesh node, so batman-adv relays see cleartext CoT, and the only per-node backbone options are unshipped, unverified, or cost the shared-medium multicast that motivated batman-adv in the first place. Additionally, Tier A couples revocation latency to a disruptive O(N) RF rotation.

And the app layer cannot close the gap for this workload: **no application-layer E2E control exists for unmodified ATAK in Mesh SA mode.** TAK Server TLS is client-server (defeats the mesh); MLS-seeded CoT requires an ATAK plugin; ATAK's built-in Mesh SA encryption is a static group PSK (see Alternatives §5).

### The structural opening

batman-adv routes on its own outer header (originator addresses, TTL, seqno) and resolves inner client MACs via the translation table. It never reads the Ethernet **payload** (ethertype onward). Everything after the 14-byte Ethernet header can therefore be encrypted end-to-end across the emulated LAN while stock batman-adv routing, TT, and multicast flooding continue to work unmodified.

## Decision (proposed)

1. **Adopt batman-adv (`bat0`, L2) as a first-class supported data plane** alongside `prudent-mesh`, specifically for multicast-dependent applications (ATAK). `prudent-mesh` remains the reference data plane for the L15-bound IPv6 overlay; batman-adv is the choice when native multicast matters more than the identity→IPv6 binding.
2. **The security-critical layer is `prudent-l2`** — a userspace end-to-end payload-encryption shim (§§1–6 below) providing E2E confidentiality and per-node revocation above stock batman-adv.
3. **802.11s WPA3-SAE remains the outer layer** — network admission cover and control-plane protection — rotated **lazily** on a hygiene cadence by a new `agent-batman-adv` module (ADR-0027 MeshCore pattern: rotate + KEM-then-DEM redistribution, ADR-0083 debounce floor). Revocation no longer depends on it (§5).
4. **Tier B (per-node EAP-TLS/RADIUS or per-station SAE at AP↔client edges)** remains available and orthogonal wherever a mesh node exposes an AP to client stations; Prudent is the CA / RADIUS authorization / revocation source. It secures the client edge; `prudent-l2` secures the mesh payload.

### 1. Architecture: userspace shim, no forks

A Rust daemon (`prudent-l2d`) sits between the client-facing bridge and `bat0` on every node (TAP/veth pair or TC redirect — plumbing choice is Gate V2). Kernel batman-adv, the MorseMicro driver, and wpa_supplicant are all stock.

- **Egress** (bridge → bat0): classify by destination MAC. Unicast → pairwise SA for the owning originator; multicast/broadcast → current group DEK. Encrypt `inner_ethertype ‖ payload` with AEAD; emit under a Prudent ethertype.
- **Ingress** (bat0 → bridge): select key by (src, epoch/SA), verify, decrypt, re-inject.
- Frames with unknown ethertypes or failed authentication are dropped and counted (no plaintext fallback, ever).

Control-plane logic lives behind the existing no-I/O lane discipline (L22): the shim's I/O half drives sockets; SA state machines, key schedules, and envelope handling live in `prudent-admission` behind a feature gate (`agent-l2-shim`, module `agents/l2_shim/`), per the crate-consolidation doctrine.

**Taxonomy (load-bearing).** Prudent's consumers split into three tiers, and this ADR spans two of them:

- **Adapter agents** (Nebula, Yggdrasil, MeshCore, Tor, and now `agent-batman-adv`): thin projections of the admission decision into security machinery someone else builds and maintains.
- **In-house data planes** (prudent-mesh, and now **prudent-l2**): Evident owns the forwarding-path correctness and the cryptographic protocol. The frame format (§2), key hierarchy (§3), and `prudent-l2d` are **plane-tier** artifacts — they carry the same review, conformance, and maintenance obligations as prudent-mesh, not the same obligations as an adapter agent.
- **Substrates** (batman-adv, 802.11s, Ethernet): routing/link machinery prudent-l2 runs over but does not modify.

Only the `agent-l2-shim` and `agent-batman-adv` modules are adapter-tier. Conformance vectors, security review, and documentation for the frame protocol are owned at the plane tier. Misfiling this as "a fifth consumer agent" would understate the commitment by roughly an order of magnitude.

**Substrate abstraction.** The core protocol requires one substrate-specific service: resolution of a destination client MAC to the owning node identity (to select the pairwise SA). This is a trait boundary in `prudent-l2d`:

- `batman-adv` substrate: resolve via the translation table (genl / `batctl tg`), with roam-invalidated caching (see §6).
- Degenerate substrates (plain 802.11s MBSS, wired Ethernet, any flat L2 where nodes *are* the endpoints): identity = dst MAC directly; no resolver state.

Everything else in §§2–5 is substrate-independent. §6 is the batman-adv substrate adapter specification.

### 2. Frame format

```
[dst MAC 6][src MAC 6][ethertype 0x88B5 (2)]      ← cleartext, required by batman-adv
[ver:4|flags:4 (1)][key-epoch (2)][counter (8)]    ← cleartext shim header
[ciphertext = AEAD(inner_ethertype ‖ payload)]
[tag (16)]
```

- **Ethertype:** 0x88B5 (IEEE 802 Local Experimental 1) for data, 0x88B6 (Local Experimental 2) for control, pending a decision on a registered ethertype. Codepoints go in `protocol-registry.md`.
- **AAD:** `dst ‖ src ‖ 0x88B5 ‖ ver ‖ flags ‖ epoch ‖ counter` — binds the cleartext header so MAC spoofing of an otherwise-valid ciphertext fails authentication.
- **Nonce:** the 64-bit counter, in a per-sender-key nonce space (see §3), WireGuard-style. Per-frame overhead ≈ **29 bytes** net; batman-adv's own fragmentation absorbs MTU overflow (Gate V5 measures the cost at HaLow MTUs).
- No sender-ID field: the cleartext src MAC selects the sender key. Saves 6 bytes; correctness depends on AAD binding (above).

### 3. Key hierarchy

All primitives reused from ADR-0027 / `protocol-registry.md` — no new crypto (L15 doctrine).

**Identity.** Each node's member VC (L15) binds its originator MAC (or a stable node ID mapped to it) to its KEM and signature public keys. A MAC's 46 usable bits are far too small for cjdns-style key-derived addressing [S], so the binding is directory-based — and Prudent *is* the directory. Spoof resistance rests on signed control frames + AAD binding, not self-certifying addresses. This is a genuinely weaker property than prudent-mesh's identity→IPv6 binding; stated plainly, not hidden.

**Pairwise (unicast).** Two-message signed KEM exchange over 0x88B6 control frames (hybrid per registry codepoints, dual-verify per existing doctrine) → per-direction session keys. Sessions are memory-only; rekey on epoch change, time, or counter thresholds. **Revocation is immediate:** on a status-list update, peers refuse and tear down sessions with the revoked identity — no RF-layer action required.

**Group (multicast/broadcast).** v1 is deliberately **not MLS**: an epoch-numbered group DEK distributed to each member via the existing KEM-then-DEM envelope (O(N) unicast fan-out per epoch bump, same cost class as a Tier A rotation — but with zero RF disruption: no SAE change, no PLINK teardown, no mesh re-formation, no multicast outage). Per-sender traffic keys are derived as `KDF(DEK_epoch, src MAC, boot-nonce)` so N senders never share a nonce space; each node announces its boot-nonce in a signed control frame on startup (also solves counter-persistence across reboots). Receivers accept epochs {e, e−1} during a propagation grace window, floored by the ADR-0083 debounce.

**Insider sender-authenticity caveat (group traffic).** The per-sender traffic keys are derived from inputs every member knows (DEK, src MAC, announced boot-nonce), so a group frame authenticates its sender as *some admitted member*, not as the claimed src MAC. **Any admitted member can forge group-addressed traffic as any other member.** This is the same property as every shared-group-key scheme (Tier A SAE, MACsec group CAK, ATAK's built-in Mesh SA PSK) — but for blue-force CoT it matters: position-report *authenticity* against a compromised member requires an application-layer control (TAK client-cert signing, or per-sender keys when the group layer moves to MLS in v2). Stated here so §4's E2E claims are not over-read.

Honest trade vs MLS: no post-compromise security for group traffic, coarser forward secrecy (epoch granularity), and no per-sender authentication (above). Accepted for v1 because MLS's delivery-service ordering assumptions conflict with Disaster-Mode partitioning (see Gate Q1); MLS remains the doctrinal target (ADR-0078) if Q1 resolves favorably.

**Replay:** per-(sender, epoch) sliding window over the 64-bit counter [S — standard AEAD-over-lossy-transport practice].

### 4. Semantics of "end-to-end" — stated precisely

- **Unicast:** true E2E, originator-to-originator. A compromised authorized relay holds no key for transiting unicast frames. **This is the property no 802.11/802.1 option in the tier analysis could provide.**
- **Multicast/broadcast:** confidential *to the admitted membership*. Every admitted member (relays included) holds the group DEK — which is the semantically correct boundary, because group-addressed traffic (ATAK CoT to 239.2.3.1) is addressed to everyone. The residual compromised-relay exposure is exactly the traffic the relay was an intended recipient of. Sender authenticity is membership-granularity only (§3 caveat).
- **Cleartext residue:** MACs (originator-granularity who-talks-to-whom), sizes, timing, and the batman-adv control plane. OGMs/ELP **cannot** be encrypted — relays must read and rewrite them (TQ/throughput updated hop-by-hop). Control-plane *authentication* (signed originator announcements, BMX7/SEMTOR-style) is deferred; until then, routing-layer attacks by admitted insiders are out of scope and the outer SAE boundary is the only control-plane defense.

### 5. Layering and the demotion of SAE rotation

```
802.11s + WPA3-SAE (group password)   ← outer admission + control-plane cover; rotated LAZILY (hygiene cadence, agent-batman-adv)
batman-adv (stock kernel)             ← routing, TT, native multicast flooding
prudent-l2 shim                       ← E2E confidentiality + per-node revocation (security-critical path)
clients / ATAK                        ← unmodified
```

Tier A's worst property — revocation latency coupled to a disruptive O(N) RF rotation — stops being load-bearing. Revocation = status-list update (pairwise, immediate) + epoch bump (group, seconds-to-minutes, no RF disruption). SAE rotation becomes periodic airtime hygiene, and `agent-batman-adv` still delivers the current mesh password to newly admitted members via the ADR-0027 envelope.

### 6. batman-adv substrate adapter: configuration consequences and TT coupling

- **Disable DAT** (snoop-based, sees only ciphertext). ARP works as ordinary broadcast under the group DEK.
- **Multicast-to-unicast optimization** degrades to classic flooding (encrypted IGMP/MLD is opaque). Zero marginal cost for the ATAK workload: with every node a listener, mcast-to-ucast was already defeated (Gate V7) [P].
- **BLA** interaction unknown where edge bridging is in play — Gate V3.
- **TT coupling:** for client-sourced unicast, the shim must resolve dst-client-MAC → owning originator to select the pairwise SA. Done via batman-adv genl (the `batctl tg` interface), cached, invalidated on roam events. Shim cache and TT converge together during roams (frames follow stale TT to the old originator until TT updates, where the SA still matches), but this is asserted, not proven — Gate V4.

## Security model — the boundary adopters must understand

- **Outsiders (non-members in RF range):** two independent layers — WPA3-SAE link encryption plus payload AEAD. Breaching SAE exposes MAC-level topology, sizes, timing, and the batman-adv control plane, not payloads.
- **Compromised authorized relay:** unicast payloads are protected (true E2E); group payloads are readable, which is exactly the traffic the relay was an intended recipient of.
- **Compromised admitted member:** can forge *group* frames as any other member (§3 caveat) and can attack the unauthenticated batman-adv control plane (out of scope in v1). Authenticity-critical CoT needs an app-layer signature.
- **Revocation:** per-node and immediate for unicast (session teardown on status-list update); seconds-to-minutes for group (epoch bump), with the partition caveat in Gate Q1.
- **Client edges:** the AP↔STA boundary is a separate admission surface — Tier B (EAP-TLS/RADIUS or per-station SAE) where per-client granularity is needed.

## Value positioning vs Reticulum-as-add-on

batman-adv MANET products (e.g., Haven MANET IP Mesh Radio) currently offer **Reticulum as an optional secure add-on**. Honest, two-sided:

**Where Prudent + prudent-l2 + batman-adv wins**
- Federated admission with per-Site governance, per-node/group revocation, a transparency log, and Disaster Mode — a real command-and-control structure rather than flat key-based trust.
- **Native multi-hop multicast for ATAK.** Reticulum cannot route multicast across multiple hops (the Sideband ATAK plugin's broadcast forwarding is single-hop); batman-adv's L2 domain carries it natively. For ATAK specifically this is a decisive fit advantage.
- **End-to-end payload confidentiality for unicast, membership-scoped for multicast** — with prudent-l2, the E2E gap that a WPA3-only hop-by-hop underlay concedes to Reticulum is closed at the semantically correct boundary for each traffic class.
- Stays on standard IP + Ethernet semantics, so unmodified ATAK and other IP apps work.

**Where Reticulum wins (do not oversell against it)**
- **Transport-agnostic reach** onto non-IP bearers (LoRa, packet radio) where WPA3/batman-adv cannot operate at all.
- No infrastructure assumptions; extremely low-bandwidth tolerant.

**Positioning:** complementary. Prudent is the better answer for *federated admission/C2 + ATAK-native multicast + E2E payloads on an IP/HaLow mesh*; Reticulum is the better answer for *reach onto non-IP RF with zero infrastructure*.

## Relationship to prudent-mesh

**This ADR embeds no replacement, demotion, or consolidation decision.** prudent-l2 and prudent-mesh are peer data planes with complementary scopes:

- **prudent-l2**: multicast-native flat-L2 site deployments (unmodified ATAK, zero-config client L2 semantics); does not and will not grow WAN federation or inter-site routing.
- **prudent-mesh**: routed L3 overlay with the L15 identity→IPv6 self-certifying binding; the inter-site/WAN and mixed-bearer layer; does not and will not grow L2 multicast.

Deployments select a plane per site; inter-site connectivity is L3 at gateway/cluster-head nodes regardless of the site plane (consistent with the explicit-gateway precedent for LoRa and TAK federation).

Two facts are acknowledged here so this ADR is not later read as having silently answered them: (1) both in-house planes compete for the same engineering hours for hardening, conformance, and review — peer status in the architecture does not make their maturity curves peers, and the first flagship deployment will harden whichever plane it runs; (2) whether prudent-mesh's unique properties (identity-bound addressing, single-tier mixed-bearer routing) are load-bearing for any target user over Nebula/Yggdrasil-for-WAN remains an open product question. Both are **out of scope for this ADR** and belong to a separate prioritization decision after Gates Q1/V1–V8 resolve.

## Alternatives considered

1. **WPA3-only admission (the retired WPA3-underlay draft's posture): Tier A rotation as the revocation mechanism, hop-by-hop confidentiality, app-layer E2E "where the threat model requires it."** Rejected as the primary security model: relays see cleartext CoT; revocation latency = a disruptive O(N) RF rotation; and the recommended app-layer E2E does not actually exist for unmodified ATAK Mesh SA (TAK Server TLS is client-server; MLS-seeded CoT needs an ATAK plugin). Tier A survives demoted to outer hygiene (§5); Tier B survives at client edges (Decision 4); Tier C (backbone EAP / per-peer MACsec) remains a research item, tracked but not on any path.
2. **Fork kernel batman-adv, add AEAD in the data path.** Rejected. Upstream has held "encryption is out of scope — run it above or below us" for ~15 years; upstreaming probability ≈ 0; permanent GPL kernel fork of a subtle ~30k-LOC module for performance headroom that HaLow rates don't require.
3. **Clean-room Rust reimplementation of batman-adv + integrated crypto.** Deferred, not rejected. Viable at HaLow rates (userspace AF_PACKET/AF_XDP handles single-digit-to-tens of Mbps trivially on the ROCK 2A), but forfeits fifteen years of accumulated protocol behavior (TT roaming, flooding suppression, fragmentation, seqno edge cases) and — unlike the RNS/LXMF clean-room — there is no reference spec + conformance-vector discipline to reimplement against; it would be forking behavior, not implementing a spec. Revisit only if the shim proves out *and* kernel batman-adv becomes the constraint.
4. **MACsec-over-bat0 with a group CAK (MKA).** Fallback if the custom shim stalls: gives group-granularity payload encryption above bat0 with shipped tooling, but no pairwise E2E for unicast and MKA's election model fits a stable LAN better than a partitioning mesh. Kept as the de-risking floor.
5. **ATAK's built-in Mesh SA encryption** (static network-wide AES-256 preshared key, manually generated and side-loaded per device). The baseline adopters will ask about. Rejected as the primary control: no rotation, no revocation, no pairwise E2E, group-key-only sender authenticity, and it covers only ATAK CoT — not Mumble, sensors, or any other IP traffic on the mesh. It composes with prudent-l2 as app-layer defense-in-depth if a deployment already uses it.
6. **MLS as the v1 group-key mechanism.** Deferred to v2 pending Gate Q1 (partition semantics). Doctrinally preferred (ADR-0078) — and it would close the insider sender-forgery gap via per-sender keys; operationally unproven over a transport that partitions by design.

## Consequences

- **prudent-l2 registers as a data plane** in the MESH_ROUTING/CLAUDE.md plane roster alongside prudent-mesh — not solely as an ADMISSION.md §10 consumer. The three-tier taxonomy (adapter agents / in-house planes / substrates) should be written into ADMISSION.md §10, since it now governs where obligations attach for all current and future consumers.
- Two new feature-gated modules in `prudent-admission` (adapter-tier, per the crate-consolidation doctrine — not new crates): `agent-l2-shim` (`agents/l2_shim/` — SA state machines, key schedules, envelope handling) and `agent-batman-adv` (`agents/batman_adv/` — lazy SAE hygiene rotation + password delivery to new members, ADR-0027 pattern with the ADR-0083 debounce).
- New deployment daemon `prudent-l2d` (plane-tier I/O half) alongside the existing meshd pattern, with the substrate-resolver trait boundary from §1. Host-side glue for `wpa_supplicant` control-interface and batman-adv genl lives here, out of the no-I/O control plane (L22 lanes apply to both new feature gates).
- `protocol-registry.md` gains: shim ethertypes, frame-format version, AEAD/KEM codepoints for the L2 profile, epoch-envelope message types.
- ADR-0074 substrate sim extended with a `mesh.l2e2e` capability scope: identity fan-out must assert pairwise-SA establishment, epoch-bump revocation latency, and partition/merge epoch convergence.
- CLAUDE.md "What Prudent does not do" needs one clarification if accepted: Prudent still routes no multicast of its own; it now *encrypts* multicast that batman-adv routes.

## Open questions / verification gates (blocking)

1. **(Q1, design-blocking) Group rekey under partition.** A revoked node inside a partition retains the group DEK until the partition heals and the epoch bump reaches it — inherent to any group scheme under partition (Tier A rotation is strictly worse: it can't reach the partition either *and* it tears down the mesh), but the merge semantics (epoch divergence, grace-window policy, debounce interaction) need explicit design and simulation before Accepted status. This is the piece most likely to force a retreat, and it is the same problem class flagged for TAK Mission federation.
2. **(V1) RK3528A ARMv8 Cryptography Extensions.** Verify `aes`/`pmull` in `/proc/cpuinfo` on the ROCK 2A. Most Rockchip A53 parts ship them, but A53 without CE exists (famously Raspberry Pi) [E]. If absent: ChaCha20-Poly1305 in software still clears HaLow rates on quad A53 [P], but the registry codepoint choice changes.
3. **(V2) Plumbing throughput.** TAP/veth vs TC-redirect on the ROCK 2A: per-frame syscall/copy cost at HaLow packet rates, with double encryption (CCMP below, AEAD in shim). Expected non-issue at these rates [P]; measure anyway.
4. **(V3) BLA interaction** with encrypted payloads at bridged edges.
5. **(V4) TT-resolution coupling.** genl query latency, cache invalidation on roam, behavior during TT convergence windows.
6. **(V5) Fragmentation cost.** +29 B at HaLow MTUs: measure the fraction of the CoT/Mumble mix pushed into batman-adv fragmentation and the airtime cost, per channel width.
7. **(V6) Two-node prototype** over the existing GW16167 802.11s + bat0 rig (`dev/hardware-bench/bench-batman.sh` is the datapath baseline harness): iperf3 + synthetic CoT multicast load; throughput/latency/CPU vs cleartext baseline.
8. **(V7, blocks scale) ATAK SA multicast bandwidth vs HaLow capacity.** HaLow real-world throughput is a few Mbps at 2 MHz, dropping toward ~150 kbps at long range; SA traffic scales as node-count × CoT-rate × message-size, and mcast-to-ucast is defeated both by every-node-a-listener and by encrypted IGMP/MLD (§6), so expect classic flooding. The retired cot-bridge may have been providing rate control that batman-adv gives up. Quantify against target team size.
9. **(V8) batman-adv OGM + broadcast management overhead** at the target node count; confirm the single-broadcast-domain model holds for the expected deployment size (batman-adv suits tens of nodes, not thousands).
10. **(Non-blocking, hygiene cadence only)** Can this `wpa_supplicant` mesh build rotate the SAE password without a full mesh re-formation, and does it support SAE password identifiers? Both mattered when rotation was the revocation mechanism; demoted with it. Track the answers when convenient (password identifiers / H2E remain free hardening if the MorseMicro fork ships them); they size the hygiene-rotation disruption, not the security posture.

## Not in scope

- No kernel forks; no new cryptographic primitives (ML-KEM/HKDF/AEAD per registry; L25 domain separation; L26 caller-supplied randomness).
- No metadata protection (MAC-level topology, sizes, timing remain visible to insiders always, and to outsiders only if SAE is breached).
- No routing-control-plane authentication in v1 (signed OGM hardening deferred; BMX7/SEMTOR precedent noted).
- No LoRa bearer (explicit-gateway doctrine unchanged).
- No change to the `prudent-mesh` L15 IPv6 overlay; prudent-l2 is an *additional* plane, not a replacement (see *Relationship to prudent-mesh*).
- No claim of interop with non-shim batman-adv nodes: shim and non-shim nodes can share a mesh but cannot exchange traffic. This forecloses "drop-in security add-on for existing batman-adv products" positioning unless the shim ships as part of the product.
- No claim of per-sender authenticity for group traffic (§3 caveat); that arrives with MLS in v2 or an app-layer signature.
