# ADR-0078 — Group-transport primitive: MLS-keyed, tree-replicated group channel over the overlay

**Dependency amendment:** ADR-0092 upgrades the reused symmetric helper to
mls-rs-crypto-rustcrypto 0.24 / hpke 0.22. The hybrid provider, injected randomness,
private suite, and protocol decisions here remain in effect.

**Status:** Accepted (2026-07-01 — implementation underway; M3.1 wire envelope, M3.3 keying core, and M3.4a–d landed. The group-transport **mechanism** is complete and proven on the wire: `GroupChannel` (encrypt/decrypt/`process_control`/`apply_membership_delta`), the `GroupSessions` manager (`route_inbound` classifier + KeyPackage/create/apply surface), and the daemon-hosted `GroupHandle`/group task (`daemon::group`) that broadcasts + routes `GroupFrame`s over the real QUIC uni-stream carrier — an integration test drives create→Add→Welcome-join→application-payload→Remove-eviction end-to-end through two real endpoints, proving FS/PCS against an evicted member. **Deferred to the daemon-enablement / hardware-integration step:** auto-hosting the group task in `run_runtime` (needs the stable MLS-identity-seed source + the §4 IdentityProvider that closes the current TOFU leaf-binding), the KeyPackage-distribution wire mechanism (open question, §4), the cot-gateway `AF_UNIX` consumer seam, and multi-hop tree replication + dedup (the v0 delivery is broadcast-to-direct-peers; §2 "scaling form"). The auto admission→delta trigger (which node commits, driven by `admitted_members ∩ group.<id>.member`) rides the same command surface once KeyPackage distribution + committer designation are resolved.)
**Date:** 2026-06-29
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** `MESH_ROUTING.md §4` (no-multicast boundary), `§12` (deferred — names MLS as the primitive); `ADMISSION.md` (group-scoped member messaging, v1.5); `PROTOCOLS.md` (MLS for group messaging; hybrid ciphersuite registry); ADR-0076 (QUIC carrier split: streams vs datagrams); ADR-0047 (per-member IID, no prefix routing); ADR-0075 (mid-session revocation/eviction); lessons **L13** (anti-entropy is push/pull, not flood), **L15** (cross-protocol identity binding), **L7** (size caps), **L18/L26** (determinism), domain-separation discipline; RFC 9420 (`research/rfc-9420-mls/`)

## Context

Prudent Mesh forwards **unicast IPv6 per-member IID** over the overlay and **has no IP
multicast** by deliberate design (`MESH_ROUTING §4`; CLAUDE.md "what Prudent does not do").
Group-scoped traffic — admission-layer group-member messaging, and multi-party
application-layer channels generally — is named across four specs (`MESH_ROUTING §12`,
`ADMISSION` v1.5, `ROADMAP`, `PROTOCOLS`) as belonging to **MLS (RFC 9420) at the application
layer**. But the primitive is **deferred and unbuilt**: `grep` of `crates/` returns no MLS or
group-channel implementation. The references are forward-pointers, not a design.

Concretely, there is today no way for a sender to deliver one logical message to the N members
of a named group with:

1. **Confidentiality + authenticity scoped to the group** (not the whole mesh, not pairwise);
2. **Forward secrecy and post-compromise security across membership churn** — a property a
   static group pre-shared key structurally cannot provide, and which is required for the
   revocation story admission already promises (ADR-0075);
3. **Delivery over the existing unicast overlay without reintroducing IP multicast** or
   downstream-prefix routing (which we do not have — ADR-0047).

Two pieces of recently-landed context shape the wire design:

- **Carrier discipline (ADR-0076).** Control frames ride **reliable QUIC uni streams** (they
  can be large — PQ signatures push them past the datagram MTU); the data plane rides **lossy
  datagrams**. The carrier is chosen per message-class, not uniformly.
- **Tree routing.** The overlay already maintains a spanning tree (root election +
  RootAnnouncement). That tree is the natural replication fabric for one-to-many delivery
  without a flood (L13).

This ADR specifies the primitive. It is intentionally **application-agnostic** — it defines the
keyed group channel and its delivery, not any schema carried on top.

## Decision

Introduce a **group-transport primitive** with two separable layers — *keying* and *delivery* —
plus a *membership binding* to admission. Each layer is independently testable.

### 1. Keying — MLS (RFC 9420)

- Each group is an MLS group identified by a `group_id` (opaque 32 B). Membership is an MLS
  **TreeKEM** group; Add / Remove / Update ride MLS **Proposal/Commit**, and joiners enter via
  **Welcome**. The MLS epoch secret derives the AEAD key for group payloads.
- **TreeKEM gives FS + PCS across churn** — the property requirement (2) above demands and a
  static PSK cannot meet. A removed member's eviction is an MLS Commit; subsequent epochs are
  cryptographically out of reach of the evicted leaf (composes with ADR-0075).
- **Ciphersuite is hybrid PQ**, per the `PROTOCOLS.md` registry (the same hybrid posture as the
  rest of Prudent — not classical-only MLS). The exact codepoint is an open question (below);
  PQ-MLS ciphersuite work is tracked in `PROTOCOLS`.
- **Identity binding (L15).** The MLS leaf credential binds to the member's
  `pubkey_thumbprint`. A verifier therefore cross-binds **MLS leaf identity ↔ Member-VC subject
  ↔ mesh IPv6 IID** — they are one identity. No new identity namespace is introduced.

### 2. Delivery — tree-replicated unicast fan-out

- A group payload is delivered to each **current** group member by **overlay unicast**
  (greedy/snake to each member IID). To avoid the sender unicasting N copies across its single
  uplink, replication is **pushed along the spanning tree**: an interior relay receives one copy
  plus the destination member-set (or a subtree-scoped slice) and re-replicates into its subtree.
- **v0 fallback = sender-side N-unicast** (correct, simplest, does not scale on a constrained
  uplink). **Target = tree-replication.** Both produce identical end-to-end semantics; they
  differ only in where copies are made. This is push/pull replication along the tree, **not a
  flood** (L13) — relays only forward toward known members, never broadcast.

### 3. Wire shape

- A top-level `GroupFrame` envelope (dCBOR, `v` at key 0, per the wire conventions):
  `{ v, group_id, epoch, sender_thumbprint, member_set_ref, ciphertext }`, where `ciphertext`
  is MLS-AEAD over the group payload at `epoch`.
- **MLS handshake messages** (Commit/Welcome/Proposal) are large and reliability-critical →
  carried over **QUIC uni streams** (ADR-0076 control-class rules). **Small loss-tolerant group
  payloads** (e.g., periodic telemetry) MAY use **datagrams**; reliability-wanting payloads use
  streams. Carrier is per-message-class, identical discipline to ADR-0076.
- **Domain separation.** Group payloads and MLS transcript bindings each carry a distinct
  `b"prudent-group-<purpose>-v1\0"` domain tag with length-prefixed fields. The MLS-internal
  transcript hashing is not a substitute for Prudent's own domain tag on any signing input we
  add around it (domain-separation discipline; corollary to L15).

### 4. Membership ↔ admission binding

- Group membership is gated by a **capability scope** (e.g., `group.<group_id>.member`) carried
  in the Member VC under the `admission-trust` data plane. The **TOFU data plane admits on first
  sight** (consistent with the current bench posture — there is no admission control plane on the
  H1 bench).
- **Admission issuance/revocation drives MLS Add/Remove.** Granting the capability → an MLS Add
  Proposal/Commit; revoking it (ADR-0075) → an MLS Remove. The group's key schedule advances on
  each, so membership and key state never diverge.

## Constraints honored

- **L7 size caps:** explicit `MAX_*` on group member-set length, `member_set_ref` size, and
  `ciphertext` size at the decode boundary; cap `Vec<member>` iteration in any `pub fn` that
  walks a member set (per-field caps, not just body caps).
- **No multicast / no prefix routing:** pure unicast replication over existing per-member-IID
  forwarding; introduces no IP multicast and no downstream prefix state (ADR-0047 unaffected).
- **Determinism (L18/L26):** MLS needs randomness (key generation) and time (key lifetimes).
  Both are **caller-supplied** per the established patterns — the `NonceMaterial` pattern for
  randomness, the `Clock` trait for time — never internal `getrandom`/`OsRng`/`SystemTime::now()`.
- **Constant-time secret comparison** for all group secret material (epoch secrets, AEAD tags).
- **Anti-entropy, not flood (L13):** replication forwards only toward known members.

## Scope / non-goals

- **In scope (this ADR):** the keyed group channel + its delivery + the membership binding.
- **Out of scope:** any specific application schema carried inside the channel; **group-level
  reliable sync** (anti-entropy over a group's message *set* — could later reuse
  PinSketch/Negentropy per group, but is a separate decision); **large-payload group file
  distribution** (use point-to-point QUIC streams + a sync layer, not the group channel).

## Alternatives considered

- **Static group PSK.** No FS/PCS; revocation means manually re-keying every member; contradicts
  admission's revocation model (ADR-0075). Rejected — fails requirement (2).
- **IP multicast over the overlay (ASM or SSM).** Reintroduces the standing no-multicast
  boundary, requires per-group multicast routing state (prefix-like complexity we deliberately
  avoid, ADR-0047), and ASM source-discovery is worse. Rejected.
- **Sender N-unicast only.** Kept as the v0 fallback, but does not scale on a constrained single
  uplink (the HaLow case). Tree-replication is the target form, not a separate design.
- **Reuse the inter-peer control-frame path.** Control frames are **1-hop, peer-to-peer link
  state**; group frames are **multi-hop, end-to-end to a logical set** with group-scoped crypto.
  Different addressing and different security scope — wrong primitive to overload. Rejected.
- **MLS implementation: `mls-rs` vs. `openmls` vs. build-from-spec — RESOLVED (2026-06-29 source
  spike) → `mls-rs` (awslabs, Apache-2.0) with a custom `CipherSuiteProvider`.** Build-from-spec is
  rejected: unlike Negentropy (a small algorithm), MLS is a large security-critical state machine
  (TreeKEM, key ratchets, Proposal/Commit/Welcome) that two mature crates already implement;
  re-deriving it would be high-effort and error-prone. `openmls` is rejected on the two axes that
  gate Prudent:
  - **Determinism (L18/L26):** `openmls` calls `SystemTime::now()` **internally** in library logic
    (`key_packages/lifetime.rs:66,88`; `group/mls_group/past_secrets.rs:80,105,234,254`), so the
    madsim lane would require patching the crate. (Its RNG *is* injectable via `OpenMlsRand`.)
  - **PQ ciphersuite:** `openmls`'s `Ciphersuite` / `HpkeKemType` / `SignatureScheme` are closed
    `#[repr(u16)]` enums with `TryFrom<u16>` rejecting unknowns (`traits/src/types.rs`), so Prudent's
    non-registered hybrid suite would need an enum fork. (It is adding ML-DSA-65/87 + HNDL upstream,
    but only as specific *registered* suites.)

  `mls-rs` wins both: **all randomness routes through the injectable
  `CipherSuiteProvider::random_bytes`** (`mls-rs-core/src/crypto.rs:498`) with **no stray
  `OsRng`/`getrandom` in the core lib**, so a Prudent provider wired to the caller-supplied RNG is
  deterministic under madsim; and **`CipherSuite(u16)` is an open type** (`From<u16>`,
  `mls-rs-core/src/crypto/cipher_suite.rs:31`), so the hybrid ML-KEM-768/X25519 + ML-DSA/Ed25519 suite
  plugs in via a custom `CipherSuiteProvider` with **no fork**. **Caveat carried to implementation:**
  `mls-rs` convenience APIs default to `MlsTime::now()` (`mls-rs-core/src/time.rs:69`), so the
  madsim-exercised path must use only the **explicit-time entry points** (`timestamp: Option<MlsTime>`,
  `*_with_time`). This is the same discipline as the existing `Clock` trait; the determinism-check
  lane (ADR-0009) catches a leak.

  **Build-time check RESOLVED (2026-06-30 API spike, `mls-rs 0.55.2` / `mls-rs-core 0.27.0`).** Every
  time-sensitive operation has an explicit-time entry point, and the `CommitBuilder` path — the one
  open item — is confirmed: `CommitBuilder::commit_time(MlsTime) -> Self` then `.build()`
  (`mls-rs/src/group/commit.rs`). Likewise `Group::process_incoming_message_with_time(msg, MlsTime)`,
  `Client::create_group(..., timestamp: Option<MlsTime>)`, `Client::join_group(..., Option<MlsTime>)`,
  and `Client::generate_key_package_message(..., timestamp: Option<MlsTime>)`. Build `MlsTime` with
  `MlsTime::from_duration_since_epoch(Duration)` (no clock read). **The footgun confirmed in source:**
  under the default `std` feature, the *bare* `Group::commit(ad)` (no time param at all) and
  `Group::process_incoming_message(msg)` fall back to `MlsTime::now()` internally
  (`commit.rs::commit_internal`, `message_processor.rs::validate_key_package` both `#[cfg(std)] = Some(now())`).
  Mitigation, enforced in review: **ban the bare `commit()` / `process_incoming_message()` wrappers;
  always route through `commit_builder().commit_time(t)` and `*_with_time`.** Belt-and-suspenders
  option for the madsim lane: build `mls-rs` with `default-features = false` (drop `std`), which
  `#[cfg]`-compiles `MlsTime::now()` out entirely — a compile-time determinism guarantee — then
  re-enable `rfc_compliant` / `private_message` / `custom_proposal` explicitly and drop `rayon`
  (parallel tree ops). Randomness is fully under control: `random_bytes` is the **sole** RNG sink in
  protocol code (no stray `OsRng`/`getrandom` in `mls-rs`/`mls-rs-core` — `OsRng` lives only in the
  unused `mls-rs-crypto-*` backends, which our custom `CipherSuiteProvider` replaces). In-memory
  `GroupStateStorage`/`KeyPackageStorage`/`PreSharedKeyStorage` impls ship in
  `mls_rs::storage_provider::in_memory` for tests.

## Consequences

- **Pulls RFC 9420 from "deferred" into a planned phase** via `mls-rs` (decision recorded under
  *Alternatives considered*). Still needs a PQ-MLS ciphersuite codepoint in `PROTOCOLS` (open
  question 2) for the custom `CipherSuiteProvider`, and an Apache-2.0 dependency add (license-clean
  per ADR-0001 baseline).
- **Establishes the group-membership ↔ capability ↔ MLS-leaf binding as load-bearing**, extending
  the L15 identity chain to group identity. Any drift here breaks a verifier's ability to
  cross-bind group membership to VC subject and mesh IID.
- **Enables group-scoped applications over the overlay** without reintroducing multicast — the
  general capability several specs have been forward-referencing.
- **The keying layer composes with revocation (ADR-0075)** and the delivery layer composes with
  the tree (root election / RootAnnouncement) and the carrier split (ADR-0076).

## Open questions

1. **MLS implementation — RESOLVED (2026-06-29; build-time check closed 2026-06-30):** `mls-rs`
   (`0.55.2`) + a custom `CipherSuiteProvider` (RNG + hybrid PQ ciphersuite + explicit `MlsTime`); see
   *Alternatives considered* for the spike evidence. The `CommitBuilder::commit_time(MlsTime)` path is
   confirmed, so no open build-time check remains.
2. **PQ-MLS ciphersuite codepoint** in the `PROTOCOLS` registry (hybrid signing + KEM) — defines the
   `CipherSuite(u16)` value the custom `mls-rs` provider implements.
3. **Relay privacy:** a tree-replication relay learns the (subtree slice of the) member set via
   `member_set_ref`. Decide whether the member set is relay-visible, or delivery uses
   per-subtree blinded references. Affects the `member_set_ref` wire shape.
4. **Reliability/ordering** within a group: best-effort per-message is assumed here; whether a
   per-group anti-entropy sync layer is in v1 or a follow-up is deferred to the implementation ADR.
