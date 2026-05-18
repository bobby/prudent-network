# ADR-0002 — Porting sylvan/sim-actor into `crates/sim-actor/`

**Status:** Accepted
**Date:** 2026-05-17
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (license + dependency baseline); ROADMAP §2 lessons L18, L19, L22; PROTOCOLS §4.1; MESH_ROUTING §3–§6

## Context

Lesson **L18** mandates an actor-based simulation framework with two compile-time
modes: deterministic (`madsim`) for seed-replay regression, parallel-tokio for
scale. Sylvan's `sim-actor/` crate (commits up to `f13c7b5`, 2026-05-12) is the
proven implementation of that pattern — it shipped Phase 5.3 with the
empirically validated 1k-node convergence regime documented in
`research/1k-convergence-math-2026-05-15.md`. The user has approved porting it
into Prudent as `crates/sim-actor/`, but the projects differ on three
load-bearing axes that prevent a straight copy:

1. **Identity width.** Prudent's `pubkey_thumbprint` is `SHA-256` over **four**
   pubkeys (Ed25519 + ML-DSA-44 + X25519 + ML-KEM-768 — `PROTOCOLS §4.1`,
   `MESH_ROUTING §2.1`). Sylvan's `NodeId` is an 8-byte truncation of
   `SHA-256(ed25519_pub)`. Every type that holds an identifier changes.
2. **Tier collapse.** Prudent is single-tier (`MESH_ROUTING §1`). Sylvan's
   `TreeNodeTierProfile` (TIER0/1/2) and `PeerSelectionPolicy` knobs are not
   load-bearing in Prudent and would be dead weight.
3. **TreeRunner absence.** `crates/mesh-routing-core/` doesn't exist yet. The
   ported sim must compile without it and parameterise the runner type.

This ADR is the contract for the port: what gets copied, what gets re-derived,
what gets dropped, and the file-by-file sequencing.

## Source inventory

Sylvan `sim-actor/` is **2,973 LoC across 14 files**:

| Source file (sylvan) | LoC | Purpose | Classification |
|---|---:|---|---|
| `src/lib.rs` | 35 | Module root + crate-level docs explaining the madsim/tokio dual-mode | PORT_ADAPT |
| `src/actor.rs` | 277 | `NodeActor`: one tokio task wrapping a real `TreeRunner` against a `VirtualTransport`; mailbox, tick emitter, shutdown plumbing | PORT_ADAPT (TreeRunner generic; KeySet identity) |
| `src/aggregator.rs` | 268 | Fleet-wide per-tick aggregator: latest-per-node `TickReport` map, distinct-root tally, K-tick stability window, optional CSV sink | PORT_ADAPT (identity-type swap only; logic unchanged) |
| `src/fleet.rs` | 362 | `Fleet` orchestrator: spawn nodes, wire/unwire links, kill nodes, `derive_directory`, `await_convergence` polling helper | PORT_ADAPT (identity + runner generic) |
| `src/link.rs` | 152 | `LinkKind` enum (LoRa / HaLow / Ethernet / Loopback) + `LinkParams` (latency, drop, MTU, throughput) + `LatencyDist` sampler | PORT_ADAPT (drop the LoRa variant per `MESH_ROUTING §1`; keep HaLow/Ethernet/Loopback) |
| `src/topology.rs` | 82 | `mix_seed(top, idx) -> [u8;32]` + `random_mesh(seed, n, degree)` | PORT_CLEAN (rename the domain-separator string only) |
| `src/transport.rs` | 282 | `VirtualTransport`: in-process `PeerTransport` impl over `mpsc`, with per-peer outbound links, drop dice, latency sampler, MTU gate | REWRITE (sylvan's trait + frame types are baked in; the trait shape and frame type swap) |
| `src/churn.rs` | 102 | Poisson kill driver + `ChurnParams` | PORT_CLEAN (no identity touch; uses `Fleet` API only) |
| `src/bin/sylvan-fleet.rs` | 524 | CLI scenario driver: clap subcommands, tier overrides, BFS connectivity check, JSON output, per-cluster histogram diagnostics | PORT_ADAPT (drop tier args; drop `LinkKindArg::Lora`; rename binary; keep histogram + JSON shape) |
| `tests/two_node_link.rs` | 173 | Phase B exit gate: `wire_link` → PeerUp; send → Frame; MTU gate; 100% drop = silent | PORT_ADAPT (frame type swap) |
| `tests/converge_10.rs` | 228 | Phase C exit gate: 10-node full-mesh + 10-node sparse-degree-3 with `vk_directory` | PORT_ADAPT |
| `tests/converge_madsim_scale.rs` | 207 | madsim scale axes: N=200 deg-32 + N=50 deg-8, both lex-min-root assertions | PORT_ADAPT |
| `tests/heterogeneous_links.rs` | 154 | Phase D: 30 nodes split LoRa/HaLow/Ethernet zones with bridge-kind = weaker medium | REWRITE (no LoRa in Prudent — recast as HaLow/Ethernet/Loopback) |
| `tests/churn_recovery.rs` | 127 | Phase D: 30-node deg-4 mesh; Poisson kill 20%; reconverge | PORT_ADAPT |

**Totals.** PORT_CLEAN: 2 files (~184 LoC). PORT_ADAPT: 9 files (~2,030 LoC).
REWRITE: 2 files (~436 LoC: `transport.rs` + `heterogeneous_links.rs`). DROP: 0
files (the tier-specific paths live inside files that are otherwise PORT_ADAPT
— the tier code drops out as part of those file ports rather than as
file-level deletions).

## Decision

### 1. Identity migration (the pervasive change — L15)

Replace every occurrence of `sylvan_address::NodeId` and `derive_node_id` with
Prudent's identity types, which the sim-actor port will *introduce ahead of*
`crates/identity/` shipping. The minimum surface the sim-actor needs:

```rust
// crates/sim-actor/src/identity_stub.rs — temporary home until
// crates/identity/ lands. Re-exports from `prudent_identity` once that crate is
// present; the cutover is a one-line `pub use prudent_identity::{...}`.

#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct PubkeyThumbprint(pub [u8; 32]);  // SHA-256 over four pubkeys

#[derive(Clone, Debug)]
pub struct KeySet {
    pub ed25519: ed25519_dalek::VerifyingKey,
    pub mldsa: ml_dsa::VerifyingKey<ml_dsa::MlDsa44>,
    pub x25519: x25519_dalek::PublicKey,
    pub mlkem:  ml_kem::EncapsulationKey<ml_kem::MlKem768>,
}

pub fn pubkey_thumbprint(ks: &KeySet) -> PubkeyThumbprint { /* SHA-256(...) */ }
```

**Identifier carried through sim-actor is `PubkeyThumbprint`**, not `NodeId`.
Every sylvan call-site that took `NodeId` becomes `PubkeyThumbprint`. The
HashMap/BTreeMap/BTreeSet keys, the wire-format-equivalent `from:` field, the
peer-routing key, the elected-root field, and the CSV row identifiers all
widen from 8 → 32 bytes. **Type-level impact only**; no algorithmic change.

**Where the four-key concatenation lands in sim-actor.** Sim-actor creates
identities. Sylvan does it by `SigningKey::generate(&mut ChaCha20Rng)`. Prudent
must do all four keygens deterministically from the same per-fixture
ChaCha20Rng. The pattern:

```rust
let mut rng = ChaCha20Rng::from_seed(mix_seed(top_seed, idx));
let ed25519_sk = ed25519_dalek::SigningKey::generate(&mut rng);
let mldsa_sk   = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::generate(&mut rng);
let x25519_sk  = x25519_dalek::StaticSecret::random_from_rng(&mut rng);
let (mlkem_dk, mlkem_ek) = ml_kem::MlKem768::generate(&mut rng);
let ks = KeySet { ... };
let thumb = pubkey_thumbprint(&ks);
```

**Determinism note.** All four keygens must consume the *same* RNG sequentially,
in the canonical order Ed25519 → ML-DSA → X25519 → ML-KEM. The `top_seed +
idx` derivation in `topology.rs` is unchanged but the domain-separator string
becomes `b"prudent-sim-actor"`.

**Hash/Ord on `PubkeyThumbprint`.** Derive from the 32 bytes. Lex-min over the
32 bytes is the deterministic elected-root tiebreaker — sylvan's
`converge_madsim_scale.rs` asserts `elected_root == *ids.iter().min()`; the
same assertion works at 32 bytes.

**L9 guard.** No site in sim-actor authorises on the thumbprint, but the
porter must verify that *every* security-relevant comparison checks the full
32 bytes, never a truncation. There are no PinSketch elements in sim-actor
(that lives in `mesh-routing-aem/`), so this is currently a no-op constraint
— but it's the canary to watch when porting tests that interact with
anti-entropy gossip later.

### 2. TreeRunner generic

Prudent's `mesh-routing-core::TreeRunner` does not exist yet. Sylvan's
`NodeActor` is hardwired to `sylvanfd::tree::TreeRunner` + `TreeRunnerConfig`
+ `TreeSnapshot` + `Counters`. To preserve the actor framework's value while
deferring the runner, **parameterise `NodeActor` over a `TreeRunnerLike`
trait** in sim-actor's public surface:

```rust
pub trait TreeRunnerLike: Send + Sync + 'static {
    type Config: Clone + Send + Sync + 'static;
    type Snapshot: Clone + Send + Sync + 'static;

    fn spawn(
        identity: KeySet,
        registry: Arc<TransportRegistry>,
        mailbox_rx: mpsc::Receiver<TransportEvent>,
        shutdown_rx: broadcast::Receiver<()>,
        config: Self::Config,
    ) -> Self;

    fn snapshot(&self) -> Self::Snapshot;
    fn subscribe(&self) -> watch::Receiver<Self::Snapshot>;
}

pub trait TreeSnapshotLike {
    fn elected_root(&self) -> Option<PubkeyThumbprint>;
    fn current_parent(&self) -> PubkeyThumbprint;
    fn registered_peer_count(&self) -> usize;
    // Counters projection: enough for the aggregator + sample-node diagnostics.
    fn merge_accepted(&self) -> u64;
    fn unknown_issuer(&self) -> u64;
    fn crdt_record_count(&self) -> usize;
}
```

A `StubTreeRunner` (Phase 0.A deliverable) implements both traits with no-op
internals: snapshot reports `elected_root = Some(self_thumb)`, no merging,
no peer registration. Compiles a one-node sim. The real
`prudent_mesh_routing_core::TreeRunner` will replace it without touching the
actor / aggregator / fleet code — they continue to take `R: TreeRunnerLike` as
a type parameter.

**Why a trait, not a feature flag.** A feature flag (`real-runner` vs
`stub-runner`) would force every consumer of sim-actor to declare which one
they want, and the trait is the smaller seam: tests pick a runner type, the
framework doesn't care. This matches the broader Prudent discipline of
"trait-shape decisions go in early" (L14, L17).

**Why not a type alias.** A type alias `type TreeRunner = StubTreeRunner;`
controlled by a cfg would leak the stub through the public API. The trait
keeps sim-actor honest about *what it depends on*.

### 3. VirtualTransport trait — REWRITE

Sylvan's `VirtualTransport` impls `sylvanfd::peer::PeerTransport`, a trait
defined inside sylvanfd. Prudent's equivalent doesn't exist yet, so sim-actor
defines its own and `mesh-routing-quic` (when it ships) will implement the
*same* trait against real QUIC + hybrid TLS. Trait shape:

```rust
#[async_trait]
pub trait PeerTransport: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn send(&self, peer: PubkeyThumbprint, frame: &TreeFrame)
        -> Result<(), TransportError>;
    async fn try_send(&self, peer: PubkeyThumbprint, frame: &TreeFrame)
        -> Result<(), TransportError>;
    fn connected_peers(&self) -> Vec<PubkeyThumbprint>;
    async fn shutdown(&self);
}
```

`TreeFrame` is opaque to sim-actor and becomes an associated type on
`TreeRunnerLike` (so the stub runner can define a trivial frame type without
needing `mesh-routing-core`). The `TransportEvent::{PeerUp, PeerDown, Frame}`
enum stays — that's the seam every implementation needs.

**Drop list from sylvan's trait:** `should_carry(&TreeFrame) -> bool` was
sylvan's hook for LoRa-specific bandwidth gating. Prudent has no LoRa in core;
drop it. Reintroduce only if a future tier-aware extension demands it.

**Keep list:** the `Send + Sync + 'static` bound, the
`Arc<dyn PeerTransport>` shape, the `PeerOverloaded` /
`OversizeRecord` / `PeerUnreachable` error variants. The MTU gate stays
(`L11` — silent drops are bad; `OversizeRecord` is the visible error path).

### 4. Madsim / tokio dual-mode wiring

Sylvan's pattern (verified in `src/lib.rs`): the workspace `tokio` dep is the
`madsim-tokio` package — under no cfg it acts as a thin passthrough; under
`--cfg madsim` it activates the deterministic virtual-time runtime. Sylvan's
`Cargo.toml` does not enumerate `[target.'cfg(madsim)']` blocks because the
patch is applied at the workspace level.

Prudent's `DEPENDENCIES.md §4` lists `madsim-tokio` as activated via
`[patch.crates-io]`, **not** `[workspace.dependencies]`. The discipline in
`ROADMAP §4.2` is for tokio to be a normal pin and the patch to be applied
only under `--cfg madsim`. **Sim-actor inherits this without modification** —
the crate just depends on `tokio` from the workspace, and the patch governs
which runtime it gets.

What sim-actor itself does NOT need to do:
- No `cfg(madsim)` gates in source code (sylvan has none either, except the
  `#![cfg(madsim)]` test attribute on the deterministic-only scenarios).
- No conditional dependencies on `madsim` directly — the cfg drives the
  *workspace-level* patch, not crate-level deps.

What sim-actor DOES need to do, which sylvan does:
- Tests that rely on virtual time (sparse-mesh convergence scenarios with
  multi-minute virtual budgets) gate with `#![cfg(madsim)]`. Other tests
  run in both modes.
- The binary (`prudent-fleet`) builds and runs identically under both modes;
  default mode is for scale runs, `--cfg madsim` mode is for failure-seed
  replay.

**Carry-over cruft to leave behind.** Sylvan's `sylvan-fleet.rs` accumulated
tier-override flags (`--tier`, `--ae-symbols-per-tick`, `--peer-selection`)
that don't apply to Prudent. They drop out cleanly as part of the
`bin/prudent-fleet.rs` PORT_ADAPT.

### 5. Test/seed/regression-vector infrastructure

Sylvan's regression-vector machinery is **not** in `sim-actor/` itself; it
lives at the workspace level (failing seeds → committed test fixtures). The
sim-actor side of the contract is:

- Deterministic identity derivation from `(top_seed, idx)` via SHA-256 mix —
  PORT_CLEAN, rename the domain separator.
- Deterministic per-actor RNG seed from the verifying key bytes (sylvan uses
  the first 32 bytes of the Ed25519 public key as the transport's drop-dice
  RNG seed). Prudent's version SHA-256-truncates the `PubkeyThumbprint` to
  32 bytes (the thumbprint is already 32 bytes, so it's the thumbprint
  verbatim).
- Aggregator CSV output remains the per-tick log used by post-hoc analysis
  (`research/1k-convergence-math-2026-05-15.md` style).

**Failing-seed → regression vector** is the Prudent workspace's responsibility,
not sim-actor's. Per `ROADMAP §4.2` / `CLAUDE.md`:
> Failing madsim seeds become deterministic regression vectors at
> `spec/vectors/sim-regressions/SEED-{hex}.bincode` (lesson L18).

Sim-actor must expose `top_seed: [u8; 32]` on `FleetConfig` (it already does)
and the binary must emit it on every run (`prudent-fleet` JSON output already
echoes `seed`). A workspace-level CI hook serializes the converged-or-failed
fleet state to `spec/vectors/sim-regressions/SEED-{hex}.bincode` on failure.

### 6. L19 — Per-fixture parallel index defence

Sylvan's `sim-actor/` does NOT have any per-fixture parallel index structures
(those live in `sylvan/sim/`, the older discrete-event simulator that
sim-actor replaced precisely *because* of the L19 trap). The
`Fleet::actors: HashMap<PubkeyThumbprint, NodeActor>` is one canonical map,
and `derive_directory` allocates one shared `Arc<HashMap>` — not per-actor
copies. **No defensive instrumentation needed**; the absence of the trap is
itself the inheritance.

Porter watch-item: when later phases add per-actor verifying-key caches or
membership caches, audit aggregate cost — O(N) per node × N nodes = O(N²).
This is what L19 warns against.

### 7. Concrete port plan

Three sub-phases. Each sub-phase commits before the next begins (L24).

#### Phase 0.A — minimal port: one-node sim with stub runner

**Deliverables.**
- `crates/sim-actor/Cargo.toml` (§9 below)
- `crates/sim-actor/src/lib.rs` — module declarations + crate docs
- `crates/sim-actor/src/identity_stub.rs` — `PubkeyThumbprint`, `KeySet`,
  `pubkey_thumbprint(&KeySet)` (~80 LoC)
- `crates/sim-actor/src/topology.rs` — `mix_seed` + `random_mesh`, PORT_CLEAN
  with domain separator `b"prudent-sim-actor"`
- `crates/sim-actor/src/link.rs` — `LinkKind` (HaLow / Ethernet / Loopback;
  no LoRa) + `LinkParams` + `LatencyDist`
- `crates/sim-actor/src/runner.rs` — `TreeRunnerLike` + `TreeSnapshotLike`
  traits + `StubTreeRunner` implementation (~150 LoC)
- `crates/sim-actor/src/peer.rs` — `PeerTransport` trait + `TransportEvent`
  enum + `TransportError` + `TransportRegistry`
- `crates/sim-actor/src/transport.rs` — `VirtualTransport` (REWRITE from
  sylvan): `mpsc`-backed in-process transport, drop dice, latency, MTU gate.
  The structure mirrors sylvan; the trait dependencies are now Prudent-local.
- `crates/sim-actor/src/actor.rs` — `NodeActor<R: TreeRunnerLike>` PORT_ADAPT
- `crates/sim-actor/src/aggregator.rs` — `TickReport<PubkeyThumbprint>`
  PORT_ADAPT
- `crates/sim-actor/src/fleet.rs` — `Fleet<R: TreeRunnerLike>` PORT_ADAPT
- One smoke test: `tests/one_node_smoke.rs` — spawn one node, await one tick,
  shutdown. Compiles and passes under both `cargo test` and
  `RUSTFLAGS="--cfg madsim" cargo test`.

**Done definition.** `cargo test -p prudent-sim-actor` green; `cargo test
-p prudent-sim-actor --no-default-features` green (L22); `RUSTFLAGS="--cfg
madsim" cargo test -p prudent-sim-actor` green.

#### Phase 0.B — multi-node convergence with the stub runner

This sub-phase **does not require** real tree routing — `StubTreeRunner` is
extended to implement a trivial converge-to-lex-min election so the fleet
machinery exercises end-to-end. The real `prudent_mesh_routing_core::TreeRunner`
arrives in `mesh-routing-core` Phase 1 and slots into the same trait.

**Deliverables.**
- `src/churn.rs` PORT_CLEAN
- `src/bin/prudent-fleet.rs` PORT_ADAPT (drop tier flags; rename binary; keep
  histogram + JSON summary; drop `LinkKindArg::Lora`)
- `tests/two_node_link.rs` PORT_ADAPT — exercises `wire_link`, `Frame`
  delivery, MTU gate, 100%-drop = silent
- `tests/converge_10.rs` PORT_ADAPT — full-mesh + sparse-degree-3 with
  pre-derived `vk_directory` (now keyed on `PubkeyThumbprint`)
- `tests/churn_recovery.rs` PORT_ADAPT — 30-node deg-4 mesh, Poisson kill 20%,
  reconverge

**Done definition.** All four tests pass under both runtime modes. `cargo run
--bin prudent-fleet converge --nodes 30 --mesh-degree 4` converges and emits
JSON.

#### Phase 0.C — madsim deterministic-seed regression wiring

**Deliverables.**
- `tests/converge_madsim_scale.rs` PORT_ADAPT — N=50 deg-8 + N=200 deg-32;
  `#![cfg(madsim)]` gated; asserts lex-min `PubkeyThumbprint` root
- `tests/heterogeneous_links.rs` REWRITE — drop the LoRa zone; recast as
  HaLow / Ethernet / Loopback zones with `bridge_kind = weaker(a, b)` lattice
  Loopback < Ethernet < HaLow. 30 nodes split 10/10/10. Verifies the
  mixed-link plumbing.
- Workspace-level hook (out of sim-actor scope, noted here for the porter):
  a CI script that, on madsim test failure, serializes `(top_seed,
  fleet_state)` into `spec/vectors/sim-regressions/SEED-{hex}.bincode` and
  attaches it to the PR.

**Done definition.** Both madsim scale tests converge to the expected
lex-min thumbprint root within the virtual-time budget. A planted failing
seed (e.g., a deliberately disconnected mesh) produces a regression vector
file on first failure and that vector replays byte-identically on a second
run.

### 8. Risks and gotchas

**Identity-width landmines.**
- `derive_node_id(verifying_key.as_bytes())` in sylvan takes only the Ed25519
  pubkey. The Prudent equivalent takes a `KeySet` and concatenates four
  pubkeys *in the spec'd order* before SHA-256. Any porter that takes only the
  Ed25519 key produces a *valid-looking but wrong* thumbprint. Loud test:
  ship the byte-exact `pubkey_thumbprint` vector from Phase 0's `identity`
  crate as a compile-time `const _: () = assert!(...)` (L5 + sylvan
  `feedback_sylvan_locked_vectors.md`).
- The 32-byte `PubkeyThumbprint` should be `[u8; 32]`, never `Vec<u8>`. dCBOR
  encodes `Vec<u8>` as `Array<uint>` (L3); the sim-actor framework never
  serializes the thumbprint itself, but a porter who casually uses
  `serde_bytes`-style annotations is one PR away from cross-crate
  contamination.

**RNG sequencing.**
- Per Phase 0.A above, all four keygens must consume the same ChaCha20Rng
  in fixed order. Sylvan only generates one key (Ed25519), so a copy-paste
  of `SigningKey::generate(&mut rng)` and stop is the canonical failure mode.
  The porter must complete the four-keygen sequence and verify that two
  reproductions at the same `(top_seed, idx)` produce byte-identical
  `PubkeyThumbprint`s.

**Counters projection.**
- Sylvan's `Counters` struct comes from `sylvan_tree::Counters`. Prudent's
  equivalent doesn't exist yet. The PORT_ADAPT of `aggregator.rs` projects
  through `TreeSnapshotLike`'s `merge_accepted()` / `unknown_issuer()` /
  `crdt_record_count()`. Sylvan's per-cluster histogram diagnostics in
  `sylvan-fleet.rs` (lines 449–467) read these fields directly off the
  snapshot — the port must route them through the trait's projection
  helpers.

**Test feature-flag mismatch (L22).**
- The crate must build green under `cargo build --no-default-features`. Sylvan
  test binaries pick up `nonempty`, `humantime`, `tracing-subscriber`, etc.
  In Prudent, put those behind a `cli` feature so consumers who only want
  the library don't pull `clap` + `humantime` transitively.

**Madsim shim for `SigningKey::generate`.**
- madsim virtualises tokio's runtime, not OS RNG sources. `SigningKey::generate(
  &mut ChaCha20Rng)` is deterministic by construction (we control the RNG),
  so this is fine. But `x25519_dalek::StaticSecret::random_from_rng(&mut rng)`
  and `ml_kem::MlKem768::generate(&mut rng)` *must also* take the explicit
  `&mut rng` — never the implicit `OsRng`. The porter must audit every
  keygen call site.

**Tier-attribute leakage.**
- Sylvan's `TreeRunnerConfig` has a `tier_profile: Option<TreeNodeTierProfile>`
  and `peer_selection: PeerSelectionPolicy`. Prudent's `mesh-routing-core` will
  have neither (single-tier). The porter must NOT carry these fields through
  the `TreeRunnerLike::Config` trait — they're concrete-runner state, not
  framework concerns. Sylvan's `sylvan-fleet.rs --tier`, `--peer-selection`,
  `--ae-symbols-per-tick` flags drop out entirely.

**Mailbox-capacity overflow at scale.**
- Sylvan sets `mailbox_capacity: 1024` for scale runs and 256 for small tests.
  At 10k actors under tokio (parallel), backpressure on `mpsc` can cascade
  into `PeerOverloaded` storms if any single actor is slow. Sylvan's
  `feedback_make_unknown_visible.md` notes this — every `PeerOverloaded`
  must surface as a counter, not a silent drop. The PORT_ADAPT of
  `transport.rs` preserves this; the porter must verify the metrics-emission
  path lands intact.

**macOS memory-measurement (L20).**
- The porter benchmarking the Prudent sim on a Mac uses `vmmap --summary`
  Physical-footprint, not `ps RSS`. Sylvan's `feedback_macos_rss_misleads.md`
  documents the 3×+ divergence; this isn't a sim-actor source-level concern
  but it's the right inheritance to call out.

## Alternatives considered

**A. Don't port — re-derive from the L18 prose.** Rejected. Sylvan's
sim-actor is 2,973 LoC of battle-tested code that converged at 1k nodes in
~921s and shipped the empirically validated tier-aware peer-selection regime.
Re-deriving the same machinery from scratch costs 4–6 person-weeks for
identical output. The port is 1.5–2 person-weeks (estimate below).

**B. Port with a concrete `prudent_mesh_routing_core::TreeRunner` placeholder
type.** Rejected. Sylvan's actor.rs hardwires the runner type, which couples
the framework to the runner. The trait shape (`TreeRunnerLike`) is a strictly
cleaner separation that survives the eventual `mesh-routing-core` landing
without touching the actor/aggregator/fleet code.

**C. Use `turmoil` instead of `madsim`.** Rejected per `DEPENDENCIES.md §1.H`:
turmoil doesn't give deterministic timers, which L18 requires.

## 9. Cargo.toml proposal

```toml
# crates/sim-actor/Cargo.toml
[package]
name        = "prudent-sim-actor"
version     = "0.1.0"
edition     = "2021"
rust-version = "1.85"
license     = "Apache-2.0"
description = "Actor-based simulator for the Prudent mesh: one tokio task per simulated node running real production code against a VirtualTransport. Default build uses tokio for parallel scale; RUSTFLAGS=\"--cfg madsim\" switches to madsim deterministic virtual-time replay."

[lib]
name = "prudent_sim_actor"
path = "src/lib.rs"

[[bin]]
name = "prudent-fleet"
path = "src/bin/prudent-fleet.rs"
required-features = ["cli"]

[features]
default = ["cli"]
# Library-only consumers can disable to avoid pulling clap + humantime.
cli = ["dep:clap", "dep:humantime", "dep:serde_json", "dep:tracing-subscriber"]

[dependencies]
# Identity stubs live in this crate until crates/identity/ lands; the four
# keygen crates are direct deps so the stub can derive PubkeyThumbprint.
ed25519-dalek = { workspace = true }
ml-dsa        = { workspace = true }
x25519-dalek  = { workspace = true }
ml-kem        = { workspace = true }
sha2          = { workspace = true }

# Runtime
tokio         = { workspace = true, features = ["rt-multi-thread", "macros", "net", "io-util", "sync", "time"] }
async-trait   = "0.1"

# RNG
rand          = "0.9"
rand_core     = { workspace = true }
rand_chacha   = "0.9"

# Diagnostics
tracing       = "0.1"

# Error handling
thiserror     = { workspace = true }

# CLI-only deps (gated by `cli` feature)
clap                = { version = "4", features = ["derive"], optional = true }
humantime           = { version = "2", optional = true }
serde_json          = { version = "1", optional = true }
tracing-subscriber  = { version = "0.3", optional = true, features = ["env-filter"] }
anyhow              = { version = "1", optional = true }
hex                 = { version = "0.4", optional = true }

[dev-dependencies]
tempfile = "3"
# Hex is dev-only outside CLI mode (tests use it for seed display)
hex      = "0.4"

[lints]
workspace = true
```

Notes on pin choices:
- `tokio`, `ed25519-dalek`, `ml-dsa`, `ml-kem`, `x25519-dalek`, `sha2`,
  `rand_core`, `thiserror` come from the workspace pins in
  `DEPENDENCIES.md §4`. Sim-actor does not pin its own versions for these.
- `async-trait`, `rand`, `rand_chacha`, `tracing` are sim-actor-local pins;
  none are listed in `[workspace.dependencies]` because they're internal
  infrastructure not part of the protocol surface. Promote to workspace
  pins when a second crate (`mesh-routing-quic`, `mesh-routing-aem`) needs
  them.
- `madsim` itself is **not** a direct dependency — the cfg-driven patch on
  `tokio` is the entire integration surface.

## Implementation notes

- Phase 0.A is gated on having the `[workspace.dependencies]` block from
  `DEPENDENCIES.md §4` materialised in the workspace `Cargo.toml`. ADR-0001
  prescribed this; this ADR depends on it.
- The `crates/identity/` crate is expected in Phase 0 alongside
  `crates/codec-cbor/` and `crates/codec-cose/`. Once it lands, the
  `identity_stub.rs` module in sim-actor becomes a one-line re-export.
- The `crates/mesh-routing-core/` crate is the Phase-1 deliverable that will
  drop the real `TreeRunner` into sim-actor's `TreeRunnerLike` slot.
- Heterogeneous-link test recast: when MeshCore/Reticulum gateway nodes
  enter scope (`MESH_ROUTING §1` notes them as external-tier
  interoperability surfaces), the LoRa-zone test can return as a
  gateway-side fixture — not as a sim-actor scenario.

## References

- `ROADMAP.md` §2 lessons L9, L14, L15, L18, L19, L22, L24
- `PROTOCOLS.md` §4.1 (the four-pubkey `pubkey_thumbprint`)
- `MESH_ROUTING.md` §1, §2.1, §3
- `DEPENDENCIES.md` §1.H, §4
- Sylvan source: `sylvan/sim-actor/` at commit `f13c7b5` (Phase 5.3 close)
- Sylvan memory entries (from user's auto-memory, not in-repo):
  `project_sylvan_phase3_consolidation`, `feedback_sylvan_testbed_pattern`,
  `feedback_make_unknown_visible`, `feedback_sylvan_locked_vectors`
- Sylvan empirical: `research/1k-convergence-math-2026-05-15.md` (in sylvan,
  for reference — Prudent will need its own equivalent at Phase 1 exit)

## Amendment — Phase 0.A landing (2026-05-17, same-day)

Phase 0.A landed green (six gate commands exit 0; 20 unit + 1 smoke test pass
across tokio, no-default-features, and madsim runs). Three deviations from the
ADR's design pseudocode emerged during implementation. All are additive or
substitutive without changing the framework's semantics; documenting here so
later phases inherit the corrected shape.

### Deviation 1 — `KeySet` carries raw pubkey bytes, not typed crypto structs

§1 of this ADR sketched `KeySet` with typed members
(`ed25519_dalek::VerifyingKey`, `ml_dsa::VerifyingKey<MlDsa44>`, etc.). At
implementation time the four crypto crates split across `rand_core 0.6` (used
by `ed25519-dalek` 2.2.0 and `x25519-dalek` 2.0.1) and `rand_core 0.10` (used
by `ml-dsa` 0.1.0 and `ml-kem` 0.3.2). Routing a single `&mut rng` through a
unified typed `KeySet` forced more workspace-wide bound resolution than the
framework needs.

**Resolution.** `KeySet` holds raw byte buffers (`[u8; 32]` for Ed25519 and
X25519; `Vec<u8>` for ML-DSA-44's 1312-byte and ML-KEM-768's 1184-byte
pubkeys). The sim-actor framework never signs / encrypts / decapsulates with
these keys — it only computes `PubkeyThumbprint = SHA-256(concat)` for
identity. Raw bytes are sufficient and the L5 locked-vector assertion is over
the bytes either way. When `crates/identity/` lands and owns the typed
surface, the migration is a single re-export plus a `From<&KeySet>` impl on
each typed struct.

### Deviation 2 — `FrameSize` trait added (additive)

§3 specifies that `TreeRunnerLike::Frame` is an associated type opaque to
sim-actor. But the MTU gate per L11 needs to ask "how big is this frame" at
the transport layer (to emit `OversizeRecord` instead of silent drop).

**Resolution.** A one-method `FrameSize` trait sits next to `TreeRunnerLike`:

```rust
pub trait FrameSize { fn size_bytes(&self) -> usize; }
```

Production frames implement it via their canonical CBOR encoding length;
`StubFrame(pub Vec<u8>)` returns `self.0.len()`. The trait is sim-actor-local
and runner-agnostic — strictly additive surface. Live in
`crates/sim-actor/src/runner.rs`.

### Deviation 3 — `prudent-fleet.rs` is a 19-line Phase 0.A stub

§9's manifest declares `[[bin]] prudent-fleet` with `required-features =
["cli"]` and `default = ["cli"]`. Cargo expects the file to exist regardless
of feature gating during workspace resolution.

**Resolution.** `src/bin/prudent-fleet.rs` is a 19-line placeholder that
prints "this binary lands in Phase 0.B" and exits. The full CLI scenario
driver remains a Phase 0.B deliverable per §7.

### Other correction — `DEPENDENCIES.md` rand_core entry

The `[workspace.dependencies]` block in `DEPENDENCIES.md §4` originally listed
`rand_core = { version = "0.10.1", features = ["os_rng"] }`. The `os_rng`
feature does not exist on `rand_core 0.10.1`; the entry was inherited from
earlier survey notes without re-validation. The line compiled in Phase 0.A
only because no crate consumed the workspace pin (sim-actor pins
`rand_core 0.6` locally). `DEPENDENCIES.md` has been corrected to drop the
workspace entry entirely with a comment explaining the 0.6/0.10 ecosystem
split. Each crate pins what its transitive crypto dependencies need.

### L11 invariant verified

`OversizeRecord` and `PeerOverloaded` are returned errors in `transport.rs`,
never silently swallowed. The MTU gate path emits the error variant; the
`PeerOverloaded` path on `try_send` returns it instead of blocking. The
visibility contract holds.

## Amendment — Phase 0.B landing (2026-05-18)

Phase 0.B landed green. Seven gate commands return exit 0; test count moved
from 20 unit + 1 smoke (21 total) to 33 unit + 8 integration (41 total). The
`prudent-fleet converge --nodes 30 --mesh-degree 4` invocation converges
single-component within ~1.1s wall time and emits the spec'd JSON shape with
all required fields. Four deviations from the Phase 0.B brief emerged during
implementation.

### Deviation 1 — Goodbye protocol added to `StubTreeRunner` (substantive)

The brief specified that `StubTreeRunner` broadcast root advertisements only.
A naive advert-only protocol has a **ghost-root gossip cycle**: after a node
is killed, surviving peers continue to refresh each other's stale rumors of
the dead originator's thumbprint, so the killed thumbprint can persist
indefinitely as the elected root despite no live actor holding it. Caught in
the first `churn_recovery` integration run when the post-churn elected root
was a thumbprint not in the surviving fleet set. TTL alone is insufficient;
live peers re-stamp each other's TTLs in a cycle.

**Resolution.** Added a second frame variant `StubMsg::Goodbye(thumbprint)`
that floods dead-news through the mesh on `kill_node`; receivers dedupe via
a per-actor `known_dead: BTreeSet<PubkeyThumbprint>`. The wire format widens
from a bare 32-byte thumbprint to a 1-byte tag + 32-byte thumbprint (33
bytes total). The election function now excludes any thumbprint in
`known_dead` from the lex-min computation.

**Why this is Phase-0.B-internal and not a protocol change.** The real
`mesh-routing-core::TreeRunner` does not use the StubMsg wire format; it uses
the production `RootAnnouncement` / `PeerAdvertisement` types from
`MESH_ROUTING.md §3.3 / §3.4`. The Goodbye-equivalent in the real protocol is
the absence of a recent `PeerAdvertisement` from the dead node plus the
re-election timeout in `MESH_ROUTING §3.4`. The Stub runner is replaced
wholesale at Phase 1.

**Captured as a Phase-0.B-internal invariant.** "Any election-by-gossip
protocol that admits node death MUST carry explicit revocation, not just
TTL." This is the L11 (make unknown visible) / L24 (sub-phase exit gate)
canary in the runner module docs; exercised by both a unit test
(`stub_state_goodbye_purges_ghost_root_rumor`) and the integration test
(`churn_recovery`).

### Deviation 2 — shared `TransportRegistry` between transport and runner

Phase 0.A constructed each actor's `TransportRegistry` privately (containing
only `self_thumb`). Phase 0.B requires the runner to broadcast adverts to
every connected peer, which means the runner needs to see the registry the
transport sees. Threaded the same `Arc<TransportRegistry>` into both
`VirtualTransport::new` and the runner's `spawn`; `wire_link` / `unwire_link`
mirror peer mailbox handles into it.

**Strictly a Phase 0.A construction bug-fix.** No protocol change; the
plumbing is what should have been there originally. Detected only at Phase
0.B because Phase 0.A's one-node smoke test has no peers.

### Deviation 3 — `ChurnParams::seed` is `[u8; 32]`, not `u64`

Sylvan's `ChurnParams::seed` was a `u64`. Prudent's `FleetConfig::top_seed`
and the rest of the sim-actor seed surface uses `[u8; 32]`. Widened
`ChurnParams::seed` for consistency. Also: sylvan's field is `kill_rate`;
the Prudent name is `kill_rate_hz` to make the unit explicit.

### Deviation 4 — `StubFrame` is 33 bytes, not 32

Direct consequence of Deviation 1's tag byte. The frame length is documented
in the `StubFrame` doc comment and the runner module docs. MTU gate
calculations in `transport.rs` work off the actual `frame.size_bytes()` (the
`FrameSize` trait added in the Phase 0.A amendment), so this is transparent
to the rest of the framework.

### Phase 0.B canary

The Goodbye protocol is Phase 0.B's load-bearing test — without it, the stub
mesh routes to ghosts. When real `mesh-routing-core` lands at Phase 1, the
equivalent property the runner must hold is: **the absence of a recent
`PeerAdvertisement` from a node MUST cause that node's thumbprint to be
excluded from the active election set after the re-election timeout per
`MESH_ROUTING §3.4`**. The stub's `known_dead` set + Goodbye flood is the
operational shape of the same invariant. The Phase-1 mesh-routing-core port
inherits the assertion shape (a churn-recovery test analogous to
`churn_recovery.rs`) and replaces the wire mechanism.

## Amendment — Phase 0.C landing (2026-05-18)

Phase 0.C landed green. Six gate commands return exit 0; test count moved
from 41 (Phase 0.B) to 43 in tokio mode and 45 in madsim mode (the two
`converge_madsim_scale` axes are `#![cfg(madsim)]`-gated; one
`sim_regression_capture` smoke test is `#[ignore]`-gated). The N=200 deg-32
madsim_scale axis converges in ~6.74 seconds wall-clock under madsim's
virtual time; N=50 deg-8 in ~1 second. Three deviations from the brief.

### Deviation 1 — `LinkKind::weaker` lattice direction corrected (post-landing fix)

The Phase 0.C agent followed the brief's literal examples
(`weaker(Loopback, Ethernet) = Loopback`, etc.) which gave a lattice-min
semantics. This was the brief's error: sylvan's bridge-kind semantics is
"the bridge inherits the more-constrained medium's properties" — the
bridge is the rate-limiting hop, so its parameters come from the slower
side. Corrected after landing:

- The strength ordering is `Loopback > Ethernet > HaLow` (Loopback is the
  least constrained physical medium; HaLow is the most constrained).
- `weaker(a, b)` returns the more-constrained side (closer to HaLow):
  - `weaker(Loopback, Ethernet) = Ethernet`
  - `weaker(Ethernet, HaLow)    = HaLow`
  - `weaker(Loopback, HaLow)    = HaLow`
- The `heterogeneous_links` test now stresses propagation across slow
  inter-zone bridges (the original sylvan intent). Inline assertions in
  both `link.rs` and `tests/heterogeneous_links.rs` updated to match.

The Phase 0.C agent's deviation note flagged this honestly; the post-
landing fix is in the same commit as the rest of Phase 0.C work.

**Post-Phase-0 followup (rename).** A subsequent /review pass flagged
that the name `LinkKind::weaker` reads ambiguously at call sites — a
reader scanning `LinkKind::weaker(a, b)` may guess "weaker constraint"
(i.e., faster side) before reading the doc. The function was renamed
to `LinkKind::bridge_kind(a, b)` in a follow-up commit. Semantics
unchanged; the name now matches its sole use site ("which kind does
the bridge between two zones inherit?").

### Deviation 2 — `unexpected_cfgs` lint registered for `cfg(madsim)`

Workspace `Cargo.toml` gained:

```toml
[workspace.lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(madsim)'] }
```

Without this, `cargo clippy --workspace --all-targets -- -D warnings`
rejects the new `#![cfg(madsim)]` test gates because Rust 1.85's
`unexpected_cfgs` lint is strict by default. The discipline change is
narrow and project-wide — every crate that introduces a custom cfg
declares it here. Documented for the next contributor who adds a cfg
(e.g., `cfg(coverage)`).

### Deviation 3 — `RegressionVector` schema uses raw `[u8; 32]`, not `PubkeyThumbprint`

The bincode round-trip schema in `tests/sim_regression_capture.rs` carries
raw `[u8; 32]` arrays instead of `PubkeyThumbprint`. Two reasons: (a) keeps
`Serialize` / `Deserialize` derives off the framework's identity types
(which `crates/identity/` will own with its own serialization story); (b)
the regression-vector format is meant to be cross-language-readable for
post-hoc analysis, so raw bytes are the right shape. Documented in the
`spec/vectors/sim-regressions/README.md` schema-of-record.

### Phase 0.C surface as landed

- `tests/converge_madsim_scale.rs` (cfg(madsim)) — N=200 deg-32 + N=50 deg-8.
  Both axes assert `elected_root == lex_min(all_thumbs)`. Per the L19
  audit, no per-actor parallel directory; the canonical
  `Arc<HashMap<PubkeyThumbprint, KeySet>>` is one allocation across all
  actors.
- `tests/heterogeneous_links.rs` — 30 nodes split 10/10/10 across
  Loopback/Ethernet/HaLow zones, bridges use `LinkKind::weaker` (corrected
  semantics per Deviation 1). Asserts every link kind appears at least
  once + full-mesh lex-min convergence within a 30-second wall-clock
  budget.
- `tests/sim_regression_capture.rs` (`#[ignore]`) — proves the bincode
  round-trip of `RegressionVector { top_seed, elected_roots }` is stable
  for the regression-vector path.
- `crates/sim-actor/src/link.rs` — `LinkKind::weaker(a, b)` helper added
  (corrected semantics).
- `spec/vectors/sim-regressions/.gitkeep` + `README.md` — directory and
  format schema. CI hook is wired in `.github/workflows/rust.yml`
  test-madsim lane: tee output to `/tmp/madsim-test-output.log`, on
  failure run `dev/capture-madsim-regression.sh` and upload the
  resulting bincode files as a `sim-regressions-{run_id}` artefact.
- `dev/capture-madsim-regression.sh` — bash 3.2-compatible; greps test
  output for `FAIL seed=0x{64-hex}` markers and writes one bincode per
  pinned seed.

### Phase 0 complete

Sim-actor Phase 0 (A + B + C) is closed. The framework can host real
`mesh-routing-core::TreeRunner` at Phase 1 without changes to actor,
aggregator, fleet, transport, or peer types — they remain generic over
`R: TreeRunnerLike`. The Goodbye-protocol invariant (Phase 0.B amendment)
plus the corrected `weaker` lattice (Phase 0.C deviation 1) are the
two semantic anchors that survive into the Phase 1 port. The seed-
regression hook is plumbing-only at Phase 0.C close; an actual failing-
seed capture becomes the first end-to-end exercise when a real test
regresses.
