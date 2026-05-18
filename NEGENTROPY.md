# NEGENTROPY.md — Rust port scoping for Phase 2D

**Status:** scoping draft, 2026-05-17. Resolves the Phase-2D risk row "Negentropy
has no maintained Rust crate" in `ROADMAP §11`. Decision pending: see §9.

## 1. Algorithm summary

Negentropy is a **range-based set-reconciliation (RBSR)** protocol due to Doug
Hoyte ([hoytech/negentropy](https://github.com/hoytech/negentropy)), built on
Aljoscha Meyer's RBSR research. Each participant sorts its records `(timestamp,
id)` ascending, treating the sorted array as a sequence of contiguous *ranges*
delimited by `(upperBound)` markers. Bounds are encoded as a delta-varint
timestamp plus the shortest disambiguating ID prefix (0–32 bytes). The client
sends an initial message covering the universe `[0, ∞)`, partitioned into ~16
buckets, each described by `Skip` (don't care), `IdList(ids)` (small, send
verbatim) or `Fingerprint(digest)` (potentially differing, recurse).

The **fingerprint** is the SHA-256 of `(Σ ids mod 2^256 ‖ varint(n))` truncated
to 16 bytes — an incremental hash so a bucket's fingerprint is the sum of its
children's. On receipt, a peer compares each `Fingerprint` against its own; if
equal, reply `Skip`; if different, sub-split into ~16 sub-buckets (`Fingerprint`
if still large, `IdList` if small). Bucket-tree depth is `O(log_16 n)`, so a
1M-element set with a small diff reconciles in ~5 round-trips. Wire format is a
single version byte (`0x61` for v1) followed by ranges; messages are intrinsically
stateful only on the client (it accumulates `have`/`need` IDs). Convergence is
guaranteed because every `IdList`/`Skip` is a *base case* — non-base recursion
must split, never echo a single full-range `Fingerprint`. A frame-size limit
splits oversized replies across multiple rounds by coalescing trailing ranges
into a `Fingerprint` for re-processing.

## 2. Existing implementations

Surveyed 2026-05-17 against the spec README and crates.io. License column is
"compatible with Apache-2.0" unless noted.

| Lang | Repo | Last activity | License | Status / fit |
|------|------|---------------|---------|--------------|
| **C++** (reference) | `hoytech/negentropy/cpp` | active | MIT | Canonical. Storage: `Vector`, `BTreeMem`, `BTreeLMDB`, `SubRange`. Drives the conformance harness. |
| **JS** (reference) | `hoytech/negentropy/js` | active | MIT | Canonical for the spec README's TS examples; `Vector` storage only. |
| **Rust** | `yukibtc/rust-negentropy` → published as `negentropy` v0.5.0 on crates.io | last commit 2025-09-09; last release 2025-01-31 | MIT | **Faithful port of the C++ reference, MIT, no_std-capable, zero deps, ~613 LoC**. 9 GitHub stars, 730k crates.io downloads (almost entirely from `rust-nostr/nostr-sdk`). Quiet but not abandoned. Owner is the rust-nostr maintainer (`rust-nostr/negentropy`). **The ROADMAP §11 statement "no maintained Rust crate exists" is too strong; restate as "no Apache-2.0 Rust crate with the prudent project's API shape exists."** |
| **Go** | `illuzen/go-negentropy` | low activity, MIT | Passes the C++ conformance harness. Useful as a third reference for byte-equality testing alongside the second-implementation Go work in `reference-impl-go`. |
| **Go (Nostr-specific)** | `fiatjaf.com/nostr/nip77/negentropy` | active | MIT | Tighter to Nostr; less useful as a general reference. |
| **Kotlin** | `vitorpamplona/negentropy-kmp` | active | MIT | Conformance-tested. |
| **C#** | `bezysoftware/negentropy.net` | active | MIT | Conformance-tested. |
| **C bindings** | `hoytech/negentropy/c` | experimental | MIT | Wraps C++. |

WebSearch for "negentropy rust" / "rbsr rust" surfaced no other Rust ports
(2026-05-17). Crates.io `rbsr` is unclaimed.

## 3. Port effort estimate

Person-weeks (one engineer, familiar with Rust + CBOR/COSE work, on Phase 2D
deliverable cadence):

| Workstream | Effort | Notes |
|---|---|---|
| Wire codec (varint, bound, range, fingerprint hash) | **0.5 pw** | dCBOR is *not* used here — Hoyte's varint is base-128 MSB-first, distinct from CBOR varints. Hand-rolled, ~100 LoC + tests. |
| Storage trait + in-memory Vec backend | **0.5 pw** | Trait shape mirrors the C++ `StorageBase`: `size()`, `get_item(i)`, `iterate(begin, end, cb)`, `find_lower_bound(begin, end, &bound)`, `fingerprint(begin, end)`. |
| Protocol core (initial-message construction, reconcile loop, bucket split, frame-size limit) | **1.5 pw** | The recursion is small (~250 LoC in C++) but the boundary cases (empty set, single-element set, identical sets, trailing-Skip coalescing, frame-size mid-range cutoff) earn careful tests. |
| Conformance vectors captured from C++ reference | **0.5 pw** | Drive the C++ harness with seeded RNG (Session::Token); record `(initial-state-A, initial-state-B, message-sequence)` triples; commit as `spec/vectors/negentropy/`. |
| Property tests (quickcheck/proptest: round-trip convergence on arbitrary set pairs) | **0.5 pw** | Convergence + correctness invariants: union of `have_local` and `need_remote` equals symmetric difference. |
| Fuzz suite (cargo-fuzz, `arbitrary` input → `reconcile()`) | **0.5 pw** | Reuse the `fuzz/` layout from `yukibtc/rust-negentropy` as a starting structure. |
| Documentation, rustdoc, README, public API polish | **0.5 pw** | Apache-2.0 boilerplate, deny lints, MSRV pin. |
| Interop test harness against Hoyte's `test/test.pl` | **0.5 pw** | Stdio line harness mirroring `test/cpp/harness.cpp`. |
| **Subtotal** | **5.0 pw** | One engineer, ~1.25 calendar months at sustainable pace. |
| Slack / review iteration (Prudent reviews historically add 25–40%) | **1.5 pw** | L8/L9-style review followups: size caps, truncated-identifier handling, integration tests round-tripping through the public API (L12). |
| **Total** | **6.5 pw** | ~1.6 calendar months for one engineer. |

This fits comfortably inside Phase 2D's 4-month window (months 12–15 per
`ROADMAP §6.2D`); the gate work is convergence at 1k nodes under madsim, which
needs a working crate by week 4–5 of Phase 2D and conformance vectors by week 12.

## 4. Strategy recommendation

Three options:

- **(a) Straight port from TS / fork `yukibtc/rust-negentropy`.** Fastest. The
  existing Rust crate is MIT-licensed, no_std, dep-free, and already passes the
  C++ conformance suite. We could fork, relicense to MIT-or-Apache-2.0 with
  attribution, adopt our API shape, and ship in 1–2 pw. Risk: it carries C++
  idioms (mutable storage references with explicit lifetime, `Storage<'a, T>`
  enum holding `Owned|Borrowed`) that fight Prudent's `madsim`/tokio
  actor-sim ergonomics, and the codec is permissive (varints are decoded
  without explicit size caps — L7 risk).

- **(b) Algorithm-from-spec rebuild.** Cleanest Rust idioms, but every wire-
  format decision is a fresh chance to diverge from C++ byte-for-byte. The
  protocol README is precise but not exhaustive (e.g., the exact bucket-split
  algorithm — "16 buckets" — is mentioned only in `docs/negentropy-protocol-v1.md`
  prose; the C++ reference is the operational spec for split-point selection).
  Risk: byte-divergence caught only at conformance-suite time, late in 2D.

- **(c) Hybrid: protocol from spec, conformance-vectors-from-TS/C++.** Build
  the codec and engine from the V1 spec, but generate locked vectors by
  running the C++ harness over seeded inputs and committing the resulting
  `(input_a, input_b, message_a→b, message_b→a, …)` byte streams as
  `spec/vectors/negentropy/positive/`. The build then has a byte-equality gate
  from day one. We can additionally reference `yukibtc/rust-negentropy` for
  spot-checks on tricky cases (frame-size coalescing, bucket-split tie-breaks)
  without copying code.

**Recommendation: (c).** It matches Prudent's design discipline (L1 CDDL-first
— here, V1-spec-first; L2 strict-subset parser; L5 locked byte-exact vectors;
L7 explicit decode-time caps) and avoids inheriting C++ idioms. The 6.5 pw
estimate in §3 assumes (c). Strategy (a) would be ~2 pw but ships with C++-idiom
debt we'd pay back later anyway when integrating with the `mesh-routing-aem`
actor model and per-tier peer selection (L14).

**Useful Rust crates:**
- **Varint:** hand-written. Hoyte's MSB-first base-128 varint is *not* the
  same as protobuf/LEB128/CBOR varints. Existing crates (`integer-encoding`,
  `leb128`, `unsigned-varint`) all encode LSB-first. ~30 LoC of hand-rolled
  encoder + decoder with explicit `max_bytes` cap (L7).
- **Fingerprint hash:** `sha2` for SHA-256 (already a Prudent workspace dep).
  Big-integer modular addition over `[u8; 32]` is a hand-rolled wrapping
  add-with-carry over 4×u64 limbs; existing crates (`num-bigint`, `crypto-bigint`)
  are overkill for the single primitive needed.
- **Buffer management:** `Bytes` from `bytes` crate for zero-copy message
  parsing, *or* plain `&[u8]` cursor — the messages are small (≤64 KB per
  `MESH_ROUTING §6.4`) so the ergonomic win of `bytes` may not justify the
  dependency in a leaf crate.
- **Tree library:** none needed. The bucket tree is implicit in the sorted
  storage; there is no persistent tree to maintain.
- **xxhash / siphash:** **not used.** Negentropy's fingerprint is
  spec-mandated SHA-256-truncated-to-128 over modular sum. Swapping in
  siphash would break wire-compatibility. (Note: the user prompt's
  `Fingerprint` trait suggestion is misleading on this front — the fingerprint
  algorithm is fixed by the V1 spec. A pluggable fingerprint trait is useful
  only as a *testing* hook for property tests over alternative hash functions,
  not as a deployment toggle.)
- **Async:** none. Negentropy is a pure-CPU `(message, state) → (message, state)`
  transition. `mesh-routing-aem` owns the I/O; this crate is sync, sans-I/O.

## 5. Public API shape

Synchronous, sans-I/O, `no_std + alloc` friendly. The engine returns next-
message bytes; the *caller* owns transport. This shape is the
`mesh-routing-aem` integration point.

```rust
//! Negentropy V1 set reconciliation — pure protocol core, no I/O.

#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
use alloc::vec::Vec;

/// 32-byte record identifier.
pub type Id = [u8; 32];

/// A record: ordering key plus identifier.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct Item { pub timestamp: u64, pub id: Id }

/// Storage backend. Implementors guarantee sorted iteration.
/// Trait-shape mirrors C++ reference's `StorageBase`.
pub trait Storage {
    fn size(&self) -> usize;
    fn get_item(&self, idx: usize) -> Item;
    /// Iterate items in `[begin, end)` of the sorted vector.
    fn iterate(&self, begin: usize, end: usize, cb: &mut dyn FnMut(Item, usize) -> bool);
    fn find_lower_bound(&self, begin: usize, end: usize, bound: &Bound) -> usize;
    /// Sum-of-IDs (mod 2^256) ‖ SHA-256 ‖ truncate-16.
    fn fingerprint(&self, begin: usize, end: usize) -> Fingerprint;
}

/// In-memory `Vec<Item>` backed implementation of [`Storage`].
pub struct VecStorage { /* … */ }
impl VecStorage {
    pub fn new() -> Self;
    pub fn insert(&mut self, item: Item) -> Result<(), Error>;
    pub fn seal(&mut self);                       // sort + dedup; required before use
}
impl Storage for VecStorage { /* … */ }

/// Bound = (encoded-timestamp, variable-length ID prefix).
pub struct Bound { /* … */ }

pub struct Fingerprint(pub [u8; 16]);

#[non_exhaustive]
pub enum Error {
    FrameSizeTooSmall,            // < 4096 except for 0 (unlimited)
    FrameSizeTooLarge,            // > MESH_ROUTING §6.4 cap (64 KB)
    NotInitiator,                 // reconcile() called before initiate()
    AlreadyInitiated,
    UnsupportedVersion { highest_local: u8, remote: u8 },
    Truncated,                    // wire buffer ended mid-field
    InvalidVarint,                // varint > 10 bytes (overflow cap, L7)
    OversizedPrefix,              // ID prefix length > 32
    OversizedIdList { len: usize },    // L7: count cap per IdList
    OversizedRange { bytes: usize },   // L7: total range-payload cap
}

pub struct Reconciler<S: Storage> {
    storage: S,
    frame_size_limit: u64,        // 0 = unlimited (subject to peer cap)
    is_initiator: bool,
    /* delta-varint state, etc. */
}

impl<S: Storage> Reconciler<S> {
    /// Construct. `frame_size_limit` is 0 or ≥ 4096. Hard upper bound enforced
    /// at `reconcile()` time, not here, to keep `no_std` deployments flexible.
    pub fn new(storage: S, frame_size_limit: u64) -> Result<Self, Error>;

    /// Build initial client message. Sets `is_initiator = true`.
    pub fn initiate(&mut self) -> Result<Vec<u8>, Error>;

    /// Process an inbound message; produce reply (or report `Done`).
    pub fn reconcile(&mut self, msg: &[u8]) -> Result<Outcome, Error>;

    pub fn storage(&self) -> &S;
    pub fn storage_mut(&mut self) -> &mut S;
}

#[non_exhaustive]
pub enum Outcome {
    /// Continue: send `reply` to the peer; meanwhile process discovered IDs.
    /// `have` and `need` may be reported across multiple `NeedRound`s when a
    /// frame-size limit is in effect (callers must de-duplicate per spec).
    NeedRound { reply: Vec<u8>, have: Vec<Id>, need: Vec<Id> },
    /// Reconciliation complete; `have`/`need` are the final delta sets.
    Done { have: Vec<Id>, need: Vec<Id> },
    /// Server-side protocol-version downgrade response: peer cannot speak our
    /// version and replied with a single byte = `highest_supported_version`.
    VersionDowngrade { peer_highest: u8 },
}
```

**Design notes:**
- `no_std + alloc` is feasible because the V1 wire format requires only
  `Vec<u8>` buffer growth and `BTreeSet`/`HashSet` for IDs (alloc only).
  Gate `HashSet` on `feature = "std"`, fall back to `BTreeSet` otherwise —
  mirrors the existing `yukibtc/rust-negentropy` approach.
- **Sync, not async.** The reconciler is a pure transition function. Async is
  the caller's problem (`mesh-routing-aem` runs each `Reconciler` inside a per-
  peer actor under tokio or madsim per L18).
- **Allocation strategy:** every call to `reconcile()` returns a freshly-
  allocated `Vec<u8>`. For Phase-2D scale (1k nodes, 30-s anti-entropy
  interval, ≤64 KB per round), this is well under `mesh-routing-aem`'s
  allocator budget. A `BytesMut`-based zero-copy variant is a v0.2 follow-up
  if profiling demands.
- **Why no `Fingerprint` trait.** The fingerprint algorithm is wire-format-
  fixed. Exposing it as a trait invites callers to break interop. Testing
  hooks belong in `#[cfg(test)]` modules, not the public surface.
- **Why expose `Bound`.** It's part of the conformance-vector schema (CDDL
  fragment `bound.cddl` per `MESH_ROUTING §10.1` will reference it).

## 6. Locked conformance vectors (L5)

Captured by running the C++ reference harness (`hoytech/negentropy/test/`) over
seeded RNG inputs and storing `(seed, side_A_items, side_B_items, transcript)`
tuples. Format: dCBOR per L1/L3 — `bstr .size N` for each byte field.

Vector capture procedure:
1. Clone `hoytech/negentropy` at the V1-frozen commit (capture the commit hash
   in `spec/vectors/negentropy/VERSION`).
2. Extend `test/cpp/harness.cpp` with a `--dump-transcript` flag emitting
   newline-delimited base16 messages.
3. Run with `Session::Token` seeded RNG over the parameter matrix below.
4. Wrap each transcript in the dCBOR envelope and commit.

**Positive vectors (~20):**

| ID | Scenario | Notes |
|----|----------|-------|
| pos-001..004 | Identical sets (sizes 0, 1, 100, 10000) | Single-round termination |
| pos-005..008 | Client missing N items (N = 1, 10, 100, 1000) | Single-round to ≤3 rounds |
| pos-009..012 | Server missing N items | Symmetric |
| pos-013..016 | Both missing items, balanced (sym-diff = 10, 100, 1000, 5000) | Multi-round |
| pos-017 | Frame-size limit 4096 forcing 10+ rounds | L7 sanity: bound respected |
| pos-018 | Equal-timestamp records, ID-prefix disambiguation | Exercises `Bound.idPrefix` |
| pos-019 | Record at the `u64::MAX - 1` boundary | Infinity-adjacent |
| pos-020 | Empty initial message acceptance (server case) | Terminating-Skip |

**Negative vectors (~10):**

| ID | Scenario |
|----|----------|
| neg-001 | Wrong protocol version byte (`0x60`, `0x62`, `0xff`) — expect `VersionDowngrade` |
| neg-002 | Truncated mid-varint (1, 2, 9 byte buffer) — expect `Truncated` |
| neg-003 | Varint with 11+ continuation bytes — expect `InvalidVarint` (L7) |
| neg-004 | `IdList` whose declared length exceeds remaining buffer — expect `Truncated` |
| neg-005 | `IdList` with > 1000 items (cap exhausted) — expect `OversizedIdList` (L7) |
| neg-006 | `Bound.idPrefix` length > 32 — expect `OversizedPrefix` |
| neg-007 | Range payload total > 64 KB — expect `OversizedRange` (L7, MESH_ROUTING §6.4) |
| neg-008 | Reverse-ordered ranges (upper-bound decreasing) — expect protocol error |
| neg-009 | Two ranges with identical upper bound — expect protocol error |
| neg-010 | `reconcile()` called before `initiate()` — expect `NotInitiator` |

Each vector is exercised by both directions: server-receives-from-client
*and* client-receives-from-server.

## 7. Standalone open-source positioning

**Crate name.** `negentropy` is taken by `yukibtc` / `rust-nostr`. Options:

| Name | Pro | Con |
|------|-----|-----|
| `negentropy-rs` | Convention-matching, descriptive | Many packages on crates.io with `-rs` suffix; some communities mildly discourage |
| **`rbsr`** | Unclaimed; algorithm-true (Range-Based Set Reconciliation); cleaner namespace; doesn't sound like a competitor to `negentropy` | Acronym is opaque to first-time readers; needs strong README opening |
| `negentropy2` | Awkward and adversarial to the existing crate |
| `prudent-negentropy` | Clearly project-scoped, no name conflict | Implies internal use; harder to position as a community deliverable |

**Recommendation: `rbsr`** as the published name, with `negentropy` in the
crate description and README opening so SEO surfaces it. README leads with
"`rbsr` — Range-Based Set Reconciliation, an Apache-2.0 Rust implementation of
the Negentropy V1 protocol (Hoyte 2023)." This positions it as the
algorithm-true crate, not as a fork of an existing crate; community discovery
remains intact.

**Repository.** Start inside `crates/rbsr/` of the prudent workspace so the
two-implementation gate (`ROADMAP §10.3`) drives the surface from day one.
After Phase-2D exit, extract to `github.com/prudent/rbsr` as a standalone repo
with prudent vendored as a downstream consumer. Rationale: extraction is
mechanical once the crate is stable; pre-extraction it benefits from being in
the same workspace as `codec-cbor`, `crypto-primitives`, and the conformance
harness. The first standalone-repo release happens with prudent v0.2 (Phase-2D
exit), not with the first internal commit.

**License.** Apache-2.0 (matches Prudent crate-family convention, project
default). MIT is the Hoyte-reference license; Apache-2.0 is compatible with
MIT (one-way: we can depend on MIT code from Apache-2.0 code). Dual-license
as `Apache-2.0 OR MIT` to maximise downstream compatibility (the standard
Rust convention) — both files in `LICENSE-APACHE` and `LICENSE-MIT`. Attribute
Doug Hoyte's reference implementation in `README.md` and `NOTICE`:

> This crate implements the Negentropy V1 protocol designed by Doug Hoyte
> (https://github.com/hoytech/negentropy, MIT-licensed). Wire format and
> conformance vectors are byte-compatible with Hoyte's C++ reference at
> commit `<pinned-hash>`.

**Naming considerations vs Hoyte.** `rbsr` avoids "Negentropy" in the crate
name; this is deliberate. The Negentropy *protocol* is Hoyte's work; the
*crate* is a Rust artifact named for the algorithm class. Hoyte's spec README
lists existing implementations; we should open a PR adding `rbsr` to the
list after first release.

**Standalone vs internal: bottom line.** Build inside `crates/rbsr/`, publish
to crates.io from there at Phase-2D exit (week 16 of Phase 2 roughly), extract
to a standalone GitHub repo at v0.2 once the API is settled. Day-one extraction
optimises for community visibility we don't yet have; week-16 extraction
optimises for an API that survived the actor-sim and conformance gates. The
latter is the right trade.

## 8. Risks and mitigations

| Risk | Mitigation |
|------|------------|
| Bucket-split tie-breaks diverge from C++ reference, breaking byte-equality | Capture vectors at the C++ commit hash; treat divergence as a bug in our split function; reference `yukibtc/rust-negentropy` for the operational pattern (not the code) |
| Varint encoding off-by-one (MSB-first vs LSB-first) | Locked vectors for every varint boundary (0, 127, 128, 16383, 16384, …, u64::MAX) before any protocol-level work |
| Frame-size coalescing logic produces messages slightly different from C++ | Conformance vectors include several frame-size-limited transcripts |
| Hoyte freezes V2 protocol mid-Phase-2D | V1 is the only specced wire format; V2 would be a separate codepath. Track the upstream repo monthly |
| Yukibtc's `negentropy` crate gets a flurry of activity and converges to our API | Net positive; we can vendor downstream if useful or coordinate. Either way Apache-2.0 dual-license keeps options open |

## 9. Decision summary

The recommended path:
- **Strategy (c) hybrid** — protocol from V1 spec, conformance vectors from
  Hoyte's C++ reference, spot-check against `yukibtc/rust-negentropy`.
- **6.5 person-weeks** total effort, comfortably inside Phase 2D.
- **Crate name `rbsr`**, Apache-2.0 OR MIT dual-licensed, attribution to Hoyte.
- **Develop in `crates/rbsr/` of the prudent workspace**, extract to a
  standalone `@prudent/rbsr` GitHub repo at prudent v0.2 (Phase-2D exit).
- **Open-source positioning matters from day one** — Apache-2.0 license,
  Hoyte's reference cited, conformance vectors captured against C++. Phase-2D
  exit is the publication point; pre-exit is a flag for not-yet-stable API.

After Phase-2D exit, update `ROADMAP §11` to remove the Negentropy risk row,
or repoint it to "`rbsr` v0.x API stabilisation; v1.0 freeze gated on
two-implementation byte-equality per `MESH_ROUTING §10.3`."

---

## Appendix: proposed Cargo.toml

```toml
[package]
name = "rbsr"
version = "0.1.0"
edition = "2021"
rust-version = "1.75"          # in line with prudent workspace MSRV
description = "Range-Based Set Reconciliation — Rust implementation of the Negentropy V1 protocol"
authors = ["The Prudent contributors <contact@prudent.rs>"]
license = "Apache-2.0 OR MIT"
repository = "https://github.com/prudent/rbsr"
homepage = "https://prudent.rs/rbsr"
documentation = "https://docs.rs/rbsr"
readme = "README.md"
keywords = ["set-reconciliation", "negentropy", "rbsr", "anti-entropy", "sync"]
categories = ["algorithms", "data-structures", "network-programming", "no-std"]
exclude = ["fuzz/", "benches/data/"]

[features]
default = ["std"]
std = []
# Locked-vector conformance harness; depends on serde for vector deserialisation.
conformance = ["dep:serde", "dep:serde_bytes", "dep:dcbor"]
# Property + fuzzable arbitrary impls.
arbitrary = ["dep:arbitrary"]

[dependencies]
sha2 = { version = "0.10", default-features = false }
# zeroize is pulled in by prudent-workspace policy (L10) for any future
# secret-bearing buffers; currently the codec holds no secret material, so
# this is a forward-looking pin rather than a present requirement.
zeroize = { version = "1.8", default-features = false, optional = true }
serde = { version = "1", default-features = false, features = ["derive", "alloc"], optional = true }
serde_bytes = { version = "0.11", default-features = false, optional = true }
dcbor = { version = "0.20", default-features = false, optional = true }
arbitrary = { version = "1", optional = true, features = ["derive"] }

[dev-dependencies]
proptest = "1"
hex = "0.4"
serde_json = "1"
criterion = { version = "0.5", features = ["html_reports"] }

[[bench]]
name = "reconcile"
harness = false

[[example]]
name = "reconcile-vec"

[package.metadata.docs.rs]
all-features = true
rustdoc-args = ["--cfg", "docsrs"]

[lints.rust]
unsafe_code = "forbid"
missing_docs = "warn"
unreachable_pub = "warn"
unused_must_use = "deny"

[lints.clippy]
pedantic = { level = "warn", priority = -1 }
module_name_repetitions = "allow"
missing_errors_doc = "allow"

[profile.release]
lto = "fat"
codegen-units = 1
panic = "abort"
```
