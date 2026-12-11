# REKOR_V2.md — Rust client for Sigstore Rekor v2 (Phase 1A)

**Current protocol:** [ADR-0091](decisions/ADR-0091-content-bound-private-transparency.md) and *Prudent Admission* §3.4 supersede this historical scoping draft's entry formats, embedded receipts and submission plan. The implementation uses stable Rekor v2.4.9 `hashedrekord` 0.0.2 with private content commitments, an independent Ed25519ph anchor and detached receipts. Complete consistency/tile/witness/freshness integration remains #14; this draft is not evidence that those gates are implemented.

**Status:** scoping draft, 2026-05-17. Resolves the at-risk row "Rekor v2"
in `DEPENDENCIES.md §1.E` and the Phase-1A deliverable `transparency` crate
in `ROADMAP §5.1`. Decision summary in §9. **This is a commitment to build,
not a feasibility study.**

## 1. Protocol summary

Rekor v2 is the tile-backed successor to the Trillian-backed Rekor v1
([sigstore/rekor-tiles](https://github.com/sigstore/rekor-tiles), GA Feb 2026,
v2.2.1, Apache-2.0). It is implemented atop the Tessera tiled-log library and
exposes a deliberately small RPC surface, defined in
`api/proto/rekor/v2/rekor_service.proto`:

```proto
service Rekor {
  rpc CreateEntry      (CreateEntryRequest)        returns (TransparencyLogEntry);
  rpc GetTile          (TileRequest{L, N})         returns (google.api.HttpBody);
  rpc GetEntryBundle   (EntryBundleRequest{N})     returns (google.api.HttpBody);
  rpc GetCheckpoint    (google.protobuf.Empty)     returns (google.api.HttpBody);
}
```

The HTTP gateway is OpenAPI-described (`docs/openapi/rekor/v2/`). The single
mutation endpoint is `POST /api/v2/log/entries`. Only two entry types are
supported: `hashedrekord` (artifact signatures) and `dsse` (in-toto
attestations). Search, signed timestamps, and the legacy entry types
(`intoto`, `rekord`, `helm`, `tuf`, `rfc3161`, `jar`, `rpm`, `cose`, `alpine`)
are gone — search moves to a dedicated verifiable index service, and
timestamps to a dedicated TSA.

The proof model is the load-bearing change. Rekor v1 served per-entry
inclusion and consistency proofs as JSON responses; v2 publishes the Merkle
tree as **tiles** per the [C2SP tlog-tiles
spec](https://github.com/C2SP/C2SP/blob/main/tlog-tiles.md) and clients
reconstruct proofs locally. Concretely:

- **Tiles** are 256-hash (8,192-byte) concatenations of consecutive Merkle
  tree hashes at a fixed level `L` (0 = leaves, up to 63). Rightmost tiles
  at the current tree size may be partial (1-255 hashes, served at
  `tile/<L>/<N>.p/<W>`).
- **Entry bundles** at `tile/entries/<N>[.p/<W>]` are big-endian
  uint16-length-prefixed sequences of the level-0 entries themselves.
- The **checkpoint** at `checkpoint` is a C2SP signed-note (see
  [tlog-checkpoint](https://github.com/C2SP/C2SP/blob/main/tlog-checkpoint.md)):
  `<origin>\n<tree_size>\n<base64(root_hash)>\n` followed by a blank line and
  one or more `— <key_name> <base64(sig)>` lines. The signature is over the
  body bytes; unknown signatures MUST be ignored (this is how witness
  cosignatures and key rotation land non-disruptively).
- **Inclusion proof** for entry index `i` against tree size `N` is computed
  client-side per RFC 6962 §2.1.1 by fetching the level-0 tile containing
  the entry plus the higher-level tiles along the path to the root. A
  100M-entry tree needs ≤ 4 tile fetches per proof; tiles are content-
  addressed and aggressively cacheable.
- **Consistency proof** between sizes `N1 < N2` is computed similarly from
  level-≥0 tiles, again RFC 6962 §2.1.2.

The Signed Tree Head (STH) that `ADMISSION §3.4` references is, in v2
terminology, the checkpoint body: `(origin, tree_size, root_hash)` plus the
log key's signature. The `STHRef` shape in `transparency_proof` maps cleanly
to checkpoint fields; the wire encoding we ship is dCBOR (per `L1`/`L3`),
not the signed-note text, because the VC embedding is binary CBOR. We MUST
verify against the original signed-note bytes — round-tripping through dCBOR
and re-signing would break the log's signature.

## 2. Existing implementations

Surveyed 2026-05-17 against crates.io and GitHub.

| Lang | Repo / crate | Last activity | License | Status / fit |
|------|--------------|---------------|---------|--------------|
| **Go** (reference) | `github.com/sigstore/rekor-tiles` | active (v2.2.1, 2026-02-19) | Apache-2.0 | Canonical server + Go client. The `pkg/client` directory is the source of truth for HTTP shapes. |
| **Go** (proof math) | `github.com/transparency-dev/tessera/client` | active | Apache-2.0 | Tile-based proof construction reference Tessera ships for clients. |
| **Rust** (sigstore-rs, official) | `sigstore-rs` 0.13.0 (`src/rekor/`) | active | Apache-2.0 | **v1 only.** `apis/` + `models/`, OpenAPI-generated. No v2 work in issues or PRs as of 2026-05-17. |
| **Rust** (prefix-dev) | `sigstore-rekor` 0.7.0 (workspace at `prefix-dev/sigstore-rust`) | active (2026-05-13) | Apache-2.0 | **Partial v2.** `RekorClient::create_entry_v2()` + `create_dsse_entry_v2()` POST to `/api/v2/log/entries`; `HashedRekordV2` / `DsseEntryV2` body types; **converts v2 responses to v1 `LogEntry`** for caller compatibility. **Does NOT fetch checkpoints, does NOT fetch tiles, does NOT verify inclusion proofs.** `sigstore-merkle` sibling crate ships RFC 6962 `verify_inclusion_proof` + `verify_consistency_proof` against hash arrays, but no tile fetching. ~127k recent downloads, async/tokio/reqwest. |
| **Rust** (Cloudflare azul) | `tlog_tiles` 0.2.0, `signed_note` 0.2.0, `static_ct_api` 0.2.0 | 2025-04-18 | BSD-3-Clause | **Underlying primitives.** Sans-I/O implementations of C2SP tlog-tiles, tlog-checkpoint, signed-note. `tile`, `tlog`, `checkpoint` modules. Built for Cloudflare's CT log (Static CT API), not Rekor — but the C2SP layer is identical. License is BSD-3-Clause, compatible with Apache-2.0 (one-way). |
| **Rust** (trailofbits) | `trailofbits/sigstore-apis` | 2024-04-24 (v0.1.2) | Apache-2.0 | Progenitor-generated v1 client. Effectively dormant; not a basis for v2. |
| **Python** | `sigstore/sigstore-python` | active | Apache-2.0 | Has v2 support per the Rekor v2 GA blog post. |
| **Java** | `sigstore/sigstore-java` | active | Apache-2.0 | Ditto. Useful cross-reference. |
| **JS / Ruby** | none yet | — | — | "Forthcoming" per Rekor v2 GA announcement. |

**Conclusion.** The Rust ecosystem already has the pieces but not a
client-grade composition: prefix-dev's `sigstore-rekor` handles submission,
Cloudflare's `tlog_tiles` + `signed_note` handle the tile-and-checkpoint
math, and `sigstore-merkle` handles RFC 6962. **No single crate ships a
complete v2 read-and-verify path (checkpoint fetch → tile fetch → proof
reconstruction → inclusion verification against checkpoint).** That is the
gap our crate fills.

This is a meaningful update to `DEPENDENCIES.md §1.E`: the gap is narrower
than "no Rust v2 client" — it is "no Rust v2 client that does tile-based
proof verification." The submission half is already shipped.

## 3. Contribution strategy

Three options:

- **(a) Standalone crate `rekor-tiles-rs`** under `@prudent`, depending on
  `tlog_tiles` + `signed_note` + `sigstore-rekor` (for submission types
  only) + `sigstore-merkle` (RFC 6962). Composes the missing read-and-
  verify path. Upstream PR to `sigstore-rs` or `prefix-dev/sigstore-rust`
  once API has stabilised (Phase-1A exit).
- **(b) Direct PR to `prefix-dev/sigstore-rust`** adding `sigstore-rekor-v2`
  (or extending `sigstore-rekor` with `RekorTilesClient`). Highest
  ecosystem-integration value; constrained by their cadence and API
  decisions.
- **(c) Direct PR to `sigstore/sigstore-rs`** (the official one) at
  `src/rekor/v2/`. Highest visibility; but the official crate is at v0.13.0
  and has zero v2 commits, suggesting maintainer attention is elsewhere.

**Recommendation: (a)**, with explicit fall-through to (b) at Phase-1A exit.

Reasoning:

1. **Velocity.** We need a working client at Phase-1A week 1; we cannot
   wait on maintainer review cycles for the first cut.
2. **API surface uncertainty.** `ADMISSION §3.4` STH-cache rules and the
   `DisasterBatch` envelope (§8.4) impose application-layer requirements
   (monotonic STH advance, 30-day Disaster Mode cache window) that neither
   prefix-dev nor sigstore-rs would accept upstream as written — they are
   prudent-specific. We need a crate where the cache layer is our own.
3. **Dependency-graph leverage.** Both `tlog_tiles` (BSD-3) and
   `sigstore-merkle` (Apache-2.0) are dependable; building on them is
   weeks of work, not months.
4. **Upstream-friendly PR after stabilisation.** Standing up
   `rekor-tiles-rs` for two months, then proposing the read-and-verify
   surface to prefix-dev as a sibling crate or module extension, is a
   strictly easier PR conversation than "here is a 5k-line drop into your
   workspace, please merge."
5. **Two upstream targets, not one.** prefix-dev is the more active
   downstream (127k recent downloads vs the official crate's distribution
   inside a larger sigstore-rs surface). Prefix-dev is the higher-impact
   PR target; sigstore-rs is the higher-status one. (a) lets us approach
   both.

Crate name: `rekor-tiles-rs` (see §7). Repository inside `crates/transparency/`
of the prudent workspace per `ROADMAP §3`; extracted to
`github.com/prudent/rekor-tiles-rs` at Phase-1A exit. License Apache-2.0 OR
MIT to match Rust convention and ease downstream adoption.

## 4. Public API shape

Async-first, tokio-default, with a sans-I/O verification core and an
HTTP-bearing client that composes it. The split mirrors `tlog_tiles`
(sans-I/O) and lets us run verification in actor-sim under madsim (`L18`).

```rust
//! rekor-tiles-rs — Rekor v2 (tile-backed) client + STH-cached verifier.

use url::Url;
use tlog_tiles::{checkpoint::Checkpoint, tile::{Tile, TileCoord}};
use signed_note::{Note, NoteVerifier};

/// 32-byte log identifier: SHA-256 of the log's public-key DER.
pub type LogId = [u8; 32];

/// A signed checkpoint (the v2 spelling of `STH`). Wraps a C2SP signed-note
/// alongside its parsed body; both are retained so verifiers re-check
/// signatures against the original bytes (re-encoding would break sigs).
#[derive(Clone)]
pub struct SignedCheckpoint {
    pub origin: String,          // log shard URL, e.g. "log2025-1.rekor.sigstore.dev"
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    pub timestamp_ms: u64,       // from optional extension line if present; else fetch-time
    pub raw: Vec<u8>,            // canonical signed-note bytes — for re-verification
    pub signatures: Vec<NoteSignature>,  // includes unknown signatures (ignored at verify)
}

/// Inclusion proof reconstructed from level-≥0 tiles per RFC 6962 §2.1.1.
#[derive(Clone, Debug)]
pub struct InclusionProof {
    pub log_index: u64,
    pub tree_size: u64,          // size at which the proof is anchored
    pub hashes: Vec<[u8; 32]>,   // path from leaf to root
}

/// Consistency proof reconstructed per RFC 6962 §2.1.2.
#[derive(Clone, Debug)]
pub struct ConsistencyProof {
    pub old_size: u64,
    pub new_size: u64,
    pub hashes: Vec<[u8; 32]>,
}

/// An entry as canonically encoded for hashing into the log's leaves.
/// Mirrors `sigstore-rekor`'s `HashedRekordV2` / `DsseEntryV2`; we re-export
/// rather than re-define to keep submission-side byte equality.
pub use sigstore_rekor::{HashedRekordV2, DsseEntryV2};

#[derive(Clone, Debug)]
pub enum Entry { HashedRekord(HashedRekordV2), Dsse(DsseEntryV2) }

#[derive(Clone, Debug)]
pub struct SubmittedEntry {
    pub log_index: u64,
    pub uuid: [u8; 32],
    pub canonical_leaf_hash: [u8; 32],
    /// The checkpoint the server quoted at submission. Verifiers may want
    /// to anchor against a *fresher* checkpoint via `consistency_proof`.
    pub inclusion_proof: InclusionProof,
    pub checkpoint: SignedCheckpoint,
}

/// Pure verifier — no I/O. Used wherever the runtime owns I/O (madsim
/// actor-sims, embedded contexts with `--no-default-features`, downstream
/// consumers like `disaster::DisasterBatch` reconciliation).
pub mod verify {
    /// Verify an inclusion proof against a checkpoint's `root_hash`.
    /// Returns `Ok(())` iff `entry_hash` at `proof.log_index` in a tree of
    /// `proof.tree_size` yields `checkpoint.root_hash` under RFC 6962.
    pub fn inclusion(
        proof: &super::InclusionProof,
        checkpoint: &super::SignedCheckpoint,
        entry_hash: &[u8; 32],
    ) -> Result<(), super::Error>;

    /// Verify a consistency proof: that `new` is an append-only extension
    /// of `old`.
    pub fn consistency(
        proof: &super::ConsistencyProof,
        old: &super::SignedCheckpoint,
        new: &super::SignedCheckpoint,
    ) -> Result<(), super::Error>;

    /// Verify the C2SP signed-note signature(s) on a checkpoint against a
    /// known log key. Unknown signatures are silently ignored per spec.
    pub fn checkpoint_signature(
        checkpoint: &super::SignedCheckpoint,
        verifier: &dyn signed_note::NoteVerifier,
    ) -> Result<(), super::Error>;
}

/// Monotonic STH cache per `ADMISSION §3.4`.
pub trait STHCache: Send + Sync {
    fn latest(&self, log: &LogId) -> Option<SignedCheckpoint>;
    /// Advance the cached STH. Rejects non-monotonic updates
    /// (`new.tree_size < cached.tree_size`).
    fn advance(&self, log: &LogId, new: SignedCheckpoint) -> Result<(), Error>;
}

/// In-memory `STHCache` with the spec's 24h-nominal / 30d-disaster freshness
/// rules. Disaster Mode is signalled out-of-band (the cache itself doesn't
/// observe partitions).
pub struct MemorySTHCache { /* … */ }

#[non_exhaustive]
pub enum Error {
    Http(reqwest::Error),
    Checkpoint(signed_note::Error),
    UnknownLogKey { log_id: LogId },
    UnsupportedSignature { algorithm: u8 },
    InclusionProofFailed,
    ConsistencyProofFailed,
    NonMonotonicAdvance { cached: u64, attempted: u64 },
    StaleCheckpoint { age_secs: u64, max_age_secs: u64 },
    TileFetchFailed { level: u32, index: u64 },
    OversizedTile { bytes: usize },          // L7: explicit decode cap
    OversizedEntryBundle { bytes: usize },   // L7
    OversizedCheckpoint { bytes: usize },    // L7
    MalformedTile,
    MalformedEntryBundle,
    NotInLog,
    SubmissionFailed { status: u16, body: String },
}

pub struct RekorV2Client { /* http + log key + STH cache */ }

pub struct RekorV2ClientBuilder { /* … */ }

impl RekorV2Client {
    pub fn builder() -> RekorV2ClientBuilder;

    /// Connect to a log. `log_key` is the issuance-time pinned public key;
    /// at runtime the client verifies the checkpoint signature against it.
    /// `cache` defaults to `MemorySTHCache` if not supplied via the builder.
    pub fn new(endpoint: Url, log_id: LogId, log_key: VerifyingKey) -> Self;

    /// POST `/api/v2/log/entries`. Returns the server's quoted inclusion
    /// proof + checkpoint. The caller should immediately persist these as
    /// the VC's `transparency_proof` per `ADMISSION §3.4`.
    pub async fn submit(&self, entry: &Entry) -> Result<SubmittedEntry, Error>;

    /// GET `checkpoint`. Verifies signature against pinned log key. On
    /// success advances the STH cache monotonically; on cache regression
    /// returns `NonMonotonicAdvance`.
    pub async fn get_checkpoint(&self) -> Result<SignedCheckpoint, Error>;

    /// Fetch the level-`L` tile at index `N`, partial-tile variant if `width`
    /// is `Some(w)` (`w` in 1..=255). Tiles are validated for length
    /// (`L7`: explicit byte cap) before being returned to the caller.
    pub async fn get_tile(&self, level: u32, index: u64, width: Option<u8>)
        -> Result<Tile, Error>;

    /// Fetch the entry bundle at index `N` (partial if `width` is `Some`).
    pub async fn get_entry_bundle(&self, index: u64, width: Option<u8>)
        -> Result<Vec<Vec<u8>>, Error>;

    /// Convenience: fetch the tiles necessary to construct an inclusion
    /// proof for `log_index` against the current checkpoint, reconstruct
    /// the proof, verify it, and return it.
    pub async fn inclusion_proof(&self, log_index: u64)
        -> Result<(InclusionProof, SignedCheckpoint), Error>;

    /// Convenience: fetch the tiles necessary to construct a consistency
    /// proof between `old` (typically the cached STH) and the current
    /// checkpoint, reconstruct it, verify it, and return it. Advances cache
    /// on success.
    pub async fn consistency_to_latest(&self, old: &SignedCheckpoint)
        -> Result<(ConsistencyProof, SignedCheckpoint), Error>;
}
```

**Design notes.**

- **Async-first; no sync wrapper.** All downstream consumers (`credentials`,
  `disaster`, `admission-core`) are tokio actors. A blocking facade is
  feasible (`tokio::runtime::Handle::block_on`) if a non-async consumer
  surfaces; we will add it on demand, not speculatively (`L11`: avoid
  surface that drifts from real callers).
- **`no_std` is not realistic for the I/O client.** `reqwest`, `rustls`,
  and `tokio` are firmly std. The **verification core** (`verify::*`,
  proof reconstruction logic, signed-note parsing via `signed_note`) IS
  no_std + alloc; this matters because the `disaster` crate must verify
  retroactively-submitted batches in environments that may have lost
  general HTTP connectivity. Gate I/O behind `feature = "client"` (default
  on); leave `verify::*` always available.
- **Allocation strategy.** Tile data is fixed-size (8,192 bytes full,
  ≤ 8,192 partial); entry bundles can be megabytes. Submission for a
  `DisasterBatch` per `ADMISSION §8.4` is the largest case — log entries
  for a 30-day disaster round at a 1k-member Site might bundle to 10-30 MB.
  We will **stream entry bundles** via `Bytes` / `bytes::BytesMut`
  rather than collecting into a single `Vec`. Tiles fit in stack-bounded
  buffers.
- **Backpressure.** Tile fetches for a deep inclusion-proof reconstruction
  parallelise to ≤ `ceil(log_2(tree_size) / 8)` requests; bound concurrency
  via `tokio::sync::Semaphore` (default 4 in the builder, configurable).
- **Re-export from `sigstore-rekor`.** We deliberately do NOT re-implement
  `HashedRekordV2` / `DsseEntryV2`. Prefix-dev already canonicalises them
  and has the byte-equal mass; reimplementing risks Phase-1A two-
  implementation gate failure (`ROADMAP §5.1.1A` "byte equality on every
  credential type"). The Cargo dep is on `sigstore-rekor` with
  `default-features = false`.

## 5. Effort estimate

Per `NEGENTROPY.md §3` cadence (one engineer, Prudent review discipline).

| Workstream | Effort | Notes |
|---|---|---|
| HTTP client + endpoint plumbing (POST entry, GET checkpoint, GET tile, GET entry bundle) | **0.5 pw** | reqwest + serde; mechanical because the OpenAPI is already canonical. |
| Checkpoint parsing + signature verification | **0.3 pw** | Delegate to `signed_note` crate; thin wrapper for our `SignedCheckpoint` shape. |
| Tile + entry-bundle parsing with size caps (`L7`) | **0.5 pw** | Delegate to `tlog_tiles::tile`; add decode-time caps for `OversizedTile`, `OversizedEntryBundle`, `OversizedCheckpoint`. |
| RFC 6962 inclusion-proof reconstruction from tiles | **1.0 pw** | The Go Tessera reference (`transparency-dev/tessera/client`) is the operational spec. Math is well-trodden but the tile-coordinate arithmetic (partial tiles, level mapping) has fiddly off-by-ones. |
| RFC 6962 consistency-proof reconstruction from tiles | **0.5 pw** | Same shape; benefits from the inclusion-proof scaffolding. |
| STH cache trait + `MemorySTHCache` with monotonic-advance + freshness rules per `ADMISSION §3.4` | **0.5 pw** | Disaster Mode signalling via constructor flag; 24h-nominal / 30d-disaster window. |
| Conformance vectors against a local Rekor v2 server | **0.7 pw** | See §6. Includes Go-server bring-up scripting. |
| Property tests (`proptest`: random tree sizes + random inclusion targets round-trip) | **0.3 pw** | Trees up to 1M leaves with seeded random insertion order. |
| Fuzz suite (`cargo-fuzz` on tile parser, checkpoint parser, entry-bundle parser) | **0.5 pw** | These three are the adversary-decode surfaces; mandatory by `L7`. |
| Documentation, rustdoc, README, public API polish | **0.3 pw** | Apache-2.0 boilerplate, `#[deny(missing_docs)]`, `unsafe_code = "forbid"`. |
| **Subtotal** | **5.1 pw** | One engineer, ~1.3 calendar months sustainable. |
| Review slack (Prudent reviews historically +25-40%) | **1.3 pw** | `L7` size caps, `L8` cap-chain (not really applicable here but reviewer will check), `L12` integration tests round-tripping through the public API. |
| **Total** | **6.4 pw** | ~1.6 calendar months. |

This fits comfortably inside Phase 1A's window (`ROADMAP §5.1`) which
requires the `transparency` crate complete at sub-phase exit alongside
`credentials`, `status-list`, `did-resolver`, and `admission-core`. The
critical path is RFC 6962 + tile arithmetic — the rest is plumbing.

## 6. Locked conformance vectors (`L5`)

Captured against the public Rekor v2 sandbox (`log2025-1.rekor.sigstore.dev`)
AND a local Go server (`rekor-server-posix` from `sigstore/rekor-tiles` at
`v2.2.1`) for independence. Vectors stored as dCBOR per `L1`/`L3`.

**Vector capture procedure:**

1. Pin `sigstore/rekor-tiles` at the `v2.2.1` git tag (commit hash recorded
   in `spec/vectors/rekor-v2/VERSION`).
2. Run `rekor-server-posix --tile-storage tmp/tiles` locally.
3. Submit a scripted sequence of entries via the Go client; capture
   `(request_body, response_body, server_log_state_after)` triples.
4. Run cross-verification: submit the same byte sequence via our Rust
   client to the same server (state reset between runs); the `uuid`,
   `log_index`, and `canonical_leaf_hash` MUST byte-match.
5. For inclusion-proof vectors, drive the server to known sizes (8, 128,
   1024, 65536, 1048576) and capture the full proof + checkpoint for
   indices at boundaries (0, N/2, N-1) plus random indices.

**Positive vectors (~40):**

| ID | Scenario | Notes |
|----|----------|-------|
| pos-001..004 | Submit hashedrekord (small, medium, with multiple sig algs) | Round-trips via `submit()` |
| pos-005..008 | Submit DSSE (small, medium, large, with PAE quirks) | Includes `DisasterBatch` envelope |
| pos-009..018 | Inclusion proof: tree sizes 8, 128, 1024, 65536, 1048576; indices 0, mid, last, random | 2 cases per tree size |
| pos-019..028 | Consistency proof: forward old→new at the same set of sizes | 2 cases per size |
| pos-029..033 | Checkpoint fetch + sig verification, multiple cosignatures (witness keys), unknown signatures present | `L5`: must ignore unknowns |
| pos-034..038 | STH cache progression: 5 scenarios with intermediate advances | Per `ADMISSION §3.4` |
| pos-039 | Partial tile boundary (tree size 5, 257, 65537) | Last tile partial |
| pos-040 | DisasterBatch 30-day round, ~20 MB | Stress for streaming |

**Negative vectors (~20):**

| ID | Scenario |
|----|----------|
| neg-001 | Forged checkpoint signature (random sig) — `Checkpoint` error |
| neg-002 | Checkpoint with `tree_size` mutated (sig over original) — sig fails |
| neg-003 | Inclusion proof with one hash flipped — `InclusionProofFailed` |
| neg-004 | Inclusion proof with wrong `log_index` for the leaf — `InclusionProofFailed` |
| neg-005 | Inclusion proof against wrong checkpoint (different root) — fail |
| neg-006 | Off-by-one `tree_size` in proof — fail |
| neg-007 | Consistency proof for non-extension (new tree not append-only) — `ConsistencyProofFailed` |
| neg-008 | Identity "consistency proof" (`old == new`) treated as proof — accept iff bytes match |
| neg-009 | Backwards consistency (`new < old`) — explicit reject |
| neg-010 | Tile > 8 KB cap — `OversizedTile` (`L7`) |
| neg-011 | Entry bundle > 128 MB cap — `OversizedEntryBundle` (`L7`) |
| neg-012 | Checkpoint > 64 KB cap — `OversizedCheckpoint` (`L7`) |
| neg-013 | Malformed tile (truncated last hash) — `MalformedTile` |
| neg-014 | Malformed entry bundle (length-prefix > remaining) — `MalformedEntryBundle` |
| neg-015 | Non-monotonic cache advance (older tree size) — `NonMonotonicAdvance` |
| neg-016 | Stale checkpoint outside 24h window (non-disaster) — `StaleCheckpoint` |
| neg-017 | Wrong log key for checkpoint — `UnknownLogKey` |
| neg-018 | Unsupported signature algorithm in note — `UnsupportedSignature` |
| neg-019 | Submission with non-canonical CBOR — server rejects, `SubmissionFailed` |
| neg-020 | Submission of unsupported entry type (`intoto`) — server 400, `SubmissionFailed` |

All vectors exercised through the public `RekorV2Client` API (`L12`).
Reconstructing intermediate state in a test is grounds for a review block.

## 7. Standalone open-source positioning

**Crate name.** Checked against crates.io 2026-05-17:

| Name | Status | Recommendation |
|------|--------|----------------|
| `rekor` | Squatted placeholder (`v0.0.0`, 2021, "DO NOT USE") | Not available |
| `sigstore-rekor` | **Taken** by prefix-dev (`v0.7.0`, 127k recent downloads) | Cannot use |
| `sigstore-rekor-v2` | Available | Adds version to an already-versioned namespace; awkward if prefix-dev later adds v2 read-side |
| `rekor-v2` | Available | Same versioning awkwardness; doesn't connote tile architecture |
| `rekor-tiles` | Available | Matches the upstream Go repo name; clear about the architecture |
| `rekor-tiles-rs` | Available | Conventional `-rs` suffix for Rust port of a named protocol/repo |
| `prudent-transparency` | Available | Project-scoped; harder to position as community-shared |

**Recommendation: `rekor-tiles-rs`.** Matches the upstream Go repo
(`sigstore/rekor-tiles`), tells the reader "Rust client for the tile-based
Rekor v2," and survives any future prefix-dev v2-read-side extension
(`sigstore-rekor` can keep doing submission and pull our verification crate
as a dep). The `-rs` suffix is conventional for Rust ports of named
protocols (`bitcoin-rs`, `protobuf-rs`, `ml-dsa-rs`-style); not aesthetically
ideal but clearer than `rekor-v2` (which doesn't connote the architecture)
or `sigstore-rekor-v2` (which collides namespacely with prefix-dev's crate).

**Repository.** Develop inside `crates/transparency/` of the prudent
workspace so the conformance-vector gate (`ROADMAP §10.3`) drives the
surface from day one. Extract to `github.com/prudent/rekor-tiles-rs` at
Phase-1A exit with prudent vendored as a downstream consumer.

**License.** **Apache-2.0 OR MIT** dual-licensed (Rust convention; matches
the sigstore upstream Apache-2.0 and remains compatible with Cloudflare
azul's BSD-3-Clause dependencies one-way). Both license files committed.

**Attribution.** README leads with:

> `rekor-tiles-rs` implements the client side of Sigstore's tile-based
> transparency log ([sigstore/rekor-tiles](https://github.com/sigstore/rekor-tiles))
> in Rust. Tile parsing and checkpoint signing are delegated to Cloudflare
> Research's [tlog_tiles](https://crates.io/crates/tlog_tiles) and
> [signed_note](https://crates.io/crates/signed_note) crates. Submission
> envelope encoding is shared with prefix-dev's
> [sigstore-rekor](https://crates.io/crates/sigstore-rekor) crate.

**Maintainer outreach.** Three-touchpoint plan:

1. **Pre-build, week 0:** open an RFC-style discussion thread in
   `sigstore/rekor-tiles/discussions` titled "Rust client coverage: status
   and proposal." Describe the gap we observe (read-and-verify path
   absent), point at `tlog_tiles` + `sigstore-rekor`, propose
   `rekor-tiles-rs` as a composer, ask if there are blocking concerns
   (e.g., a maintainer is already building this). One week response window;
   absence of "stop, we're doing this" is green-light.
2. **Mid-build, week 4:** publish 0.1.0 to crates.io as soon as the
   inclusion-proof path works end-to-end against the Go server. Open a
   companion issue in `prefix-dev/sigstore-rust` ("Read-side counterpart
   to `sigstore-rekor`: would you be open to depending on or absorbing
   `rekor-tiles-rs`?"). Cordial — they own the submission half well, no
   antagonism intended.
3. **Phase-1A exit, week 8:** publish 0.2.0 with full conformance-vector
   coverage. Open a PR to `sigstore-rs` proposing `src/rekor/v2/`
   implemented as a thin re-export of `rekor-tiles-rs`. Maintainer-facing
   message: "0.2.0 in production at Prudent; API is stable; here is the
   simplest way to add v2 to the official crate."

**Posture: publish-first, with RFC-style notification before publishing
and PR-first to official sigstore-rs after stabilisation.** We do not
block on maintainer engagement, but we do not surprise them either. This
matches `NEGENTROPY.md §7` ("publish to crates.io from `crates/` at sub-
phase exit").

## 8. Risk callouts

| Risk | Mitigation |
|---|---|
| Rekor v2 wire surface evolves (the GA blog flags "minor changes possible") | Pin to `rekor-tiles` v2.2.1 vectors; re-survey at Phase 1B exit; treat any wire change as a `0.x` API revision |
| Tile coordinate arithmetic off-by-one (partial tiles, level-N indexing) | Cross-verify reconstructed proofs against Go Tessera client output on every conformance vector; byte-equality on the proof hash path |
| `tlog_tiles` / `signed_note` are Cloudflare-maintained and could go dormant | Both crates are < 2k LOC; we can fork at Phase-1A exit if needed. License (BSD-3) permits Apache-2.0/MIT fork with attribution |
| `sigstore-rekor` deprecates / rewrites the V2 entry types we re-export | Pin to `sigstore-rekor = "=0.7.0"` initially; budget 0.5 pw for a major-bump migration if prefix-dev makes a breaking change |
| Federation Rekor governance (who runs the log) drifts during Phase 1A | Out-of-scope per `ADMISSION §5.3`; client only needs to talk to any conforming v2 server. The log key is configuration, not code. |
| Local Go server setup obstructs vector capture in CI | Document both paths: public sandbox (`log2025-1.rekor.sigstore.dev`) for happy-path soak, local `rekor-server-posix` for hermetic CI. The `conformance` crate carries the local-server bring-up script. |
| Concurrent fetch storms during inclusion-proof reconstruction for large trees | Bounded concurrency via builder (`max_concurrent_tile_fetches: 4` default); tile responses cacheable indefinitely per spec |
| Witness-cosignature world arrives mid-Phase-1A and we don't verify witnesses | Witnesses are additional signatures on the same checkpoint; we already ignore unknown signatures per C2SP. Adding witness-verification is a `0.x` semver-minor: introduce a `WitnessSet` configuration knob, do not change the core API |

## 9. Decision summary

- **Strategy (a) — standalone `rekor-tiles-rs` crate** in
  `crates/transparency/`, depending on `tlog_tiles`, `signed_note`,
  `sigstore-rekor`, and `sigstore-merkle`. Composes the missing read-and-
  verify path that no existing Rust crate ships. Falls through to a PR to
  `sigstore-rs` (`src/rekor/v2/`) at Phase-1A exit once the API is stable.
- **6.4 person-weeks** total effort (~1.6 calendar months), comfortably
  inside Phase 1A. Math is RFC 6962 + tile arithmetic; the surrounding
  plumbing is small.
- **Crate name `rekor-tiles-rs`**, Apache-2.0 OR MIT dual-licensed,
  attribution to sigstore, Cloudflare azul, and prefix-dev in README and
  NOTICE.
- **Maintainer-outreach posture: publish-first with RFC-style
  pre-notification.** Open a `rekor-tiles/discussions` thread in week 0,
  publish 0.1.0 in week 4, propose absorption into `sigstore-rs` at
  Phase-1A exit. We do not block on maintainer engagement; we do signal.

After Phase-1A exit, update `DEPENDENCIES.md §1.E` to remove the at-risk
flag and repoint it to `rekor-tiles-rs` v0.x with the byte-equality gate
against the Go client at v1 freeze.

---

## Appendix: proposed Cargo.toml

```toml
[package]
name = "rekor-tiles-rs"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"             # workspace MSRV per DEPENDENCIES.md
description = "Rust client for Sigstore Rekor v2 (tile-backed transparency log) — submit, fetch, and verify inclusion + consistency proofs"
authors = ["The Prudent contributors <contact@prudent.rs>"]
license = "Apache-2.0 OR MIT"
repository = "https://github.com/prudent/rekor-tiles-rs"
homepage = "https://prudent.rs/rekor-tiles-rs"
documentation = "https://docs.rs/rekor-tiles-rs"
readme = "README.md"
keywords = ["sigstore", "rekor", "transparency-log", "merkle", "tlog-tiles"]
categories = ["cryptography", "network-programming", "api-bindings"]
exclude = ["fuzz/", "conformance/vectors/local/"]

[features]
default = ["client"]
# HTTP client (reqwest/tokio). Off enables sans-I/O verification only.
client = ["dep:reqwest", "dep:tokio", "dep:bytes"]
# In-memory STH cache implementation (no extra deps; pure-Rust state).
memory-cache = []
# Locked-vector conformance harness; depends on dcbor for vector decoding.
conformance = ["dep:dcbor", "dep:serde", "dep:serde_bytes"]
# `proptest` Arbitrary impls for fuzzing.
arbitrary = ["dep:arbitrary"]

[dependencies]
# Underlying C2SP primitives — sans-I/O, no extra deps.
tlog_tiles      = { version = "0.2.0" }
signed_note     = { version = "0.2.0" }

# RFC 6962 merkle hashing + inclusion/consistency proof verification.
sigstore-merkle = { version = "0.7.0" }

# Submission-side entry types only (HashedRekordV2, DsseEntryV2). We do NOT
# pull RekorClient — submission is re-implemented here against the v2-only
# wire format so the client is a single crate with no v1 surface.
sigstore-rekor  = { version = "=0.7.0", default-features = false }

# Crypto + URL handling.
sha2            = { version = "0.11.0", default-features = false }
ed25519-dalek   = { version = "2.2.0",  default-features = false, features = ["std"] }
url             = { version = "2", default-features = false }

# Async + HTTP (client feature only).
reqwest         = { version = "0.12", default-features = false, features = ["rustls-tls", "stream"], optional = true }
tokio           = { version = "1.52", default-features = false, features = ["sync", "macros", "rt", "time"], optional = true }
bytes           = { version = "1", optional = true }

# Misc.
thiserror       = { version = "2" }
serde           = { version = "1", default-features = false, features = ["derive", "alloc"] }
serde_bytes     = { version = "0.11", default-features = false, optional = true }
dcbor           = { version = "0.25.2", default-features = false, features = ["std"], optional = true }
arbitrary       = { version = "1", optional = true, features = ["derive"] }
base64          = { version = "0.22", default-features = false, features = ["alloc"] }

[dev-dependencies]
proptest        = "1.11"
hex             = "0.4"
insta           = { version = "1.47", features = ["yaml"] }
tokio           = { version = "1.52", features = ["full", "test-util"] }
# For the local-server conformance lane: invokes `rekor-server-posix`.
which           = "7"
tempfile        = "3"

[[bench]]
name = "inclusion-reconstruct"
harness = false

[[example]]
name = "submit-and-verify"

[package.metadata.docs.rs]
all-features = true
rustdoc-args = ["--cfg", "docsrs"]

[lints.rust]
unsafe_code     = "forbid"
missing_docs    = "warn"
unreachable_pub = "warn"
unused_must_use = "deny"

[lints.clippy]
pedantic                = { level = "warn", priority = -1 }
module_name_repetitions = "allow"
missing_errors_doc      = "allow"

[profile.release]
lto           = "fat"
codegen-units = 1
panic         = "abort"
```
