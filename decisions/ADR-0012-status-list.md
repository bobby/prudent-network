# ADR-0012 — `prudent_core::status_list` (Phase 1A.2)

**Status reference/bucket identity layout: Superseded by [ADR-0098](ADR-0098-status-reference-binding.md).** References require an explicit bucket number; signed buckets bind the canonical list URL. Historical two-field references below are not accepted.

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0011 (credentials wire types — `StatusListRef` references buckets defined here); ADMISSION.md §3.3 (bucket rollover), §3.5 (mutation feed), §8.1 (snapshot), §8.2 (Roughtime); CLAUDE.md "Key Constants" (bucket size, cache validity); lessons **L1** (CDDL first), **L7** (size caps), **L11** (visible failures)

## Context

Phase 1A.1 (ADR-0011) shipped credentials carrying a `StatusListRef`
(`bucket_url` + `bucket_index`). The verifier (1A.5) will need to
fetch buckets, decode them, and query bits to decide revocation.
None of that machinery exists yet.

Three wire types from ADMISSION.md need typed surfaces:

1. **`StatusListBucket` (§3.3)** — a signed bitstring at a
   deterministic URL. The bit at `index` is true when the
   corresponding credential is revoked. Bitstring is gzip-compressed
   per W3C BSL 2025. Default size: 131_072 entries per `CLAUDE.md
   "Key Constants"`.
2. **`StatusSnapshot` (§8.1)** — daily-signed routing index of every
   bucket the issuing Site currently publishes. Carries `merkle_root`
   per bucket so verifiers detect bucket-tampering. Carries a
   Roughtime proof per §8.2 for partition-tolerant freshness.
3. **`StatusMutation` (§3.5)** — monotonically-sequenced single-bit
   revocation event for the active bucket. Verifiers MAY subscribe
   for low-latency revocation; each entry is also logged to Rekor.

All three are wrapped in `COSE_Sign1` (Ed25519 only, signed by the
Site root). Phase 0.F's `cose_sign1` envelope (ADR-0011) is the
substrate.

## Decision

A new `prudent_core::status_list` module with three submodules,
gated by `cfg(all(feature = "crypto", feature = "std"))`.

### 1. Module structure

```
crates/prudent-core/src/status_list/
├── mod.rs              re-exports
├── bucket.rs           StatusListBucket + is_revoked + decompressed_bits
├── snapshot.rs         StatusSnapshot + BucketIndexEntry + route()
└── mutation.rs         StatusMutation
```

Same `encode_payload` / `decode_payload` pattern as the credential
types (ADR-0011). Each wire type's claim map is dCBOR-encoded; the
caller wraps the bytes in `Ed25519Envelope` for signing.

### 2. Bitstring discipline

`StatusListBucket::is_revoked(index) -> Result<bool, ...>`:

1. Bounds-check `index < self.size` (L7) — `IndexOutOfRange` if not.
2. `decompressed_bits()` runs the gzip inflate with a hard cap of
   `self.size / 8` bytes uncompressed. Decompression bombs (a tiny
   compressed input that explodes to GiB) are rejected with
   `DecompressedTooLarge`.
3. Bit query is `byte[idx / 8] & (1u8 << (7 - idx % 8))` —
   most-significant-bit-first per RFC convention.

`decompressed_bits()` also rejects underflow (`DecompressedTooShort`)
— a bucket that declares `size = 131_072` but decompresses to fewer
than 16384 bytes is malformed; refuse rather than infer.

**L7 caps:**
- `MAX_BITSTRING_COMPRESSED = 32 KiB` — twice the uncompressed
  default-bucket size; refuses oversized compressed inputs at decode.
- `MAX_BUCKET_SIZE = 1_048_576` slot count — defensive ceiling.
  Issuers using larger buckets would exceed v1's tolerance; defer to
  a future spec rev.
- `MAX_BUCKETS_PER_SNAPSHOT = 1024` — 1024 × default-131_072 = ~134M
  VCs per snapshot generation. Sites beyond this scale outgrow v1.

### 3. Snapshot routing

The snapshot is the verifier's routing index. Given a VC's
`StatusListRef::bucket_index` and `bucket_url`, the verifier:

1. Fetches the snapshot from `issuer.did_resolver().status_list_base()`
   (1A.3 service-entry lookup).
2. Calls `snapshot.route(bucket_id)` to find the canonical URL.
3. Validates `snapshot.merkle_root` against the fetched bucket
   contents (Phase 1A.5 verifier step).
4. Caches the snapshot for 24h nominal / 30d under Disaster Mode.

### 4. Why gate behind `cfg(feature = "std")`?

`flate2` (the gzip dep) is std-only — it uses `std::io::Read` /
`std::io::Write` for streaming I/O. The Phase 0.I no_std + alloc
build (`cargo check -p prudent-core --no-default-features
--features crypto`) deliberately doesn't pull `flate2` in.
`status_list` is therefore gated by `cfg(all(feature = "crypto",
feature = "std"))`. Embedded consumers (LoRa gateways per CLAUDE.md
"What Prudent does not do") don't need to decode buckets — they
operate on credentials already validated upstream — so the gate is
honest.

The `std` feature in `prudent-core/Cargo.toml` gains `dep:flate2` so
the crate-internal feature graph stays consistent: `std` activates
`flate2`, and `status_list` activates only when both `crypto` and
`std` are present.

### 5. CDDL files

Three under `spec/cddl/status-list/`:
- `bucket.cddl`
- `snapshot.cddl`
- `mutation.cddl`

Each declares the claim-map shape that fills the `Ed25519Envelope`'s
payload. The `cddl compile-cddl` CI lane parses all three per PR.

### 6. Status list `site_sig` — handled at envelope layer

The CBOR shape in ADMISSION.md §3.3 / §3.5 / §8.1 includes a
`site_sig: COSE_Sign1` field inside the map. We **do not** carry it
as a field on the Rust struct — instead, the issuer wraps the
encoded payload bytes in an `Ed25519Envelope` from
`crate::codec::cose_sign1`, and the envelope's `signature` field is
the `site_sig`. This matches the credential pattern (ADR-0011)
where the signature lives in `HybridEnvelope44`, not as a field
inside the credential struct. Document this clearly in module docs.

### 7. Roughtime proof — opaque for now

The Roughtime ecology is not pinned at workspace level; we don't
have a `roughtime` crate dep. The `StatusSnapshot::roughtime_proof`
field is `Vec<u8>` — verifiers MAY validate it externally with their
own Roughtime client. Captured as a Phase-1+ follow-up.

## Consequences

### Positive

- **Status list wire types exist.** The verifier (1A.5) can decode
  buckets, check revocation bits, route via snapshot, and consume
  the mutation feed.
- **L7 size caps enforced at three nested levels.** Compressed
  bitstring → uncompressed bitstring → bucket count per snapshot.
  Each cap is documented with a `MAX_*` constant for future-tuning.
- **Decompression-bomb defence.** `MAX_BITSTRING_COMPRESSED = 32 KiB`
  rejects oversized compressed inputs *before* invoking the gzip
  decoder; `cap_bytes` inside `decompressed_bits()` rejects mid-
  stream if a too-clever compressed input does start expanding past
  the bucket's declared size.
- **All seven CI lanes green.** workspace test (19 groups, 89 lib
  unit tests in prudent-core; +13 from status_list: 7 bucket + 4
  snapshot + 2 mutation), multi-seed madsim lane, no-default-features
  check, embedded `cargo check`, clippy, fmt, rustdoc, and the CDDL
  compile lane (3 new files conformant).

### Negative

- **`status_list` requires `std`.** Embedded consumers can't decode
  buckets directly. Mitigated: the embedded use case operates on
  already-validated credentials, not raw buckets. If a future
  embedded scenario needs bucket decode, swap `flate2` for a no_std
  gzip crate (`miniz_oxide` standalone) and remove the std gate.
- **Roughtime proof is opaque.** Verifiers can't trust the
  `snapshot_at` timestamp without out-of-band Roughtime validation.
  Captured as follow-up.
- **`site_sig` not on the struct.** Diverges from ADMISSION.md's
  prose (which shows `site_sig` inline in the map). The substantive
  semantic is preserved (the bytes still signed with Ed25519) but a
  reader of ADMISSION.md may expect to call `bucket.site_sig`;
  they'll need to inspect the envelope instead. Documented in the
  module + ADR.

### Residual risks

- **Snapshot routing trust.** The verifier trusts the issuer's
  snapshot to route bucket lookups. A malicious issuer could publish
  a routing snapshot that points at an unrelated bucket. Mitigation:
  the verifier validates `snapshot.merkle_root[i]` against the
  actual bucket fetched at `snapshot.buckets[i].url`. This check
  lives in the 1A.5 verifier.
- **Mutation feed gap detection.** `StatusMutation::seq` is
  monotonic per issuer. A verifier consuming the feed must detect
  gaps (sequence numbers skipping) and refuse to advance the cache
  beyond the gap. Test pinned in `mutation.rs` checks `seq` order
  round-trips; verifier (1A.5) enforces the gap-detection logic.

## Alternatives considered

### Use `miniz_oxide` for gzip (no_std-friendly)

Considered. `miniz_oxide` is `no_std + alloc`. Rejected because
flate2 wraps miniz_oxide *and* offers a higher-level streaming API;
the std gate on `status_list` is honest given the use case. If a
future no_std bucket-decode requirement emerges, the swap is a few-
hour refactor.

### Carry `site_sig` as a struct field

Considered. Matches ADMISSION.md prose verbatim, at the cost of
breaking the encode/decode-from-envelope pattern from ADR-0011.
Rejected — pattern consistency matters more here; the divergence
from prose is documented.

### Validate Roughtime proof inline

Considered. Rejected for this batch — pulling in a Roughtime client
crate widens the dep surface for an under-specified field. Track as
follow-up; verifiers MAY do this externally.

### Always require `frozen = false` on the active bucket

Considered. The spec doesn't say so explicitly. A verifier-side
invariant the orchestrator (1A.5) can enforce; not a wire-format
concern.

## Implementation notes

This sub-batch:

1. **`crates/prudent-core/src/status_list/{mod,bucket,snapshot,mutation}.rs`**
   — new modules (~1100 LoC total).
2. **`crates/prudent-core/src/lib.rs`** — `pub mod status_list` under
   `cfg(all(feature = "crypto", feature = "std"))`.
3. **`crates/prudent-core/Cargo.toml`**:
   - `flate2 = { workspace = true, optional = true }` (gated by `std` feature).
   - `std` feature gains `dep:flate2`.
4. **`spec/cddl/status-list/{bucket,snapshot,mutation}.cddl`** —
   3 new CDDL files; all `cddl compile-cddl` conformant.
5. **`decisions/ADR-0012-status-list.md`** — this file.
6. **`decisions/README.md`** — index ADR-0012.

**Tests at this commit:** prudent-core lib unit jumped 76 → 89,
+13: 7 bucket (round-trip, is_revoked false-bit, is_revoked true-bit,
out-of-range index, oversize compressed bitstring, oversize bucket
size field, decompressed_bits length) + 4 snapshot (round-trip,
route hit, route miss, wrong-type rejection) + 2 mutation (round-trip,
seq monotonicity).

## Follow-up items

- **Roughtime proof validation** — pin a Roughtime client at
  workspace level; have `StatusSnapshot::validate_freshness(roots)`
  in a future ADR.
- **Vector-driven negative tests** for status_list — generated
  alongside the verifier vectors in 1A.5.
- **`StatusListBucket::is_revoked` batching** — current API
  decompresses per-call; the verifier (1A.5) will batch via
  `decompressed_bits()` + a thin wrapper that holds the decompressed
  vector for the duration of a multi-credential verification.

## References

- ADMISSION.md §3.3 (bucket wire format)
- ADMISSION.md §3.5 (mutation feed)
- ADMISSION.md §8.1 (daily snapshot)
- ADMISSION.md §8.2 (Roughtime for partition-tolerant time)
- CLAUDE.md "Key Constants" — 131_072 default size, 24h / 30d cache
- ADR-0011 — credential `StatusListRef` that references the buckets
  defined here
- ADR-0008 — `std` feature gate pattern; flate2 fits the same shape
- W3C Bitstring Status List 2025 — `research/w3c-bitstring-status-list/`
