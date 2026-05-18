# COSE_Sign hybrid envelope conformance vectors

Phase 0.F per ADR-0005. Locked byte-exact vectors enforcing L5 (every
primitive ships byte-exact test vectors) and L6 (enumerated test cases
are *all* covered, including the envelope-level stripping attack that
the crypto-layer 5-case test set deferred).

## Generation

All eleven files (5 positive + 6 negative) are produced verbatim by:

```bash
cargo run --example gen-cose-vectors -p prudent-core --all-features
```

The generator (`crates/prudent-core/examples/gen-cose-vectors.rs`)
pins all seeds as `pub const` values. Re-running on the same toolchain
must produce identical bytes; if it doesn't, something in the
deterministic-signing path or the codec encoding drifted — fix the
drift, don't re-pin the vectors.

## Layout

```
spec/vectors/cose/
├── positive/                              decoder must accept; encode→decode round-trips
│   ├── hybrid44-empty-payload.cbor        Ed25519 + ML-DSA-44, payload = b""
│   ├── hybrid44-32byte-payload.cbor       same, payload = 32 × 0xAA
│   ├── hybrid44-1kb-payload.cbor          same, payload = 1024 × 0x5A
│   ├── hybrid65-empty-payload.cbor        Ed25519 + ML-DSA-65, payload = b""
│   └── hybrid65-32byte-payload.cbor       same, payload = 32 × 0xBB
└── negative/                              decoder must reject with the named EnvelopeError variant
    ├── stripping-mldsa-removed.cbor       `signatures.len() == 1` (Ed25519 only) → WrongSignatureCount(1)
    ├── stripping-ed25519-removed.cbor     `signatures.len() == 1` (ML-DSA only) → WrongSignatureCount(1)
    ├── wrong-outer-alg.cbor               outer alg = -65538 in a 44-inner envelope → UnknownHybridAlg(-65538)
    ├── inner-alg-mismatch.cbor            outer = -65537 but signatures[1].alg = -49 → WrongInnerAlg
    ├── wrong-inner-sig-length.cbor        signatures[1] truncated by one byte → WrongSigLength
    └── detached-payload.cbor              `COSE_Sign.payload = nil` (detached) → DetachedPayloadRejected
```

## Per-vector verification

The integration test
`crates/prudent-conformance/tests/codec_vectors.rs` loads every file
by named `prudent_conformance::vectors::COSE_*` constant and asserts:

- **Positive**: decode succeeds; re-encode produces identical bytes;
  the dCBOR canonicality oracle (`codec::cbor::roundtrip_check`)
  accepts the bytes; the inner signature verifies cryptographically
  against the derived public keys for the pinned seed. Closes the
  full encode → decode → verify loop (L5, L12).
- **Negative**: decode fails with the `EnvelopeError` variant named
  in the table above; no cryptographic verification is reached.

## Cross-language plan

These vectors are the byte-equality input for the future Go
implementation's COSE_Sign decoder (`reference-impl-go/codec-cose`).
The `prudent-conformance` crate (Phase 0.G) hosts the language-
agnostic loader; once Go lands, every vector here must round-trip
byte-identically through both implementations.

## What this directory does NOT contain

- Vectors for credentials (Member VC, X-Site TC, RAC, Capability
  Delta) — those land in Phase 1A alongside the credential wire
  types in `spec/cddl/credentials/` and `spec/vectors/credentials/`.
- Vectors for non-hybrid COSE_Sign1 (used by Re-Affirmation
  Credentials per `ADMISSION §7`) — land in Phase 1B.
- Vectors covering future hybrid algs (e.g., Falcon hybrid) — added
  when the spec proposes them.
