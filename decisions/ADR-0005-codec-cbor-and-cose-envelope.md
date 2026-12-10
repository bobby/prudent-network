# ADR-0005 — `prudent_core::codec::cbor` + `codec::cose` (Phase 0.F)

**COSE profile/signing status: Superseded by [ADR-0090](ADR-0090-strict-standard-cose-profile.md).** Unrelated raw-signature rules remain in force.

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (license + dependency baseline), ADR-0003 (crate consolidation), ADR-0004 (crypto primitives + hybrid); ROADMAP §2 lessons **L1** (CDDL first), **L2** (strict-subset parser), **L3** (`ByteString` explicit), **L4** (hybrid envelope two-entry), **L5** (locked byte-exact vectors), **L6** (enumerated cases — all of them), **L7** (adversary size caps), **L11** (silent failures visible); PROTOCOLS §2, §3.1, §6

## Context

ADR-0004 landed the cryptographic primitives and the typed
`HybridSignature44`/`HybridSignature65` pair. Three follow-on gaps
blocked Phase 1:

1. **No wire-format codec.** Nothing in the workspace could encode
   or decode dCBOR. Every signed wire type Phase 1 produces (Member
   VC, X-Site TC, RAC, PeerAdvertisement, RootAnnouncement) needs the
   strict-subset dCBOR profile (`PROTOCOLS §2`, §6) at the encode and
   decode boundaries.
2. **No COSE_Sign envelope.** The hybrid signatures have nowhere to
   live on the wire. `PROTOCOLS §3.1` defines a `COSE_Sign` envelope
   with exactly two `COSE_Signature` entries — the structural L4
   defence — and four decoder rejection rules. The crypto-layer
   `HybridSignature44/65` types enforce single-entry rejection at
   *construction*, but the envelope layer is where the
   `signatures.len() != 2` stripping attack is caught (the deferred
   6th L6 case from ADR-0004).
3. **No CDDL.** Lesson L1 says CDDL first; the `spec/cddl/` directory
   was empty.

## Decision

Phase 0.F ships two new modules under `prudent_core::codec`, a CDDL
skeleton, ten locked byte-exact vectors, and one integration test.

### 1. `prudent_core::codec::cbor`

Path: `crates/prudent-core/src/codec/cbor.rs`. Thin disciplined
wrapper around the `dcbor 0.25.2` workspace pin.

`dcbor` is strict-subset by design: it rejects indefinite-length
encoding, non-shortest integers, non-canonical map ordering, invalid
UTF-8, and unnecessary CBOR tags at decode time (the `PROTOCOLS §2` /
§6 dCBOR rules). This module adds:

- **`MAX_DECODE_BYTES`** (1 MiB default) + `decode_with_limit(bytes, max)`
  — L7 adversary-time size cap at the decode boundary.
- **`CodecError` (`thiserror`)** — discriminates `TooLarge`, `Decode`,
  `Encode`, `WrongType`, `NonCanonical`. Modelled after
  `VerifyError::MalformedSignature` from commit `94cab2b` (review
  follow-up): structural failure is a distinct variant from a value
  failure (L11).
- **`roundtrip_check`** — encode → decode → re-encode → byte-compare.
  The dCBOR canonicality oracle used by the conformance harness in
  Phase 0.G.
- **`ByteString` re-export** — L3 reminder. Every byte-string field
  in downstream wire types MUST be `ByteString`, not bare `Vec<u8>`.

### 2. `prudent_core::codec::cose`

Path: `crates/prudent-core/src/codec/cose.rs`. Wraps `coset 0.4.2`
with the four `PROTOCOLS §3.1` decoder rejection rules at the type
level.

**Envelope types:**
```rust
pub struct HybridEnvelope44 { pub payload: Vec<u8>, pub signature: HybridSignature44 }
pub struct HybridEnvelope65 { pub payload: Vec<u8>, pub signature: HybridSignature65 }
```

Each carries the existing `HybridSignature44`/`HybridSignature65`
from `crypto::hybrid`. The L4 defence flows through unchanged: the
inner `HybridSignature*` is type-enforced two-entry, and the envelope
layer adds the structural rules on the COSE_Sign array shape.

**Decoder rejection rules** (all four from `PROTOCOLS §3.1`,
discriminated via `EnvelopeError`):

1. `UnknownHybridAlg(i64)` — outer `protected.alg` not `-65537` (44)
   or `-65538` (65).
2. `WrongSignatureCount(usize)` — `signatures.len() != 2`. **L6 case
   6** — closes the envelope-level stripping attack that the
   crypto-layer test deferred.
3. `WrongInnerAlg { index, expected, actual }` — `signatures[0].alg`
   must be `-8` and `signatures[1].alg` must be `-48` (44) or `-49`
   (65) matching the outer.
4. `WrongSigLength { index, expected, actual }` — `signatures[0]`
   must be 64 bytes; `signatures[1]` must be 2420 (44) or 3309 (65).

All four fire on structural properties *before* any cryptographic
verification runs. The `verify_hybrid_*` functions from
`crypto::hybrid` are called by the envelope consumer (admission
verifier, mesh receive path) only after a successful structural
decode.

### 3. Codepoint correction: `-65537` / `-65538`, not `-65010` / `-65011`

Earlier `PROTOCOLS §3.1` drafts proposed `-65010` (44) and `-65011`
(65) as the private-use hybrid codepoints. **Those values are outside
the COSE algorithm private-use range** — RFC 9053 §10 defines the
range as `alg < -65536`, which `coset 0.4.2` enforces verbatim
(`iana::ALGORITHM_PRIVATE_USE_MAX = -65536`). Encoding with `-65010`
worked but decoding failed: `coset` rejects values not in the
IANA-assigned set and not in private-use as
`"expected value in IANA or private use range"`.

Resolution: rotate to `-65537` (44) and `-65538` (65), both strictly
in the COSE private-use range. The codepoints are draft values
regardless (IANA hasn't assigned real ones yet); the rotation is
purely about RFC-9053 conformance, not about wire-format stability —
no vectors existed when the rotation happened.

`PROTOCOLS.md §3.1` is updated to reflect the new values and now
carries a note about the COSE private-use range so future hybrid algs
allocate from the right space.

### 4. Rust toolchain bump 1.85 → 1.89

The `dcbor 0.25.2` crate uses `let-chains` (RFC 2497), stabilised in
Rust 1.88. ADR-0001 pinned 1.85 (sized for tokio 1.52 + quinn 0.11.9
+ dcbor's edition 2024). The toolchain bumps to **1.89** (a strict
superset of the prior pins; 1.89 lands the same edition 2024 features
plus let-chains). `rust-toolchain.toml`, `Cargo.toml` workspace
`rust-version`, and the two crate `rust-version` fields all rev to
1.89 in this batch.

This is the first toolchain bump since ADR-0001; future bumps follow
the same pattern (explicit ADR action with the dep that forced it
called out).

### 5. CDDL skeleton

Path: `spec/cddl/core/{types,cose}.cddl`. Hand-authored, minimal.
`types.cddl` declares the primitive byte budgets (signature lengths,
pubkey lengths, thumbprint length). `cose.cddl` declares the two
hybrid envelope shapes and the inner `cose_signature_*` rules.

Lesson L1 says CDDL first; the Rust types implement the CDDL. The
CDDL is normative — when prose and CDDL disagree, the CDDL wins.

### 6. Locked vectors

Path: `spec/vectors/cose/{positive,negative}/`. **10 vectors** (5
positive + 5 negative) produced by the
`crates/prudent-core/examples/gen-cose-vectors.rs` generator. The
generator pins seeds as `pub const` values so the same toolchain
produces byte-identical output on rerun. Per-file purposes are
documented in `spec/vectors/cose/README.md`.

The integration test `crates/prudent-core/tests/codec_cose.rs` loads
every file by name and asserts:

- Positive: decode succeeds, re-encode is byte-identical, inner sig
  verifies cryptographically against pubkeys derived from the pinned
  seed.
- Negative: decode fails with the named `EnvelopeError` variant,
  *before* any cryptographic verification.

### 7. `thiserror` promoted to unconditional dep

ADR-0004 placed `thiserror` behind the `crypto` feature. Phase 0.F's
`CodecError` and `EnvelopeError` live in the codec module which is
*not* gated by `crypto` (codec is part of the wire-format core). The
right shape is `thiserror` unconditional. thiserror 2.x is `no_std +
alloc` compatible (Rust 1.81+), so the upcoming Phase 0.I migration
is unaffected.

## Consequences

### Positive

- **Codec layer is shippable.** Every signed wire type Phase 1
  produces has an envelope to live in. `HybridEnvelope44::encode()`
  / `::decode()` is the production API for admission credentials and
  mesh routing announcements.
- **L4 enforced at two layers.** Compile-time at the crypto layer
  (`HybridSignature44/65` is structurally two-entry); structural at
  the envelope layer (`EnvelopeError::WrongSignatureCount` rejects
  1- or 3-entry `signatures` arrays). The 6th L6 case is now covered.
- **L5 byte-exact vectors locked.** 10 vectors checked in;
  regenerating must produce identical bytes. The `prudent-conformance`
  crate in Phase 0.G will host the cross-language equivalent so a
  future Go decoder must match byte-for-byte.
- **L1 CDDL-first discipline established.** `spec/cddl/core/*.cddl`
  is the normative wire contract; future credential types follow the
  same pattern.
- **Rust toolchain bumped cleanly.** 1.89 brings let-chains plus
  every prior pin's requirements.
- **Test count up.** prudent-core: 46 lib unit (was 32) + 10 codec
  integration + 5 hybrid_cross_verify + 6 KAT conformance = 67 (was
  43). The lib unit count grew because the new codec module added
  cbor + cose unit tests.

### Negative

- **`coset 0.4.2` uses `ciborium`, not `dcbor`.** `ciborium` is
  permissive (no canonical-encoding guarantee). Encode output via
  `coset::CoseSign::to_vec()` is not strictly dCBOR-canonical for
  arbitrary inputs. Phase 0.F gets away with this because the inputs
  *we* construct happen to encode canonically, and the vectors are
  byte-pinned. **Phase 0.G** introduces the conformance-harness
  `dcbor` canonicality oracle as a defence-in-depth check; if any
  coset encoder output ever diverges from canonical dCBOR for our
  inputs, that test fires.
- **Codepoints `-65537` / `-65538` are draft values.** When IANA
  assigns real codepoints for hybrid Ed25519+ML-DSA via
  `draft-ietf-cose-dilithium` or `draft-ietf-pquip-hybrid-signature-spectrums`,
  the registry rotates. The migration is straightforward (constants
  in `codec::cose` plus locked vectors regenerate) and tracked under
  `ROADMAP §11` "Cutover when IANA COSE PQ codepoints land" as a
  v1.1 release item.
- **`PROTOCOLS.md §3.1` was incorrect on the codepoint range.**
  Fixed in this batch but it's a reminder that future spec edits
  near the algorithm registry should double-check the IANA range
  rules.
- **`dev/gen-cose-vectors.rs` moved to `crates/prudent-core/examples/`.**
  Cargo doesn't run examples from sibling `dev/` directories without
  a `[[bin]]` declaration; an example in the crate is the standard
  shape. The `dev/` directory keeps its other tooling
  (`capture-madsim-regression.sh`).

### Residual risks

- **Coset encoder canonicality.** Captured above. The Phase 0.G
  oracle is the safety net.
- **CDDL drift.** The Rust types implement the CDDL; if a porter
  edits one without the other, the lock weakens. Mitigation: a future
  CI lane runs `cddl validate spec/cddl/core/cose.cddl
  spec/vectors/cose/positive/*.cbor` as part of the conformance pass.
  That lane lands in Phase 0.G alongside `prudent-conformance`.

## Alternatives considered

### Hand-roll COSE_Sign on top of dcbor

Rejected. coset has 200+ tests against RFC 9052 / 9053 conformance.
Re-implementing the array structure, header maps, and protected-bstr
discipline duplicates a maintained library's work. The L4 discipline
we layer on top is the value add; the structural codec underneath is
not the differentiator.

### Use the `-65010` / `-65011` codepoints despite coset's rejection

Rejected. We'd have to fork coset or bypass its `Algorithm` parsing,
both of which add maintenance load to dodge an RFC-9053-spec issue
that is straightforward to correct in our own draft codepoints.

### Defer codec::cose, ship only codec::cbor in 0.F

Rejected. The 6th L6 case (envelope-level stripping) is a stated
deferred item from ADR-0004; closing it in the same batch as the
codec lands keeps the L4 story coherent and avoids landing the
envelope code without the test that justifies it.

### Bundle the conformance crate into 0.F

Rejected per the plan. Phase 0.G is its own commit so each
sub-batch is reviewable independently. The vectors live next to the
codec for 0.F; the byte-equality oracle harness migrates with them
when 0.G lands.

## Implementation notes

This ADR ships alongside the code, not before. The batch touches:

1. **`Cargo.toml` (workspace)** — add `dcbor`, `coset` (already
   pinned; just made `--features` align), bump `rust-version = "1.89"`.
2. **`rust-toolchain.toml`** — `channel = "1.89"`.
3. **`crates/prudent-core/Cargo.toml`** — add `dcbor`, `coset`,
   `thiserror` to `[dependencies]` (unconditional). Remove
   `thiserror` from the `crypto` feature list. Bump `rust-version`.
4. **`crates/prudent-core/src/lib.rs`** — `pub mod codec`.
5. **`crates/prudent-core/src/codec/{mod,cbor,cose}.rs`** — new.
6. **`crates/prudent-core/src/crypto/hybrid.rs`** — doc-comment
   codepoint update (`-65010` → `-65537`, `-65011` → `-65538`).
7. **`crates/prudent-core/tests/codec_cose.rs`** — 10 vector-driven
   tests.
8. **`crates/prudent-core/examples/gen-cose-vectors.rs`** — generator
   binary.
9. **`crates/prudent-sim/Cargo.toml`** — bump `rust-version`.
10. **`PROTOCOLS.md` §3.1** — codepoint correction + private-use
    range note.
11. **`spec/cddl/core/{types,cose}.cddl`** — new.
12. **`spec/vectors/cose/{positive,negative}/*.cbor`** — 10 files.
13. **`spec/vectors/cose/README.md`** — new.
14. **`decisions/ADR-0005-codec-cbor-and-cose-envelope.md`** —
    this file.
15. **`decisions/README.md`** — index ADR-0005.
16. **`ROADMAP.md` §4.3** — close the codec row as LANDED.

Follow-up items spawned by this ADR (added to ROADMAP §4.3):

- **CDDL validation CI lane** — `cddl validate spec/cddl/core/cose.cddl
  spec/vectors/cose/positive/*.cbor` against the `cddl-rs` CLI. Lands
  alongside `prudent-conformance` in Phase 0.G.
- **Coset encoder canonicality audit** — when the conformance harness
  is in place, run the dCBOR oracle against every codec output for
  arbitrary inputs (proptest-style). If divergence is found, switch
  to a dcbor-based encoder.
- **IANA codepoint cutover** — when `draft-ietf-cose-dilithium` or
  successors assign real codepoints for the hybrid algs, rotate
  `COSE_ALG_HYBRID_ED25519_MLDSA44/65` and regenerate vectors. Tracked
  under `ROADMAP §11`.

## References

- ROADMAP §2 lessons **L1**, **L2**, **L3**, **L4**, **L5**, **L6**,
  **L7**, **L11**
- PROTOCOLS §2 — dCBOR profile rules
- PROTOCOLS §3.1 — Signing algorithm registry (updated in this batch)
- PROTOCOLS §6 — dCBOR profile compliance notes
- RFC 9052 — CBOR Object Signing and Encryption (COSE)
- RFC 9053 §10 — Private-use algorithm range (`alg < -65536`)
- `dcbor 0.25.2` — Blockchain Commons deterministic CBOR (strict
  subset)
- `coset 0.4.2` — RustCrypto / contrib COSE implementation
- ADR-0001 §"Dependency baseline" — original `dcbor` + `coset` pins
- ADR-0004 §"L6 5-case cross-verify" — set referenced here as the
  source of the deferred case 6
- Commit `94cab2b` — `VerifyError::MalformedSignature` precedent
  followed by `CodecError`'s parse-vs-value split
