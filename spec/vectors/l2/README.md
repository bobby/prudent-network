# prudent-l2 control-frame conformance vectors

Locked fixtures for the four ADR-0084 control-frame wire types
(`PROTOCOLS.md §9.5`, CDDL under `spec/cddl/l2/`). Byte-exact; the
Rust harness is `crates/prudent-conformance/tests/l2_vectors.rs` and
the (future) Go implementation must reproduce the same bytes.

Regenerate with:

```bash
cargo run -p prudent-core --example gen-l2-vectors --all-features
```

Re-running on a clean tree produces byte-identical files — if it
doesn't, something drifted; fix the drift, don't re-pin the vectors.

The packed **data frame** (`PROTOCOLS.md §9.2`) deliberately has no
vectors here: it is not CBOR (see the carve-out header in
`spec/cddl/l2/data-frame.cddl`); its round-trip is owned by the
`prudent-l2` crate's codec unit tests.

## Positive (`positive/`)

Every file is a full `HybridEnvelope44` (COSE_Sign, two entries,
Ed25519 + ML-DSA-44). The harness asserts: decode through the
production API → re-encode → byte-equality (L5), then recomputes the
RFC COSE signing structure with the operation-selected purpose and verifies
the hybrid signature (dual-verify).

| File | Type | Signer seed | Notes |
|------|------|-------------|-------|
| `pairwise-init-00{1..3}.cbor` | `l2_pairwise_init` | `[0xD0..0xD2; 32]` | responder identity seed `[0xDA; 32]`; ephemeral hybrid-KEM keys derived from ikm `l2-vector-eph-{0..2}` |
| `pairwise-resp-00{1..3}.cbor` | `l2_pairwise_resp` | `[0xDA; 32]` | both KEM ciphertexts are REAL `hybrid_kem` encapsulations under pinned entropy |
| `boot-nonce-00{1..2}.cbor` | `l2_boot_nonce` | `[0xD8..0xD9; 32]` | |
| `group-epoch-envelope-00{1..3}.cbor` | `l2_group_epoch` | `[0xDB; 32]` (distributor) | recipients = seeds `[0xD0..0xD2; 32]`; fixture 003 carries `epoch = u16::MAX` (boundary accept); AEAD fields are deterministic fill (framing is frozen, the DEK wrap is keyed agent state) |

## Negative (`negative/`)

Each file must be **rejected** with the named discriminated error.

| File | Layer | Expected rejection |
|------|-------|--------------------|
| `stripping-pairwise-init-001.cbor` | envelope | `EnvelopeError` wrong-signature-count — ML-DSA entry removed (L4) |
| `stripping-epoch-envelope-001.cbor` | envelope | `EnvelopeError` wrong-signature-count — Ed25519 entry removed (L4) |
| `cross-tag-replay-001.cbor` | signature | decodes fine; `HybridEnvelope44::verify` with `CosePurpose::L2PairwiseInit` MUST fail (signature was made under the `L2PairwiseResponse` purpose; L25) |
| `noncanonical-pairwise-init-001.cbor` | payload | strict-subset dCBOR rejection — `"v": 1` re-encoded in non-shortest form (L2) |
| `wrong-kem-ct-len-pairwise-resp-001.cbor` | payload | `WrongByteLen { field: "kem_ct_static", expected: 1120 }` |
| `wrong-mac-len-boot-nonce-001.cbor` | payload | `WrongByteLen { field: "src_mac", expected: 6 }` |
| `wrong-nonce-len-epoch-envelope-001.cbor` | payload | `WrongByteLen { field: "aead_nonce", expected: 12 }` |
| `epoch-out-of-range-001.cbor` | payload | `L2WireError::EpochOutOfRange { actual: 70000 }` |
| `wrong-version-001.cbor` | payload | `WrongProtocolVersion { expected: 1, actual: 2 }` |

Boot-nonce **staleness** (`issued_at_ms` regression) is deliberately
not a vector: it is receiver state, not wire shape — the monotonicity
gate is tested in the `agent-l2-shim` state-machine tests (Phase L2.1).
