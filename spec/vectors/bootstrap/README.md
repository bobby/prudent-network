# SignedBootstrapList conformance vectors

ADR-0064 close-out. Locked byte-exact vectors enforcing L5 (every primitive ships byte-exact test vectors) for the admission-served signed bootstrap path.

## Generation

The single positive file is produced verbatim by:

```bash
cargo run --example gen-bootstrap-vectors -p prudent-mesh
```

The generator (`crates/prudent-mesh/examples/gen-bootstrap-vectors.rs`) pins all seeds as `const` values. Re-running on the same toolchain must produce identical bytes; if it doesn't, something in the deterministic-signing path, the dCBOR encoding, or the L25 signing-input contract drifted — fix the drift, don't re-pin the vector.

## Layout

```
spec/vectors/bootstrap/
└── positive/
    └── signed-bootstrap-list-001.cbor   one signed list with cryptographically real bootstrap envelope signature
                                          + placeholder signer_credential envelope
```

## Per-vector verification

The integration test `crates/prudent-mesh/tests/bootstrap_vectors.rs` loads the file and asserts:

- Decoded via `SignedBootstrapList::decode` matches the encoder's fixture (L5 byte-equality through the wrapper).
- Re-encoded bytes are identical to the on-disk bytes (L5).
- `BootstrapList::decode(envelope.payload)` reproduces the fixture inner list (typed-layer canonicality, L1 + L2).
- The bootstrap envelope's hybrid signature verifies against the signer's derived pubkeys using the standard COSE structure with `CosePurpose::BootstrapList` (L25 signing-input contract).

## Scope of this first vector

The bootstrap envelope's hybrid signature is **cryptographically real**: signing the RFC COSE structure with the bootstrap purpose with the deterministic signer keypair (Ed25519 + ML-DSA-44 derived from `SIGNER_SEED = [0x64; 32]`).

The `signer_credential` field is a **placeholder envelope** — well-formed `HybridEnvelope44` bytes with all-zero signature. The loader test does NOT run the admission `Verifier::verify` 8-step pipeline against the signer credential — that's a separate concern covered end-to-end by `crates/prudent-mesh/tests/bootstrap_signature.rs` (happy path + 7 negatives: revoked signer, missing capability, expired, not-yet-valid, wrong network GID, stripped signature, ML-DSA-only corruption per L4).

What this vector locks (L5): the dCBOR encoding of the `SignedBootstrapList` wrapper + the inner `BootstrapList` payload + the L25 signing-input contract that signer and verifier share (ADR-0090).

What it does NOT lock: the admission-Verifier 8-step pipeline on the signer credential.

Future vectors that exercise the full Verifier path can be added alongside this one as `signed-bootstrap-list-002.cbor` etc.

## Cross-language plan

This vector is the byte-equality input for the future Go implementation's `SignedBootstrapList` decoder (`reference-impl-go/bootstrap`). Once Go lands, the bytes here must round-trip byte-identically through both implementations and the L25 signing input must produce the same digest on both sides.
