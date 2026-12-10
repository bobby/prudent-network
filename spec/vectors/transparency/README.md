# Content-bound transparency witnesses (ADR-0091)

All seeds, keys, openings and claims here are public synthetic test material.
Never use them for a deployment. `rust-witness.json` and `go-witness.json`
independently pin the private preimage inputs, SHA-512 digest, RFC 8032
Ed25519ph anchor, real canonical Rekor entry/request bytes, and RFC 6962 leaf.
The entry contains no plaintext claim, stable issuer key or private opening.

The two positive CBOR bundles wrap a valid standard COSE profile fixture,
not a complete enrollment credential. They exercise empty and one-sibling
paths. The four negative bundles cover a missing receipt, bare legacy envelope,
single signature and 33 sibling hashes. Production credential/issuer/verifier
roundtrips live in prudent-admission's integration tests.

Regenerate from repository root:

```sh
cargo run -p prudent-core --example gen-transparency-vectors
(cd crates/reference-impl-go && go run ./cmd/transparency-fixtures)
```

`dev/rekor-oracle` invokes the real pinned upstream server validation/hash code.
`dev/cddl-oracle` independently checks the CBOR shape/cardinality contract;
Rust production decoding and Rust/Go crypto checks remain separate gates.
