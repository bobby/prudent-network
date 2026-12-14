# DID document signature witnesses

`did.json` is a synthetic DID document containing a federation discovery URL.
`did.json.sig` signs its exact bytes under the public test key in
`root-ed25519.bin`. Rust and Go reproduce the signed companion.

The negative files contain a signature from the same key under a different
purpose, a signature with a nonempty binding, and a truncated envelope.
Both implementations also refuse the valid companion when supplied with a
different body or a different pinned Site key. These cases exercise the
companion contract. HTTPS fetching, expected Site selection and cached
document freshness belong to the caller.

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials -run '^TestDIDDocumentSignatureVectors$' \
  -args -regenerate-did-companion
cargo test --locked -p prudent-admission --test did_document_signature_vectors
```
