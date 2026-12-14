# DID document signature witnesses

`did.json` contains a synthetic federation discovery URL. The full Site root
key set is derived from the deterministic seed of 32 bytes of `0x57`.
`root-ed25519.bin` carries the public Ed25519 component. The companion binds
the full Site root and the Site DID. Rust and Go independently reproduce the
signature over the exact JSON bytes.

The negative files use an empty binding, a different binding, the wrong
COSE purpose, or truncated framing. The verifier tests reject a different
Site, a validly signed but unapproved document revision, and a replacement
root that reuses the Ed25519 signing key. Online HTTPS discovery has its own
resolver tests.

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials -run '^TestDIDDocumentSignatureVectors$' \
  -args -regenerate-did-companion
cargo test --locked -p prudent-admission --test did_document_signature_vectors
```
