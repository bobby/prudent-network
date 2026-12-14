# X-Site trust discovery bundles

The Go conformance encoder generates an empty bundle and a bundle containing
the exact locked `x-site-tc-001.cbor` envelope. The Rust parser reproduces both
files. The negative fixtures cover an unknown map field, a noncanonical
version integer and truncation. Both implementations reject them.

The bundle carries candidate credentials for discovery. The enclosing
container supplies neither Site authentication nor authorization. A caller
verifies each credential and the resulting authorization path separately.

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials -run '^TestXSiteTrustBundle' \
  -args -regenerate-trust-bundle
cargo test --locked -p prudent-core --test x_site_trust_bundle_vectors
```

[Discovery schema](../../cddl/discovery/x-site-trust-bundle.cddl)
