# Standard COSE conformance vectors

ADR-0090 replaces the pre-release payload-digest envelope profile completely.
The current profile is RFC 9052 COSE_Sign / COSE_Sign1, with fully specified
Ed25519 (-19), ML-DSA-44 (-48), ML-DSA-65 (-49), fixed protected maps, empty
unprotected maps, inline payloads, and authenticated expected purpose/context.
There is no private body-level hybrid algorithm or legacy acceptance path.

Regenerate the five positive and six negative codec fixtures from the repo root:

```sh
cargo run -p prudent-core --example gen-cose-vectors
```

Positive hybrid fixtures cover empty, 32-byte, and 1-KiB payloads; their expected
purpose is `MemberVc`. Negatives cover each signature being stripped, forbidden
body-level alg, mismatched per-leg alg, truncated ML signature, and detached
payload. The first two return `WrongSignatureCount`, header violations return
`Profile`, and the remaining cases return their specific codec error.
`prudent-conformance/tests/codec_vectors.rs` verifies positive signatures and
byte equality through the production API and rejects each negative shape.

`interop/` contains twelve reciprocal public synthetic Rust/Go fixtures: both
hybrid schemes and Sign1, each with empty and nonempty expected binding.
The two TSV manifests record filename, scheme, expected purpose, binding hex,
Ed public key hex, and ML public key hex (`-` for Sign1). They contain no
private keys. Fixture generators intentionally use public deterministic seeds;
never use them for deployment.

```sh
cargo run -p prudent-core --example gen-cose-witness
(cd crates/reference-impl-go && go run ./cmd/cose-fixtures)
cargo test -p prudent-core --all-features --test cose_standard_profile
(cd crates/reference-impl-go && go test ./... -count=1 -race)
```

Go independently reconstructs RFC signing structures and verifies with standard
library Ed25519/ML-DSA; it shares no Rust, coset, or PQClean code. Rust verifies
the Go-produced bytes as well. Tests reject wrong purpose/binding, either broken
hybrid leg, payload tampering, header changes/movement/duplication, unsupported
critical parameters, noncanonical outer and embedded encoding, stripping,
detachment, truncation and resource-budget violations. The Conformance workflow
runs reciprocal verification and checks fixture regeneration for byte drift.

This establishes the COSE profile gate. It does not establish W3C VC/CWT wallet
compatibility, full credential authorization, or every-vector Go parity (#74).

## Signing purpose evidence

`purposes.tsv` maps every registered purpose and its deployed binding form to
its scope, COSE profile and artifact evidence. The two bootstrap rows cover
member-signed peer lists and Site-signed public directories. Native Mesh, L2
and other consumer rows record their profile without moving their freeze into
the pilot scope.

The Python oracle independently encodes the RFC 9052 signing structures for
each row in `purpose-inputs.tsv`. Rust checks those bytes through coset and Go
checks them using its separate encoder and standard-library Ed25519 and
ML-DSA verifiers. The implementations independently sign and reproduce the
same full envelope digest in `purpose-envelope-digests.tsv`. The sample opaque
payload isolates the signing profile. The artifact column names where the
actual wire shape and authorization rules are exercised.

The separate cryptographic oracle checks Ed25519 against RFC 8032 and ML-DSA
against pinned libcrux FIPS 204 implementations. The reciprocal profile corpus
also exercises the hybrid ML-DSA-65 format. [Algorithm known answers](../../../crates/prudent-conformance/tests/kat_oracle.rs)

Regenerate and compare the witnesses from the repository root.

```sh
python3 dev/check-cose-purposes.py --regenerate
go -C crates/reference-impl-go test -mod=readonly ./cose \
  -run '^TestRegisteredPurposeWitnesses$' -count=1 -args -regenerate-purpose-envelopes
cargo test --locked -p prudent-core --all-features --test cose_standard_profile
```
