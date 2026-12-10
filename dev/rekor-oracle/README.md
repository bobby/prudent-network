# Independent upstream Rekor format/crypto witness

Run from this directory with Go 1.27.5:

```sh
go run -mod=readonly . ../../spec/vectors/transparency
```

This invokes Rekor v2.4.9's actual `hashedrekord.ToLogEntry` validation with the
stable Ed25519ph algorithm enabled, canonicalizes the returned protobuf JSON
using its RFC 8785 dependency, and compares entry bytes and `ToEntryHash` results
to both Rust and Go fixtures. It also requires upstream rejection of a tampered
digest. No log entry is uploaded and no network service is contacted by the
oracle; Go may download checksum-pinned build dependencies.

The module is separate from the lightweight Go conformance library so upstream
server dependencies do not become library/runtime dependencies. All fixture
seeds/openings are public synthetic material. This proves actual entry-format
and anchor-signature interoperability; it does not prove HTTP, checkpoint,
consistency, freshness, authorization, or production deployment readiness.
