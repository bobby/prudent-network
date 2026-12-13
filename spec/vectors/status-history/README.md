# Protected local status history

ADR-0102 local-format fixtures, not inter-node messages or part of the Go wire
freeze gate. All keys, identifiers and publications are synthetic. The generator
uses the production initializer and signed provider to commit a locked status
bucket, then exports the actual SQL blobs. It exports no SQLite database or WAL.

Regenerate with `cargo run -p prudent-admission --features durable-status --example
gen-status-history-vectors`. `dev/check-status-history-cddl.py` independently
checks four positive shapes and six invalid shapes with Ruby CDDL. Signature,
namespace/pin provenance, accounting and transition semantics are checked by the
real-store production-provider tests. The Go history tests reproduce the three
canonical records, reject all six malformed shapes, and exercise authenticated
reopen and rollback through the Go snapshot store.


The Go history test independently emits `positive/snapshot.cbor` from the
canonical records. Rust's CLI test reproduces its SHA-256 from a populated
SQLite history and rejects an older valid history with the same namespace.
Regenerate the snapshot from the repository root with the pinned Go toolchain.

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials -count=1 \
  -run '^TestStatusHistoryRustRecords$' -args -regenerate-status-history-snapshot
```
