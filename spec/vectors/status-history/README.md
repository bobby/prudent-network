# Protected local status history

ADR-0102 local-format fixtures, not inter-node messages or part of the Go wire
freeze gate. All keys, identifiers and publications are synthetic. The generator
uses the production initializer and signed provider to commit a locked status
bucket, then exports the actual SQL blobs. It exports no SQLite database or WAL.

Regenerate with `cargo run -p prudent-admission --features durable-status --example
gen-status-history-vectors`. `dev/check-status-history-cddl.py` independently
checks three positive shapes and six invalid shapes with Ruby CDDL. Signature,
namespace/pin provenance, accounting and transition semantics are checked by the
real-store production-provider tests. The Go history tests reproduce the three
canonical records, reject all six malformed shapes, and exercise authenticated
reopen and rollback through the Go snapshot store.
