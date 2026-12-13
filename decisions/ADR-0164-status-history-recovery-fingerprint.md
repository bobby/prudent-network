# ADR-0164 — Verify a restored status history against an independent fingerprint

**Status:** Accepted for implementation

**Related:** #63, #80, ADR-0102, ADR-0141. L7, L11, L12, L23.

An older complete status store may pass all internal signature and
accounting checks. During supervised recovery, compare the candidate's
authenticated contents with a fingerprint retained independently by the
Site before returning it to service.

The fingerprint is SHA-256 of the canonical status history snapshot in
`spec/cddl/local/status-history.cddl`. It includes the namespace, observation
time floor, accounting and every authenticated identity and observation in
encoded identity order. It uses the same bytes as the Go status history
floor. It is independent of SQLite page layout, the WAL and filesystem
timestamps. The Rust implementation verifies and hashes the records in
one read transaction, streaming one bounded row at a time.

The operator obtains the expected fingerprint from the independently
approved record. The history command checks the configured Site and status
signing pins and returns an error on mismatch. Freeze writes during backup
and the final restore check so the checked state is the state being used.

The fingerprint is an exact observation of trusted local state. It supplies
neither time nor an automatic monotonic anchor. A mismatch requires
Site-authorized reconciliation or recovery before activation. Use the
independent Site root and checkpoint recovery controls separately.
