# ADR-0102 — Durably retain authenticated status observations

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #80, #63, #14, #57, #58, #72; ADR-0098, ADR-0100, ADR-0101

## Problem

ADR-0101 retains signed publications and revoked bits only within one provider.
Reconstructing the provider after a normal restart can therefore accept an older,
still-fresh signed publication and forget an observed revocation. The production
file-source builders also construct separate volatile providers for admission
and polling. Signed source freshness is not durable observation consistency.

## Decision

Make history an explicit, sealed `StatusHistory` input to SignedStatusProvider.
Move signature verification, reference binding, temporal checks and shared
transition validation into this history boundary. Memory history is explicitly
named and caller-selected for deterministic simulation/fixtures. Production
seeded daemon provisioning requires an existing persistent history, never a
missing-file fallback to memory. Delete the implicit volatile constructor path.

Use pinned rusqlite 0.44 with bundled SQLite and only `bundled`/`limits` features.
Its Rust 1.89 MSRV matches the workspace. Use SQLite WAL transactions with
`synchronous=FULL`, `fullfsync=ON`, no busy wait and checked effective settings.
`BEGIN IMMEDIATE` serializes compare-and-commit across connections/processes;
commit must succeed before any authenticated bucket is returned. Avoid a custom
journal and avoid rewriting all previously accepted buckets on every query.
The normative local SQL schema is `spec/local/status-history.sql`; each stored
key/value follows `spec/cddl/local/status-history.cddl` before implementation.
This is local protected state, not a new inter-node protocol or cryptographic
primitive, and not part of the wire-format Go freeze gate.

Persist each latest canonical signed bucket envelope, its pinned signing key and
last accepted observation time. Re-authenticate persisted envelopes against
caller-configured pins; never discover trust keys from disk records. Retain
expired observations for rollback/revocation comparison without authorizing on
their expired freshness. Reject changed/missing signing-key provenance until an
explicit migration policy is implemented; a new pin does not silently reset
previous history. All ADR-0101 monotonic constraints remain mandatory.

One transaction reads the latest metadata and selected record, validates signed
freshness, global and per-record observation time, generation, exact-payload
identity, publication time, allocation size/freeze and known revoked bits, then
writes the replacement record and accounting/time floor. Do not authorize from a
stale process-local disk cache. Store a global accepted-time floor as well as
per-record times. Identical evidence at an identical accepted time needs no new
write. Do not keep per-member identifiers or an authentication/event journal.

Caps: 1024 records, 16 MiB aggregate inflated bits, 1024-byte encoded keys,
100-KiB stored observations, 4-KiB metadata, 64-MiB database. Configure SQLite
value/SQL/page/cache limits; check lengths before copying SQL blobs, cap row
iteration, and validate metadata count/bytes/time against authenticated records
at startup. Keep parameterized SQL. Do not enable extension loading. Invalid,
unknown-version, mismatched-ID, oversized, corrupt or missing state fails closed.

Initialization is a separate explicit operator operation, exclusively creating
a new file and refusing overwrite. Bind the store to a configured nonzero
32-byte ID. Normal open never creates or repairs an empty logical history.
Use a protected local directory, mode 0600 for the database, and sync the parent
after initialization. The stock daemon gains explicit path/ID configuration and
an initialization command; its admission gate and poller share that configured
history. Keep the existing #57 all-or-nothing publication policy. Move blocking
persistent verification/polling to the production blocking-I/O boundary; pure
memory policy stays deterministic under madsim.

Persistence failures return a discriminated error and no successful admission.
An indeterminate commit may have durably retained a stricter observation; never
compensate by deleting/reverting history. Reopen/recover through the database's
transaction mechanism. Known revocations must survive ordinary restart, crashed
process exit and regressed caller clocks. A rejected candidate must not erase
previously committed records or release a signed RAC.

## Trust and remaining gates

The storage guarantee assumes a protected local filesystem and a storage stack
that honors durable commits. SQLite transaction recovery is not an external
anti-rollback anchor. An administrator restoring the entire database and its
configuration from an older backup cannot be detected solely from that same
restored disk. Protected monotonic anchors, authorized restore/reconciliation,
key-epoch migration, trusted time/uncertainty and complete cold-start provenance
remain #63/#80/#14 requirements. Do not claim adversarial whole-disk rollback
protection or mark #80 complete based on ordinary restart durability.

No disaster flag widens signed bucket validity. The separate authorized 30-day
outage policy, cached-RAC known-revocation overrides, authoritative source
completeness and effective session withdrawal remain #63/#14/#57/#72/#79 gates.
The L2 generation policy in #58 is not changed or duplicated by this store.

## Validation

Exercise production providers over real durable stores: close/reopen, old and
cleared-bit replay, expired retained history, changed pins, missing/corrupt/empty
state, count/byte/time consistency, regressed clocks, concurrent independent
connections, failed transaction/retry, subprocess acknowledgement then abrupt
exit, and startup without implicit initialization. Validate actual local CBOR
with independent CDDL; keep all existing vectors byte-stable. Run feature,
no-default, tokio, checked madsim, lint/docs and fresh dependency/security gates.

Sources: [SQLite synchronization semantics](https://www.sqlite.org/pragma.html#pragma_synchronous),
[SQLite transactions](https://www.sqlite.org/lang_transaction.html),
[rusqlite features and MSRV](https://docs.rs/crate/rusqlite/0.44.0/source/Cargo.toml).

Lessons: L1–L3, L5, L7–L12, L18, L22–L26, L28.
