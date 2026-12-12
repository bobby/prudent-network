# ADR-0140 — Retain offline offer redemptions in a protected local store

- Status: Accepted
- Date: 2026-12-11
- Applies to: #63 and #81
- Lessons: L7, L11, L12 and L23

The `durable-status` feature provides a SQLite implementation of
ADR-0139's replay cache. Initialization creates an exclusive file in
a protected directory. Receivers open that existing file and pin its
independently provisioned, nonzero 32-byte store ID. Opening checks the
dedicated schema and database integrity without creating or migrating
state.

A claim is the digest of the authenticated issuer DID bytes followed by
the fixed 16-byte offer ID. The digest uses the `prudent-offline-offer-claim-v1`
NUL-terminated tag and the shared length-prefixed SHA-256 helper. The
database retains a sequence number and the digest for each claim.
This avoids storing the offer, member credential or issuer DID directly.

An immediate write transaction checks presence and capacity before
inserting. It acknowledges a new claim only after WAL/FULL commit.
The store retains at most 262,144 claims and uses the existing protected
database size bounds. Expiry or local clock changes never remove claims.
Contention waits at most 250 ms in SQLite. A failed commit puts that
handle out of service pending reopen and storage recovery.

Use one protected local database for receivers that share a host.
Backing it up does not establish that a restored copy is current.
Backup rollback, distinct hosts during a partition, and trusted time
remain separate policy decisions under #63.
