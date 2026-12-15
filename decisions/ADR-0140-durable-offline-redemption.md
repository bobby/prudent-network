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

## Independent Go witness

The Go reference stores the same claim digests in a protected local record.
Its byte layout is the literal `prudent-offline-offer-redemptions-v1\0`
header, the pinned 32-byte store ID, and zero to 262,144 strictly ascending
32-byte digests, compared lexicographically. Initialization is explicit.
The reader checks the header, store ID, record length, and digest order. An
exclusive file lock with a 250 ms acquisition budget covers the read, the
duplicate and capacity checks, and atomic replacement. A failed write puts
that handle out of service pending reopen. The new record is acknowledged
after the file and its containing directory have been synced.

The Rust SQLite database and Go protected record are local persistence
formats. Conformance compares their exact claim digest and redemption
decisions, including restart and racing workers. Operators recover each
store with its own storage procedure and the independently retained state
required by the selected recovery policy.

## Supervised restore

Stop redemption workers before capturing the store and its fingerprint.
Retain the approved fingerprint independently of the backup. The fingerprint
is SHA-256 over the NUL-terminated ASCII tag
`prudent-offline-offer-history-v1`, the 32-byte store ID, and every retained
32-byte claim digest in lexicographic order. SQLite verifies the redemption
sequence before computing the fingerprint and leaves it out of the digest.
This compares the set of completed redemptions independently of storage
format and claim insertion order.

With workers still stopped, open restored state through Rust
`SqliteReplayCache::open_recovered` or Go `OpenRecoveredOfflineOfferStore`
using the independently retained store ID and fingerprint. A mismatch
leaves redemption closed pending supervised recovery. A matching fingerprint
does not establish fresh time or the embedded credential's authority.

Use Rust `validate_offer_for_deployment` or Go `RedeemForDeploymentWithTime`
to enforce the ADR-0141 bounded outage policy. Both authenticate the logged
direct membership and expected device before committing. They require
trustworthy interval time through release and reject an interval that reaches
the offer's expiry. A claim that commits before a time failure remains spent
even if the credential cannot be released. For a SQLite filesystem backup, close every database
handle first so the main file includes committed WAL state.
