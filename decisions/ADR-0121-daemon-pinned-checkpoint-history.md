# ADR-0121 — Use the pinned checkpoint history in prudent-meshd

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #63, #80 and #81
- Lessons: L7, L9, L11, L12, L15, L22, L23, L26

## Decision

Seeded admission in the native daemon requires the protected checkpoint
history from ADR-0120. Operators provision its absolute local path, exact
note origin and C2SP verifier key independently of the snapshot. The
derived full log ID must equal the snapshot log ID. A missing, unreadable
or unauthenticated history prevents startup. A valid retained checkpoint
can remain on disk after expiry. An expired checkpoint denies fresh
admission while permitting authenticated recovery to a later root.

The verifier reads only the configured history and reauthenticates the
retained note. An authorized administrative update of the database is
visible without daemon restart. An unavailable store fails closed and
produces an explicit error. The generic cache advance method cannot
bypass the durable store's consistency proof requirement.

The local member file carries the canonical logged member envelope that
peer admission already decodes. The daemon preserves its exact signed
credential and detached receipt through presentation. It rejects a bare
COSE envelope at file load. This also supplies the correct object for
provisioning a receipt against an advanced checkpoint.

The snapshot schema and public file cache were subsequently tightened in
[ADR-0122](ADR-0122-status-only-admission-snapshot.md).

## Operator workflow

The configuration example and commands live in
[docs/status-history.md](../docs/status-history.md). Initialization requires
a signed note and its separately established observation time. It refuses
overwrite. The advance command accepts a bounded local proof file with
consecutive 32-byte siblings in RFC 6962 order and no framing. It verifies
the signed note and proof against the committed floor. Re-ingesting an
unchanged checkpoint retains its original observation time.

The stock daemon currently matches a presented receipt to the exact
retained checkpoint. When preparing a new floor, arrange matching logged
credential files for presenters. Updating a running daemon's own
presentation requires restart. A synchronized credential recovery workflow
and online tile acquisition remain to be implemented. Administrative
commands use the local wall clock and do not provide a trusted-time
attestation. Database restore still requires an external freshness floor.
