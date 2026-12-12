# ADR-0120 — Retain a durable authenticated checkpoint floor

**Status:** Accepted

**Date:** 2026-12-11

**Deciders:** Prudent maintainers

**Related:** ADR-0102, ADR-0119, #14, #63, #80

## Decision

Keep an explicitly initialized, protected SQLite floor for one configured
log. Initialization takes an operator-provisioned signed checkpoint and
its observation time. Open requires the existing store and the configured
pin. Authenticate the stored note on read and preserve the first
observation time across restart and equivalent re-observations.

For growth, verify the supplied append-only consistency proof against
the current authenticated floor and the new signed note in the same
write transaction. Reject malformed or oversized proofs, smaller trees,
same-size different roots and regressed observation clocks. The first
process to commit a newer floor changes the starting point for the next
advance. A proof from an outdated floor cannot authorize a different
transition. The store contains log checkpoints only. Its schema is
[checkpoint-history.sql](../spec/local/checkpoint-history.sql).

The storage boundary assumes a protected local filesystem and explicit
clock provenance for the initial observation. Restoring an older database
with matching configuration needs an external floor. This storage
implementation precedes daemon provisioning, checkpoint consistency proof
transport and authorized restore procedures.


## Verification

Exercise signed note initialization and reopen, unchanged-note expiry,
wrong pins, and a signed tree with an invalid or missing consistency path.
Test advancement through independent handles and reopen after an acknowledged
writer exits without dropping its connection. Re-run the status history
tests against the shared protected SQLite helpers.
