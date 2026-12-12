# ADR-0124 — Verify older receipts against a fresh append-only head

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #61, #63, #67, #80 and #81
- Lessons: L7, L9, L11, L12, L22, L23 and L26

A log advance leaves the existing entries in place. A receipt can therefore
establish inclusion under a prior root when local consistency proofs link
that exact root to the current authenticated head. See [RFC 9162 §2.1.4](https://datatracker.ietf.org/doc/html/rfc9162#section-2.1.4)
for the append-only property.

On advance, commit the previous root and its verified consistency path in
the same SQLite transaction as the new signed head. Keep at most the
32 most recent nonempty ancestor roots. The newest signed note supplies
authority for the whole retained proof chain. On open, verify the entire
bounded chain. During admission, read the head and the links from one
database snapshot and verify every link needed for the requested root.
An unavailable, stale, or invalid head cannot authorize a receipt.

The receipt must match the full trusted log ID, exact tree size and root.
The verifier still checks the credential-bound leaf and inclusion path,
the original credential signatures and policy, and the current status
evidence. The fresh head contributes its original observed deadline to
the new admission decision. A prior decision keeps its existing deadline.
Replaying the same head cannot renew its authority or evict ancestors.

Admission does no member-specific lookups at the log. The local chain
contains roots and proof paths only. A receipt for an unobserved or pruned
root requires updated evidence before it can be used. Provision a newly
installed verifier with a checkpoint that covers the receipts in use.
The version-1 pre-release database layout changes and the old layout is
rejected. Reprovision from an independently trusted signed head using its
original observation time. External rollback protection, a policy for
refresh cadence, and receipt distribution beyond the retention window
remain open.
