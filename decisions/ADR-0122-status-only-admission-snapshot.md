# ADR-0122 — Remove unsigned checkpoints from admission snapshots

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #63, #80 and #81
- Lessons: L1, L2, L7, L11, L12, L22 and L23

The local [admission snapshot](../spec/cddl/admission/admission-snapshot.cddl)
contains signed status buckets, a capture time and the expected full log
key identifier. The native daemon obtains checkpoint authority from the
independently pinned database in ADR-0121.

Remove the unsigned checkpoint field and both snapshot-backed checkpoint
cache constructors. The strict decoder rejects snapshots containing the
former `sth` field or other unknown fields. Operators regenerate those
local artifacts with the current schema. The version number stays at 1
while the project is pre-release. The local format is never sent to peers.

File-based status publication still feeds the native daemon and L2
adapter. An SDK verifier built from a status snapshot receives its
checkpoint source from its caller.
