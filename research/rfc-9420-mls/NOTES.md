# RFC 9420 — The Messaging Layer Security (MLS) Protocol

Defines MLS group key agreement: TreeKEM ratchets, group state, Welcome/Commit/Proposal flow, ciphersuite negotiation. Cited in Prudent `MESH_ROUTING.md §12` (deferred items) as the candidate construction for group-scoped traffic — not in the v1 critical path but enumerated as the right primitive for later multi-party encrypted channels. Stable RFC; the PQ ciphersuite extensions are tracked separately.
