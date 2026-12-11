# ADR-0112 — Withdraw cached gateway and federation claims on reduced admission

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #72, #80, #14, #81; ADR-0077, ADR-0082, ADR-0111

## Reproduced problem

At parent `a1cdc5e` (the tree-identical rebased #111 head), native mutual QUIC
admission installs a replacement Member VC with reduced capabilities and the
routing actor applies its PeerReady role decision. The forwarding table still
reads the old PeerEntry gateway flag and federation prefixes. Those old claims
remain usable without another advertisement.

Three real admission-to-forwarding regressions first deliver IPv6 packets through
both roles, replace the credential through the production VC exchange, and
prove that ordinary member traffic still arrives. The same tests then receive
IPv6 packets under withdrawn gateway and federation permissions. The receiver
assertions fail on actual Data bytes, not on a source or configuration metric.
A valid forwarded root refresh queued after PeerReady supplies an actor-level
barrier; transport receipt alone would not prove the new role event ran.

## Decision

When a verified role decision denies an existing gateway or federation role,
remove that role's cached forwarding claim in the same routing actor turn that
updates the current role authorization maps. Use one shared helper for native
PeerReady and the library's verified re-admission path. Do not wait for a remote
peer to send another advertisement or for stale-entry pruning.

Restrict only the entry named by the full authenticated peer thumbprint. Under
one PeerTable write lock, clear is_gateway when gateway is denied and clear
federated_prefixes when federation is denied. Keep its address, reverse-address
index, tree coordinate, last-seen time, tier, signal and neighbour metadata.
Keep independently retained roles and ordinary member routing usable.

This operation only removes claims. A newly granted role, including an explicit
transition to TOFU, cannot synthesize a positive claim from previously stripped
cache state. A later signed advertisement must independently pass the current
ingest policy before installing a positive claim again. An absent peer entry
needs no mutation; the existing ingest gates apply when its first advert arrives.

Return a typed pair of actual removals. Increment separate aggregate gateway
and federation cached-withdrawal counters only when cached state changes. These
are local projection events, not downstream receiver acknowledgements or user
activity records. No new per-member log is added. The lookup/mutation is bounded
by the existing PeerTable and advertisement caps; no source I/O or await occurs
under its lock. Authorization updates remain behind admission-trust; the base
TOFU routing/transport feature graph remains valid.

This is an internal cache transition, not a wire artifact: no CDDL field, COSE
purpose, algorithm, credential format, dependency or compatibility path changes.
The normative role rules in Prudent Mesh §3.3 and the relevant ADRs are amended.

## Enforcement boundary and limits

For native replacement this transition takes effect when the routing actor
processes PeerReady. It is not a claim of traffic denial at TLS completion or
at mailbox enqueue. Already-dispatched bytes cannot be recalled. Tests establish
that the actor has applied the new decision before sending the denied packets.

This does not finish #72. Whole-session/credential expiry, all-path retained
revocations, source failure/capacity, existing-session mode changes, trusted time,
outage/recovery, actual downstream adapters and application E2E remain gates.
Advertisement identity/address binding and relayed-role provenance need separate
verification; this cache transition does not authenticate a new advertisement.
Independent TLS/security review and physical-pilot requirements remain open.

## Validation

Exercise the actual Native gate, real hybrid COSE/content-log VC verification,
mutual QUIC transport, TreeRunner mailbox, live forwarding table and production
TUN outbound loop using a memory TUN at the device boundary. Establish permitted
packets first, deny only the withdrawn roles after replacement, retain allowed
roles and member traffic, and test re-grant without cache resurrection followed
by a newly received valid advert. Keep injected clocks and deterministic library
coverage separate from native sockets. Remove each withdrawal guard and require
assertion failures; restore sources byte-for-byte. Run the workspace, feature,
determinism, conformance and dependency checks before publication.

Lessons: L7–L12, L15, L18, L22, L26–L29.

### Deterministic fixture correction

The initial portable test reused sequence 102 when seed 1 scheduled a late
bootstrap refresh after marker 101. Replay rejection correctly rejected that
stale marker. Both test marker builders now leave a 1000-step margin; production
root election is unchanged. The existing 105-byte RegressionVector format pins
the public identity/root fixture; its companion document records scheduler seed
1 and the original stale-sequence evidence. The sim test verifies canonical
bincode round-trip and the actor test consumes the fixture. This is a local
simulation regression artifact, not a new inter-node wire format.
