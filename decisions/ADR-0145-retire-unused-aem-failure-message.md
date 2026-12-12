# ADR-0145 — Retire the unused PinSketch failure wire message

**Status:** Accepted
**Date:** 2026-12-11
**Deciders:** Implementation maintainers
**Related:** #70, #79, ADR-0055, ADR-0066. L1, L11, L13, L18, L23, L25.

The routing runner reports a local PinSketch decoding failure to its own
reconciliation engine. The engine can transition that peer to Negentropy and
send a first Negentropy frame via its direct QUIC connection. Production
framing has PinSketch and Negentropy kinds. The separate failure CBOR type and
raw signing-input helper were scaffolding for a signal without a production
sender or receiver.

Remove the unused failure schema, codec and signing helper. Keep the failure
reason as a local mesh enum. Record local decoding failures at the actual
reconciler boundary using the existing failure counter. The on-wire PinSketch,
Negentropy and transport formats retain their current encodings and trust
checks. A future relayed or separately authenticated message requires an
explicit protocol decision and a complete signing and verification path.

The current receiver requires its local Negentropy phase before it accepts
the first Negentropy frame. This cleanup does not provide cross-peer fallback
coordination or production membership-diff application. Those remain #70
work if native routing is selected for the pilot.
