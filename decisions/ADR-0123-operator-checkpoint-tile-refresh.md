# ADR-0123 — Refresh the checkpoint floor from a tiled log

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #63, #80 and #81
- Lessons: L7, L9, L11, L12, L22, L23 and L26

Add an explicit operator refresh command for a configured durable checkpoint
history and an operator-selected HTTPS prefix. The source uses the standard
[C2SP tlog-tiles read API](https://c2sp.org/tlog-tiles@v1.0.0) supported by
[Rekor v2](https://github.com/sigstore/rekor-tiles/blob/main/CLIENTS.md).
It authenticates the checkpoint note before requesting any hash tiles.
The request paths are determined entirely by the retained and candidate
tree sizes. The command sends no member ID, entry index or credential.

Reconstruct an RFC 6962 consistency proof from the full and partial tiles.
The durable history independently verifies the proof against the currently
committed root in the write transaction. A running daemon observes the
commit through its configured store. A same-root refresh preserves the
original observation.

The HTTPS client uses one prefix, no redirects, no proxy and no automatic
retries. A partial tile can be replaced by the corresponding full tile
after a 404 or 410. Bound response sizes to the expected tile width and
cap decoded proof-local tiles at 128. Fetching the candidate and proof
has a 30-second budget. Storage failures return separately. No failed
transport or proof result advances the history.

The initial deployment used operator-triggered refresh because new admissions required
receipts against the exact committed checkpoint. Coordinate advances
with receipt distribution. Trusted time and automated receipt recovery
remain unresolved. The log or network can observe which daemon
retrieves these aggregate resources and when.

[ADR-0124](ADR-0124-local-checkpoint-ancestry-for-receipts.md) adds bounded local receipt continuity across advances.
