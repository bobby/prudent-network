# Signed status identity and freshness witnesses (ADR-0098/0101)

Regenerate with `cargo run -p prudent-core --example gen-status-vectors`.
All thirteen COSE_Sign1 fixtures have valid signatures from the public synthetic
issuer seed `[0x50; 32]`; the independent public key is in
`synthetic-issuer-ed25519.hex`. Never deploy fixture keys.

Three positives publish generation 0 clear, generation 1 revoked, then generation
2 refreshed with the revocation retained. Negatives cover missing/oversize URL,
unknown fields, the removed eight-field format, missing expiry/generation,
empty/reversed/overlong signed intervals, and a higher-generation cleared bit.
The last case is structurally valid and requires comparison with accepted state.
Time is injected: accept at issuance and the final millisecond, reject before
issuance and at exclusive expiry. CDDL checks structure, not time/transition
semantics. Rust production tests, the independent Go test oracle, and the reusable Go
verifier exercise the freshness and transition semantics. The Go test oracle
checks every fixture signature. The Go encoder independently
constructs and signs each positive claim from the published field values and
locked gzip representation, and compares the result with the Rust envelope.

`dev/check-status-reference-cddl.py` also validates member/TC/Group references:
32 shape-valid signed claims/buckets accepted, nine invalid shapes rejected.
These witnesses do not establish restart-safe persistence, authenticated time,
the complete outage/PQ profile or the full Go credential authorization gate.
