# Credential-bound RAC witnesses (ADR-0100)

These are **public synthetic test identities**, including the explicitly named
member seed in `synthetic-witness.tsv`. Never deploy these keys. Generate after
the credential corpus with `cargo run -p prudent-core --example gen-reaffirmation-vectors`.

Positive request, signed challenge, compact proof and signed RAC reference the
exact inner hybrid `member-vc-001` envelope copied as `positive/member.cbor`.
The digest excludes detachable transparency metadata. The Go standard crypto
oracle independently verifies the member/challenge signatures, recomputes both
tagged digests (including pinned Site signing-key context) and regenerates byte-identical member proof/signature bytes.

The ten negative files contain old/extra-field maps or invalid RAC lifetimes.
Every signed negative has a valid Site signature under the correct COSE purpose;
rejection is not a substitute signature failure. `rac-overlong` and
`rac-empty-interval` are CDDL-shape-valid and fail semantic lifetime checks.

This is a narrow wire/crypto witness. Full Go credential authorization, source
freshness, outage policy and deployment readiness remain separate milestone gates.
