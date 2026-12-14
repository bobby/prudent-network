# Credential-bound RAC witnesses (ADR-0100 and ADR-0144)

These are **public synthetic test identities**, including the explicitly named
member seed in `synthetic-witness.tsv`. Never deploy these keys. Generate after
the credential corpus with `cargo run -p prudent-core --example gen-reaffirmation-vectors`.

Positive request, signed challenge, compact proof and signed RAC reference the
exact inner hybrid `member-vc-001` envelope copied as `positive/member.cbor`.
The digest excludes detachable transparency metadata. The Go standard crypto
oracle independently verifies the member/challenge signatures, recomputes the credential digest and literal member signing input with the
pinned Site key, and regenerates byte-identical proof and signature bytes.
The reusable Go credential implementation reproduces the locked request,
signed challenge and proof, and rejects the malformed flow messages.

The four `positive/deployment-*.cbor` artifacts use the audience `31`
repeated 32 times with the same public fixture keys. They cover the
audience-bound member, signed challenge, raw member proof, and signed RAC.
The Rust and Go suites reproduce the scoped proof bytes and reject a
different expected audience.

The ten negative files contain old/extra-field maps or invalid RAC lifetimes.
Every signed negative has a valid Site signature under the correct COSE purpose;
rejection is not a substitute signature failure. `rac-overlong` and
`rac-empty-interval` are CDDL-shape-valid and fail semantic lifetime checks.

For issuer and receiver lifecycle evidence, see the
[Site root cutover corpus](../site-root-transition/README.md), which uses
current authority for issuance and bounded retained status for liveness.
