# ADR-0144 — Literal RAC member signing input

**Status:** Accepted
**Date:** 2026-12-11
**Deciders:** Implementation maintainers
**Related:** #63, #74, #79, ADR-0087, ADR-0100, ADR-0143. L1, L11, L12, L23, L25.

Use Ed25519 directly over the RAC member proof's literal purpose tag and
length-prefixed fields. The previous computation passed a SHA-256 digest
into Ed25519, so the signing input did not start with the mandatory L25 tag.

The input starts with `b"prudent-rac-proof-v2\0"`. Follow it with the existing
ordered fields, each preceded by an unsigned 32-bit big-endian length.
Timestamp values remain eight-byte big-endian values. The member builder and
issuer use one shared Rust helper. The independent Go oracle compares the
entire signing input and verifies and reproduces the synthetic proof.

The challenge and RAC remain standard COSE. The compact proof map retains its
current fields and carries a signature only over the new input. There is no
verification fallback for previously generated digest-based proofs. Generate
new pre-release proofs for the current challenge. Existing time, status,
authority and single-use redemption checks still apply.

The deployment-scoped profile in [Admission §7.1](../ADMISSION.md#71-credential-bound-messages)
replaces the v2 tag with the v3 tag and appends the length-prefixed full
Admission audience. The signed challenge and RAC authenticate the same
audience in COSE. The v2 witness is retained for conformance and downgrade
coverage.
