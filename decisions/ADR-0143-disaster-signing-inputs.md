# ADR-0143 — Distinct disaster authorization signing inputs

**Status:** Accepted
**Date:** 2026-12-11
**Deciders:** Implementation maintainers
**Related:** #63, #79, ADR-0021, ADR-0023, ADR-0040, ADR-0087, ADR-0141. L1, L11, L12, L23, L25.

Disaster authorization combines direct Ed25519 signatures from an officer
quorum and an inline hybrid countersignature from the Site. The old code
gave the signing algorithms only a digest, and its two raw signing roles
shared one tag. The project requires a literal purpose tag in the bytes
passed directly to each signing algorithm for a shared key.

Officers and the Site root use different literal tags. Each tag precedes an
eight-byte big-endian length and a single canonical dCBOR claim. The Site
signing claim includes the officer signatures, while each officer signs the
same claim before those signatures are present. The wire fields stay the
same. COSE-signed officer rosters and disaster log entries still follow
standard COSE. The stock issuer and verifier require the inline Site root
countersignature, and the unused wrapper helpers are retired.

Replace existing pre-release officer and Site authorization signatures with
newly authorized artifacts. The old digest inputs are not accepted. This
change covers authorization signing inputs. Site- and deployment-bound
rounds, governed activation, the PQ policy for officer rosters, and recovery
remain under #63 and #79.

The [deployment-scoped profile](../docs/scoped-identity-wire.md#deployment-scoped-disaster-issuance)
defines the v2 role tags and appends the independently supplied binding.
A configured Admission audience requires that profile. The original raw
v1 inputs remain available to the standalone fixture and library profile.
