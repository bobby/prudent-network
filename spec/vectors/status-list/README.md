# Signed status identity witnesses (ADR-0098)

Regenerate with `cargo run -p prudent-core --example gen-status-vectors`.
The one positive and three negative COSE_Sign1 fixtures all have valid signatures
from the public synthetic issuer seed `[0x50; 32]`. The positive payload binds
bucket 7 to an opaque canonical list URI. Negatives omit the signed URI, add an
unknown field, or exceed its 512-byte limit. Never use fixture seeds in deployment.

The conformance test independently checks signature validity and typed claim
acceptance/rejection. `dev/check-status-reference-cddl.py` checks their actual
signed payload shapes with the locked Ruby CDDL validator, alongside all 25
MemberVC/TC/Group positives and three correctly signed missing-number references.
Production verifier/poller/RAC tests check issuer/URI/number mismatches separately.
These witnesses do not establish status freshness, restart-safe rollback
protection, the complete per-consumer PQ profile or full Go credential semantics.
