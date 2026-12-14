# ADR-0161 — Independent Go enrollment issuer

**Status:** Accepted for implementation

**Date:** 2026-12-13

**Related:** #74, #63, #263, ADR-0019, ADR-0091, ADR-0160

The Go conformance implementation previously verified the Prudent
enrollment challenge signature independently. The witnessed offer,
challenge and single-use credential issuance needed their own matching
stateful implementation and byte comparison.

Implement a bounded, process-local Go issuer with injected current time,
entropy and log submission. Preserve the ordered scope array from the
witnessed approval. Validate the offer and transaction code before claiming
token capacity, and bind each challenge to the expected issuer and device's
full four-key thumbprint. Use the exclusive expiry rules of ADR-0160.
Serialize successful redemption of each token while allowing unrelated
tokens to proceed during submission.

Sign the authorized Member VC, retain its opening and blinded request, and
reuse the same prepared data after a failed log operation. The selected
submitter authenticates the checkpoint. The issuer checks the returned log
ID, inclusion index, proof path and root for its exact blinded commitment.
Recheck the deadline and current reservation before consuming the token
and returning the complete detached credential. Offers and tokens are
local to one issuer instance and expire or are discarded on restart.

The bounded-clock issuer passes both UTC bounds to the status source. A
durable source uses `ObserveAtInterval` to validate the full signed status
window before replacing the retained publication. `CurrentObservationAtInterval`
checks the signed expiry without updating the history. An unusable update
preserves the previous history and does not consume the witnessed offer.
The issuer samples the clock again after the lookup and before releasing
authority.

Rust and Go both reproduce the locked token JSON and complete logged
credential CBOR, using the existing canonical COSE and receipt profile.
The reference uses typed issuer operations. HTTPS wallet interoperability,
durable multi-process issuance and deployed time sources have separate
acceptance criteria.

Lessons L2, L5, L7, L11, L12, L15, L26.
