# TLS key delegation contract witnesses (ADR-0108)

These are **synthetic public test keys; never deploy them**. The generator is
`cargo run -p prudent-core --example gen-tls-delegation-vectors`. Identity Ed25519
and ML-DSA seeds are 32 repetitions of `0x61` and `0x62`; dedicated TLS seeds
are repetitions of `0x55` and `0x56`. KEM public keys derive from the ordinary
four-key generator at seed `[0xD8; 32]`. The metadata contains public values only.

Four positives cover current/rotated dedicated keys, the last X.509 calendar
second and the first UNIX interval. All use strict two-entry COSE_Sign with
operation-selected purpose `tls-key-delegation`. The Go peer independently
derives signing keys, hashes all four identity keys, derives the IPv6 address,
encodes each claim and signs each positive, requiring exact byte equality with
Rust's complete envelope. This is a wire/cryptographic oracle, not the full Go
admission implementation or a live TLS interoperability claim.

Twenty-eight negatives cover missing/unknown/mistyped fields, classical scheme,
byte lengths, invalid intervals/calendar range, duplicate/noncanonical CBOR,
receive budgets, all certificate/identity/network/time bindings, wrong purpose,
each damaged signature leg and single-signature/raw legacy shapes. All except
the two damaged signatures, Sign1 and raw bytes are genuinely hybrid-signed.
The raw legacy witness is 2484 zero bytes representing the old wire shape;
it makes no claim of a cryptographically valid old delegation.

`other-*` witnesses remain correctly signed and shape-valid but fail the
locally expected binding. Empty/reversed intervals, wrong purpose and corrupt
signature bytes can also be CDDL shape-valid: CDDL does not authenticate them.
The Ruby CDDL oracle accepts 15 shape-valid and rejects 15 invalid cases; strict
Rust/Go parsers separately reject the two noncanonical payload witnesses.

The runtime still uses the previous classical live proof until ADR-0108's
following runtime migration adopts this contract and removes that path. These
fixtures do not complete #65/#77 review, #79 profiles, admission/revocation,
trusted-time/outage policy, application E2E, or the physical pilot.
