# RFC 9596 — CBOR Web Token (CWT) Claim Set as a Verifiable Credential Format

Defines a `vc` claim and supporting structure that lets a CWT carry a W3C Verifiable Credential payload, giving CBOR/COSE-native systems an alternative to the JSON-LD VC encoding. Supports Prudent `ADMISSION.md §3.2`, where admission credentials are issued as CWT-format VCs so they share the same CBOR pipeline as the rest of the wire format (CDDL-checked, deterministic, COSE-signed). Stable RFC.
