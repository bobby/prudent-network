# RFC 9200 — Authentication and Authorization for Constrained Environments (ACE) Using OAuth 2.0 (ACE-OAuth)

Specifies the OAuth 2.0 framework profile for constrained-IoT-style environments: token issuance, introspection, and proof-of-possession over CoAP/HTTP using CBOR/CWT payloads. Supports Prudent `ADMISSION.md §11`, where the admission-control flow models federated capability tokens on the ACE token model so embedded relay nodes can validate scoped grants without a heavyweight TLS stack. Stable RFC; works in tandem with RFC 9596 (CWT-format VC) for the actual token content.
