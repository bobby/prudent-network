# RFC 3972 — Cryptographically Generated Addresses (CGA)

Defines how to bind an IPv6 interface identifier to a public key by hashing the key (plus modifier, subnet prefix, and a sec-parameter hashcash) into the low 64 bits of the address. Supports Prudent `MESH_ROUTING.md §2.2`, where node addresses are derived from the node's signing key so address ownership can be proved without an external PKI. CGA is the older RSA-oriented construction; ORCHIDv2 (RFC 7343) is the more general design we prefer for PQ-aware identifiers — both included for comparison. Stable RFC.
