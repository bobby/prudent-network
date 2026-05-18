# RFC 7343 — ORCHIDv2 (Overlay Routable Cryptographic Hash Identifiers, Version 2)

Specifies a 128-bit IPv6 identifier built by hashing a public key (or other context-specific input) into a routable prefix, with explicit support for algorithm agility. Directly supports Prudent `MESH_ROUTING.md §2.2`, where node IPv6 identifiers are derived ORCHIDv2-style so address authority can be re-bound when signing primitives migrate (e.g., Ed25519 → ML-DSA). Use this as the canonical reference over RFC 3972 when designing the Prudent address-derivation construction. Stable RFC.
