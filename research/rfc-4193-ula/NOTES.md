# RFC 4193 — Unique Local IPv6 Unicast Addresses

Defines the `fc00::/7` ULA prefix and the algorithm for generating a random 40-bit Global ID so independently administered networks can each carve out a /48 with negligible collision risk. Supports Prudent `MESH_ROUTING.md §2.1`, where the federation overlay addresses are scoped to ULA space (specifically `fd00::/8` locally assigned) before per-node CGA/ORCHIDv2 hashes are applied. Read alongside RFC 3972 / RFC 7343, which generate the lower 64 bits cryptographically. Stable RFC, no churn expected.
