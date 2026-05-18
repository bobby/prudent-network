# cjdns Whitepaper (Caleb DeLisle)

Architectural whitepaper for cjdns: a self-organising IPv6 overlay where each interface identifier is the public key hash of the node, and routing uses tight source-routes computed from a DHT over a spanning tree (CryptoAuth + Switch + Router layers). Supports Prudent `MESH_ROUTING.md §1` (overlay-network framing) and §3 (per-link CryptoAuth handshake pattern). Older but still the canonical design reference for the "every IP is a key, route is a path label" approach Prudent builds on.
