# RFC 9221 — An Unreliable Datagram Extension to QUIC

Adds DATAGRAM frames so a QUIC connection can carry unreliable, unordered messages alongside its reliable streams while still benefiting from the shared crypto/congestion/migration context. Supports Prudent `MESH_ROUTING.md §4.3`, where mesh control packets (announce, beacon, gossip) ride on QUIC DATAGRAMs instead of an extra UDP socket so we get authentication and path-validation for free. Stable RFC.
