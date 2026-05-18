# RFC 9000 — QUIC: A UDP-Based Multiplexed and Secure Transport

The core QUIC v1 specification: connection establishment, streams, flow control, loss detection, and integration with TLS 1.3. Supports Prudent `MESH_ROUTING.md §4.1`, where QUIC is the inter-node transport over UDP (the public-IP path), giving us 0-RTT resumption, connection migration, and stream multiplexing on a single UDP socket. Read together with RFC 9221 (datagrams) for the unreliable mesh-routing channel. Stable RFC.
