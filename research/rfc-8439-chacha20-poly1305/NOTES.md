# RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols

Defines the ChaCha20 stream cipher and the Poly1305 one-time authenticator, plus the AEAD_CHACHA20_POLY1305 construction. Supports Prudent `PROTOCOLS.md §3.3` as the link-layer AEAD for mesh datagrams (chosen over AES-GCM for software performance on the constrained-CPU node profile). Stable RFC.
