# draft-ietf-tls-ecdhe-mlkem (rev -04)

IETF TLS WG draft defining the hybrid X25519+ML-KEM-768 and SecP256r1+ML-KEM-768 named groups for TLS 1.3 key exchange, including the combiner (concatenated shared secrets fed to HKDF). Supports Prudent `PROTOCOLS.md §3.2`, which adopts the same combiner for hybrid KEM in non-TLS contexts (mesh-link rekey, admission key wrap). Active draft — IANA codepoints and combiner ordering have been stable through several revisions but expect a final renumber at publication; treat as "shape stable, codepoint provisional".
