# Site root trust-anchor pin

The positive file pins `did:web:site-a.example.com` to the four public keys
derived from the public test seed consisting of 32 bytes of `a7`. The Go
encoder generates the fixture, and the Rust encoder reproduces it byte for
byte. The Rust loader reads the fixture through the production on-disk API.
The pin relies on trusted out-of-band provisioning.

Both implementations reject the six negative files. They cover an unsupported
version, a nonminimal integer encoding, an extra field, an invalid DID, a
31-byte Ed25519 key, and a truncated document. The independent CDDL oracle
checks the positive shape and rejects the version, extra-field, and key-length
violations. The decoders also enforce deterministic encoding, DID syntax, and
the encoded file size cap.
