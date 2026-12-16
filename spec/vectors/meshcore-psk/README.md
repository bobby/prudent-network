# Scoped MeshCore PSK carrier

The Rust and Go implementations independently sign the same synthetic
version 2 claim under the Ed25519 test seed of 32 bytes of 0x71. The
receiver policy pins did:web:site.example, group bytes 0xbb, full
recipient bytes 0xaa, and rotation bytes 0xcf. The ciphertext fields
are synthetic fixed-width values. The Rust integration test exercises
real encapsulation and recipient recovery through the agent API.

Run the Rust MeshCore PSK unit tests and Go TestMeshCorePskEnvelope.
The Go test accepts the -regenerate-meshcore-psk flag to write the
witness.
