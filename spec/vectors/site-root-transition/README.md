# Site root transition claim witnesses

`scheduled.cbor` and `recovery.cbor` encode version 1 of the
[Site root transition claim](../../cddl/credentials/site-root-transition.cddl).
They use the same public synthetic inputs except for key 8, the transition kind.
The four successor key fields use repeated test bytes in the registered
concatenation order. These are format fixtures and contain no deployable keys or
approvals. The `.sha256` files contain the corresponding event IDs.

The Go witness encodes and decodes the claims independently from the known
field values and verifies both event IDs. Rust checks shape, canonical bytes, exact epoch
advance, cutover ordering and the same event IDs.

The files in `proofs/` are the two signed bundle witnesses from the
[admission verification fixture](../../../crates/prudent-admission/tests/site_root_transition.rs).
They use public test seeds and a synthetic transparency checkpoint. The Rust
test reproduces and verifies the locked bundles. Go separately derives the
same public fixture keys, signs all approval roles, builds the detached
receipt against its synthetic checkpoint, and reproduces both Rust bundles
byte for byte. Verification uses caller-pinned predecessor and recovery keys,
the exact authenticated checkpoint, and the supplied time. The independent
CDDL oracle checks framing and embedded envelope structures.
