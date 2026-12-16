# Witnessed device addition approval

The witness signs a synthetic hybrid approval with deterministic device seed
32 bytes of 0x71. Its audience is 32 bytes of 0x21, its membership digest is
32 bytes of 0x31, and its new device thumbprint is 32 bytes of 0x32.
The selected status slot is index 5 of bucket 0 at
https://site.example/status/0.cbor. The interval starts at 1700000000000 ms
and expires 600000 ms later. Both implementations reproduce the complete
signed approval. The stock enrollment tests exercise real issued membership
and the exact single-use successor reservation.

Regenerate using the Go credential test TestDeviceAdditionApproval with
the test argument -regenerate-device-addition.

The Go generator also writes `rotation.cbor` for the exact same claim and
key set under the `device-rotation` purpose. Both implementations verify
that the two approvals are rejected when used for the other operation.
