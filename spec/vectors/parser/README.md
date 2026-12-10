# Parser resource vectors (ADR-0086)

These are structural CBOR boundary cases, not signed credential examples. The
positive case is within the resource profile; schema/cryptographic checks still
apply to any actual artifact.

| Vector | Expected resource validation |
|--------|------------------------------|
| `positive/depth-32.cbor` | Accept: 32 single-child arrays and a scalar leaf |
| `negative/depth-33.cbor` | Reject: nesting budget exceeded |
| `negative/map-entries-16385.cbor` | Reject advertised map count before attempting allocation or consuming its missing children |

`dev/check-cbor-resource-vectors.py` independently verifies the exact bytes using
only Python's standard library. Core integration tests load these locked files;
the independent Go implementation must enforce the same profile before v1 freeze.
Additional item-count, tag/map-depth, truncation, overflow, protected-header, and
arbitrary-input checks live in `prudent-core/tests/cbor_resource_limits.rs`.
