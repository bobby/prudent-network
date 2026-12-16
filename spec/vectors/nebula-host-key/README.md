# Nebula host key authorization witness

Rust and Go independently derive the synthetic member keyset from byte
`0x30` repeated 32 times. Deployment is `0x31` repeated 32 times and the
authorized host key is `0x32` repeated 32 times. The complete hybrid
COSE authorization must equal `authorization.cbor` byte for byte.

Both verifiers check the deployment and the full member keyset. The Rust
and Go regressions change a member key outside the two signing keys and
require the same envelope to fail. Both suites also sign a zero key and
the member X25519 key using the correct deployment and signing keys.
The [Rust](../../../crates/prudent-core/src/nebula_host_key.rs) and
[Go](../../../crates/reference-impl-go/credentials/nebula_host_key_test.go)
receivers must reject both authorizations. The live Rust enrollment suite also
checks deployment substitution and refusal to reuse the membership
X25519 key.
[CDDL payload](../../cddl/nebula/host-key.cddl) · [Protocol decision](../../../decisions/ADR-0159-nebula-host-key-authorization.md)
