# Nebula host key authorization witness

Rust and Go independently derive the synthetic member keyset from byte
`0x30` repeated 32 times. Deployment is `0x31` repeated 32 times and the
authorized host key is `0x32` repeated 32 times. The complete hybrid
COSE authorization must equal `authorization.cbor` byte for byte.

Both verifiers check the deployment and the full member keyset. The Rust
and Go regressions change a member key outside the two signing keys and
require the same envelope to fail. The live Rust enrollment suite also
checks deployment substitution and refusal to reuse the membership
X25519 key.
[CDDL payload](../../cddl/nebula/host-key.cddl) · [Protocol decision](../../../decisions/ADR-0159-nebula-host-key-authorization.md)

The six locked negatives use the same synthetic signing keys. The first
three use a foreign deployment, a different device thumbprint with the
same signing keys, or a foreign purpose. The other three use the correct
context and carry the member's X25519 key, a short byte string, or an
all-zero key. Go independently generates both signatures for each case
and checks them in the signing context. Rust independently checks those
signatures. Both host-key verifiers reject the checked-in authorizations
under the expected context.

Regenerate the negatives from the repository root with the pinned Go
toolchain.

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials -count=1 \
  -run '^TestLockedNebulaHostAuthorizationNegatives$' -args -regenerate-nebula-host-key-negatives
```
