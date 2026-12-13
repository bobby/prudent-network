# ADR-0151 Nebula withdrawal witnesses

Go generates this corpus with its standard Ed25519 and ML-DSA implementations.
Rust verifies the same envelopes and reproduces both positives byte for byte.
The keys are public fixtures. The Ed25519 seed is byte `91` repeated 32 times,
and the ML-DSA-44 seed is byte `92` repeated 32 times. The expected deployment
ID is byte `21` repeated 32 times.

- `publisher.cbor` carries the public Site pin for those signing keys and
  synthetic X25519 and ML-KEM fields. Rust round-trips the same pin in the
  production CLI witness.
- `positive/empty.cbor` carries generation zero and no withdrawals.
- `positive/overlap.cbor` carries generation `4294967297`, two withdrawn
  subjects without issuance records, and fingerprints `31` and `32` repeated
  to 32 bytes each.
- The negative corpus covers context, payload scope, both signature legs,
  unknown and noncanonical keys, fingerprint order, duplicates, and length.
  Most negatives are correctly signed but fail a payload or context rule.

Regenerate from `crates/reference-impl-go` with the pinned Go toolchain.

```sh
go test -mod=readonly ./cose -run '^TestNebulaWithdrawalWitnesses$' \
  -count=1 -args -regenerate-nebula-withdrawals
```

Without the regeneration flag the same test requires the checked-in bytes.
The Ruby CDDL oracle checks shapes independently. Rust and Go enforce
canonical encoding, authorization context and sorted unique fingerprints.

Regenerate the publisher pin and verify receiver transitions:

```sh
go test -mod=readonly ./credentials -run '^TestNebulaReceiverInventory$' \
  -count=1 -args -regenerate-nebula-publisher
```

This check verifies the approved initial digest and rejects a changed
publisher, generation rollback, equal-generation conflict and removal of
a retained fingerprint. It checks both inventory digests against the
production Python receiver's canonical JSON.
