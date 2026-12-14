# Disaster reconciliation witnesses

This corpus uses the Site, device and opening from the disaster authorization
fixtures. Its six signed batches are committed to one synthetic transparency
tree. The checkpoint signer uses the repeated `71` seed and the pinned names
`conformance.example/disaster-log` and `conformance.example/disaster-log-key`.
Every commitment uses opening bytes `31`. Its anchor seeds start at `41` and
advance by one per leaf in the order listed below.

| File | Expected result |
| --- | --- |
| `round.cbor` | Accept the open, issuance and close records |
| `wrong-head.cbor` | Reject a batch head that differs from the final record |
| `duplicate-issuance.cbor` | Reject a repeated issuance ID |
| `broken-link.cbor` | Reject a signed record with the wrong predecessor |
| `missing-countersignature.cbor` | Reject an issuance without the Site countersignature |
| `competing-round.cbor` | Authenticate the independently logged batch and reject it when reconciling against the original round prefix |
| `invalid-receipt.cbor` | Reject the valid batch with an altered inclusion path |

Go reproduces the complete positive signed batch and derives all six private
commitments, their Merkle proofs and the authenticated checkpoint root. The
test checks the same rejection cases through the receipt verification API.
The receipt attests to the recorded history and leaves current admission
authority to the separate authorization verifier.

The protected SQLite log emits `recovery-floors.txt` after provisioning and
after each append in the valid round. Each line records the record count
and the fingerprint of its exact original signed prefix in hex. Go
independently verifies these floors and rejects shortened or divergent
recovery histories.

```sh
cargo run --locked -p prudent-admission --example gen-disaster-authorization-vectors
cargo run --locked -p prudent-admission --features durable-status --example gen-disaster-batch-vectors
go -C crates/reference-impl-go test -mod=readonly ./credentials -run '^TestIndependentDisasterBatch$'
```

Both implementations also exercise admission against the recovered log.
Opening alone grants no access. A recovered open round can admit the
exact recorded device for local `mesh.peer` access while its authorization
and officer quorum cover the entire current interval. Its additional
`audit.read` scope is excluded. A reconciled close ends emergency admission,
and the independently retained closed fingerprint rejects an older open
backup. A competing signed batch and an expired checkpoint cannot reconcile
the round. The verified batch still requires ordinary enrollment for any
new ordinary peer authority.

The Rust test uses the protected SQLite log. Go verifies the same original
signed records against the independently retained floor. The drill exercises
authorization decisions without enabling emergency issuance for the pilot.
