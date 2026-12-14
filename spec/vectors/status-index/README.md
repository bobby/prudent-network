# Signed Site status index

Go generates the signed empty and populated indices. The Rust Site signer
reproduces both envelopes. The signed negatives cover duplicate buckets,
an undeclared field, an integer freeze flag, and the wrong signing purpose.

The verifier pins the issuer and its key. Admission still depends on the
signed bucket and current bounded time.

Run the fixture checks from the repository root.

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials -run '^TestStatusSnapshotVectors$' -args -regenerate-status-index
cargo test --locked -p prudent-admission --lib reciprocal_status_index_vectors
```

[Status index schema](../../cddl/status-list/snapshot.cddl)
