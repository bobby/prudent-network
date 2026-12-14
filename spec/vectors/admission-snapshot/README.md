# Operator-provisioned admission snapshot

The Go fixture producer encodes an empty snapshot and a snapshot containing the
published `bucket-revoked.cbor` status envelope. The Rust encoder reproduces
both files. The verifiers check the bucket under the independently provisioned
Site key and observe the revocation. The Rust test uses the file-backed
provider and an in-memory status history.

The ambiguous-URL fixture retains the unique signed bucket alongside two
entries claiming a different URL. Both implementations reject lookups for the
ambiguous URL while permitting the unique one. The format decoder retains all
entries so withdrawal reconciliation can isolate the ambiguous entries.

Both decoders reject an unknown bucket-entry field, a nonminimal version
encoding, and a truncated snapshot. The CDDL checks cover the positive shapes
and the file with the unknown field. Authentication of durable checkpoint
history and restart behavior are covered by their separate suites.
