# Shared HTTPS status sweeps

Rust and Go run these five sweeps over HTTPS with the same signed catalogue
and two synthetic Site keys. Each sweep supplies a bounded time interval and
one response for each configured bucket. The tests compare request targets,
accepted bucket counts, fresh status and retained revocations. They cover an
unavailable neighbor, wrong signed bucket identity, a redirect, an oversized
chunked body, and a publication that expires at the upper time bound.

The Go producer signs the locked status envelopes from the public synthetic
Site seeds `0x91` and `0x92`. Rust reproduces the deterministic bytes and
authenticates the publications through the production source. The providers
have different local storage formats. The assertions compare their decisions
and the original signed validity boundaries.

Each sweep also reconciles the same synthetic recorded Nebula targets. The
Rust publisher writes a marker for the exact authenticated revocation, and Go
produces the same deployment, inventory subject and observation time from its
protected status history. Clear bits, foreign issuers, wrong bucket references
and out-of-range indices yield no markers. An earlier confirmed revocation
still yields a marker after expiry. Go also checks that an obsolete history
floor cannot produce a marker. The full certificate inventory and receiver
comparison is tracked in the Nebula conformance inventory.

Regenerate the signed publications with:

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials \
  -run '^TestHTTPSStatusSweepCorpus$' -count=1 -args -regenerate-https-status
```
