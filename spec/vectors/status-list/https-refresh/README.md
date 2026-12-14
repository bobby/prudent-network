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

Regenerate with:

```sh
go -C crates/reference-impl-go test -mod=readonly ./credentials \
  -run '^TestHTTPSStatusSweepCorpus$' -count=1 -args -regenerate-https-status
```
