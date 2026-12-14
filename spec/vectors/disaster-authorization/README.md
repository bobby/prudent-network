# Disaster authorization witnesses

The fixtures use synthetic keys derived from repeated-byte seeds. The Site
uses `77`, the device uses `ff` and the officers use `01`, `02` and `03`.
The round opens 100 ms before 1700500000000 UTC epoch ms. Two officers
authorize a single device, and the Site countersigns the claim with both keys.
The officers' inclusive validity ends 500 ms after that time. The device's
exclusive validity ends 1,000 ms after it.

Go derives the keys, encodes each positive fixture and signs the raw officer
and Site inputs and both COSE_Sign1 envelopes. The expected bytes are generated
by Rust. Both verifiers reject a duplicate officer signature, an aliased
roster key, a mismatched device thumbprint, a damaged ML-DSA signature,
a substituted roster purpose, a future opening, and an incorrect genesis hash.

```sh
cargo run --locked -p prudent-admission --example gen-disaster-authorization-vectors
go -C crates/reference-impl-go test -mod=readonly ./credentials -run '^TestIndependentDisasterAuthorization$'
```
