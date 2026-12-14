# RFC 10049 probe witnesses

`python3 spec/vectors/roughtime/generate.py` recreates these public synthetic
fixtures using Python's standard library for framing and OpenSSL for Ed25519.
The positive responses cover a single request leaf and both directions in a
two-level inclusion path. Both carry an unknown signed tag. The signed
negatives cover out-of-path index bits, an expired delegation, a zero radius,
and time that overflows the consumer's millisecond representation.

The request includes a fixed synthetic nonce solely for byte comparison.
Deployment clients generate a fresh nonce for every probe.

The chained witnesses contain the three ordered public keys and concatenated
response packets for a complete two-round measurement. A separate prefix has
three signed responses whose first and third contradict one another, though
both adjacent pairs are ordered. The complete measurement uses synthetic
entropy bytes increasing from 0x73, repeated to fill each 32-byte value.

Both the Rust core and the independent Go client reproduce the request
bytes, authenticate the signed responses, and apply the same interval and
acceptance limits to the chained witnesses.

```sh
cargo test --locked -p prudent-core --test roughtime_vectors
go -C crates/reference-impl-go test -mod=readonly ./roughtime -race -count=1
```

[RFC 10049 §8.2](https://www.rfc-editor.org/rfc/rfc10049.html#section-8.2) ·
[RFC 10049 §§4–5](https://www.rfc-editor.org/rfc/rfc10049.html#section-4)
