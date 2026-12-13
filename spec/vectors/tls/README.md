# Standard ML-DSA TLS certificate witnesses (ADR-0109)

Public synthetic material only; never deploy these known keys. Regenerate the
six new certificates and public-key metadata from the repository root:

```
cargo run -p prudent-mesh --example gen-tls-cert-vectors
cargo test -p prudent-mesh --test tls_certificate_vectors --test tls_authentication
cd crates/reference-impl-go && go test ./cose -run TestIndependentMLDSACertificates
```

`current` and `rotated` retain one full four-key identity/address while changing
the dedicated TLS key; `other-identity` changes identity and address. Root signing
seeds are respectively 61/62 and 71/72, each byte repeated 32 times. Remaining
KEM identity keys derive from root seeds D8/E9 through the production derivation.
Dedicated TLS ML-DSA seeds are 66/67/68. Serial is 77 repeated 20 times. The local
network is A102030405 and reference time 1700000000. Positive validity runs from
1600000000 to 4102444800, exercising GeneralizedTime after 2050. Negative future,
expired and cross-network certificates are genuinely signed; reject their local
context, not merely a damaged signature. All integers are Unix seconds.

`negative/delegated-ed25519.der` is an immutable historical witness, not produced
by the new generator. `legacy-capture.json` records its historical builder commit,
public synthetic seeds, validity and hash. At that commit, real mutual QUIC
succeeded with only dedicated Ed25519 TLS keys after long-term secrets were
dropped. The current runtime must reject it, including when a remote peer uses
an external TLS configuration and possesses that classical key. This illustrates
the old authentication boundary; it is not a claim of breaking Ed25519.

Rust exercises both production certificate-verifier APIs. Go independently
parses standard X.509, checks its standard ML-DSA self-signature, extracts and
verifies both identity COSE legs, derives the full L15 hash/address and produces
byte-identical embedded delegation envelopes. Full certificate DER writer parity
and the complete Go admission peer remain separate work. There is no runtime
legacy decoder or compatibility generator.

The live interoperability check uses TLS 1.3 over loopback TCP. Go authenticates
the Prudent identity of the Rust server, and Rust uses its production server
configuration and verifier to authenticate the Go client. Both sides negotiate
X25519MLKEM768 and agree on the TLS exporter with either dedicated ML-DSA-44
client key. The test also checks rejection of a mismatched signing key, a
different network, a classical-only key exchange offer and a missing client
certificate. QUIC interoperability and post-handshake admission are separate.

Run from the repository root:

```sh
cargo build --locked -p prudent-mesh --example check-go-tls-peer
PRUDENT_TLS_RUST_PEER="$PWD/target/debug/examples/check-go-tls-peer" \
  go -C crates/reference-impl-go test -mod=readonly ./cose -run '^TestRustNativeTLSInterop$' -race -count=1
```
