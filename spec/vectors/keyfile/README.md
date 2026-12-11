# Public synthetic PKCS#8 keyfiles

**These private-key PEMs use the publicly known seed `[0x31; 32]`. Never use them
as real keys.** They exist only for independent codec verification.

Go's crypto/x509 generates the `go-*` files. The production four-key writer
(`prudent_core::identity::write_keyset`) generates the two `rust-*` classical
files via `gen-keyfile-witness`; its temporary PQ files are not published here.
Go's standard PKCS#8 parser verifies both producers' exact expected classical
key material. Rust's production loader consumes Go's files. X25519's minimal
DER encoding is byte-equal; Ed25519's optional public-key field means conforming
PKCS#8 representations need not be byte-identical.

`go-x25519-null.pem` has forbidden AlgorithmIdentifier NULL parameters and is
rejected by both implementations per RFC 8410. Rust additionally tests an
optional X25519 public key against the derived private-key projection. These
checks do not establish independent PQ keyfile conformance or complete #74/#79.
