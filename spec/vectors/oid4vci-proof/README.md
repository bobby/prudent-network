# OID4VCI device challenge proof fixtures

The positive COSE_Sign1 artifacts carry the Prudent enrollment challenge
payload from a public Ed25519 fixture seed. OpenSSL signs independently
constructed RFC 9052 signature structures. Rust and Go reproduce the scoped
envelope byte for byte. The unscoped fixtures preserve historical signing
and parser coverage. The deployed profile requires a scoped proof and
rejects the historical empty binding.

| Fixture | Coverage |
| --- | --- |
| `challenge.cbor` | Historical empty binding and a 32-byte issuer nonce encoded as unpadded base64url and framed with the exact issuer DID. |
| `deployment-challenge.cbor` | The same challenge with audience `21` repeated 32 times, witnessed thumbprint `47` repeated 32 times, and SHA-256 of `https://site.example/enroll/` in the external binding. |
| `utf8-byte-boundary.cbor` | Historical empty binding at the 4,096-byte nonce ceiling with a two-byte UTF-8 character. |
| `wrong-purpose.cbor` | A signature over the correct payload under a different authenticated COSE purpose. |
| `wrong-tag.cbor` | A valid enrollment-purpose signature over a payload with a different domain tag. |
| `trailing-field.cbor` | A valid signature over a challenge with an additional field. |
| `noncanonical-array.cbor` | The valid envelope encoded with a nonminimal array length. |

Run `python3 spec/vectors/oid4vci-proof/generate.py` with OpenSSL 3 to
regenerate the fixtures. The proof witnesses cover framing, signature and
expected challenge binding. The issuer state machine separately checks the
witnessed four-key identity, validity windows, and single-use token state.
