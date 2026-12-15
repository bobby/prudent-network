# Stateful enrollment fixtures

Rust and Go run the witnessed issuer flow in Admission §6.1. The fixture uses
test seeds only. It covers the pre-authorized code exchange, device challenge,
approved deployment and issuer-base binding, ordered approved scope array,
and a Member VC with a one-leaf log inclusion
proof. The audience is `21` repeated 32 times. The in-process fixture
uses the canonical issuer base `https://test-issuer.example/`. The HTTPS
fixture independently configures its local listener as the expected issuer
base. The pinned model log and all key seeds are public synthetic inputs.

| File | Checked output |
| --- | --- |
| `token.json` | Exact compact token response, including bearer token, challenge, and both advertised lifetimes |
| `logged-member.cbor` | Exact detached logged Member VC, including both signatures, opening, blinded anchor, and inclusion proof |

Rust's `full_flow_round_trip_with_no_pin` and Go's
`TestEnrollmentIssuerReproducesRust` independently generate these outputs.
The Go state tests also exercise a wrong audience, an empty binding, a
wrong PIN, a substituted device key or
challenge, token store exhaustion, replay, a bad log receipt, timeout,
clock regression, and concurrent issuance. Both implementations preserve
the prepared log request on retry.

The Go HTTP tests compare the response bytes with the same corpus. The
Rust wallet also redeems over HTTPS against the Go fixture and reproduces the
logged member bytes after verification against the pre-provisioned synthetic
checkpoint and status. Live Site log and witnessed field-device checks have
their own acceptance evidence.

[ADR-0161](../../decisions/ADR-0161-go-enrollment-issuer-conformance.md)

To regenerate the logged member with Go, run
`PRUDENT_REGENERATE_OID4VCI_ENROLLMENT=1 go test ./credentials -run '^TestEnrollmentIssuerReproducesRust$'`
from `crates/reference-impl-go`. The Rust end-to-end test verifies byte
equality and the shared token fixture retains its existing encoding.
