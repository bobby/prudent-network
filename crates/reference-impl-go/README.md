# Prudent Go conformance implementation

The first slice implements the strict standard COSE profile in PROTOCOLS §3.1
and ADR-0090. It independently parses and encodes the fixed RFC 9052 shapes,
builds the per-signature signing structures, and verifies Ed25519 and ML-DSA
using Go's standard library. It shares no Rust, coset, PQClean, or CBOR dependency.
Go 1.27.5 is pinned because this slice uses `crypto/mldsa`.

Run `go test ./... -count=1 -race` in this directory. Tests read twelve locked
reciprocal Rust/Go fixtures, check byte equality, and reject wrong purpose or
binding, tampering, stripping, detached payloads, unsupported/moved/critical
headers, duplicate/noncanonical protected maps, noncanonical outer bytes,
truncation, and budget violations. `go run ./cmd/cose-fixtures` regenerates the
six public synthetic Go fixtures. Never use the generator's seeds as live keys.
The Conformance workflow runs these checks and checks regeneration for drift.

The decoder borrows slices from its input; keep that input immutable until
verification and use are complete. The signer is for public conformance
fixtures; it does not provide a deployment key store or key-erasure contract.
This is not a deployed admission verifier. Credential payloads, identity
binding, chain authorization, revocation, and full every-vector cross-language
parity remain #74 and the v1-freeze gate.
