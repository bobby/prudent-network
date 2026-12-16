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
Admission witness coverage is described below. Parity on every retained
protocol remains part of #74 and the v1-freeze gate.

The RAC wire and cryptographic witness in `cose/reaffirmation_test.go`
independently checks the locked ADR-0100 and ADR-0144 corpus. The reusable
credential implementation authenticates the expected Site and exact member
envelope before signing a compact Ed25519 proof. It verifies received proofs
against an authenticated membership decision and the signed challenge.
The Go issuer checks fresh membership at challenge issuance and redemption.
It retains IDs and nonces until expiry, consumes an exact challenge revision
once, and suppresses responses that expire before release. It uses a bounded
in-memory store scoped to one issuer process. Restarts discard outstanding
challenges. The caller supplies trusted time, fresh nonce material, and the
Site signing key per operation. The proof checks Ed25519 possession for this
challenge. The Linux and Darwin liveness verifier checks a RAC against
the same membership verifier and status namespace, using the current retained
snapshot without a remote source. It rechecks every authority dependency and
can only shorten the original membership deadline. A liveness result carries
a deadline and the signed claim. Hybrid transport proof and the full outage
policy are separate protocol requirements.

The ADR-0101 status oracle and the reusable Go status verifier both check
the locked signed status corpus. The verifier binds the exact issuer and bucket
reference, checks the signature and half-open validity interval, bounds gzip
inflation and exposes indexed revocation checks. Each successor verifies
against the previous accepted observation, rejecting an earlier observation
or publication time, a generation rollback or conflict, a size change,
unfreezing, and cleared revocation bits. The Go encoder independently signs
and reproduces all three positive Rust envelopes using the locked gzip
representations. The Go membership verifier uses this status verifier for
member and federation authority decisions.

The Linux and Darwin status history store atomically commits authenticated
status observations in an operator-owned directory. The Go snapshot uses the
same canonical local record bodies as Rust, with a whole-file digest and clock
floor held independently by the operator. Reopening verifies the retained
signatures and accounting using the configured issuer pins. A known revocation
still applies after its status publication expires. A clear bit supplies only
a ceiling at the original signed expiry. Each operation checks the whole
snapshot digest. The local store is bounded to 1,024 buckets, 16 MiB of inflated
status data, and a 64 MiB snapshot.

ADR-0128 implements the bounded deterministic Member VC claim codec,
the four-key thumbprint and claim verification with caller-pinned issuer
keys. The Go tests independently derive synthetic issuer and subject
keys, reproduce all ten Rust member envelopes byte for byte and reject all
four locked member negatives. Admission also requires status, proof of
possession, transparency and any applicable federation policy.

ADR-0129 adds the independent Cross-Site Trust Credential and Federation
Group claim codecs. Go verifies and reproduces ten trust links and five
groups, and checks the six locked negatives, including a signed trust
link whose scope exceeds its parent's scope. Applying federation policy
still requires an authenticated chain, current status and transparency.

ADR-0130 completes signed-claim conformance for the main credential
corpus with Capability Delta, RAC and Offline Credential Offer verification.
Go reproduces all 40 Rust positives and checks all 12 locked negatives in
that corpus. An additional RAC test joins an authenticated flow member
to its signed token using the exact member ID and credential digest.

The Nebula withdrawal oracle independently generates and verifies the ADR-0151
COSE envelopes. Rust verifies and reproduces those same bytes. Coverage includes
context binding, strict payload encoding, both signature legs, and ordered
fingerprints. This witness says nothing about deployment-time delivery or
receiver acknowledgements. [Witness corpus](../../spec/vectors/nebula-withdrawals/README.md)

The Go receiver model checks the exact configured publisher pin, the
approved first snapshot digest and the retained generation and deny-list
floor. It reproduces the Python receiver's inventory digests and leaves
known denies intact when issuance coverage is incomplete. The Rust daemon
round-trips the locked Go publisher pin and uses it to verify the same signed
inventory. Persistence, reload and live traffic remain receiver operations.

The admission carrier codec checks the versioned peer presentation, decision
and signed bootstrap formats from ADR-0097. It reproduces all four positive
carrier files byte for byte and rejects all 23 locked negatives. Its bootstrap
decoder checks the nested COSE and detached receipt shapes. The signed
bootstrap verifier checks the admitted signer's `mesh.bootstrap` scope,
both list signatures, the expected network and the signed freshness window.
Go reproduces the locked Rust bootstrap envelope byte for byte.
[Bootstrap fixtures](../../spec/vectors/bootstrap/README.md)

Rust and Go verify the signed DID document companion against the current
full Site root, Site identifier and independently approved document revision.
The shared fixtures cover malformed framing and substituted contexts.
[DID signature fixtures](../../spec/vectors/did-document-signature/README.md)

Rust and Go reproduce the signed MeshCore PSK carrier and verify the
configured Site, group, full recipient and rotation. The Go witness
authenticates the encrypted carrier. The Rust receiver also recovers the
key. [MeshCore PSK witness](../../spec/vectors/meshcore-psk/README.md)

The X-Site trust discovery bundle has a closed, bounded container decoder.
Go and Rust reproduce the shared empty and populated containers and reject
the malformed witnesses. Each enclosed trust link and resulting authority
path still requires verification. [Discovery fixtures](../../spec/vectors/x-site-trust-bundle/README.md)

Go verifies a logged member, cross-Site trust link or Federation Group using
the expected issuer keys and a receipt backed by an authenticated checkpoint.
The receipt binds the exact envelope, all four issuer keys, the log identity,
the role, and the indexed Merkle path. Tests cover the nested receipts in
Rust's locked carrier and public verifier calls against an independently signed
checkpoint. [Carrier fixtures](../../spec/vectors/admission-carriers/README.md)

The membership verifier combines those checks with signed status for the
member, each trust link, every presented group, and each capability delta.
A multihop path requires one group signed by its anchor that covers every Site.
Deltas apply in signed validity-start order, then the verifier reapplies the path
ceiling and intersects all applicable groups. The result expires at the
earliest credential, status or checkpoint deadline. The relying protocol still
verifies proof of possession before using a membership result for a peer.


The logged status-mutation witness independently regenerates the complete
COSE Sign1 and private inclusion bundle. It verifies the expected Site and
catalogue binding, the 24-hour event window, the monotonic revocation value,
and inclusion against a pinned signed checkpoint. Consumers enforce sequence
and gap handling per Site and catalogue and check bucket applicability.
[Mutation fixture](../../spec/vectors/status-mutation/README.md)

The Site root transition witness implements the bounded claim and proof bundle
from ADR-0142. Go independently regenerates the scheduled and recovery bundles
and verifies both signature legs of each approval, quorum and lineage
bindings, and receipt inclusion against a separately supplied checkpoint.
Negative tests cover changed context and opening, bad signature legs,
noncanonical encoding, expiry, and malformed proof paths.
[Site root fixture corpus](../../spec/vectors/site-root-transition/README.md)

The Go checkpoint verifier uses the pinned C2SP note oracle from
`golang.org/x/mod` for signatures and independently enforces the bounded
checkpoint profile. Site root verification accepts a checkpoint restored
against the Site's independently retained floor or advanced through an
append-only proof. Replaying an unchanged head preserves its observation
time. The reciprocal corpus covers origin and full-key binding, duplicate
signers, noncanonical fields, and parser budgets.
[Checkpoint fixtures](../../spec/vectors/checkpoint/README.md)

The Go HTTPS tile source fetches a signed head from one configured log prefix,
then reconstructs its consistency proof from bounded hash tiles. It verifies
the head before requesting partial tiles. The caller supplies the accepted
head and trusted clock, then retains the returned floor and signed note.
The HTTPS fixture exercises tile boundaries, partial-tile fallback,
truncation, tampering, redirects and retained-floor checks.
[C2SP tiled transparency logs](https://c2sp.org/tlog-tiles@v1.0.0)


The Linux and Darwin checkpoint store retains the signed head and observation
time in an operator-owned directory with mode `0700`. Startup
reauthenticates the note against an independently retained floor. Updates hold a local file lock, check the exact
predecessor, and sync the file and directory before reporting success. The
caller must retain the returned floor separately before using the new head.
A crash or restore that leaves the two floors out of agreement requires
reconciliation with the independently held state.

The store retains up to 32 previous checkpoints and verifies each retained
consistency proof back to the authenticated head on open and use. A retained
inclusion reference gets the current head's freshness window. It can verify
a Site root receipt without becoming an accepted predecessor for a subsequent
log advance. References outside that history require separate evidence.

The Linux and Darwin Site root lineage store initializes once from pinned
authority and opens against an independently held lineage floor.
`VerifyAndCommit` validates the transition against the protected checkpoint
store and retained predecessor, checks trusted time before and after proof
verification, and atomically records the successor and time floor. A valid
competing transition durably quarantines the lineage. The caller retains each
returned floor separately before exposing the successor or handling another
transition. An old floor, including a pre-quarantine floor, fails closed. The
local record keeps up to 1,024 accepted claims and authenticates its history
against the retained event ID on every decision.

The OID4VCI challenge witness verifies the expected issuer and nonce in the
strict COSE_Sign1 profile using the independently witnessed device signing key.
Go and Rust reproduce two OpenSSL-signed fixtures and reject altered purpose,
framing, and encoding.
[OID4VCI challenge fixtures](../../spec/vectors/oid4vci-proof/README.md)

The Go conformance issuer independently exchanges a witnessed offer for a
single-use token, binds the challenge proof to the complete device key set,
and signs and logs the Member VC. It uses a bounded local store and injected
time, entropy and log submission. It requires an authenticated observation
of current status for the selected slot at offer creation, token exchange,
and before and after logging. It pins the observation to the issuer key
and exact reference. A frozen bucket prevents new allocations. The issuer
can take caller-validated UTC bounds, including an authenticated Roughtime
holdover interval. It uses the earliest bound to prove that approval has
started and the latest bound to enforce exclusive expiry. An exact clock
is an interval whose bounds coincide. During issuance, a status refresh
cannot extend the earlier signed deadline. The
independent history supplies current status against its separately retained
floor. The tests reject missing or restored history and preserve the
same prepared log commitment on retry. Rust and Go reproduce the same
token response and detached logged credential. The production Rust wallet additionally redeems a
witnessed offer through the independent Go issuer over pinned loopback HTTPS. It
rejects a wrong PIN, checks the received credential against provisioned
synthetic status and checkpoint state, and rejects replay of the offer.
Production log configuration and physical mobile enrollment remain
separate checks.
[Stateful enrollment fixtures](../../spec/vectors/oid4vci-enrollment/README.md)

The direct Nebula enrollment check uses the shared membership verifier to
authenticate current Site authority, status, and the log receipt. It then
checks the full witnessed device identifier, the required scope, and the
host-key authorization for the intended deployment. Tests verify the exact
host key under a C2SP checkpoint and reject revoked or stale status, a
different witness or deployment, and missing scope.

The disaster authorization witness independently encodes and verifies the
Site-countersigned device claim, the signed officer roster and the signed
round opening. Go reproduces the Rust fixtures byte for byte, including the
two raw signing inputs and the COSE records. The shared corpus rejects
duplicate officers, mismatched device keys, invalid countersignatures, and
invalid round openings. The decision checks both ends of the supplied time
interval. [Disaster authorization fixtures](../../spec/vectors/disaster-authorization/README.md)

The disaster reconciliation witness authenticates the signed checkpoint,
the private receipt and each original signed record. Go reproduces the
complete positive batch and all inclusion receipts, and rejects invalid
links, duplicate issuances and receipt changes. Go also reproduces the
recovery fingerprints emitted by the protected SQLite log and checks the
retained signed prefix before accepting a recovered suffix.
[Disaster reconciliation fixtures](../../spec/vectors/disaster-batch/README.md)

## Reproduce the current conformance checks

Use the checkout revision under review and a clean worktree for regeneration.
The [Conformance workflow](../../.github/workflows/conformance.yml) lists the
complete job in execution order, including each step's working directory and
environment. It currently uses Ubuntu 24.04, Rust 1.89.0, Go 1.27.5,
Ruby 3.4.13, Bundler 4.1.2, and Rust CDDL 0.10.5. The
[Ruby lockfile](../../dev/cddl-oracle/Gemfile.lock) pins its independent CDDL
validator to 0.12.14. Run `BUNDLE_FROZEN=true bundle install` from `dev/cddl-oracle`
before running the Ruby-backed CDDL checks. Both CDDL implementations install
a command named `cddl`. Follow CI's order when setting the path locally. Run the
bare `cddl` steps with the Rust CLI first, then put the Ruby gem executables
ahead of it for the `bundle exec cddl` checks. The Go race detector requires a
C toolchain.

From the repository root, with those tools on the path, run the core suites
and independent format witnesses with:

```sh
export GOTOOLCHAIN=local
cargo test --locked -p prudent-conformance
go -C crates/reference-impl-go test -mod=readonly ./... -count=1 -race
PRUDENT_TEST_RUST_WALLET=1 go -C crates/reference-impl-go test -mod=readonly \
  ./credentials -race -count=1 -run '^TestRustWalletUsesGoEnrollmentHTTPS$'
go -C dev/format-oracle run -mod=readonly . check-checkpoints ../../spec/vectors/checkpoint
go -C dev/format-oracle run -mod=readonly . check-keyfiles ../../spec/vectors/keyfile
go -C dev/rekor-oracle run -mod=readonly . ../../spec/vectors/transparency
cargo build --locked -p prudent-mesh --example check-go-tls-peer
PRUDENT_TLS_RUST_PEER="$PWD/target/debug/examples/check-go-tls-peer" \
  go -C crates/reference-impl-go test -mod=readonly ./cose -run '^TestRustNativeTLSInterop$' -race -count=1
```

Follow the remaining workflow steps for schema checks, production verifier
tests, the deterministic runtime, and fixture regeneration. The final step
compares the fixture bytes, fixture file set, and tracked dependency locks
with the checkout.

## Protocol freeze scope

The [conformance inventory](../../spec/conformance-inventory.toml) maps each
checked-in CDDL or local SQL schema and each vector corpus to a contract group,
its existing witnesses and its remaining evidence. CI checks that every schema
and corpus has an owner. Use the manual Conformance workflow with
`require_pilot_v1` for a freeze candidate. It first requires a complete pilot
inventory, then runs the normal conformance job on the same checkout.

From the repository root, inspect the same inventory locally with:

```sh
python3 dev/check-conformance-inventory.py
python3 dev/check-conformance-inventory.py --pilot-v1
```

The inventory check uses Python 3.11+ and the standard library. A freeze
candidate also needs the complete workflow's test and regeneration results.
The normal inventory check runs during development while evidence is open.

[ADR-0085](../../decisions/ADR-0085-trusted-community-pilot-scope.md) selects
Prudent Admission with Nebula and SimpleX for the first messaging trial.
Admission's retained wire contracts and the Prudent enrollment and
withdrawal artifacts used by the selected path still need complete
independent semantics, matching positive bytes, and matching rejection
decisions on negative fixtures before their v1 freeze. The workflow's passing
checks establish coverage for the fixtures it runs.

The [native Mesh freeze](../../MESH_ROUTING.md#103-two-implementation-gate)
remains separate. The pilot uses native Mesh as a lab comparison. The
native routing, anti-entropy, and complete transport contracts still need
their own independent implementation and conformance evidence before they
can be frozen, including contracts outside this workflow's current coverage.
The independent ATAK/HaLow comparison and conditional selection of Prudent L2
remain governed by ADR-0085. A freeze of any selected Prudent L2 wire
contract also requires Rust and Go parity. The same requirement applies to
Prudent MLS wire contracts if that implementation is selected.
