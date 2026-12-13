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
Full admission authorization and parity on every retained protocol remain
part of #74 and the v1-freeze gate.

ADR-0100 adds a test-only RAC wire/crypto witness in `cose/reaffirmation_test.go`.
It parses the bounded flat message shapes, checks mandatory credential digests,
verifies the hybrid member and signed challenge, recomputes tagged digests and
regenerates byte-identical compact proofs with Go's standard Ed25519. Its public
synthetic member seed is explicitly marked in the corpus. This is not the full
Go membership/status/federation authorization implementation required by #74.

The ADR-0101 status oracle and the reusable Go status verifier both check
the locked signed status corpus. The verifier binds the exact issuer and bucket
reference, checks the signature and half-open validity interval, bounds gzip
inflation and exposes indexed revocation checks. Each successor verifies
against the previous accepted observation, rejecting an earlier observation
or publication time, a generation rollback or conflict, a size change,
unfreezing, and cleared revocation bits. The Go encoder independently signs
and reproduces all three positive Rust envelopes using the locked gzip
representations. Full Go membership and federation authorization remain open
under #74.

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

The admission carrier codec checks the versioned peer presentation, decision
and signed bootstrap formats from ADR-0097. It reproduces all four positive
carrier files byte for byte and rejects all 23 locked negatives. Its bootstrap
decoder checks the nested COSE and detached receipt shapes. Full verification
still requires the signer, expected network and authenticated log checkpoint.
[Carrier fixtures](../../spec/vectors/admission-carriers/README.md)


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
framing, and encoding. The Go proof check does not implement offer redemption
or issuer token state.
[OID4VCI challenge fixtures](../../spec/vectors/oid4vci-proof/README.md)

The logged Member VC verifier checks the signed claim and binds the exact
COSE bytes to the full issuer key set and the configured log. It validates
the inclusion path using a fresh authenticated checkpoint or a retained
reference authorized by that checkpoint. Tests verify the Rust six-leaf
carrier and a Go-signed checkpoint. They reject reuse with a separately
signed member claim, a different issuer key set, or an invalid proof.
Deployment authorization also requires current status, proof of possession,
and any applicable delegation policy.

The direct Nebula enrollment witness combines the logged Member VC with the
Site's current signed status, the full witnessed device identity, the
required exact scope, and the deployment-bound Nebula public key. The test
uses the locked Rust credential and independently signs the checkpoint,
status and host authorization. The witness makes a point-in-time decision.
Certificate expiry projection, durable deployment state, federation and
enforcement by the Nebula process require their own evidence.

The logged delegation witness verifies each ordered Cross-Site Trust
Credential from the configured anchor. Every link needs a current status
observation under the active issuer key and a receipt against the configured
log. The returned Sites and scope ceiling describe the authenticated path.
Federation Group authorization and the final member decision are additional
checks, especially for multi-hop admission.

The federated member witness composes logged delegations with the tail Site's
current member credential, authenticated Capability Deltas, and all presented
Federation Groups. A single Group issued by the anchor must list the entire
multi-hop path. Deltas apply in order of their signed validity start, with
equal times preserving input order. The chain and applicable Group ceilings
apply after the updates. Tests reject foreign, revoked or unlogged Deltas,
among other cases, and exercise the composed verifier with a signed C2SP
checkpoint. A complete application decision also needs device proof of
possession.
