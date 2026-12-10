# ADR-0089 — Remove unused dependency paths and apply security updates

**Maintenance disposition:** ADR-0094 records temporary, exact scopes and a
fail-closed unfiltered audit gate. Scan results below remain historical evidence.

**Follow-up:** ADR-0092 removes the affected PQClean oracle closure, upgrades
MLS helpers, and replaces the YAML emitter and simulator duration parser.
The remaining-findings table below records this ADR's original scan.

**Status:** Accepted
**Date:** 2026-12-10
**Related:** #84, #74, #76, #81, ADR-0001, ADR-0010; L5, L10, L18, L22

## Evidence

After fixing audit-tool installation, both live security jobs reached their
scans and failed on the existing lockfile. A local cargo-audit 0.23.0 scan at
`28938d1` reproduced 29 affected-version records, eight unmaintained warnings,
six unsoundness warnings, and four yanked-version warnings. These are package
findings, not a claim that every reported condition is reachable in production.
The reports and dependency inclusion graphs must both inform remediation.

`prudent-admission` lists `did-web` as a dependency but never uses that crate.
Its `DidResolver` implements its supported did:web subset through `reqwest`
directly. `cargo tree -i reqwest@0.11.27` identifies `did-web` as the sole parent
of the older HTTP/TLS stack. It also imports SSI/JSON-LD machinery unrelated to
Prudent's current credential format. The unused workspace `sigstore` v1 pin
has no consumer either; retained transparency code uses `sigstore-rekor`,
`sigstore-merkle`, `sigstore-types`, `signed_note`, and `tlog_tiles`.

Retained production dependencies also need updates. Examples include ctutils
through the RustCrypto digest/lattice crates; quinn-proto/quinn-udp through
QUIC; rustls/webpki and root certificates through HTTPS/TLS; Tokio; JSON/URL
parsing; and the LRU caches used by admission and mesh state machines.

## Decision

Remove unused dependency declarations and prune their lockfile closure. Keep
the existing resolver and transparency APIs. Raise retained direct dependency
minimums to patched versions and lock compatible transitive security updates.
Upgrade LRU to its patched release and verify the production cache users.
Preserve the pinned Rust 1.89 toolchain and all key-erasure features. The exact
ML-DSA/ML-KEM pins, algorithm choices, key derivation, and wire contracts do not
change in this slice; no CDDL change is needed.

This amends ADR-0001/ADR-0010's dependency baseline where those earlier
decisions listed the unused resolver or older retained versions. The current
workspace pin block and dependency documentation move together. Historical
survey recommendations are explicitly distinguished from the current baseline.

Remove eight prior advisory exceptions from both audit configurations: six
no longer apply after pruning/updating, while two maintenance advisories
(`paste` and `pqcrypto-internals`) still apply to retained transitive packages.
The latter become visible rather than remaining suppressed. Set deny
`unmaintained = "all"` to cover transitive maintenance findings, matching
cargo-audit's strict scan, and include all features in CI (L22). Add no suppressions
to make this slice appear complete. Remaining
findings need separate remediation or a documented, specific reachability and
risk decision. In particular, prior acceptance of PQClean's archival status
does not accept new defects or prove oracle reliability. Replace affected
conformance dependencies only while preserving independent evidence; same-code
self-roundtrips do not satisfy L5 or the Rust–Go freeze gate (#74).

## Verification and limits

Run current audit/deny scans before and after the update, inspect removal and
inclusion graphs, then run production-API tests for retained resolver, cache,
TLS, and crypto paths. Run the all-feature and no-default CI profiles, isolated
parser-only and no-std/crypto builds, warnings-denied lints/docs, and all ten
explicit simulation seeds. Existing cryptographic and identity/address vectors
must remain byte-equal. A green test suite alone does not resolve an advisory.

Keep #84 open until the complete report is resolved or each residual finding
has an explicit, reviewed disposition. This dependency slice does not attest
pilot readiness or complete the independent security review.

Sources: [RustSec advisory database](https://rustsec.org/advisories/),
[baseline audit job](https://github.com/bobby/prudent-network/actions/runs/48604590622/job/149359872968),
[baseline deny job](https://github.com/bobby/prudent-network/actions/runs/48604590622/job/149359873426).

## Remaining findings after this slice

The lockfile shrinks from 629 to 483 package records. With the narrowed
exceptions and the same RustSec database revision
`b6bd079d7ce4e1ea314929f0f34728f9a4bef488`, cargo-audit reports five
vulnerability records and five maintenance warnings; unsoundness and yanked
warnings are gone. The all-feature deny scan reports the same five vulnerability
and five maintenance findings. Neither security check passes yet.

| Retained package | Finding / scope | Required follow-up in #84 |
|---|---|---|
| `crypto-bigint` 0.5.5 | RUSTSEC-2026-0387; imported through the MLS RustCrypto helper's P-256/P-384 dependencies, while Prudent consumes its symmetric helpers | Remove that unused asymmetric dependency surface or upgrade the provider; verify symmetric/MLS interoperability |
| `curve25519-dalek` 4.1.3 | RUSTSEC-2026-0620; advisory conditions depend on the AVX-512 backend and compiler/build flags | Verify and enforce the supported-build backend policy or migrate to the patched dependency family; no new exception is granted here |
| `pqcrypto-mldsa` 0.1.2 | RUSTSEC-2026-0657 and RUSTSEC-2026-0586; conformance-only oracle | Replace while preserving independent positive/negative and byte-equality evidence (#74) |
| `pqcrypto-mlkem` 0.1.1 | RUSTSEC-2026-0585; conformance-only oracle | Replace with a conforming independent oracle, including invalid-key checks |
| `chrono`, `paste` | Maintenance warnings through dCBOR; chrono also enters through Sigstore types | Review upstream maintenance/replacements and retained scope |
| `humantime` | Maintenance warning in the simulation CLI | Replace its duration-parsing dependency |
| `unsafe-libyaml` | Maintenance warning through the optional Nebula YAML emitter | Replace the emitter dependency while retaining real consumer-contract tests |
| `pqcrypto-internals` | Maintenance warning through the oracle chain | Remove with the oracle replacement |

Four pre-existing exceptions remain pending #84's review: the simulation
bincode archival warning and three PQClean archival warnings. These do not
suppress the newer findings above. The package and condition descriptions are
triage evidence, not an acceptance of residual risk or a proof of exploitation.
