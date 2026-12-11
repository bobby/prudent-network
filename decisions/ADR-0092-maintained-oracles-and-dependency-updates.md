# ADR-0092 — Replace affected conformance oracles and update dependency paths

**Maintenance disposition:** ADR-0094 records temporary, exact scopes and a
fail-closed unfiltered audit gate. Scan results below remain historical evidence.

**Dependency follow-up:** ADR-0093 updates Dalek/C2SP dependencies and classical
PKCS#8 verification. Prior scan results below remain historical evidence.

**Status:** Accepted
**Date:** 2026-12-10
**Related:** #84, #74, #81, ADR-0001, ADR-0006, ADR-0078, ADR-0089; L5, L6, L10, L12, L18, L22

## Problem and scope

The scan at PR #89 reports five vulnerability records and five maintenance
warnings. Four vulnerability records concern crypto-bigint 0.5.5 and the
conformance-only PQClean ML-DSA/ML-KEM wrappers. Their presence is an affected
version finding; it does not establish that every advisory is reachable through
Prudent. The oracle must nevertheless be independent and reliable. Removing it
and substituting production-code roundtrips would weaken the evidence.

The current Nebula serializer pulls unmaintained unsafe-libyaml through
serde_yaml. The simulator CLI uses unmaintained humantime. Neither dependency
is needed for the protocol or wire contract.

## Decision

Use exact-pinned **libcrux-ml-dsa 0.0.13** and **libcrux-ml-kem 0.0.13** only as
prudent-conformance dev-dependencies. Enable only ML-DSA-44/65 and ML-KEM-768;
SIMD, randomness, codecs and other parameter sets are not enabled. Production
retains the exact RustCrypto ML-DSA/ML-KEM pins and key-erasure features. The
oracle uses public deterministic test seeds, no OS randomness. Its ML-DSA key
wrapper zeroizes on drop, including unwinding; libcrux's ML-KEM private key has
its own drop scrub. The oracle's API is never offered for production keys.

Replace all three PQClean dependencies and remove their obsolete archival
exceptions from both audit configurations. Do not retain a legacy oracle path.
Independent checks now cover seeded public-key equality, deterministic signature
bytes and reciprocal verification for ML-DSA-44 **and** -65; changed messages,
contexts and signatures; the 255/256-byte context boundary; deterministic ML-KEM
public keys, ciphertexts and shared secrets; reciprocal decapsulation; implicit
rejection; and rejection of noncanonical public-key coefficients. These are
primitive checks, not the complete Go credential-authorization implementation
or every-vector freeze gate (#74). Libcrux is independent of RustCrypto; its
historical advisories are not erased by describing some components as verified.
The selected versions and full dependency closure remain subject to both security
scans; no oracle dependency is exempted.

Update the MLS helper to **mls-rs-crypto-rustcrypto 0.24 / hpke 0.22**. This moves
its unused asymmetric dependency surface to patched crypto-bigint 0.7.12 and
newer Dalek dependencies. Prudent still calls only its RNG-free symmetric
helpers, its own injected hybrid KEM/signature provider, and the existing MLS
state machine. RFC 4231/5869/8439 vectors exercise the production provider's
symmetric API across the change. No new algorithm, identity derivation, private
suite codepoint or wire representation is introduced.

Replace serde_yaml with **serde-saphyr 3.0.0**, enabling serialization only in
production; deserialization is a dev-only feature for checking emitted
manifests. The YAML manifest fields and atomic-write/error paths stay the same.
Use **fundu 2.1.1** for the simulator CLI's three duration arguments. Its configured multi-part parser with systemd unit aliases converts to
std::time::Duration; no calendar, local clock or timezone lookup is
introduced into the simulation library. Rust 1.89 remains the pinned MSRV.

This amends the dependency choices in ADR-0001/0006/0078/0089, not their protocol
or architecture decisions. No CDDL change is warranted for a dependency-only
wire-compatible update. The lockfile includes both the old Dalek family retained
by production/signature-note consumers and the newer MLS family; their remaining
advisory cannot be hidden by the presence of a patched second version.

## Remaining work and limits

No new exception is granted. The fresh local scan after this change still
reports RUSTSEC-2026-0620 (curve25519-dalek 4.1.3), chrono and paste maintenance
warnings, and **RUSTSEC-2026-0173** through libcrux's hax-lib macro dependencies
(proc-macro-error2). This path is enabled only by upstream cfg(hax) (formal-extraction tooling),
not by the supported builds, but is present in Cargo.lock. It is new to the
graph and stays visible in both security gates. Investigate upgrade/removal or a narrowly reviewed disposition
with an owner and trigger in #84; the testing value of libcrux does not grant
blanket acceptance of its dependencies. The existing bincode simulation
exception is unchanged. The security gates remain red until #84 is resolved.

Required verification: all-feature/no-default workspace lanes, isolated core
parser and no-std crypto builds, full feature-matrix checks, all ten explicit
madsim seeds with determinism checking, warnings-denied clippy/docs, the
independent Rust/Go and upstream Rekor checks, stable regenerated fixtures,
and complete audit/deny reports. Report actual results in the PR. Neither
this change nor a green functional matrix establishes pilot readiness, full
consumer integration (#72), or independent security review (#77).

Sources: [RustSec database](https://rustsec.org/advisories/),
[crypto-bigint advisory](https://rustsec.org/advisories/RUSTSEC-2026-0387.html),
[libcrux ML-DSA](https://crates.io/crates/libcrux-ml-dsa/0.0.13),
[libcrux ML-KEM](https://crates.io/crates/libcrux-ml-kem/0.0.13),
[MLS helper](https://crates.io/crates/mls-rs-crypto-rustcrypto/0.24.0),
[serde-saphyr](https://crates.io/crates/serde-saphyr/3.0.0),
[fundu](https://crates.io/crates/fundu/2.1.1),
[macro maintenance advisory](https://rustsec.org/advisories/RUSTSEC-2026-0173.html).
