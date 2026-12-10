# ADR-0094 — Guard temporary maintenance allowances with an unfiltered audit

**Status:** Accepted
**Date:** 2026-12-10
**Related:** #84, #77, #81; ADR-0001, ADR-0089, ADR-0092, ADR-0093; L5, L11, L18, L22, L23

## Problem and reviewed evidence

ADR-0089/0092/0093 remove or upgrade the affected crypto, transport, parser,
oracle and serialization paths. The unfiltered scan at `88efcc1`, using RustSec
revision `b6bd079d7ce4e1ea314929f0f34728f9a4bef488`, reports zero vulnerability
records and four maintenance notices. One is the previously accepted bincode
notice. The repository-filtered scan reports the other three. A green filtered
scan alone would conceal the information needed to review their scopes.

RustSec classifies all four as **unmaintained**, with no patched version listed.
That classification does not prove safety or make future vulnerabilities
acceptable. Current source and dependency-edge review gives these dispositions:

| Advisory / package | Current exposure and residual risk | Decision and trigger |
|---|---|---|
| RUSTSEC-2026-0543 / chrono 0.4.44 | Compiled production dependency through dcbor 0.25.2 and sigstore-types 0.7.0. Prudent uses integer timestamp fields and only Sha256Hash from Sigstore types. The reviewed dCBOR decoder creates generic tagged values without invoking Date conversion. No explicit Date API use was found in Prudent; dependency formatting paths are not proven unreachable. Calendar code remains in the graph and may contain undiscovered defects. | Temporarily retain the tested codec/hash stack. Upstream dCBOR still declares chrono; upgrading Sigstore alone would not remove it. Review any Date API use, codec/hash-provider change or dependency update. This is not a claim that chrono is unreachable in every possible use of these libraries. |
| RUSTSEC-2024-0436 / paste 1.0.15 | Compile-time procedural macro through dcbor 0.25.2 and netlink-packet-core 0.8.1. Inputs are dependency-source tokens, not received packets. Compiler compatibility and build supply-chain risk remain. | Temporarily retain the pinned macro while upstream consumers retain it. Review a maintained upstream migration, compiler/build changes or changed macro importers. Do not fork the wire codec or kernel interface solely to rename this dependency. |
| RUSTSEC-2026-0173 / proc-macro-error2 2.0.1 | Diagnostic helper imported by hax-lib-macros 0.3.7 only under cfg(hax), through the independent libcrux conformance tooling. It is a library used by a procedural macro, not itself a procedural macro. Supported Prudent builds do not enable hax. | Permit only this inactive formal-extraction edge. Reject hax build flags, an unconditional edge, or use of the crypto oracle as a runtime dependency. Formal-extraction builds need a separate review. |
| RUSTSEC-2025-0141 / bincode 1.3.3 | Existing simulation-only allowance: direct Prudent use is the regression-vector test; other use is madsim 0.2.34 under cfg(madsim). No network codec uses bincode. | Keep the regression/runtime format until a deliberate simulation migration. All madsim incoming edges must remain cfg(madsim), simulator consumers dev-only, and direct bincode use test-only. |

The owner is **the repository maintainers (bobby)**. These are reviewable,
time-limited maintenance-risk decisions in this PR, effective when merged.
Re-review **by 2027-01-15 UTC**, sooner upon any scope/dependency/feature/checksum
change, new or reclassified advisory, use of the dormant APIs, compiler-profile
change, or before sensitive-data pilot approval/independent review (#77).
Expiry does not renew automatically. This date is a dependency-review deadline,
not a milestone or deployment due date.

## Enforced policy

`security/advisory-scopes.toml` records exact package versions, registry
checksums, advisory-record fingerprints, resolved features, direct importer versions/sources, dependency
kinds/target conditions, owner, rationale and expiry. Both existing audit/deny
ignore lists must exactly match that policy; no wildcard or vulnerability
allowance is introduced. The prior bincode exception is narrowed by the same
checks instead of being grandfathered indefinitely.

`dev/check-advisory-scopes.py` copies Cargo.lock into an empty temporary working
directory and runs cargo-audit against it. It verifies that the returned settings
have **no ignores, architecture/OS filters or severity cutoff**, and include all
informational categories. This also catches global configuration contamination.
Any vulnerability record, unknown warning, changed advisory record/class/package,
second affected version, changed checksum/features/importer scope, obsolete
allowance, typo, unsupported hax build or expired review fails closed. Cargo
metadata is locked/all-features and includes conditional/platform edges. The
lockfile must remain unchanged during the scan.

The existing `cargo audit` CI check runs the fault-injection tests and scope gate
before its filtered scan. `cargo deny` depends on that check, so it cannot report
success before the raw findings have been reviewed mechanically. Upload the
unfiltered JSON and scope summary for 30 days, including the advisory database
revision and lockfile/policy hashes. Remove stale summaries before each run;
a failed run must not leave evidence of an older success.

These checks validate the recorded dependency graph and finding classes. They
are **not a function-level reachability proof or a substitute for code review**.
In particular, new Date usage inside an existing consumer can keep the same
dependency edges and must trigger human review. The allowance accepts that
bounded maintenance risk; input caps do not prove that all calendar code is
safe. New advisories for an allowed package still fail the unfiltered scan.

## Validation and limits

Fault injection uses a reduced snapshot captured independently from the real
RustSec report and Cargo graph, not values manufactured from the policy. Test
vulnerability/reclassification handling, new and duplicate notices, checksum,
source, version, feature/importer drift, runtime expansion, procedural-macro
roles, expired/future dates, filtered scans, stale allowances, configuration
drift and unsupported build flags. Also run the real gate with a freshly
fetched isolated database, then both normal audit/deny commands. Preserve raw
findings even when filtered checks succeed.

This change does not modify Rust source, Cargo.lock, dependency declarations,
wire formats or the toolchain. ADR-0093's 28-check functional matrix and now-green
functional CI apply to the unchanged runtime tree; rerun relevant checks if that
tree changes. The security policy and workflow receive their own positive and
negative verification. Report actual results in the PR.

Maintainer review/merge and green security checks on the resulting main branch
remain necessary before closing #84. This disposition does not complete the
independent security review, full Go conformance, authentication/federation,
privacy, consumer enforcement, outage or physical pilot gates in #81.

Sources: [chrono notice](https://rustsec.org/advisories/RUSTSEC-2026-0543.html),
[paste notice](https://rustsec.org/advisories/RUSTSEC-2024-0436.html),
[diagnostic-helper notice](https://rustsec.org/advisories/RUSTSEC-2026-0173.html),
[bincode notice](https://rustsec.org/advisories/RUSTSEC-2025-0141.html),
[dCBOR declarations](https://github.com/BlockchainCommons/bc-dcbor-rust/blob/master/Cargo.toml).
