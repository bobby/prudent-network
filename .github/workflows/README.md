# Continuous integration

The workflow files define the trigger path filters and exact commands.

| Workflow | Evidence |
| --- | --- |
| [Rust](rust.yml) | Formatting, all-feature lint, Tokio and no-default-feature tests, ten checked simulation seeds, feature-specific builds, MSRV, docs and CDDL compilation |
| [CDDL](cddl.yml) | Registered positive and negative fixtures checked against their schemas. Shape validation and deterministic encoding are separate checks. |
| [Conformance](conformance.yml) | Independent Rust and Go checks of locked artifacts, including COSE, credential claims and TLS delegation witnesses. Use the manual `require_pilot_v1` option to require the full pilot inventory ([#74](https://github.com/bobby/prudent-network/issues/74)). |
| [Security](security.yml) | Dependency advisory and dependency policy checks |
| [Consumer evidence](consumer-evidence.yml) | Completeness of synthetic revocation observations and a separate live Linux drill with pinned Nebula and SimpleX releases. The drill exercises issuance, withdrawal, certificate expiry during publisher loss, and application traffic. |
| [Android enrollment](mobile-android.yml) | Signed witness and test APK builds, plus Keystore and wallet checks across process restarts on an x86-64 emulator |
| [iOS enrollment](mobile-ios.yml) | ARM64 iPhone executable and simulator checks for device identity and wallet storage |
| [Revocation propagation scale](revocation-propagation-scale.yml) | Selected large routing-observation runs |
| [Shellcheck](shellcheck.yml) | Shell script lint on changed paths |

The [readiness matrix](../../docs/readiness.md) links software evidence to
the remaining deployment, independent review and field gates.
