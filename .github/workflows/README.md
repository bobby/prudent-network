# CI Skeleton

These workflows are written ahead of the code they protect; they activate once Phase 0 crates land. Path filters scope each workflow to its relevant directories so adding markdown elsewhere does not trigger Rust builds.

| Workflow | Activates when… | Gates |
|----------|-----------------|-------|
| `rust.yml` | Any change under `crates/` or workspace manifests | `cargo fmt`, `cargo clippy -D warnings`, `cargo test` (tokio), `cargo test` (madsim — `RUSTFLAGS="--cfg madsim"`), `cargo test --no-default-features`, MSRV check, `cargo doc -D warnings` |
| `cddl.yml` | Any change under `spec/cddl/` or `spec/vectors/` | Positive vectors validate against their CDDL schema; non-canonical negative vectors are rejected |
| `conformance.yml` | COSE sources, fixtures, Go workspace, and workflow changes | Independent Rust/Go COSE verification, reciprocal byte equality, negative profiles, and deterministic fixture regeneration; full credential parity remains #74 |
| `security.yml` | Every push + weekly cron | `cargo audit` against RustSec advisory DB; `cargo deny check` enforces license allowlist, duplicate-dep policy, source allowlist |

## Repo-status note

Until the project is extracted to its own GitHub repository, these workflows do not auto-trigger — GitHub only honours `.github/workflows/*.yml` at the repository root. When the directory is promoted to `github.com/prudent/prudent-network` (or wherever it lands), all four activate immediately with no edits required.

If a near-term test of any workflow is needed before extraction, copy a workflow to the host repository's root `.github/workflows/` directory and add path filters under `paths:` to scope it to this subtree (e.g., `paths: ["prudent/crates/**"]`).

## Lesson cross-references

- `rust.yml` enforces **L18** (madsim CI lane wired from day one) and **L22** (no-default-features lane).
- `cddl.yml` enforces **L1** (CDDL is the wire contract).
- `conformance.yml` enforces **L5** (locked byte-exact vectors) and the two-implementation gate.
- `security.yml` enforces the Apache-2.0-compatible-only licence allowlist (cargo-deny config in `deny.toml`, to be authored alongside the first workspace manifest).
