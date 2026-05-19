# ADR-0025 — Nebula CA agent (Phase 1C.1)

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0024 (Agent trait + RevocationPoller scaffold), ADR-0003 (feature-gated agents under `prudent_admission::agents`); ADMISSION.md §10.1 (Nebula consumer integration); lessons **L11**, **L22**

## Context

`ADMISSION.md §10.1` specifies the Nebula consumer integration: "An admission-layer agent runs alongside the Nebula CA. The agent: receives VCs from the federation, validates issuer chain + signatures + revocation status, issues short-lived (1–7 day) Nebula host certs from VC state, manages Nebula's group memberships and firewall rules as a derived projection of admission-layer state."

The Phase 1C scaffold (ADR-0024) ships the `Agent` trait + `RevocationPoller`. Phase 1C.1 builds the first concrete agent on top. Nebula is the right first target: it's the most prominent consumer in the ROADMAP §5.1 framing ("deployable admission layer driving Nebula and Yggdrasil consumers"), and it has the richest mapping — admission scopes project to Nebula group memberships, VCs project to Nebula host certs with the four-key set's X25519 half as the noise IK handshake key.

## Decision

### 1. File emission via per-member YAML manifests, NOT direct `nebula-cert` shell-out

The agent does NOT call `nebula-cert sign` itself. Instead, it emits one `*.yaml` manifest per recognised member describing what `nebula-cert sign` should mint:

```yaml
name: <hex of subject_pubkey_thumbprint>
vc_id: <hex of vc_id>
groups: [peers, gateways, ...]
host_pubkey_x25519_hex: <hex of subject_keys.x25519>
duration_secs: <min(7d, valid_until - now)>
```

The operator's deploy script reads each manifest and runs `nebula-cert sign -name $name -groups $(IFS=,;echo "${groups[*]}") -in-pub $name.pub -duration ${duration_secs}s -out-crt $name.crt`.

**Why this layered separation:**

- **Testability.** The agent is pure projection: `MemberView` → `NebulaCertManifest`. Tests use `Vec<u8>` buffers + `tempfile::tempdir()`; no external binary required. The `#[ignore]`-gated `upstream_nebula_cert_accepts_manifest` integration test exercises the real binary when one is on `$PATH`, but the per-PR gate doesn't depend on it.
- **No process-lifecycle ownership.** If the agent shelled out, it would own subprocess management, error mapping for every CLI flag, and a hard dependency on `nebula-cert` version compatibility. The manifest shape decouples projection from invocation.
- **Operator flexibility.** The same manifest format works with `nebula-cert` v1.x or v2.x (the CLI flags this agent uses are stable across versions). It also lets operators add their own pre-sign hooks (audit logging, additional firewall-rule emission, multi-CA-region replication) without modifying the agent.

### 2. Capability → group projection + member-level gate (L11)

Default mapping (overridable in a future Phase 1D `NebulaAgentConfig::extra_scope_map` refinement):

| Admission scope | Nebula group |
|-----------------|--------------|
| `mesh.peer`     | `peers`      |
| `mesh.gateway`  | `gateways`   |
| `mesh.relay`    | `relays`     |
| `site:foo.example/admin` | `site-foo.example-admin` |

Admission-namespaced scopes outside the three `mesh.*` defaults don't project (the agent skips them). Site-namespaced scopes always project, with `:` and `/` replaced by `-` since Nebula group names disallow them.

**Member-level gate:** if the projection produces **zero** groups for a member, the agent skips emission entirely rather than writing an empty-groups manifest. This aligns with the Yggdrasil agent's `mesh.peer`-only gate (ADR-0026) and matches L11's discipline that silent drops must be visible — the skip is counted in `NebulaAgentOutput::skipped.no_mappable_capabilities` so operator dashboards can monitor for drift between admitted-member count and emitted-manifest count.

The projection is deterministic: groups are collected into a `BTreeSet`, manifests are collected into a `BTreeMap` keyed by name and emitted in sorted order. The same input always produces the same manifest bytes regardless of `HashSet`/`Vec` iteration order in the rest of the codebase.

### 3. Cert subject = thumbprint hex, NOT a hostname

`nebula-cert` accepts arbitrary `-name` values. The agent uses the hex encoding of `MemberView.subject_pubkey_thumbprint` as the name. Three reasons:

- **Stable identity** per the L15 four-pubkey binding. The same name = the same cryptographic identity across re-issuances, rotations, federation hops.
- **No hostname allocation.** The agent doesn't know the operator's hostname scheme; if it tried to allocate (e.g., `peer-<seq>.site.example`) it would conflict with the operator's own naming. The hex identity is opaque but unambiguous.
- **Traceability via `vc_id` field.** The manifest carries the VC's UUIDv7 alongside the name, so operator scripts can map "this cert came from that issuance event" without the name itself carrying it.

Operators that want human-readable names can post-process the manifest (e.g., look up the thumbprint in the issuance log and rename the cert at deploy time).

### 4. Validity discipline: 7-day cap + per-member tightening + expired-member error (L11)

`ADMISSION.md §10.1` mandates short-lived (1–7 day) Nebula host certs. The agent computes:

```rust
duration_secs = min(config.max_duration_secs, (view.valid_until - now_ms) / 1000)
```

Default `max_duration_secs = 7 * 86_400`. Operators that want a 24h cycle pass `NebulaAgentConfig::with_max_duration_secs(86_400)`. Short-lived certs + revocation-on-removal-of-manifest is the operational discipline; there is no Nebula CRL (and Nebula doesn't ship one).

**Expired-member surface (L11).** If `view.valid_until <= now_ms`, the agent returns `NebulaError::ExpiredMember { thumbprint_hex }` rather than silently emitting a `duration_secs: 0` manifest. The poller's contract is to cull expired members before publishing the state (`RevocationPoller::tick` drops members with `valid_until <= now_ms` and surfaces them in `revoked_thumbprints`), so reaching the agent in an expired state is a poller-contract violation that should never silently produce an unusable manifest — the operator's deploy script would feed `0s` to `nebula-cert sign` and get a runtime error far from the actual cause.

### 5. Revocation propagation: emit `*.revoked.yaml` markers + unlink stale active manifest

When a member transitions from active → revoked between consecutive `apply_state` calls (the `state.revoked_thumbprints` delta surfaced by the poller — which covers both explicit status-list revocations and `valid_until`-driven expirations, because the poller computes the delta as `previous_active.difference(current_active)`), the agent emits a `<thumbprint>.revoked.yaml` marker:

```yaml
name: <hex of thumbprint>
revoked_at_ms: <epoch ms>
```

The operator's deploy script then removes the corresponding `*.crt` from Nebula's CA directory. **Why a marker file, not silent deletion of the source manifest:**

- **Auditability.** The marker records WHEN the revocation was observed. Without it, "the cert is gone" carries no timestamp.
- **Operator workflow flexibility.** Some operators want a delay between observing revocation and dropping the cert (e.g., to catch false-positive revocations from a misconfigured Status List). The marker is a notification; the operator's policy decides timing.
- **Idempotency.** Re-applying the same state writes the same marker. Re-applying after the operator removed the manifest doesn't re-create it (the member is no longer in `members`, so no manifest is emitted).

**Stale-manifest cleanup.** When emitting `<thumb>.revoked.yaml`, the agent also unlinks `<thumb>.yaml` if it exists. Without this, the operator's deploy script sees both files and has to cross-reference them to decide intent. `remove_file` returning `NotFound` is swallowed (first-tick revocation before any active emit); other IO errors surface as `NebulaError::WriteFailed`.

**Concurrent-revocation race.** If a `MemberView` is in `state.members` AND its thumbprint is also in `state.revoked_thumbprints` on the same tick (a race the poller does not normally produce — its delta is `prev − current` so a thumbprint can't appear in both — but which the agent defends against), the active manifest is skipped and only the removal marker is emitted. The skip count surfaces in `NebulaAgentOutput::skipped.concurrent_revocation`.

Removals are sorted by name in the projected output so the emit order is deterministic across runs.

### 6. Atomic file writes (tmp + rename)

Every emission path uses `super::common::write_atomic`: write to `<path>.tmp`, `fsync`, then `rename(2)` onto the final path. POSIX `rename(2)` is atomic within a filesystem, so a crash between create and rename leaves either the previous file content or no file at all — never partial YAML the operator's deploy script might parse mid-write. Stale `<path>.tmp` files from a prior crash are removed on the next write attempt.

### 7. `apply_to_dir` AND `project` — separable for testbed + Site daemon

The `NebulaAgent` exposes two paths:

- `apply_to_dir(&self, state) -> Result<NebulaAgentOutput, NebulaError>` — emits files + returns the output.
- `project(&self, state) -> NebulaAgentOutput` — pure projection, no I/O.

The federation testbed (1C.5) uses `project` to capture per-tick state without filesystem mediation; production Site daemons use `apply_to_dir`. The `Agent::apply_state` trait impl delegates to `apply_to_dir`.

## Consequences

**Positive:**

- Agent code is pure projection — no subprocess management, no Nebula-version coupling, no async runtime needed.
- The `#[ignore]`-gated upstream test demonstrates real-binary compatibility without forcing CI to install `nebula-cert`.
- Same `NebulaAgent` instance reused across Site daemon ticks; idempotent re-apply.

**Negative / residual:**

- The operator's deploy script is now a per-Site dependency. The federation testbed (1C.5) ships a reference script (`scripts/apply-nebula.sh`) that operators can adopt or replace.
- No firewall-rule projection in Phase 1C. ADMISSION.md §10.1 mentions it; that's Phase 1D refinement (groups are the natural firewall-policy axis but operators want explicit policy expression).
- Site-namespaced scope handling assumes `:` and `/` are the only chars to replace. If a Site picks a domain or scope name with other Nebula-disallowed chars (e.g., spaces), the manifest will be rejected at sign-time. Operators that hit this should normalise scope names upstream.

## Alternatives considered

### A. Direct `nebula-cert` shell-out from the agent

**Rejected** for the testability + lifecycle-coupling reasons in Decision §1.

### B. Direct call to a hypothetical Nebula CA HTTP API

**Rejected** because no such API exists upstream as of Nebula's current releases. Phase 1D may add one if Nebula ships a CA HTTP endpoint.

### C. Use the Ed25519 half of the four-key set as Nebula's host key

**Rejected.** Nebula's host certs embed an X25519 ECDH key for noise IK handshakes, not an Ed25519 signing key. The CA signs over the X25519 pubkey + groups + name with its own Ed25519 key. The agent projects `subject_keys.x25519` accordingly.

### D. Use the VC's UUIDv7 as the cert name

**Rejected** because the UUIDv7 is per-issuance, not per-identity. A member rotating their VC would get a different name and break peer recognition. The thumbprint is the stable L15 identity.

## Implementation notes

- `crates/prudent-admission/src/agents/nebula/mod.rs` — `NebulaAgent`, `NebulaAgentConfig`, `NebulaAgentOutput`, capability projection, validity tightening, `Agent::apply_state` impl.
- `crates/prudent-admission/src/agents/nebula/manifest.rs` — `NebulaCertManifest`, `NebulaRemovalMarker`, hex helpers, YAML serde round-trip.
- `crates/prudent-admission/src/agents/nebula/error.rs` — `NebulaError` (Common / YamlEncode / WriteFailed).
- `crates/prudent-admission/tests/nebula_e2e.rs` — 3 in-process tests (poller → agent round-trip, revoked-member → removal marker, idempotent re-apply) + 1 `#[ignore]`-gated upstream `nebula-cert` integration.
- Workspace `Cargo.toml` — pinned `serde_yaml = "0.9"` and `tempfile = "3"`.
- `crates/prudent-admission/Cargo.toml` — `agent-nebula = ["dep:serde_yaml"]` feature wires the YAML dep; `tempfile` added to dev-dependencies for the file-emission tests.
- `crates/prudent-admission/src/agents/mod.rs` — `#[cfg(feature = "agent-nebula")] pub mod nebula;`.

## References

- `ADMISSION.md §10.1` — Nebula consumer integration overview.
- `ADMISSION.md §3` — `MemberVC` and the four-pubkey identity.
- `PROTOCOLS.md §4.1` — Subject pubkey thumbprint as the L15 cross-protocol identity anchor.
- ADR-0024 — `Agent` trait + `RevocationPoller`.
- `nebula-cert(1)` upstream documentation — the CLI flag shape this manifest format mirrors.
