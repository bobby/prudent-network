# ADR-0026 — Yggdrasil peering-allowlist agent (Phase 1C.2)

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0024 (`Agent` trait + `RevocationPoller`), ADR-0025 (Nebula agent — establishes the file-emission pattern this ADR reuses); ADMISSION.md §10.2 (Yggdrasil consumer integration); lessons **L11**, **L22**

## Context

`ADMISSION.md §10.2` specifies the Yggdrasil consumer: "Yggdrasil v0.5 supports peering allowlists by Ed25519 public key. An admission-layer agent maintains the allowlist from VC state. When a VC is issued, the agent adds the member's Yggdrasil pubkey; when a VC is revoked or expires, the agent removes it."

Simplest of the four Phase 1C agents — there's one emitted artifact, one capability gate, and the projection from `MemberView` → allowlist entry is direct (hex-encode `subject_keys.ed25519`). Lands cleanly on the trait + poller scaffold from 1C.0.

## Decision

### 1. Emit `allowed-peers.json` once per `apply_state` call, not per-member files

Unlike the Nebula agent (ADR-0025), which emits one manifest file per member to support the operator's per-member `nebula-cert sign` workflow, Yggdrasil's `AllowedPublicKeys` config field is a single flat list. The agent therefore emits ONE `allowed-peers.json` per tick containing the FULL current allowlist plus the per-tick revocation audit.

The operator's deploy script:
1. Reads `allowed-peers.json` from the agent's output directory.
2. Merges its `allowed_public_keys` array into `yggdrasil.conf`'s `AllowedPublicKeys` field (overwrite, not union — the agent's emission is authoritative).
3. Sends `SIGHUP` to Yggdrasil (or `systemctl reload yggdrasil`).

### 2. Capability gate: `mesh.peer` only

A member is added to the emitted allowlist iff their `capabilities` set contains the `mesh.peer` admission-namespaced scope. Members issued purely for service hosting (`service.host`), audit (`audit.read`), or admin (`admin.site`) do NOT get auto-added to the data-plane mesh allowlist — Yggdrasil's peering layer is the wrong tool for those roles, and admission should not silently grant mesh participation as a side effect of any other capability.

Operators that want broader admission (e.g., allow `service.host` members to also peer for monitoring) can extend the gate via a future `YggdrasilAgentConfig::required_scope` field. Phase 1C ships the conservative default.

### 3. Revocation propagation: full-list replacement, NOT per-member removal markers

The Nebula agent emits per-revocation `*.revoked.yaml` markers so the operator's deploy script removes the corresponding cert files. Yggdrasil's revocation is just "the pubkey is no longer in the allowlist" — there's no separate per-member artifact to remove. So:

- Each `apply_state` call writes the COMPLETE current allowlist.
- Pubkeys absent from the new emission are de facto removed when the operator merges + SIGHUPs.
- A `revoked_this_tick` array inside the same JSON file carries audit information (thumbprint hex + epoch ms) for operator dashboards. This array is `#[serde(default, skip_serializing_if = "Vec::is_empty")]` so steady-state files don't carry the empty field.

The audit field uses the **L15 thumbprint**, not the Ed25519 pubkey, so future audit tooling can join revocation events across protocols (Nebula's cert removals use the same thumbprint as the cert subject; MeshCore's PSK rotation will reference the same thumbprint when 1C.3 lands).

### 4. Deterministic output

Both `allowed_public_keys` and `revoked_this_tick` are sorted (lexicographic by pubkey hex / thumbprint hex respectively). The collection step uses a `BTreeSet` so the order is stable across `HashMap` iteration variations across runs. Result: byte-identical `allowed-peers.json` for byte-identical inputs.

### 5. `Scope::admission("mesh.peer")` is constructed once per `project` call

The `mesh.peer` scope object is constructed inside `project` via `Scope::admission("mesh.peer").expect(...)`. The literal passes the lexical-char validator by construction, so the `expect` is documented but unreachable. An alternative (constructing it once at module load via `LazyLock`) would shave a few microseconds per tick but adds a `std::sync::OnceLock` dependency for negligible gain — projection cost is dominated by the `BTreeSet` insertions, not the scope object.

## Consequences

**Positive:**

- Agent code is small (~300 LoC across `mod.rs` / `emit.rs` / `error.rs`).
- One artifact per tick, full-state semantics. No per-member-file orchestration complexity.
- Deterministic emission — the federation testbed (1C.5) can assert byte-identical allowlists across replays under the L18 madsim lane.
- The L15 thumbprint in the audit record carries forward into the cross-agent audit dashboard.

**Negative / residual:**

- The capability gate hard-codes `mesh.peer`. Operators that want different gates (e.g., `mesh.peer || mesh.relay`) need a Phase 1D refinement (configurable `required_scope`).
- Re-applying the same state rewrites the file, which gives the OS a fresh mtime even when content is identical. The operator's deploy script should diff content (not mtime) before reloading Yggdrasil. Documented in the operator-workflow comment in `mod.rs`.
- No support for Yggdrasil's `AllowedTLSPublicKeys` or `AllowedQUICPublicKeys` (the v0.5+ separate transports). Phase 1C uses the unified Ed25519 allowlist; transport-segmented allowlists are Phase 1D.

## Alternatives considered

### A. Emit per-member files like the Nebula agent

**Rejected.** Yggdrasil's config is a flat array; per-member files would force the operator's deploy script to enumerate + concatenate. The full-list-per-tick shape matches the upstream tool's native semantics.

### B. Direct admin-socket calls to a running Yggdrasil daemon

**Rejected for Phase 1C.** Yggdrasil v0.5 ships an admin socket (`yggdrasilctl`) but the API surface for AllowedPublicKeys mutations is not stable across patch releases. File emission + SIGHUP is the documented stable interface. Phase 1D may revisit when the admin API stabilises.

### C. Use the L15 thumbprint hex as the allowlist entry

**Rejected.** Yggdrasil's `AllowedPublicKeys` field is specifically the Ed25519 verifying key — the host's identity in the noise IK handshake the daemon performs. Substituting the four-key thumbprint would break peering at the cryptographic layer. The audit field uses the thumbprint; the allowlist uses the Ed25519 pubkey.

### D. Capability gate disabled by default

**Rejected.** Conservative default — admission should NOT silently grant mesh participation as a side effect of any other capability. Operators that need broader gates opt in.

## Implementation notes

- `crates/prudent-admission/src/agents/yggdrasil/mod.rs` — `YggdrasilAgent`, `YggdrasilAgentConfig`, projection, file emission, `Agent::apply_state` impl.
- `crates/prudent-admission/src/agents/yggdrasil/emit.rs` — `YggdrasilAllowlist`, `RevokedAudit`, `ALLOWLIST_FILENAME`, JSON serde round-trip.
- `crates/prudent-admission/src/agents/yggdrasil/error.rs` — `YggdrasilError` (Common / JsonEncode / WriteFailed).
- `crates/prudent-admission/tests/yggdrasil_e2e.rs` — 4 in-process tests + 1 `#[ignore]`-gated upstream Yggdrasil binary integration.
- `crates/prudent-admission/Cargo.toml` — `agent-yggdrasil = []` feature wired; `serde_json` is already a regular dep so no extra deps required.
- `crates/prudent-admission/src/agents/mod.rs` — `#[cfg(feature = "agent-yggdrasil")] pub mod yggdrasil;`.

## References

- `ADMISSION.md §10.2` — Yggdrasil consumer integration.
- ADR-0024 — `Agent` trait + `RevocationPoller`.
- ADR-0025 — Nebula agent (this ADR borrows the file-emission separation pattern; differs on per-member vs. full-list emission).
- Yggdrasil v0.5 upstream documentation — `yggdrasil.conf` `AllowedPublicKeys` field shape.
