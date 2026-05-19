# ADR-0028 — Tor v3 client-auth agent (Phase 1C.4)

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0024 (Agent trait + RevocationPoller), ADR-0025 (Nebula agent — capability-gate + file-emission patterns), ADR-0026 (Yggdrasil agent — full-list-per-tick contrast), ADR-0027 (MeshCore — atomic writes + shared `hex_lower`); ADMISSION.md §10.4 (Tor v3 consumer integration); lessons **L11**, **L15**, **L22**

## Context

`ADMISSION.md §10.4` specifies the Tor v3 consumer: "This protocol issues Tor v3 client authentication keys bound to member VCs. Sensitive Site-internal services run as v3 onions; only members with current X-Site TC chains to the service-operating Site can authenticate."

Smallest of the four Phase 1C agents. Pure projection — no new crypto, no rotation state machine, no nested data structures. For each member with the `service.client` capability scope, read `subject_keys.x25519`, base32-encode (RFC 4648, uppercase, no padding), prepend `descriptor:x25519:`, write to a per-member `*.auth` file. The operator deploys the file into Tor's `HiddenServiceDir/authorized_clients/` and SIGHUPs `tor`.

The X25519 primitive is already part of the four-key set (L15); the agent doesn't generate keys, doesn't sign anything (Tor signs the hidden-service descriptor internally), and doesn't decapsulate anything. The agent is the simplest concrete agent in the codebase.

## Decision

### 1. Filename = `<thumbprint_hex>.auth`, NOT `<vc_id_hex>.auth`

The Phase 1C plan called for `<vc_id_hex>.auth` filenames. The 1C.4 implementation deviates to `<thumbprint_hex>.auth` because:

- The poller's `revoked_thumbprints` delta is a `HashSet<PubkeyThumbprint>`, NOT a `HashSet<vc_id>`. Revocation cleanup needs to know which file to unlink; keying the filename by thumbprint makes unlink trivial (`format!("{thumb_hex}.auth")`).
- The L15 thumbprint is the stable cross-protocol identity. The same member's auth file across VC re-issuances has the same filename, which matches the L15 binding — `subject_keys.x25519` doesn't change across re-issuance, so the file contents are identical too. Operators that index by content hash get the same identity across re-issuances; operators that want per-issuance audit trail get it from the issuance log keyed by thumbprint.
- The vc_id-keyed scheme would force the agent to maintain a `BTreeMap<thumbprint, last_known_vc_id>` to handle revocation cleanup — added state for no operational benefit.

Tor itself reads any `*.auth` file in the directory; the filename is operator metadata.

### 2. File contents — RFC 4648 base32, uppercase, no padding

Per Tor's documented format:

```text
descriptor:x25519:<BASE32_UPPER_NO_PAD of 32-byte X25519 pubkey>
```

The `base32` crate's `Alphabet::Rfc4648 { padding: false }` produces uppercase by default. Output is exactly 70 ASCII bytes: 18 for `descriptor:x25519:`, 52 for the base32-encoded 32-byte input. The agent appends a trailing `\n` so `cat`/`grep` are friendly; Tor's parser tolerates either.

### 3. Capability gate — `service.client` only

Mirror of the Yggdrasil agent's `mesh.peer` gate (ADR-0026 §2). Members issued purely for mesh peering, audit, or admin roles don't get Tor client-auth entries — admission should not silently grant Tor service access as a side effect of any other capability. `SkipCounters::no_service_client_scope` counts the filtered-out members for operator visibility.

### 4. No new crypto, no signing flow

Tor v3 hidden-service descriptor signing happens INSIDE the Tor daemon using its own ed25519 onion-service identity key. The `*.auth` files just declare which client X25519 pubkeys the daemon should accept. The agent reads `subject_keys.x25519` (the four-key set's KEM half) and renders it.

L25 + L26 don't apply here:
- **L25:** the agent doesn't sign anything. No signing input, no domain tag concern.
- **L26:** no per-call randomness. The X25519 pubkey is caller-supplied (via the member view); no internal `getrandom`, no `SystemTime::now()`.

### 5. Operational disciplines from `d9c6d6c` from day one

Same patterns the d9c6d6c review codified:

- **Atomic writes** via `agents::common::write_atomic` (tmp + fsync + rename).
- **Shared `hex_lower`** from `agents::common` (no local re-roll). L15 hex encoding is byte-identical across every agent.
- **Byte-deterministic emission:** auth lines flow through a `BTreeMap` keyed by thumbprint hex; output vectors are sorted.
- **Stale-file cleanup via previously-emitted diff (post-review).** The agent holds a `Mutex<TorAgentState>` carrying the previous tick's emitted-thumbprint set. Each `apply_to_dir` computes `removed = previous_emitted \ current_emit`, unlinks `<thumb>.auth` for every member in that diff, then commits `previous_emitted = current_emit`. `NotFound` is swallowed (first-tick / already-cleaned). This closes the capability-narrowing gap: a member's re-issued VC dropping `service.client` (so they're absent from the current emit set) correctly drives an unlink even though they're not in `state.revoked_thumbprints`. The original "stateless beyond config" framing was reviewed-out before merge; see ADR-0027's `previous_members` pattern in the MeshCore agent for the analogous discipline.

## Consequences

**Positive:**

- Smallest agent in the codebase by LoC (~280 across mod.rs + emit.rs + error.rs).
- No external CLI dependency for the per-PR test gate; the `#[ignore]`-gated upstream test exercises real `tor` only when explicitly requested.
- Thumbprint-keyed filenames + the X25519 pubkey being part of the L15 binding mean the same identity gets the same file across re-issuances (idempotent operator workflow).

**Negative / residual:**

- Filename scheme deviates from the Phase 1C plan (vc_id-keyed). Documented in ADR §1 with justification.
- No Tor admin-socket integration. Operators relying on `tor` `RELOAD` via the control port instead of SIGHUP need to wire that into their deploy script. Phase 1D may add a `TorAgentConfig::reload_command` field if real-world deployments demand it.
- No support for Tor's `client-name` field. The `descriptor:x25519:` format admits per-key client names but the spec doesn't currently surface them; if operators want per-member labels in their Tor logs, that's a Phase 1D refinement.

## Alternatives considered

### A. `<vc_id_hex>.auth` filenames per the plan

**Rejected** for the revocation-cleanup reason in Decision §1. Adds state for no operational benefit.

### B. Direct admin-socket calls to Tor's control port (`SETCONF` / `RELOAD`)

**Rejected** for Phase 1C. Control-port integration adds async I/O, authentication-cookie management, and a per-deployment control-port endpoint config. File emission + operator SIGHUP is the documented stable interface.

### C. Generate Tor v3 client-auth keys inside the agent

**Rejected.** The four-key set already provides X25519; Tor v3 uses X25519 as the client-auth key. Reusing the existing key keeps the L15 binding consistent.

### D. Auto-write Tor's torrc fragment alongside the `*.auth` files

**Rejected.** The `torrc` is operator-managed config; the agent shouldn't tread on it. Operators that want a templated torrc can write a small wrapper around the agent.

## Implementation notes

- `crates/prudent-admission/src/agents/tor/mod.rs` — `TorAgent`, `TorAgentConfig`, `TorAgentOutput`, `SkipCounters`, the projection + apply paths.
- `crates/prudent-admission/src/agents/tor/emit.rs` — `render_auth_line` helper + format constants. 3 unit tests (shape, distinct-keys-distinct-lines, base32 round-trip).
- `crates/prudent-admission/src/agents/tor/error.rs` — `TorError` (Common / WriteFailed).
- `crates/prudent-admission/tests/tor_e2e.rs` — 4 in-process tests (poller → auth files, revocation unlinks, auth line round-trips via base32 decode, render helper public surface) + 1 `#[ignore]`-gated upstream Tor binary integration.
- `crates/prudent-admission/Cargo.toml` — `agent-tor = ["dep:base32"]` feature wires `base32 = "0.5"`.
- `crates/prudent-admission/src/agents/mod.rs` — `#[cfg(feature = "agent-tor")] pub mod tor;`.

## References

- `ADMISSION.md §10.4` — Tor v3 consumer integration.
- Tor manual: hidden services + `HiddenServiceDir/authorized_clients/` format.
- ADR-0024 — `Agent` trait + `RevocationPoller`.
- ADR-0025 — Nebula agent file-emission pattern reused.
- ADR-0026 — Yggdrasil agent capability-gate pattern reused.
- ADR-0027 — MeshCore agent — atomic-writes + shared-helpers patterns reused.
