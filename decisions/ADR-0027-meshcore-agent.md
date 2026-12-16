# ADR-0027 — MeshCore / Reticulum LoRa group PSK rotation agent (Phase 1C.3)

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0024 (Agent trait + RevocationPoller), ADR-0025 (Nebula agent — file-emission pattern reused), ADR-0026 (Yggdrasil agent — capability-gate pattern reused), ADR-0023 (L25 domain separation for shared-key signing inputs); ADMISSION.md §10.3 (MeshCore consumer integration); lessons **L11**, **L15**, **L22**, **L25**, **L26**

## Context

`ADMISSION.md §10.3` specifies the MeshCore / Reticulum LoRa consumer: "Each LoRa group is a single trust domain identified by a rotating group PSK. The admission-layer agent generates a new group PSK on member churn, distributes the new PSK to current members via their existing IP-overlay session, or out-of-band QR for offline members, and coordinates with the LoRa gateway node."

Unlike the Nebula and Yggdrasil agents (pure projections), the MeshCore agent is **crypto-bearing** — it generates a fresh group PSK, encapsulates it to each recipient's ML-KEM-768 public key, AEAD-encrypts the PSK with an HKDF-derived key, signs the resulting envelope with the Site root Ed25519, and emits one per-recipient envelope file per rotation. This is the most cryptographically rich agent in Phase 1C and the one that most directly tests the L25 + L26 disciplines.

## Decision

### 1. KEM-then-DEM construction

ML-KEM-768 encap produces a per-recipient shared secret, NOT a global secret. If we used the KEM shared secret AS each recipient's group key, each recipient would get a DIFFERENT key — defeating the "group PSK" purpose. The correct construction:

```
1. Site generates fresh 32-byte group PSK.
2. For each recipient:
   a. ML-KEM-768 deterministic-encap(recipient.subject_keys.mlkem, m_i)
      → (kem_ct: 1088 B, shared_secret_i: 32 B)
   b. HKDF-SHA256(shared_secret_i, info="prudent-meshcore-psk-dem-v1")
      → 32-byte AEAD key_i.
   c. ChaCha20-Poly1305(key_i, nonce_i) encrypt PSK → aead_ct: 48 B
      (32 B PT + 16 B Poly1305 tag).
3. Build PskDistributionEnvelope { recipient_thumbprint, group_id,
   kem_ct, aead_ct, aead_nonce, valid_from, valid_until, site_did }.
4. Sign over psk_envelope_signing_input(canonical_payload) with Site
   root Ed25519. Wrap in Ed25519Envelope.
5. Write atomically to <output>/psk/<recipient_thumb_hex>.envelope.cbor.
```

The recipient: decapsulates with their own ML-KEM-768 private key → shared_secret_i → HKDF → AEAD key_i → decrypts the PSK ciphertext.

### 2. L25 explicit domain separation, day-one

`MESHCORE_PSK_DOMAIN_TAG = b"prudent-meshcore-psk-v1\0"`. The Site root Ed25519 signs:

```
SHA-256(MESHCORE_PSK_DOMAIN_TAG ‖ 4-byte-be(canonical_len) ‖ canonical_payload)
```

NOT the canonical payload directly. The `Ed25519Envelope::verify(pk)` method is NOT used by the verifier — both signer and verifier go through `prudent_core::credentials::psk_envelope_signing_input(&payload)`.

Per L25, two prior reviews (`0a48252` for RAC + OID4VCI PoP; `38985b0` for offline-offer / disaster wire types) caught the same regression where ADRs argued the canonical-CBOR `"type"` discriminator was sufficient. Phase 1C.3 ships with the explicit tag from day one AND a cross-protocol-replay regression test (`tests/meshcore_e2e.rs::validate_rejects_cross_protocol_signed_payload`) per security-review checklist item 4(c).

### 3. L26 caller-supplied randomness via `Mutex<Box<dyn Rng + Send>>`

The agent holds an `Arc<Mutex<Box<dyn rand_core::Rng + Send>>>` provided by the caller at construction. Production passes `OsRng`; tests pass a seeded `ChaCha20Rng`. The agent's `apply_state` reads from this RNG for:

- The 32-byte group PSK.
- A 32-byte `m_i` per recipient (input to ML-KEM-768 deterministic-encap).
- A 12-byte AEAD nonce per recipient.

No `getrandom` / `thread_rng` / `OsRng` references inside the library code; no `SystemTime::now()`; no `Instant::now()` (outside `tokio::time`). The construction-time-supply pattern matches the L26 broadened framing (post-`8fa4ca7` review): "non-deterministic inputs are caller-supplied OR come from a seeded RngCore parameter."

The `rand_core::RngCore` trait is deprecated in 0.10 in favour of `rand_core::Rng`; the agent uses the new name to avoid the deprecation warning under the `-D warnings` clippy gate.

### 4. Rotation only on membership change

The agent tracks the previous tick's `lora.member` thumbprint set in an internal `Mutex<RotationState>`. Each `apply_state` call:

- Computes the current `lora.member` set.
- Compares to the previous set:
  - **First tick:** rotate (no previous = treat as change).
  - **Set unchanged:** no rotation. `MeshCoreOutput::did_rotate = false`, empty emitted/removed.
  - **Set changed:** rotate. Fresh PSK; emit envelope for every current member; unlink envelope files for every removed thumbprint.
- Updates the previous set.

This optimization matters because rotating every tick (steady-state included) would force the operator's deploy script to re-deliver PSKs every 30 seconds. The state IS interior — necessary mutability. Holding it behind a `Mutex<RotationState>` keeps the `Agent::apply_state(&self, ...)` trait shape intact.

Steady-state ticks produce no I/O whatsoever — the existing envelope files on disk are still valid.

### 5. Operational disciplines reinforced by the `d9c6d6c` review

The 1C.1/1C.2 review (commit `d9c6d6c`) introduced operational disciplines that MeshCore picks up from day one:

- **Atomic file writes** via `agents::common::write_atomic` (tmp + fsync + rename). Per-recipient envelopes go through this exclusively; a crash mid-write cannot leave a partial envelope file for the operator's deploy script to consume.
- **Shared `hex_lower`** from `agents::common`. No local re-roll. Critical for the L15 thumbprint encoding to be byte-identical across every agent that consumes it.
- **Stale-envelope cleanup on revocation.** Members who transition active → revoked between consecutive ticks get their `<thumb>.envelope.cbor` unlinked (same pattern as Nebula's removal markers in ADR-0025 §5). `remove_file` returning `NotFound` is swallowed (first-tick revocation; already-cleaned).
- **Byte-deterministic emission.** Per-recipient envelopes flow through a `BTreeMap` keyed by thumbprint hex. `emitted_recipients` + `removed_recipients` vectors are sorted before return.

### 6. Skip counters for L11 observability

`MeshCoreOutput::skipped: SkipCounters` carries:

- `malformed_recipient_pubkey: u32` — the recipient's `subject_keys.mlkem` failed to parse. Surfaces a malformed-VC-through-the-poller scenario WITHOUT aborting the rotation; the other recipients still get their envelopes.

The Nebula agent's `SkipCounters::no_mappable_capabilities` covers a similar gap. MeshCore has a tighter capability gate (single `lora.member` scope; members without it are filtered upstream), so the equivalent gap doesn't apply — but the crypto-shape malformation is the analogous L11 signal here.

### 7. PSK material zeroed after use

After signing all per-recipient envelopes, the agent fills the local PSK array with zeros. The 32-byte PSK is on the stack; this defends against a future logging change accidentally capturing it. The recipients hold their decrypted copies; the agent doesn't need it past rotation.

## Consequences

**Positive:**

- L25 + L26 in place from day one. No post-merge review needed for those classes.
- Per-recipient envelope files give the operator a clean delivery surface — each file is independently sized + delivery-channel-agnostic (over the mesh, via QR, via sneakernet).
- Rotation-only-on-change keeps steady-state I/O at zero.
- KEM-then-DEM means an attacker who reads one envelope file on disk cannot recover the PSK without the recipient's ML-KEM private key (defense-in-depth on top of channel confidentiality).

**Negative / residual:**

- Per-tick agent state is interior (`Mutex<RotationState>`); not directly observable. Phase 1D may add a `MeshCoreAgent::current_membership()` accessor for operator dashboards.
- The PSK isn't persisted across daemon restarts — first tick after restart rotates regardless. LoRa segment briefly resyncs; acceptable for Phase 1C; Phase 1D may add disk-backed state for zero-rotation restart.
- `rand_core::Rng` is fully `Send` only when the underlying impl is `Send`. `OsRng` and `ChaCha20Rng` both are, so the `Box<dyn Rng + Send>` trait object works in practice; might need `Sync` too for future cross-thread sharing — defer.
- The `MeshCoreAgent` doesn't itself implement `Clone` because the RNG can't generally be cloned. Operators that want shared agents wrap in `Arc<MeshCoreAgent>`.

## Alternatives considered

### A. Use the ML-KEM shared secret directly as each recipient's group PSK

**Rejected.** ML-KEM is per-recipient; each recipient would get a different key. Defeats the "group" semantics. KEM-then-DEM is the only correct construction.

### B. PSK in plaintext within the envelope, channel-confidential delivery only

**Rejected** for defense-in-depth. The spec calls for KEM encapsulation (§10.3 implicitly via the four-pubkey set's KEM half). If an attacker steals an envelope file (filesystem snapshot, log replay, OOB QR photograph), they should NOT recover the PSK without the recipient's private key.

### C. Direct shell-out to a real `meshcore-cli` to inject the PSK

**Rejected** for the same testability + lifecycle-coupling reasons as ADR-0025 §1 + ADR-0026 §1: agents emit files; operators consume them via their own deploy scripts.

### D. Hold a `Mutex<ChaCha20Rng>` (concrete type) instead of `Mutex<Box<dyn Rng + Send>>`

**Rejected.** Generic-over-RNG complicates the agent's type signature without operational benefit; the dyn trait object's vtable cost is negligible against the cost of a KEM encapsulation.

### E. Skip rotation when only `revoked_thumbprints` is non-empty AND current set is unchanged (e.g., a member rejoined under a different VC)

**Rejected** for safety. If we're seeing revocation events at all, rotate — a removed member's old VC still satisfies the old PSK and the cryptographic-channel guarantees the new PSK provides. Anything else risks a window where a revoked member can still decrypt new messages.

## Implementation notes

- `crates/prudent-core/src/credentials/meshcore_psk.rs` — `PskDistributionEnvelope` wire type + `MESHCORE_PSK_DOMAIN_TAG` + `psk_envelope_signing_input` + 9 unit tests including cross-protocol-replay digest distinguishability.
- `crates/prudent-admission/src/agents/meshcore/mod.rs` — `MeshCoreAgent`, `MeshCoreAgentConfig`, `MeshCoreOutput`, `SkipCounters`, rotation state machine.
- `crates/prudent-admission/src/agents/meshcore/crypto.rs` — `kem_then_dem_encrypt` + 4 unit tests (round-trip, AEAD tamper detect, malformed pubkey reject, distinct-m distinct-ct).
- `crates/prudent-admission/src/agents/meshcore/error.rs` — `MeshCoreError` (Common / MalformedRecipientPubkey / HkdfFailed / AeadEncryptFailed / Encode / WriteFailed).
- `crates/prudent-admission/tests/meshcore_e2e.rs` — 5 e2e tests: full recipient-recovers-PSK round trip, poller → agent rotation cadence, L25 cross-protocol-replay regression, sibling-tag digest distinguishability, direct KEM-then-DEM helper round-trip.
- `spec/cddl/credentials/meshcore-psk.cddl` — CDDL schema; `cddl compile-cddl` clean.
- Workspace deps: `hkdf 0.13`, `chacha20poly1305 0.10.1` (alloc only, NOT zeroize — that's not a feature in 0.10.1), `ml-kem 0.3.2` (workspace-existing), `rand_chacha 0.10` (test-only).
- `agent-meshcore = ["dep:hkdf", "dep:chacha20poly1305", "dep:ml-kem", "dep:rand_core"]` feature wires.

## References

- `ADMISSION.md §10.3` — MeshCore / Reticulum consumer integration.
- `ROADMAP.md §2 L25` — Domain separation via canonical-CBOR type discriminator is insufficient.
- `ROADMAP.md §2 L26` — Non-deterministic library inputs are caller-supplied.
- ADR-0023 — L25 + the meta-rule on not arguing exceptions in ADRs.
- ADR-0024 — `Agent` trait + `RevocationPoller`.
- ADR-0025 — Nebula agent (file-emission pattern, operator-workflow disciplines reused here).
- ADR-0026 — Yggdrasil agent (capability-gate pattern reused).
- FIPS 203 — ML-KEM-768.
- RFC 5869 — HKDF.
- RFC 8439 — ChaCha20-Poly1305.


The current envelope profile in [Admission §10.3](../ADMISSION.md#103-meshcore--reticulum-lora-edge)
uses standard COSE with an explicit Site, group, recipient and rotation
binding. The receiver requires the independently configured rotation and
checks signed validity before recovering the PSK. The agent reports a new
rotation only after staging all recipient envelopes. The historical signing
input in this ADR is superseded by this profile and ADR-0090.
