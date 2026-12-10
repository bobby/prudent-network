# ADR-0021 — Disaster Mode wire types + officer quorum + log chain (Phase 1B.4)

**Batch entry retention and transparency profile: Superseded by [ADR-0091](ADR-0091-content-bound-private-transparency.md).** Batches retain original signed log-entry artifacts and use detached, private content receipts.

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0011 (credential wire types — `MemberVC` / `HybridEnvelope44` precedent), ADR-0013 (did:web resolver — `disaster_officers()` accessor), ADR-0018 (Rac envelope + dedicated-key Ed25519 discipline), ADR-0020 (Offline offer — canonical-CBOR domain-separation rationale this ADR reuses); ADMISSION.md §8.4 (Local-quorum disaster issuance: wire format), §9 (DisasterOfficerSet wire format); feedback memories `cap_caller_iteration`, `per_field_l7`, `domain_separation`; lessons **L7**, **L11**, **L15**

## Context

ADMISSION.md §8 specifies Disaster Mode: when a Site's Rekor mirror is unreachable for >72 hours, the Site declares Disaster Mode and issues credentials locally under an N-of-M officer Ed25519 quorum for up to 30 days. Each issuance is appended to a hash-chained local log; the log is retroactively submitted to Rekor as a single `urn:admission:disaster_batch:v1` entry once connectivity recovers. Phase 1B.5 (next batch) implements the issuance flow and verifier acceptance. Phase 1B.4 ships the pure wire-type foundation:

1. `DisasterOfficerSet` + `Officer` — the signed officer roster lives as a service entry on the Site DID Document.
2. `DisasterAuthorization` + `OfficerSig` + `IssuanceTarget` — the N-of-M-signed issuance authorisation.
3. `DisasterLogEntry` + `EntryType` — one step in the local hash-chained log.
4. `DisasterBatch` — retroactive Rekor submission envelope.
5. `verify_officer_quorum` — the N-of-M signature verification primitive.
6. `verify_log_chain` — the chain-integrity + per-entry-sig verification primitive.

All in `prudent-core::disaster` because the wire types and the verification primitives are pure (no I/O, no async, no admission-layer state) and need to be consumable by both the issuer side (admission) and the verifier side (admission's verifier engine, future audit tooling).

## Decision

### 1. Module placement: `prudent-core::disaster` (sibling to `credentials/` and `reaffirmation/`)

The disaster wire types are protocol artifacts with distinct lifecycles from the long-validity credentials in `prudent-core::credentials`. Putting them in their own module (sibling to `credentials` / `reaffirmation`) keeps the cross-cutting helpers in `credentials/mod.rs` (`extract_string_capped` / `open_map_with_limit` / etc.) visible without polluting the credentials API surface with Disaster Mode types that most consumers don't need.

The verification primitives (`verify_officer_quorum`, `verify_log_chain`) live alongside the wire types because they have a one-to-one relationship with them. A future caller might also want to use them outside the standard verifier hot path (e.g., audit-trail validation tooling).

### 2. Envelope discipline per artifact

Matched to validity windows per `PROTOCOLS §3.1` ("≥24h validity → hybrid; <24h → Ed25519 alone"):

| Artifact | Envelope | Rationale |
|---|---|---|
| `DisasterOfficerSet` | `Ed25519Envelope` (COSE_Sign1) | Per ADMISSION.md §9 wire format. Officer rosters rotate; the COSE_Sign1 wrapper plus the dedicated officer keys provides the security posture. |
| `DisasterAuthorization` | `HybridEnvelope44` (COSE_Sign two-entry) | 30-day validity per `ADMISSION.md §8.4`; hybrid signing matches `PROTOCOLS §3.1`. |
| `DisasterLogEntry` | `Ed25519Envelope` (COSE_Sign1) | Per `ADMISSION.md §8.4`. Short-validity operational record; the hybrid `DisasterBatch` envelope provides PQ integrity over the whole sequence at submission time. |
| `DisasterBatch` | `HybridEnvelope44` | Per `ADMISSION.md §8.4` ("hybrid signature over the whole batch"). Long-validity audit trail. |

### 3. Canonical signing input for officer signatures

Per ADMISSION.md §8.4, officers sign `SHA-256(canonical(DisasterAuthorization without officer_signatures and site_root_sig))`. The implementation:

- `DisasterAuthorization::officer_signing_payload()` returns the canonical dCBOR encoding of the authorization map WITHOUT the `officer_signatures` field. The `site_root_sig` is the outer envelope wrapper, so by construction it never appears in the inner canonical encoding.
- `officer_signing_input(auth) -> [u8; 32]` returns `SHA-256(payload)` — both the issuer (when assembling officer sigs) and the verifier (when validating them) call this helper so the canonical input is byte-identical on both sides.

#### 3.1 Domain separation: canonical-CBOR type discriminator, no explicit tag

Unlike the RAC Message 3 (ADR-0018) and OID4VCI PoP (ADR-0019) signing inputs — which use an explicit `b"prudent-<purpose>-v<n>\0"` domain tag because they sign hand-rolled byte concatenations — the officer signature input is canonical dCBOR with a `"type": "disaster_authorization"` discriminator at a stable canonical position. This provides structural domain separation against any other typed CBOR artifact under the same officer key:

- Officer Ed25519 keys are **dedicated** per ADMISSION.md §9 — they're not the Site root key, not a member key, not a federation key. Cross-protocol replay surface is narrow.
- dCBOR canonicalises map encodings. Two different artifact types byte-distinguish at their `"type"` field bytes, which appear at the same canonical position in every encoded artifact.

Same reasoning as ADR-0020 §4 for the offline offer. The exception is documented; future protocols that sign hand-rolled bytes under an officer key MUST add an explicit domain tag.

### 4. L7 size caps

Per-artifact + per-field caps documented at module top per `feedback_per_field_l7`:

- `MAX_OFFICER_ID_LEN = 64` B — short string, applied to every `officer_id` string field.
- `MAX_OFFICERS_PER_SET = 64` — officer roster ceiling.
- `MAX_OFFICERS_PER_AUTH = 64` — officer signatures list ceiling (matches the set ceiling).
- `MAX_ROUGHTIME_PROOF_BYTES = 4 KiB` — opaque field in 1B (Phase 1C does the real validation per ADR-0017 deferral).
- `MAX_OFFICER_SET_PAYLOAD = 8 KiB`, `MAX_DISASTER_AUTH_PAYLOAD = 16 KiB`, `MAX_DISASTER_LOG_ENTRY_PAYLOAD = 24 KiB`, `MAX_DISASTER_BATCH_PAYLOAD = 1 MiB`.
- `MAX_LOG_ENTRIES_PER_BATCH = 4096` — caller-iteration cap per `feedback_cap_caller_iteration`. Applied at both the batch decode boundary AND the `verify_log_chain` entry point.

### 5. Decode-time invariants beyond raw structure

Each wire type's `decode_payload` enforces structural caps + type-discriminator + version. Additional invariants that surface at L11 discriminated errors:

- **`DisasterOfficerSet`:** `1 <= quorum_N <= quorum_M`; `quorum_M == len(officers)`; `officer_id` values unique. Duplicates surface as `CredentialError::WrongField` rather than silent dedup.
- **`DisasterAuthorization`:** type-discriminator check. The 30-day validity ceiling and the per-officer activity window are runtime-validated by `verify_officer_quorum`, NOT at decode time, because the validation requires the matching `DisasterOfficerSet` and a `now_ms` time source.
- **`DisasterLogEntry`:** `entry_type` is parsed through a closed-set enum (`round_open` / `officer_change` / `issuance` / `round_close`); unknown values are rejected.
- **`DisasterBatch`:** `log_entries` array bounded; each entry's canonical bytes per-element-capped.

### 6. `verify_officer_quorum` rules

Walks the auth's `officer_signatures` once, surfacing one of seven discriminated error variants per L11:

1. `AuthValidityInverted` / `AuthValidityTooLong` (validity window invariants).
2. `DuplicateOfficerSignature` (re-presenting the same officer to double-count toward N — the "stuff 4 alice sigs in to make 4-of-7" attack).
3. `UnknownOfficer` (signature references a member not in the supplied set).
4. `OfficerNotActive` (signature comes from an officer outside their validity window — replay-after-rotation defence).
5. `OfficerSignatureFailed` (Ed25519 verify failed).
6. `QuorumNotMet` (count of valid sigs < `quorum_N`).

The signing input is computed once via `officer_signing_input(auth)` outside the per-signature loop.

### 7. `verify_log_chain` rules

Walks the `(entries, envelopes)` pair, enforcing:

1. Non-empty + bounded length (L7 caller-iteration).
2. `entries[0].seq == 0` and `entries[0].prev_hash == DisasterLogEntry::genesis_prev_hash()` (= `SHA-256("disaster-log-v1-genesis")`).
3. Monotonic `seq` per index (`entries[i].seq == entries[i-1].seq + 1`).
4. Hash chain: `entries[i].prev_hash == entries[i-1].canonical_hash()`.
5. Each envelope's `payload` re-encodes to its entry's canonical encoding (defends against envelope/entry pairing swap).
6. Each envelope's signature verifies under the supplied `site_root_pk`.

Failure surfaces a discriminated variant carrying the offending `seq` or array index.

### 8. Batch encoding: log entries as byte strings, not nested maps

Each `DisasterBatch.log_entries[i]` is encoded as the byte string of the entry's canonical CBOR encoding, NOT as a nested CBOR map. Two reasons:

- **Hash-chain verifier can use the bytes directly.** A verifier reading a batch can hash each `log_entries[i]` byte string to compute the `prev_hash` that `log_entries[i+1]` must contain — no re-encoding required, no canonicality risk.
- **Forward compatibility.** If a future version of `DisasterLogEntry` adds new fields, older verifiers can still scan the batch's `log_entries` array as opaque bytes for chain integrity even if they can't decode the inner content.

## Consequences

**Positive:**

- The verification primitives are pure functions over wire types — easy to unit-test, easy to feed into the future `verify` engine, and easy to call from audit tooling.
- The N-of-M-vs-rotation-window discipline is enforced at the primitive level, not delegated to the engine layer where the timing-vs-quorum interaction would be easy to get subtly wrong.
- The four envelope shapes match the `PROTOCOLS §3.1` validity-vs-PQ rule with no special-cases.
- Officer keys being dedicated narrows the cross-protocol replay surface enough that canonical-CBOR-type-discriminator domain separation is sufficient (same posture as offline offer / Rac).

**Negative / residual:**

- `MAX_DISASTER_BATCH_PAYLOAD = 1 MiB` exceeds the global `MAX_DECODE_BYTES = 1 MiB` decoder default — at the limit. A batch carrying 4096 entries at the entry cap would not actually fit. In practice Disaster Mode rounds are short (the spec says ≤30-day windows; a Site issuing 10 credentials per hour during a 30-day disaster would produce 7,200 entries — already over the cap). Phase 1B.5 will likely tighten this — track as a Phase 1B.5 follow-up if we hit it.
- The opaque `roughtime_proof` field is trusted in 1B; Phase 1C must validate against the Roughtime ecology before the verifier can claim freshness guarantees.
- The verification primitives surface `DisasterError` with 11 variants — a wide-ish error type. Acceptable: each variant carries operator-relevant context (the offending `seq`, the `officer_id`, the validity-window numbers).

## Alternatives considered

### A. Put wire types in `prudent-admission::disaster` with the issuer

**Rejected** — the verification primitives must be callable from anything that holds the wire bytes, including a future audit tool that doesn't depend on admission's async/HTTP machinery. `prudent-core::disaster` keeps the verification surface pure.

### B. Explicit `b"prudent-disaster-auth-v1\0"` domain tag prepended to the officer signing input

**Rejected** — see Decision §3.1. The officer ed25519 keys are dedicated, the canonical-CBOR type discriminator provides structural separation, and adding a tag would be inconsistent with the offline-offer / Rac / MemberVC discipline. If Phase 1C decides to share officer keys across protocols, revisit.

### C. Embed `DisasterLogEntry` as nested maps inside `DisasterBatch` (instead of byte strings)

**Rejected** — see Decision §8. Byte-string embedding lets the chain verifier hash the bytes directly and gives forward-compat for older verifiers reading newer batches.

### D. `verify_officer_quorum` accepts and silently dedups officer signatures

**Rejected** — silent dedup violates L11. If an attacker submits the same officer's signature twice trying to fake N-of-M, that's malformed input and the verifier surfaces it as `DuplicateOfficerSignature`.

## Implementation notes

- `crates/prudent-core/src/disaster/mod.rs` — module surface, constants, `DisasterError` enum.
- `crates/prudent-core/src/disaster/officer_set.rs` — `DisasterOfficerSet` + `Officer` + decode invariants. 6 tests.
- `crates/prudent-core/src/disaster/authorization.rs` — `DisasterAuthorization` + `OfficerSig` + `IssuanceTarget` + `officer_signing_input` helper. 5 tests including signing-input determinism + cross-target distinguishability.
- `crates/prudent-core/src/disaster/log_entry.rs` — `DisasterLogEntry` + `EntryType` enum + genesis-hash constant. 6 tests.
- `crates/prudent-core/src/disaster/batch.rs` — `DisasterBatch`. 1 round-trip test.
- `crates/prudent-core/src/disaster/quorum.rs` — `verify_officer_quorum`. 8 tests covering happy path + 7 negative discriminators.
- `crates/prudent-core/src/disaster/chain.rs` — `verify_log_chain` + `sign_entry` / `sign_entries` convenience helpers. 9 tests including chain break, seq skip, envelope pairing swap, wrong-key.
- `crates/prudent-conformance/tests/disaster_vectors.rs` — 2 cross-cutting tests (end-to-end round with quorum + chain; tampered issuance breaks quorum).
- `spec/cddl/disaster/{officer-set,authorization,log-entry,batch}.cddl` — CDDL schemas; all four `cddl compile-cddl` clean.

## References

- `ADMISSION.md §8` — Disaster Mode.
- `ADMISSION.md §8.4` — Local-quorum disaster issuance wire format.
- `ADMISSION.md §9` — DisasterOfficerSet service entry.
- `PROTOCOLS.md §3.1` — Validity-vs-PQ rule applied to the four envelope shapes.
- ADR-0011 — Credential wire-type discipline.
- ADR-0013 — `disaster_officers()` accessor on the DID Document.
- ADR-0018 — Rac envelope precedent.
- ADR-0020 — Offline offer; canonical-CBOR-type-discriminator domain-separation rationale reused here.
- `feedback_per_field_l7` — per-field caps applied throughout.
- `feedback_cap_caller_iteration` — `MAX_LOG_ENTRIES_PER_BATCH` cap on `verify_log_chain` input.
- `feedback_domain_separation` — exception documented in Decision §3.1.
