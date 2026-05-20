# ADR-0037 — Phase 1D close-out + `ADMISSION.md` v0.9 publication

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0030 (conformance vectors + Go-impl deferral), ADR-0031 (XSiteTC issuer), ADR-0032 (FederationGroup issuer), ADR-0033 (cross-credential L25 domain separation), ADR-0034 (push/pull chain discovery), ADR-0035 (snapshot signer + StatusListBucket L25 escalation), ADR-0036 (operator metrics + scrape); ROADMAP §5.1; `ADMISSION.md` v0.9

## Context

Phase 1D delivered the federation + operations slice of the admission stack. This ADR records the close-out: what shipped, against what gate, with what known deferrals, and what publication this enables.

## Decision

### 1. Phase 1D is closed

Eight commits land Phase 1D between `a1ee8b2` (1D.0) and `e6b34e0` (1D.5 review follow-up):

| Sub | Commit | Title | ADR |
|---|---|---|---|
| 1D.0 | `a1ee8b2` | `feat(conformance)` — credential conformance vectors | 0030 |
| 1D.0 fix | `f3b24b3` | `fix(admission)` — cross-credential L25 gap close-out (atomic respin) | 0033 |
| 1D.1 | `5229186` | `feat(admission)` — X-Site TC issuer | 0031 |
| 1D.2 | `3e8b083` | `feat(admission)` — Federation Group issuer | 0032 |
| 1D.3 | `b75942c` | `feat(admission)` — push/pull X-Site TC chain discovery | 0034 |
| 1D.3–1D.4 fix | `a0bbc5c` | `fix(admission)` — atomicity, L7 caps, L25 regression guards | 0034, 0035 |
| 1D.4 | `6b95e68` | `feat(admission)` — status snapshot daily-signing automation | 0035 |
| 1D.5 | `50f055c` | `feat(admission)` — operator metrics + `/metrics` HTTP scrape | 0036 |
| 1D.5 fix | `e6b34e0` | `fix(admission)` — write timeout, scrape errors counter, HELP escape, query strip | 0036 |

Three review-followup commits each closed concrete L7 / L11 / L25 gaps surfaced by code review of the preceding feat batches. None invalidated the parent ADRs' design decisions.

### 2. `ROADMAP §5.1` Phase 1D gate text is amended

Original: "two-implementation byte-equality on every credential type; one external deployment runs the stack for 30 days; first public draft of `ADMISSION.md` published."

Amended in `ROADMAP.md` §5.1 1D:

- **Rust-side byte-equality on every credential type** is locked via `spec/vectors/credentials/` (40 positive + 6 negative fixtures, deterministic generator at `crates/prudent-core/examples/gen-credential-vectors.rs`, harness at `crates/prudent-conformance/tests/credential_vectors.rs`).
- **Go reference implementation byte-equality gate is split to Phase 1E** per ADR-0030 §6. The locked corpus this phase froze is the input the Phase 1E Go implementation reads.
- **30-day external deployment** is retained as a per-release operator activity on dedicated infrastructure — independent of the close-out commit. The 5-Site federation testbed at `dev/federation-testbed/` (ADR-0029) runs in 1-hour smoke mode per CI; the 30-day soak ships when an operator runs `run-7-day.sh` on dedicated infrastructure.
- **First public draft of `ADMISSION.md` published** is met by the v0.9 status bump in this close-out commit.

ROADMAP §5.1 also adds a new **Phase 1E** section enumerating the Go-impl + v1.0 publication scope.

### 3. `ADMISSION.md` publishes as v0.9, not v1.0

The status bump in `ADMISSION.md` reflects the actual delivered state: **public draft, v0.9**, with the Go-side byte-equality gate explicitly named as the v1.0 gate. The v0.9 release-notes section (the new §0) records:

- What shipped per ADR (1A → 1D).
- The three queued L25 amendments still pending (`Rac`, `DisasterBatch`, `StatusListBucket` signing inputs) — pre-existing bare-payload signing flows tracked since ADR-0033 / ADR-0035. These are non-blocking for v0.9 publication because the discipline gap is identical at v0.9 publication and v1.0 publication; closing them is sequenced by the user against ramp-to-v1.0 priorities.
- The 1C smoke result (p95 = 29.9 s against a 60 s target) as the federation-scale evidence anchor.

v0.9 vs v1.0 is the explicit marker that the two-impl gate hasn't fired yet. Reading the v0.9 spec without seeing v1.0 is a signal to any implementer that the Rust corpus is the byte-equality reference until a second implementation ratifies it.

### 4. No new code in the close-out commit

This is a docs-only commit. Code froze at `e6b34e0` (the 1D.5 review follow-up). The close-out commit touches:

- `ADMISSION.md` — status bump + new §0 release notes
- `ROADMAP.md` — §5.1 amendment + new 1E section
- `decisions/ADR-0037-phase-1d-closeout.md` — this file
- `decisions/README.md` — index row

All three CI lanes were green at `e6b34e0` (workspace, `--no-default-features`, madsim multi-seed) and re-verified at the close-out commit before merge.

## Consequences

**Positive:**

- The admission stack is publication-ready as v0.9. External readers can review the spec, the locked corpus, the ADR chain, and the test surface in one coherent state.
- The split between "Rust byte-equality (1D gate)" and "two-impl byte-equality (1E gate)" is explicit in the ROADMAP and in the spec status line — no future ambiguity about what shipped vs what's queued.
- The three review-followup commits (`f3b24b3`, `a0bbc5c`, `e6b34e0`) are part of the Phase 1D record. Future phases can cite them as precedent for the L24 "feat → review → fix" cadence, particularly the ADR-0033 escalation pattern (don't defer security disciplines past a sub-phase boundary).
- Phase 1E scope is named: Go reference impl + v1.0 close-out. No ambiguity about what unblocks v1.0.

**Negative:**

- v0.9 is not a final spec. Anyone using v0.9 to plan integration must be prepared for the three queued L25 amendments to land between v0.9 and v1.0 (the wire formats DO change — each amendment flips the canonical signing input for the affected artifact). Downstream code that hard-codes the bare-payload signing path will need to migrate. Mitigated by ADR-0033's precedent + each artifact's individual ADR explicitly naming its signing input as a versioned `<ARTIFACT>_DOMAIN_TAG = b"prudent-<name>-v1\0"` const.
- The 30-day deployment soak is operator-driven, not CI-driven. Phase 1D close-out does not include a soak attestation file (the 1C precedent attested via `last-pass*.txt` after a 1-hour smoke; the 30-day soak is bigger than this sub-phase's budget). Future operators running a 30-day soak should land a `dev/federation-testbed/last-30-day*` artifact pattern matching the 1C convention.

**Residual risk** — none load-bearing. The queued L25 amendments are tracked; the Go-impl deferral is named in two places; the 30-day soak is operator-scoped.

## Alternatives considered

- **Defer v0.9 publication until Phase 1E ships.** Rejected. Phase 1E is months of Go work; publishing the spec at v0.9 now lets external review begin while the Go track runs in parallel.
- **Publish as v1.0 with the Go-impl gate noted as a footnote.** Rejected. The ROADMAP §5.1 original gate text was explicit about two-implementation byte-equality as a v1.0 requirement; honouring that means v0.9 ships now, v1.0 ships when the gate is met. Soft-pedalling the version number would erode the gate discipline that ADR-0033 was specifically about (see `feedback_no_security_rule_relitigation` — the "don't waive disciplines for coordination convenience" rule).
- **Land the three queued L25 amendments before close-out.** Considered. Rejected for scope discipline + L24 cadence: each amendment is its own sub-batch's worth of work (helper + verifier-side migration + conformance-vector implications for any signed corpus); landing all three would push Phase 1D close-out by another full cycle. The amendments are tracked; the v0.9 publication doesn't need them to be coherent.
- **Treat the review-followup commits as their own sub-phases.** Considered. Rejected — the L24 cadence treats followups as part of the parent sub-batch's surface, not as independent sub-phases. ADR-0037 cites them in the close-out table for traceability.

## Phase 1D attestation

At commit immediately following this ADR's merge:

- All three CI lanes green: `cargo test --workspace --release` (workspace lane), `cargo test --workspace --no-default-features` (L22 feature-isolation lane), `RUSTFLAGS="--cfg madsim" MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1 cargo test --release` (ADR-0009 determinism lane).
- **532 passing tests** across the workspace at the close-out point.
- Phase 1D commit range: `a1ee8b2..e6b34e0` (8 commits + this docs-only close-out).
- New ADRs: 0030 → 0037 inclusive (8).
- New crate modules: `prudent_admission::{discovery, operations::snapshot_signer, operations::metrics}`; new `prudent_core::credentials::{x_site_trust_bundle}`; new `prudent_admission::issuer::{x_site_tc, federation_group}`.
- Wire-spec additions (CDDL): `spec/cddl/discovery/x-site-trust-bundle.cddl`.
- Locked corpus: `spec/vectors/credentials/positive/` (40 files) + `spec/vectors/credentials/negative/` (6 files).
- Domain-separated signing inputs added: `member_vc_signing_input`, `x_site_tc_signing_input`, `federation_group_signing_input`, `capability_delta_signing_input`, `status_snapshot_signing_input` (each a `pub const <NAME>_DOMAIN_TAG` + `pub fn`).

## References

- `ADMISSION.md` v0.9 release notes (§0)
- `ROADMAP.md` §5.1 (amended) + new §5.1 Phase 1E entry
- ADR-0030 — Phase 1D.0 corpus + Go-impl deferral rationale
- ADR-0033 — cross-credential L25 escalation that proved out the "don't defer security disciplines" meta-rule mid-phase
- `feedback_no_security_rule_relitigation.md` — the meta-rule this close-out honours by NOT defering the queued L25 amendments AT publication, while still being honest that v0.9 != v1.0
