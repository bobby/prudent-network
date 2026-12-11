# ADR-0032 — Federation Group issuer (Phase 1D.2)

**Group wire/authorization contract: Superseded by [ADR-0096](ADR-0096-revocable-federation-path-authorization.md).** A signed status reference is mandatory, with no unrevocable legacy format; complete-path authorization and group status are enforced in the production verifier.

**Transparency receipt/leaf convention: Superseded by [ADR-0091](ADR-0091-content-bound-private-transparency.md).** Historical embedded-proof/UUID claims below are not the current protocol.

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0011 (credentials wire types — FederationGroup wire shape), ADR-0017 (Phase 1B.0 deferred items including the FederationGroup expansion semantics), ADR-0031 (X-Site TC issuer — pattern this ADR mirrors + cross-credential L25 escalation); ROADMAP §5.1 Phase 1D; lessons **L7**, **L11**, **L12**, **L25**, **L26**

## Context

`ROADMAP §5.1` Phase 1D includes "Federation Group Credential" issuance alongside X-Site Trust Credential issuance. Phase 1D.1 landed the X-Site TC issuer (ADR-0031); 1D.2 lands the parallel Federation Group issuer.

The FederationGroup wire type already exists (`prudent_core::credentials::FederationGroup`, ADR-0011) and the verifier-side `expand_groups` walker already enforces the one-way-declaration semantics (`prudent_admission::verifier::federation`, ADR-0017). What's missing is the issuer-side helper that mints a freshly-signed FederationGroup credential.

## Decision

### 1. One-shot helper, mirroring `x_site_tc::build_x_site_tc`

`crates/prudent-admission/src/issuer/federation_group/` ships the same three-file shape:

- `issuer::build_federation_group(input, &admin_root_secret) -> Result<IssuedFederationGroup, FederationGroupIssueError>`
- `issuer::FederationGroupIssuanceInput` — grouped inputs (admin DID, member list, unified scope, validity window, transparency proof)
- `issuer::IssuedFederationGroup` — typed credential + envelope
- `error::FederationGroupIssueError` — discriminated rejections

This is consistent with the Phase 1D.1 pattern: one-shot, no state, no I/O, pure function over `SecretKeyBundle`. Pure-function shape matches the operator-driven nature of federation declarations (the admin Site's operator already has the federation policy + member list out-of-band; the issuer just builds + signs).

### 2. Four pre-sign gates — but NO L8 subset check

Per `ADMISSION.md §5.2` and ADR-0017, FederationGroup semantics are **one-way declaration**: the admin Site enumerates member Sites + declares a unified scope, and the verifier applies the unified scope only after **intersection** with each member's own credential scope. This is the key difference from X-Site TC.

Consequences for the issuer:

- **`unified_capabilities` is NOT bounded by the admin's own scope.** A federation can legitimately expose a unified scope larger than the admin grants directly — the intersection at verify ensures the group can't widen any single member's effective scope past what their own credentials carry.
- **The issuer takes NO `admin_parent_caps` argument.** There's nothing to L8-subset-check against; the admin's role is enumerative, not authoritative-over-scope.

The four gates that DO run pre-sign:

1. **Positive validity window** — `valid_until > valid_from` (zero-width window is meaningless)
2. **Non-empty member list** — a zero-member federation has no semantic content; `expand_groups` would silently skip it. Surface as `EmptyMemberList` so a caller bug surfaces loudly
3. **Member count cap** — `member_sites.len() <= MAX_GROUP_MEMBERS` (= 64 per L7 from the wire decoder). Mirror the wire-decoder cap pre-sign so caller bugs surface as issuer-side errors
4. **No duplicate members** — mirror the wire-decoder's `DuplicateGroupMember` check. O(n²) is fine at n ≤ 64

All four run before the ML-DSA-44 signature is computed (L12 + the per-cycle cost discipline).

### 3. Caller supplies `group_id` and `transparency_proof`

Same rationale as ADR-0031:

- **`group_id`** — caller-supplied UUIDv7 (L26: no internal `getrandom`/`thread_rng`)
- **`transparency_proof`** — caller obtains via the existing `prudent_admission::transparency` Rekor v2 client; the issuer stays pure + no-I/O

### 4. ~~Cross-credential L25 gap inherited verbatim from ADR-0031~~ — Resolved by ADR-0033

The original §4 acknowledged that `build_federation_group` signed `sign_hybrid_44` over the bare canonical payload and inherited the cross-credential L25 gap from ADR-0031. **That gap was resolved by ADR-0033 in the Phase 1D.0–1D.2 review follow-up commit** before any further sub-phase landed. `build_federation_group` now signs `federation_group_signing_input(&payload)` per the helper added in `prudent-core::credentials::federation_group`, and the 1D.0 corpus was re-spun in the same commit. The "L25 gap remains shared" line in §Consequences is no longer load-bearing.

## Consequences

**Positive:**

- The verifier-side `expand_groups` walker can now be exercised end-to-end via `build_federation_group` + `decode_from_envelope` + `expand_groups`. The happy-path test in this sub-phase confirms the full loop: a federation group built by the admin, signed with `sign_hybrid_44`, decoded by the verifier, and intersected with a member's claim scope yields the expected effective scope (`{mesh.peer, admission.member} ∩ {mesh.peer, transparency.audit} = {mesh.peer}`).
- The federation-group conformance vectors from 1D.0 (`federation-group-001..005.cbor`) can now be regenerated mechanically via this issuer if the wire-format ever amends. Today the 1D.0 generator builds them directly via the struct constructor + `sign_hybrid_44`; nothing forbids switching to `build_federation_group` once the pattern stabilises.
- The MAX_GROUP_MEMBERS boundary is exercised (the `at_max_members_is_legal` test sends exactly 64 members; the `too_many_members_rejects_at_max_plus_one` test sends 65). Wire-decoder + issuer caps are now both locked.

**Negative:**

- L25 gap remains shared across all four hybrid-signed credentials. ADR-0031's escalation paragraph applies here verbatim.
- The duplicate-detection loop is O(n²). At n ≤ 64 this is ≤ 4 096 comparisons, well below any noticeable cost. A `HashSet<DidUri>` would be O(n) but would require `DidUri: Hash` (which it has) plus an additional alloc per call. Not worth optimising at this n.

**Residual risk — admin can declare itself a member.** The issuer does NOT reject `member_sites.contains(&admin_did)`. A Site that admins its own federation group AND lists itself as a member is semantically valid (the admin's credentials carry whatever scope they carry; the federation intersects them with the unified scope just like any other member). No security concern; minor cosmetic oddity if a Site does this unintentionally. The `expand_groups` test in `verifier::federation` already covers the self-admin-and-member case, so it works correctly end-to-end.

## Alternatives considered

- **Enforce L8 subset on `unified_capabilities`** — would mirror X-Site TC's behaviour. Rejected: the verifier-side intersection makes the L8 check moot here, AND the federation semantics intentionally allow `unified_capabilities` to be larger than any single member's grant. Imposing L8 at issue time would forbid legitimate federations.
- **Bigger MAX_GROUP_MEMBERS** — would let arbitrarily large groups through. Rejected: 64 is the wire-decoder L7 cap per ADR-0011 §FederationGroup, and operational scale doesn't need more (federation cardinalities typically fit in dozens; bigger groups stress chain-discovery cache + admin-side verification).
- **Make `member_sites` a `BTreeSet<DidUri>` instead of `Vec<DidUri>`** — would eliminate the duplicate-detection step. Rejected: wire format is an ordered array (per the CDDL schema) and we want the issuer's `Vec` shape to match what the decoder reads, so caller-visible behaviour around ordering is consistent.
- **State-machine issuer with stores + TTLs** — same reasoning as ADR-0031: federation declarations are one-pass + operator-driven; no need for stores.

## Implementation notes

- `crates/prudent-admission/src/issuer/federation_group/{mod,issuer,error}.rs` (~280 LoC total, 7 tests inline in `issuer.rs`)
- Re-exports at `prudent_admission::issuer::federation_group::{build_federation_group, IssuedFederationGroup, FederationGroupIssuanceInput, FederationGroupIssueError}`
- No new dependencies
- All three CI lanes green

## References

- ADR-0011 — FederationGroup wire-format spec
- ADR-0017 — Phase 1B.0 federation expansion semantics (`expand_groups` intersection rule)
- ADR-0031 — X-Site TC issuer (the pattern this ADR mirrors + the cross-credential L25 escalation this ADR inherits)
- `ADMISSION.md §5.2` — Federation Group Credential normative spec
