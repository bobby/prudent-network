# ADR-0039 — `prudent_core::address` module (Phase 2A.0)

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0003 (single-crate L15 anchor — this module joins identity + credentials in `prudent-core` so the binding is enforced by module structure), ADR-0004 (crypto primitives — HKDF-SHA256 reused here), ADR-0008 (no_std + alloc), ADR-0037 (Phase 1D close-out — this opens Phase 2); `MESH_ROUTING.md §2.1–§2.4`; `CLAUDE.md` Key Constants; lessons **L7**, **L11**, **L15**

## Context

`ROADMAP §6.1` Phase 2A finalises the address layer of the mesh side:

> `prudent_core::address` finalised (RFC 4193 IID, ORCHIDv2 option, CGA Sec ≥ 3 option). Cross-binding validation: derive expected IPv6 from KeySet, compare with QUIC peer address (L15). **Gate:** address derivation vectors round-trip; explicit cross-protocol binding test (admission VC → mesh address).

Phase 1A landed `identity::PubkeyThumbprint` — `SHA-256` over the canonical four-pubkey concatenation. Phase 2A lands the mesh-side address derivation that consumes the **same byte string** to compute the IPv6 IID. The two operations share one `four_pubkey_ikm` helper so drift between admission and mesh on the L15 cross-binding is a compile-level impossibility.

## Decision

### 1. Module layout in `prudent-core`

```
crates/prudent-core/src/address/
  mod.rs        re-exports + module docs
  iid.rs        Ipv6Iid, NetworkGid, derive_iid_rfc4193, derive_address_rfc4193
  orchidv2.rs   OrchidContextId, derive_address_orchidv2
  cga.rs        CgaSec, CgaCounter, verify_cga_sec (verify-only)
  mode.rs       AddressMode enum + expected_address unified entry
  error.rs      AddressError discriminated enum
```

Lives in `prudent-core` next to `identity` because every constant is L15-load-bearing (`CLAUDE.md` Key Constants). Re-exports surfaced at `prudent_core::address::*`.

### 2. Shared `four_pubkey_ikm` helper

`identity::keyset` gains a `pub fn four_pubkey_ikm(ed25519, mldsa, x25519, mlkem) -> Result<Vec<u8>, ThumbprintError>` that returns the validated four-pubkey concatenation. Both `PubkeyThumbprint::from_pubkeys` (already in tree) and the new `address::iid` / `address::orchidv2` / `address::cga` modules use the same helper. Drift in the concat order is now a compile error (single code path).

The thumbprint streams into `Sha256` for allocation-free hashing; the address-side helpers call `four_pubkey_ikm` and feed the `Vec<u8>` into HKDF / SHA-1. Both routes produce byte-identical inputs; the existing identity unit test `typed_and_bytes_produce_identical_thumbprint` continues to lock that invariant.

### 3. RFC 4193 IID via HKDF-SHA256, per CLAUDE.md Key Constants

```
salt = network_GID (5 bytes) ‖ "mesh-routing-v1-iid" (19 bytes)
ikm  = four_pubkey_ikm(&keyset)
info = b""
L    = 80 bits (10 bytes)
```

Constants live as `pub const` in `address::iid`:
- `RFC4193_PREFIX_BYTE = 0xFD`
- `NETWORK_GID_LEN_BYTES = 5`
- `RFC4193_IID_LEN_BITS = 80`
- `RFC4193_IID_SALT_SUFFIX = b"mesh-routing-v1-iid"`

Full address layout (16 bytes): `0xFD ‖ NetworkGid(5) ‖ Ipv6Iid(10)`. The `derive_address_rfc4193(gid, &keyset)` helper composes the parts.

### 4. ORCHIDv2 per RFC 7343, SHA-1

```
digest = SHA-1(Context_ID (16) ‖ four_pubkey_ikm(&keyset))
address = `2001:20::/28` prefix (28 bits) ‖ leftmost 100 bits of digest
```

Constants:
- `ORCHIDV2_PREFIX_BYTES = [0x20, 0x01, 0x00, 0x20]` (full 32-bit head, prefix is 28 bits)
- `ORCHIDV2_PREFIX_BITS = 28`
- `ORCHIDV2_HASH_LEN_BITS = 100`

The bit-packing puts the hash's leftmost 4 bits in the low nibble of byte 3 (filling the /28 prefix's remaining 4 bits) and the remaining 96 bits in bytes 4..16, shifted left by 4 bits. Unit test `orchidv2_against_known_sha1_input` locks the bit-shift correctness against the SHA-1 digest's first two bytes.

**SHA-1 is RFC-mandated.** RFC 7343 §4 specifies it by reference; 100-bit truncation is the operative collision-resistance bound. A future modernised ORCHID variant would use SHA-256 — out of scope here. Dependency-baseline impact: adds `sha1 = "0.11"` to the workspace. Pure-hash use, no signing path; small well-maintained crate (~10 KB).

### 5. CGA Sec verify-only, per RFC 3972

```
required_zero_bits = Sec * 16
hash2 = SHA-1(counter (16 bytes) ‖ four_pubkey_ikm(&keyset))
verify: leftmost `required_zero_bits` bits of hash2 MUST be zero
```

Constants:
- `CGA_SEC_MAX = 7` (3-bit field per RFC 3972 §1)
- `CGA_HASH2_PREFIX_BITS_PER_SEC = 16`

`CgaSec::new(value) -> Result<Self, AddressError>` rejects out-of-range; `verify_cga_sec(sec, counter, &keyset) -> Result<(), AddressError>` returns `Ok(())` on success, `Err(CgaPowFailed)` on failure (or `KeysetLengthMismatch` if the four-pubkey input is malformed).

**Sec=0 trivially passes** (no PoW). The brute-force test `sec_one_verifies_with_brute_forced_counter` exercises Sec=1 (~65k expected iterations) to lock the leading-zero-bit-count interpretation against the RFC.

**PoW generation NOT shipped.** ≥2⁴⁸ iterations at Sec=3 is operator-side, slow, and pulls in async / threading concerns that don't belong in `prudent-core`'s "pure helpers" discipline. When an operator tool needs it, the helper lands then. Until then, networks running CGA Sec generate counters out-of-band and pass them to `verify_cga_sec`.

### 6. `AddressError` is no_std-compatible

`ThumbprintError` (the wrapped variant for `KeysetLengthMismatch`) only impls `std::error::Error` under the `std` feature. To keep `prudent-core::address` `no_std + alloc` capable (ADR-0008), `AddressError::KeysetLengthMismatch(ThumbprintError)` is a tuple variant with a manual `From<ThumbprintError>` impl rather than `#[from] #[source]` — `thiserror`'s source attribute requires `core::error::Error` on the inner type, which `ThumbprintError` doesn't implement under no_std.

### 7. Conformance vectors mirror the credentials/ pattern

`spec/vectors/address/positive/` — 5 RFC 4193 + 5 ORCHIDv2 fixtures (CBOR maps carrying `seed`, mode-params, and `expected_address`). `negative/` — 3 fixtures (`wrong-keyset`, `wrong-gid`, `wrong-context-id`) where the locked `expected_address` deliberately doesn't match the seed + params combo; the harness asserts inequality.

Generator at `crates/prudent-core/examples/gen-address-vectors.rs` (~150 LoC). Deterministic — re-running on a clean tree leaves `git status` clean. CDDL stub at `spec/cddl/address/derivation-vectors.cddl` documents the fixture shape.

### 8. L15 cross-binding test consumes Phase 1D corpus

`crates/prudent-conformance/tests/address_vectors.rs::l15_cross_binding_holds_against_phase_1d_member_vc_corpus`. Walks every `member-vc-*.cbor` Phase 1D fixture, decodes the typed `MemberVC`, derives an RFC 4193 + an ORCHIDv2 address from `vc.subject_keys` under a fixed test GID + Context ID, asserts the prefix bytes + re-derive stability across `KeySetBytes` clones. Drift in the four-pubkey concat order, the wire-format `KeySetBytes` decode, the HKDF salt, or the SHA-1 ORCHIDv2 input shape breaks this test.

This is the L5 + L15 lock at the mesh side. Closes the corollary that ADR-0030 locked on the admission side (every credential round-trips byte-identically).

## Consequences

**Positive:**

- The L15 cross-binding now has both ends locked: ADR-0033 closed the admission side (every credential signs via a domain-tagged signing input over the canonical four-pubkey concat); ADR-0039 closes the mesh side (every IPv6 address derives via the same four-pubkey concat). A future implementation reading either spec sees the same byte string at every step.
- 18 inline tests + 6 conformance tests lock the constants, the bit-packing, the determinism, the SHA-1 ORCHIDv2 shape, the CGA Sec leading-zero-bit count, the AddressMode dispatch, and the L15 cross-binding against the Phase 1D corpus.
- The shared `four_pubkey_ikm` helper means anybody adding a future address mode (e.g., post-quantum-secure SAG hash extension) reads from the same byte string.
- `no_std + alloc` posture preserved (ADR-0008). The `--no-default-features` lane stays green.
- 560 passing tests across the workspace (up from 536 — 24 new tests: 18 inline + 6 conformance).
- Zero downstream code changes: `prudent-admission` is untouched. The address module is a pure additive landing.

**Negative:**

- New workspace dep: `sha1 = "0.11"`. Small, well-maintained, RFC-mandated by both ORCHIDv2 (RFC 7343) and CGA (RFC 3972). ADR-0001 §"Dependency baseline" allows additions that are pin-reviewed and per-ADR justified; documented inline in the workspace `Cargo.toml`.
- CGA Sec PoW generation NOT shipped. A network that wants Sec≥3 today writes their own brute-forcer + threads the counter into `verify_cga_sec`. Acceptable for Phase 2A — the verify path is the load-bearing surface; generation is operator-side automation.
- The `address::error::AddressError::KeysetLengthMismatch` is a tuple variant rather than a `#[from] #[source]` struct variant. Slightly less ergonomic at call-sites (`matches!(err, KeysetLengthMismatch(_))` instead of `KeysetLengthMismatch { .. }`); the trade-off is the no_std-compatibility per §6. The 5 changed `matches!` patterns are all locked-in-tests.

**Residual risk** — none load-bearing. Address derivation is deterministic + non-cryptographic-output (the addresses are public per RFC 4193 / RFC 7343 / RFC 3972); no signing path here; no secret material handled.

## Alternatives considered

- **Defer ORCHIDv2 + CGA Sec to a follow-up sub-batch.** Considered. Rejected — the ROADMAP §6.1 wording is "RFC 4193 IID, ORCHIDv2 option, CGA Sec ≥ 3 option" for Phase 2A. Splitting into 2A.0 + 2A.1 + 2A.2 would add three sub-batches' worth of close-out overhead for what's collectively ~500 LoC of pure-function code. One atomic landing matches the ADR-0033 cross-credential pattern.
- **Re-implement SHA-1 internally.** Rejected — SHA-1 is widely used outside any security-critical context; the maintained `sha1` crate is the standard. Implementing it inline would add ~80 LoC of bit-twiddling for no security benefit, the kind of "don't invent crypto" CLAUDE.md explicitly forbids.
- **Replace SHA-1 with SHA-256-truncated for ORCHIDv2 + CGA.** Considered. Rejected — RFC 7343 + RFC 3972 specify SHA-1; deviating would make ORCHIDv2 addresses we generate incompatible with any RFC-conformant ORCHIDv2 consumer (e.g., HIP implementations). The collision-resistance bound is the 100-bit truncation, not SHA-1's full strength.
- **Stream the four-pubkey concat directly into SHA-256 inside `four_pubkey_ikm`** (return `[u8; 32]` digest instead of the `Vec<u8>` concat). Rejected — HKDF needs the raw `ikm`, not a hash of it. ORCHIDv2 + CGA need the raw bytes too (they hash with SHA-1 over `Context_ID ‖ ikm` and `counter ‖ ikm` respectively). Returning the concat is the right abstraction.
- **Gate `address::iid` behind `feature = "crypto"`.** Considered — would be consistent with `credentials` + `disaster`. Rejected: the address derivation needs `hkdf` + `sha2` (no crypto-feature) and `KeySetBytes` (no crypto-feature). A parser-only consumer can derive expected addresses from credential bytes without pulling in the crypto stack — useful for embedded LoRa gateways per CLAUDE.md.

## Implementation notes

- 6 modules + ~500 LoC under `crates/prudent-core/src/address/`
- 1 shared helper in `crates/prudent-core/src/identity/keyset.rs::four_pubkey_ikm` (pub fn at the module top-level; existing `KeySetBytes::four_pubkey_ikm` convenience method)
- 1 module entry in `crates/prudent-core/src/lib.rs::pub mod address`
- 1 generator at `crates/prudent-core/examples/gen-address-vectors.rs` (~150 LoC)
- 10 positive + 3 negative fixtures under `spec/vectors/address/`
- 1 CDDL stub at `spec/cddl/address/derivation-vectors.cddl`
- 1 conformance test at `crates/prudent-conformance/tests/address_vectors.rs` (6 tests including the L15 cross-binding)
- 1 dev-dep added: `dcbor` in `prudent-conformance` (for the address harness's CBOR map open)
- 1 workspace dep added: `sha1 = "0.11"`
- All three CI lanes green; 560 passing tests

## Open issues

1. **CGA Sec PoW generation.** When an operator-side CGA tool lands, it MUST use the existing `verify_cga_sec` to confirm its generated counter. The generator can live in `prudent-admission` (admission-time PoW) or a separate `prudent-cga-tool` binary depending on scale.
2. **Conformance vectors for `expected_address(AddressMode, &KeySetBytes)`** — the unified dispatcher isn't exercised against the locked corpus today; the harness re-derives via the specific helpers. A follow-up could add `mode-dispatch-*.cbor` fixtures.
3. **Post-quantum-secure hash extension.** ORCHIDv2 uses SHA-1; a future ORCHIDv3 RFC would specify SHA-256 or SHA-3. The module's `ORCHIDV2_*` constants signal versioning; a new mode lands as `derive_address_orchidv3` if/when the RFC ships.

## References

- `MESH_ROUTING.md §2.1` — RFC 4193 IID derivation
- `MESH_ROUTING.md §2.2` — ORCHIDv2 + CGA Sec options
- `MESH_ROUTING.md §2.3–§2.4` — address stability + ID/locator unification
- RFC 4193 — Unique Local IPv6 Unicast Addresses
- RFC 7343 — ORCHIDv2 (Overlay Routable Cryptographic Hash Identifiers)
- RFC 3972 — Cryptographically Generated Addresses (CGA)
- ADR-0033 — cross-credential L25 (admission-side L15 lock)
- `CLAUDE.md` Key Constants — pinned IID derivation salt + concat order
