# ADR-0004 — Crypto primitives, hybrid signatures, and secret-bundle return type (Phase 0.E)

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (license + dependency baseline), ADR-0002 (sim-actor port, §1 pseudocode), ADR-0003 (crate consolidation); ROADMAP §2 lessons **L4** (hybrid envelope discipline), **L5** (byte-exact KAT vectors), **L6** (enumerated test cases), **L7** (adversary size caps), **L10** (Zeroize on key-bearing structs), **L11** (silent failures visible), **L23** (ADR-per-decision); PROTOCOLS §3.1, §4.1

## Context

Phase 0.E was the marked **NEXT** item in `ROADMAP §4.3` after the crate consolidation landed. Three coupled gaps blocked Phase 1:

1. **No primitives layer.** `prudent_core::crypto::primitives` did not exist. Every signed wire type in `ADMISSION.md` (Member VC, X-Site TC, RAC, Capability Delta) and `MESH_ROUTING.md` (PeerAdvertisement, RootAnnouncement) needs Ed25519 + ML-DSA-44 sign/verify and X25519 + ML-KEM-768 encap/decap. Phase 1 cannot start without these.
2. **No hybrid-signature surface.** `prudent_core::crypto::hybrid` did not exist. `PROTOCOLS §3.1` requires `COSE_Sign` with **exactly two** `COSE_Signature` entries — single-signature acceptance is a stripping attack (L4). The crypto layer needed a typed surface that makes single-entry construction a *compile* error rather than a runtime check, so the future `codec::cose` envelope layer inherits the discipline by type.
3. **Secret-bundle return type was promised but never landed.** ADR-0002 §1 pseudocode promised `derive_keyset_from_seed → (KeySetTyped, SecretKeyBundle)`. The shipped function discarded secrets at exit. Phase 1 sign call sites need durable secret access; the natural home is a new `identity::secret` module with `ZeroizeOnDrop` (L10).

Closing all three in one batch keeps the API coherent — sign call sites import `prudent_core::crypto::primitives` *and* destructure a `SecretKeyBundle` together, so the design has to be coordinated.

## Decision

Phase 0.E ships three new modules and one return-type upgrade.

### 1. `prudent_core::crypto::primitives` (new)

Path: `crates/prudent-core/src/crypto/{mod,primitives}.rs`. Public surface:

- **Signing**: `sign_ed25519`, `verify_ed25519`, `sign_mldsa44`, `verify_mldsa44`, `sign_mldsa65`, `verify_mldsa65`.
- **KEM**: `mlkem768_encapsulate_deterministic` (deterministic for KAT), `mlkem768_decapsulate`. X25519 is delegated to `quinn`/`rustls` per `MESH_ROUTING §4.1` and is not wrapped at this layer.
- **Length constants** (named identifiers so consumers don't repeat magic numbers): `ED25519_SIG_LEN = 64`, `MLDSA44_SIG_LEN = 2420`, `MLDSA65_SIG_LEN = 3309` (FIPS 204 §4), `MLKEM768_CT_LEN = 1088`, `MLKEM768_SHARED_LEN = 32`.
- **Errors**: `VerifyError` and `KemError` discriminate algorithm + a `WrongLength` variant for decode-time rejection (L7).

**Deterministic ML-DSA via the `signature::Signer` impl.** `ml-dsa 0.1.0` (`signing.rs:181`) documents: *"The `Signer` implementation for `SigningKey` uses the optional deterministic variant of ML-DSA, and only supports signing with an empty context string."* That is exactly what `prudent_core::crypto::primitives::sign_mldsa44/65` wants — deterministic = byte-stable KAT. `ctx = b""` matches `pqcrypto-mldsa` and the draft-ietf-cose-dilithium default. Future domain-separation contexts can be added when a Phase-1 call site needs them.

### 2. `prudent_core::crypto::hybrid` (new)

Path: `crates/prudent-core/src/crypto/hybrid.rs`. Public surface:

```rust
pub struct HybridSignature44 { pub ed25519: [u8; 64], pub mldsa: Vec<u8> }
pub struct HybridSignature65 { pub ed25519: [u8; 64], pub mldsa: Vec<u8> }

pub fn sign_hybrid_44(ed_sk, ml_sk, msg) -> HybridSignature44;
pub fn verify_hybrid_44(ed_pk, ml_pk, msg, sig) -> Result<(), HybridVerifyError>;
// + 65 variants
```

**L4 enforcement at the type level.** A `HybridSignature44` is a struct with **two non-optional fields**; there is no constructor that builds it with one inner signature missing. The `new()` constructor validates the ML-DSA length but accepts only `(ed: [u8; ED25519_SIG_LEN], mldsa: Vec<u8>)` — single-inner-sig construction is a compile error, not a runtime check. When `codec::cose` (Phase 0.F) wraps these types into a `COSE_Sign` envelope, the two-entry discipline is inherited from the input shape.

**Discriminated `HybridVerifyError` (L11).** Variants: `Ed25519Failed`, `MlDsaFailed`, `BothFailed`. The future `codec::cose` envelope error path maps each variant to a precise diagnostic so "implementation drift on one algorithm" is distinguishable from "wholly bogus signature" — "make silent failures visible."

### 3. `prudent_core::identity::secret` (new)

Path: `crates/prudent-core/src/identity/secret.rs`.

```rust
#[derive(ZeroizeOnDrop)]
pub struct SecretKeyBundle {
    pub ed25519: ed25519_dalek::SigningKey,
    pub mldsa:   ml_dsa::SigningKey<ml_dsa::MlDsa44>,
    pub x25519:  x25519_dalek::StaticSecret,
    pub mlkem:   ml_kem::DecapsulationKey768,
}
```

**Zeroize discipline (L10).** `#[derive(ZeroizeOnDrop)]` is the load-bearing guarantee: dropping a `SecretKeyBundle` scrubs every byte of every contained secret. The inner types implement `Zeroize` via the workspace-pinned `zeroize` feature, so the derive composes correctly.

**No `Clone`, no `Debug` derives.** Cloning silently grows secret-material footprint; printing leaks secret bytes. The thumbprint projection (`KeySetTyped → PubkeyThumbprint`) is the log-readable identifier.

### 4. Return-type upgrade for `derive_keyset_from_seed`

Old: `fn derive_keyset_from_seed(seed: [u8; 32]) -> KeySetTyped`.
New: `fn derive_keyset_from_seed(seed: [u8; 32]) -> (KeySetTyped, SecretKeyBundle)`.

Matches ADR-0002 §1 pseudocode intent. The two existing call sites in `crates/prudent-sim/src/fleet.rs` destructure as `let (ks, _secrets) = …;` — sim doesn't sign, so `_secrets` drops at end-of-scope and `ZeroizeOnDrop` scrubs the bytes.

The locked `PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS` vector (`identity::thumbprint`) is unchanged — the public-key projection is byte-identical; the test just destructures one extra return value.

### 5. KAT conformance test (Phase-0.E exit gate)

Path: `crates/prudent-core/tests/kat_conformance.rs`. Six tests covering:

- **RFC 8032 §7.1 TEST 1 (Ed25519)** — three assertions: derived pubkey matches spec, signature matches spec, signature verifies. Pinned `pub const` byte literals; deterministic Ed25519 makes byte equality the right gate.
- **ML-DSA-44 byte interop (prudent → pqcrypto)** — sign with `ml-dsa`, verify with `pqcrypto-mldsa` over the same pubkey + sig bytes. Tests FIPS 204 EncodedVerifyingKey + Signature byte-format interop.
- **ML-DSA-44 byte interop (pqcrypto → prudent)** — reverse direction. `pqcrypto-mldsa` signs, `ml-dsa` verifies. Both directions catch any drift in either implementation's FIPS 204 encoding.
- **ML-KEM-768 byte interop (prudent EK → pqcrypto encap → prudent decap)** — exercises FIPS 203 EK encoding (1184 bytes) and ciphertext encoding (1088 bytes) round-trip across implementations. Shared secrets must match.

### KAT-oracle strategy: activate `pqcrypto-*` in `prudent-core` dev-deps now

`DEPENDENCIES.md §4` originally scheduled `pqcrypto-mldsa`, `pqcrypto-mlkem`, `pqcrypto-traits` as oracle-only dev-deps for `prudent-conformance` (the Phase-0 follow-up crate that doesn't exist yet). This ADR **activates them in `prudent-core` dev-deps now** so the Phase-0.E exit gate is enforceable. When `prudent-conformance` lands they migrate to that crate. The intent — PQClean FFI as the second implementation byte-equality canary — is unchanged.

### Future ML-DSA-65 keygen path

The four-keygen pipeline produces ML-DSA-44, not ML-DSA-65. ML-DSA-65 keypairs (used by Site roots per `ADMISSION §5.1`) are derived inline by Phase-1 call sites for now. A future `KeySetTyped65` variant that includes ML-DSA-65 alongside the existing four keys lands when Site-root issuance is needed — captured as a Phase-1 follow-up rather than a Phase-0.E blocker.

## Consequences

### Positive

- **Sign / verify / encap / decap are available.** Phase 1 admission and mesh signing call sites have a complete primitives surface.
- **L4 stripping defence is compile-time enforced.** `HybridSignature44/65` cannot be constructed with one inner sig missing. The future `codec::cose` envelope cannot accidentally accept a single inner sig because its input type forbids it.
- **L6 5-case set has dedicated test coverage.** `tests/hybrid_cross_verify.rs` exercises all five: both-valid, ed-only-valid, mldsa-only-valid, both-invalid, cross-message swap. The sixth case (envelope-level single-entry COSE_Sign) is deferred to `codec::cose` and the future test against the same hybrid types.
- **L5 KAT gate is enforced today.** Byte-equality interop with `pqcrypto-mldsa` and `pqcrypto-mlkem` plus RFC 8032 vector replication. Any drift in either implementation's FIPS encoding fires.
- **Secret-bundle return type closes a long-standing OPEN follow-up.** ADR-0002's §1 pseudocode is now reality; sign call sites have durable secret access; ZeroizeOnDrop keeps L10 honest.
- **30 unit + 11 integration tests pass.** `prudent-core` is 41 tests green at Phase-0.E close.

### Negative

- **Larger `prudent-core` compile footprint with the `crypto` feature on.** `thiserror`, `pqcrypto-internals`, `pqcrypto-traits`, and the build-dep `cc`/`paste` come in via the dev-deps activation. The `--no-default-features` lane (L22) stays free of all of this. The L22 gate is the safety net here — keep it green.
- **`pqcrypto-*` dev-deps in `prudent-core` are temporary.** They'll move to `prudent-conformance` when that crate lands. Until then, `prudent-core`'s dev-dep graph is wider than strictly necessary.
- **No seeded-keygen byte equality with `pqcrypto` yet.** `pqcrypto-mldsa::keypair()` and `pqcrypto-mlkem::keypair()` are random; we test byte-format interop (sign-one-side / verify-other-side) but not seed → identical-key → identical-signature. The latter waits for `prudent-conformance` to pull NIST ACVP vectors as the source of truth.
- **ML-DSA-65 sits behind a tiny ad-hoc keygen helper.** The four-keygen pipeline produces ML-DSA-44 only. Tests construct ML-DSA-65 keypairs inline; a proper `KeySetTyped65` variant lands when Phase 1 Site-root issuance needs it.

### Residual risks

- **Drift between `signature::Signer` impl and the deterministic path.** If `ml-dsa` ever changes its `Signer` impl to randomized signing, byte-stable KAT tests will fail. The pin is `=0.1.0` exact (ADR-0001) — any upgrade requires explicit ADR action.
- **`prudent-core` becomes a wider attack surface.** Crypto code adds signing/verifying surface that didn't exist before. Mitigation: the `--no-default-features` parser-only build (L22) still works, and every adversary-decoded length is bounded at decode time (L7) via the `WrongLength` variants.
- **`SecretKeyBundle` clone-prevention is a design call, not a guarantee.** A determined caller can clone the inner types (`SigningKey`/`StaticSecret`/`DecapsulationKey`) directly via their crates' `Clone` impls. The bundle-level absence of `Clone` is a speed bump, not a barrier — the L10 ZeroizeOnDrop is the guarantee.

## Alternatives considered

### Return `KeySetTyped` and add a separate `derive_keyset_with_secrets`

Rejected. Two parallel APIs invite call-site drift: a caller using the old function and a caller using the new one both believe they're "deriving the keyset," but only one has access to signing. The function-name-vs-return-shape split is the more error-prone seam. Changing the existing function's return type is a one-token change at call sites and matches ADR-0002 §1 intent.

### Return signatures as bytes only (skip the `HybridSignature44/65` types)

Rejected. The L4 stripping defence wants the *type* to forbid single-entry construction. A `(ed_sig: Vec<u8>, mldsa_sig: Vec<u8>)` tuple makes "leave one of these empty" a trivial mistake. A struct with two non-optional fields makes it a compile error.

### Use `ml-dsa::sign_deterministic` directly (not `signature::Signer`)

Rejected. `sign_deterministic` lives on `ExpandedSigningKey`, not `SigningKey`. The `signature::Signer` impl on `SigningKey` already calls into the deterministic path (per the ml-dsa source comment) and is the public surface — using it avoids the `SigningKey → ExpandedSigningKey` conversion at every call site.

### Defer the secret-bundle to Phase 0.F

Rejected. The first concrete sign call site lands when `codec::cose` wraps a `HybridSignature44`, which is Phase 0.F. Returning secrets from the keygen pipeline today costs nothing (sim destructures `_secrets`) and unblocks Phase 0.F from doing two refactors in one batch.

## Implementation notes

This ADR lands alongside the code, not before it. The refactor touches:

1. **ADR-0004 (this file)** — written and indexed in `decisions/README.md`.
2. **`crates/prudent-core/src/crypto/mod.rs`** — declares `pub mod hybrid; pub mod primitives;` with module-level documentation explaining the L4 type-level enforcement and the deterministic-ML-DSA choice.
3. **`crates/prudent-core/src/crypto/primitives.rs`** — sign / verify / encap / decap wrappers. ~12 unit tests covering round-trip, determinism, wrong-length rejection, tampering rejection.
4. **`crates/prudent-core/src/crypto/hybrid.rs`** — `HybridSignature44/65` types, sign/verify functions, `HybridVerifyError` enum, 3 unit tests.
5. **`crates/prudent-core/src/identity/secret.rs`** — `SecretKeyBundle` with `ZeroizeOnDrop`.
6. **`crates/prudent-core/src/identity/derive.rs`** — return type upgrade to `(KeySetTyped, SecretKeyBundle)`; one new test (`secret_bundle_pairs_with_keyset`) checking the public/secret pairing invariant.
7. **`crates/prudent-core/src/identity/mod.rs`** — `pub mod secret`; `pub use secret::SecretKeyBundle` under `#[cfg(feature = "crypto")]`.
8. **`crates/prudent-core/src/identity/keyset.rs`** — one test (`typed_and_bytes_produce_identical_thumbprint`) destructures the new tuple.
9. **`crates/prudent-core/src/lib.rs`** — `pub mod crypto` (gated by `crypto` feature); re-export `SecretKeyBundle` at the crate root.
10. **`crates/prudent-core/Cargo.toml`** — `thiserror` added to the `crypto` feature; `pqcrypto-mldsa`/`pqcrypto-mlkem`/`pqcrypto-traits` activated as dev-deps.
11. **`crates/prudent-core/tests/hybrid_cross_verify.rs`** — 5 cases per L6.
12. **`crates/prudent-core/tests/kat_conformance.rs`** — 6 tests: 3× RFC 8032 §7.1 TEST 1, 2× ML-DSA-44 byte interop (both directions), 1× ML-KEM-768 byte interop.
13. **`crates/prudent-sim/src/fleet.rs`** — three call-site destructures updated.
14. **`ROADMAP.md` §4.3** — close the two LANDED rows (secret-bundle, crypto-primitives/hybrid); add a note that `pqcrypto-*` dev-deps in `prudent-core` are temporary pending `prudent-conformance`.

Test counts at Phase-0.E close: **41 tests across `prudent-core`** (30 lib unit + 5 hybrid cross-verify + 6 KAT conformance). Sim-actor unchanged at 30+ tests.

Follow-up items spawned by this ADR:

- **`prudent-conformance` crate creation** — pull `pqcrypto-*` out of `prudent-core` dev-deps when the dedicated harness lands. Pinned NIST ACVP vector loading and the seeded-keygen byte-equality property close here.
- **`KeySetTyped65` variant** — when Phase 1 Site-root issuance needs an ML-DSA-65 keypair alongside the existing four-keygen pipeline outputs.
- **X25519 wrapper** — when the first non-QUIC X25519 call site appears (status-list offline-offer or hybrid KEM composition).

## References

- ROADMAP §2 lessons **L4**, **L5**, **L6**, **L7**, **L10**, **L11**, **L23**
- ROADMAP §4.1 deliverables table (modules: `crypto::primitives`, `crypto::hybrid`)
- PROTOCOLS §3.1 — Signing algorithms registry + hybrid encoding rule
- PROTOCOLS §3.2 — KEM algorithms registry
- FIPS 204 — ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
- FIPS 203 — ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
- RFC 8032 — Ed25519 (§7.1 TEST 1 is the KAT used here)
- ADR-0001 §"Dependency baseline" — `ml-dsa =0.1.0` exact pin (any upgrade requires explicit ADR action)
- ADR-0002 §1 — the secret-bundle pseudocode this ADR makes real
- ADR-0003 §"Feature-flag posture" — `crypto` feature defaulting on; `--no-default-features` parser-only build (L22)
- `DEPENDENCIES.md §4` — `pqcrypto-*` originally scheduled for `prudent-conformance`; this ADR activates them earlier
