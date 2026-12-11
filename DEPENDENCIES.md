# Prudent — Phase 0 Dependency Survey

**Status:** Initial survey: May 2026. Current dependency amendment: 2026-12-11
(ADR-0089, ADR-0092, ADR-0093, ADR-0094, ADR-0102). Sections 1–3 preserve the initial survey; their historical green
ratings and proposed dependencies are not current security acceptance. Section 4
contains the current workspace pin block. Re-survey before every major-phase exit.

This survey covers Rust crates only. The Go second implementation
(`reference-impl-go/`) is scoped separately. Per `ROADMAP §4.2`, every
key-bearing crate must have `zeroize` enabled at the workspace level (lesson L10),
and every crate must build green under `--no-default-features` (L22).

## 0. December 2026 security amendment

ADR-0109 pins rcgen 0.14.12 (MSRV 1.88, within the project's 1.89 floor) for
its public signing-key adapter and standard ML-DSA-44 certificate algorithm.
The builder uses the existing deterministic pure ML-DSA signer; the existing
rustls/aws-lc provider performs live proofs. Enable zeroize and omit unused PEM
support. Optional parser dependencies recorded by Cargo.lock are not used by
Prudent's certificate verifier, which still uses the strict bounded x509-cert
path. Dependency, license and all feature-lane checks apply to the new closure.

ADR-0089 removes the unused `did-web` dependency and its old HTTP/TLS + SSI
closure. Prudent's current resolver uses `reqwest` directly. The unused workspace
`sigstore` v1 pin is also removed; RFC 6962 composition crates remain. No resolver
API, credential format, key derivation, or algorithm selection changes here.

Retained direct minimums are rustls 0.23.46, Tokio 1.53.3, URL 2.5.9,
LRU 0.18.2, and serde_json 1.0.157 (the latter is declared in its consuming
crates). Compatible transitive updates include ctutils 0.4.4,
quinn-proto 0.11.19, quinn-udp 0.5.16, event-listener 5.4.2,
rustix 1.1.6, updated trust roots, and replacements for yanked versions.
`Cargo.lock` records the selected versions; direct requirements are minimums
unless their version string starts with `=`. ML-DSA and ML-KEM remain exact-pinned
with key-erasure features enabled. Rust 1.89 remains the declared toolchain/MSRV.

ADR-0092 replaces the archived PQClean oracle with exact-pinned libcrux
ML-DSA/ML-KEM 0.0.13 dev-dependencies, replaces the Nebula serializer with
serde-saphyr 3.0.0 (serialization only outside tests), and replaces the simulator
CLI duration parser with fundu 2.1.1. The MLS symmetric helper moves to
mls-rs-crypto-rustcrypto 0.24 / hpke 0.22, selecting crypto-bigint 0.7.12.
Production algorithm choices, seeded identity derivation, wire formats and
Rust 1.89 do not change. The independent oracle checks both ML-DSA-44 and -65,
ML-KEM deterministic bytes, cross-verification and rejection behavior. These
checks supplement the separately required full Go credential gate (#74).

ADR-0093 updates Ed25519/X25519 to Dalek 3, selecting curve25519-dalek 5.1.0
throughout the graph. Cloudflare's C2SP `signed_note` / `tlog_checkpoint` 0.4
source is pinned at `a3d84e899a9d5c32b2c2bda8697e1df0ae874ea2` until an adequate
crates.io release is available. The narrow source allowlist admits that repository;
there is no local crypto fork. Remove unused sigstore-rekor, tlog_tiles 0.2 and
the digest 0.10 bridge. Production Rekor submission uses the bounded DTO/HTTP
adapter. Keyfiles now share PKCS#8 0.11, with independent Go classical-key
witnesses. Keep the deterministic seed expander unchanged (L15).

The scan after ADR-0093 has zero vulnerability records. ADR-0094 records
conditional maintenance allowances for chrono, paste, the cfg(hax)-only
diagnostic helper, and the previously accepted simulation bincode notice. Exact
versions/checksums/features/importers, owner and a 2027-01-15 review deadline are
checked against an unfiltered report and locked Cargo graph. New vulnerabilities,
changed scopes and expiry fail the gate. See security/README.md; normal filtered
scans alone do not validate this policy. #84 stays open pending maintainer
review/merge and main-branch security verification. Independent security review
and pilot readiness remain separate gates.

ADR-0102 adds exact-pinned `rusqlite =0.44.0` with default features disabled,
only `bundled` and `limits`, behind `prudent-admission/durable-status`. The lock
adds `libsqlite3-sys 0.41.0` (bundled SQLite), `fallible-iterator 0.3.0`,
`fallible-streaming-iterator 0.1.9` and `vcpkg 0.2.15`. The resolver also reuses
already locked syn 3.0.10 for bindgen's `>=2, <4` range. Rusqlite's declared Rust
1.89 floor matches the workspace. No extension loading or dependency-selected
busy sleeps are enabled. Protected local SQLite is an additional native parsing
and storage boundary, not a cryptographic primitive. Recheck SQLite advisories
and the fresh unfiltered scope gate on upgrades; do not widen existing maintenance
allowances. The stock seeded mesh daemon enables this feature; memory-only SDK
and simulation consumers need no SQLite dependency. Durable mode currently
requires Unix filesystem permission semantics. See ADR-0102 and
[rusqlite's manifest](https://docs.rs/crate/rusqlite/0.44.0/source/Cargo.toml).

## 1. Executive summary

**A. CBOR / COSE.** Green. `dcbor` 0.25.2 (Blockchain Commons, BSD-2-Clause-Patent,
active — updated March 2026) is the strict-subset encoder we need and matches our
Go counterpart `dcbor-go`. `coset` 0.4.2 (Google, Apache-2.0, active) implements
`CoseSign` with a `Vec<CoseSignature>` field, so RFC 9052 multi-signature envelopes
are first-class — exactly the hybrid envelope shape `PROTOCOLS §3.1` requires.
`ciborium` 0.2.2 has not seen a release since January 2024 and is permissive (not
suitable as our primary encoder per L2). `cbor4ii` is fine as a low-level fallback
but we do not need it. **No at-risk items.**

**B. Classical crypto.** Green. RustCrypto + dalek crates are the reference
implementations: `ed25519-dalek` 2.2.0, `x25519-dalek` 2.0.1, `sha2` 0.11.0,
`hkdf` 0.13.0, `chacha20poly1305` 0.10.1 — all MIT-or-Apache-2.0 dual, all expose
a `zeroize` feature, all actively maintained. The 3.0.0-pre.X dalek releases are
pre-release and we will not adopt them in Phase 0. **No at-risk items.**

**C. Post-quantum crypto.** Green with one tradeoff. `ml-dsa` 0.1.0 (RustCrypto,
released **May 17 2026** — five days ago) and `ml-kem` 0.3.2 are pure-Rust
implementations of FIPS-204 and FIPS-203 respectively, both Apache/MIT, both
expose `zeroize`, both carry an explicit unaudited-implementation warning. The
alternatives `pqcrypto-mldsa` 0.1.2 / `pqcrypto-mlkem` 0.1.1 (rustpq, wrappers
around the PQClean C reference) are MIT-licensed and have been quiet since
August 2025 — usable as a cross-check oracle in `conformance/`, not as the
primary implementation. `liboqs`/`oqs` 0.11.0 (Apache-2.0) is a maintained FFI
to liboqs but adds a C build dependency we do not need. **At-risk:** the `ml-dsa`
crate is brand-new — we will pin `=0.1.0` and gate Phase-0 exit on KAT parity
against `pqcrypto-mldsa` + the FIPS-204 ACVP vectors.

**D. Transport.** Green with one version constraint. `quinn` 0.11.9 (Apache-2.0
OR MIT), `rustls` 0.23.40 (Apache-2.0 OR MIT OR ISC), and `tokio` 1.52.3 are all
healthy. The hybrid TLS 1.3 KEX (X25519MLKEM768, draft-ietf-tls-ecdhe-mlkem-04)
landed in `rustls` 0.23.22 and is **on by default since 0.23.27** — we are well
above that floor. `rustls-post-quantum` 0.2.4 is the legacy compatibility crate
and is no longer needed for new code. **No at-risk items.**

**E. Sigstore / transparency.** **At-risk, but the gap is narrower than first scoped.**
`sigstore-rs` 0.13.0 (Apache-2.0, sigstore project) ships a Rekor **v1** client only.
For v2, two existing crates cover most of the surface: prefix-dev's `sigstore-rekor`
0.7.0 (Apache-2.0) implements v2 entry submission types (`create_entry_v2`,
`HashedRekordV2`, `DsseEntryV2`); Cloudflare's `tlog_tiles` 0.2.0 + `signed_note` 0.2.0
(Apache-2.0/MIT, sans-I/O) provide C2SP tile and checkpoint primitives. **What's
missing is the read-and-verify composition** — tile fetching, RFC-6962 inclusion and
consistency proof reconstruction from tiles, C2SP signed-note checkpoint verification,
and the STH cache with monotonic-advance + 24h/30d freshness rules per `ADMISSION §3.4`.
We will build this as a standalone `rekor-tiles-rs` crate composing the existing
primitives. Effort revised to ~6.4 person-weeks; outreach precedes publication. Full
scoping in `REKOR_V2.md`.

**F. Set reconciliation.** Green. `minisketch-rs` 0.1.9 is an FFI wrapper around
Pieter Wuille's C `minisketch` library, Apache-2.0, last released 2020 but the
underlying C library is stable and the FFI surface is small. We will vendor it
or fork in `crates/mesh-routing-aem/`. Negentropy is explicitly out of scope for
this survey (per the user's instructions).

**G. DID / VC.** At-risk for VC-CWT, green for did:web. `spruceid/ssi` 0.16.0
(Apache-2.0, active April 2026) plus `did-web` 0.5.0 give us a usable did:web
resolver. **VC-CWT (RFC 9596) has no first-class Rust crate** — `ssi-vc-jose-cose`
exists but is JOSE-centric. We will hand-roll the CWT path on top of `coset` +
`dcbor`; the spec is small.

**H. Simulation.** Green. `madsim` 0.2.34 (Apache-2.0, active October 2025)
shims `tokio = "1"` (verified in `madsim-tokio/Cargo.toml`), so we can pin
ordinary `tokio` 1.x for production and replace it via the `[patch]` mechanism
under `--cfg madsim`. `turmoil` 0.7.2 (MIT, Tokio team, active April 2026) is
the alternative — simpler scope (no madsim-tokio shim, partition/latency only),
but does not give us deterministic timers. We choose **madsim** for L18
compliance and keep turmoil as a fallback if madsim regresses.

**I. Testing.** Green. `cddl` 0.10.5 (MIT, anweiss, active April 2026) ships the
CLI we need for CI schema validation. `proptest` 1.11.0 and `insta` 1.47.2 are
both standard, active, and dual-licensed. **No at-risk items.**

**J. OID4VCI.** **At-risk — hand-roll required.** The `oid4vci` crate on
crates.io is at 0.1.0, last touched June 2023, and is effectively abandoned. The
`impierce/openid4vc` family is the closest active project but has not produced a
stable release. We will hand-roll the OID4VCI Pre-Authorized Code Flow + offline
offer per `ADMISSION §11`, building on `serde` + `oauth2`-style primitives, and
defer the full Wallet Attestation surface to Phase 2.

## 2. Per-crate detail

| Name | Pinned version | Last release | License | Zeroize feature | Recommendation |
|---|---|---|---|---|---|
| `dcbor` | 0.25.2 | 2026-03-16 | BSD-2-Clause-Patent | n/a (no key material) | Pin |
| `ciborium` | — | 2024-01-24 | Apache-2.0 / MIT | n/a | **Do not use as primary** (L2) |
| `coset` | 0.4.2 | 2026-03-02 | Apache-2.0 | n/a | Pin |
| `cbor4ii` | — | 2025-11-30 | MIT | n/a | Not needed |
| `ed25519-dalek` | 2.2.0 | 2026-05-06 | BSD-3-Clause | `zeroize` (on) | Pin |
| `x25519-dalek` | 2.0.1 | 2026-02-04 | BSD-3-Clause | `zeroize` (on) | Pin |
| `sha2` | 0.11.0 | 2026-03-25 | Apache-2.0 / MIT | n/a | Pin |
| `hkdf` | 0.13.0 | 2026-03-30 | Apache-2.0 / MIT | n/a | Pin |
| `chacha20poly1305` | 0.10.1 | 2026-02-02 | Apache-2.0 / MIT | `zeroize` (on) | Pin |
| `ml-dsa` | 0.1.0 | 2026-05-17 | Apache-2.0 / MIT | `zeroize` (on) | Pin **exact** `=0.1.0`; gate on KAT parity |
| `ml-kem` | 0.3.2 | 2026-05-10 | Apache-2.0 / MIT | `zeroize` (on) | Pin |
| `pqcrypto-mldsa` | 0.1.2 | 2025-08-05 | MIT or Apache-2.0 | upstream zeroize on PQClean | Pin (oracle only, `conformance/`) |
| `pqcrypto-mlkem` | 0.1.1 | 2025-08-05 | MIT or Apache-2.0 | upstream zeroize on PQClean | Pin (oracle only, `conformance/`) |
| `oqs` (liboqs-rust) | 0.11.0 | 2025-05-01 | MIT | upstream | Not adopted (C build dep) |
| `quinn` | 0.11.9 | 2025-08-27 | Apache-2.0 OR MIT | n/a | Pin |
| `rustls` | 0.23.40 | 2026-04-28 | Apache-2.0 / MIT / ISC | n/a | Pin; enable `prefer-post-quantum` |
| `rustls-post-quantum` | — | 2025-09-23 | Apache-2.0 / MIT / ISC | n/a | Not needed (folded into rustls ≥0.23.22) |
| `tokio` | 1.52.3 | 2026-05-08 | MIT | n/a | Pin |
| `madsim` | 0.2.34 | 2025-10-11 | Apache-2.0 | n/a | Pin (dev-dep / cfg(madsim)) |
| `madsim-tokio` | 0.2.30 | 2024-10-04 | Apache-2.0 | n/a | Pin (via `[patch.crates-io]`) |
| `turmoil` | — | 2026-04-24 | MIT | n/a | Hold as fallback |
| `sigstore` | 0.13.0 | 2025-10-16 | Apache-2.0 | n/a | Pin for Rekor **v1** only |
| `sigstore-rekor` (prefix-dev) | 0.7.0 | 2026-05-13 | Apache-2.0 | n/a | **Compose**; provides v2 submission types |
| `tlog_tiles` (Cloudflare) | 0.2.0 | 2026 | Apache-2.0/MIT | n/a | **Compose**; C2SP tile primitives, sans-I/O |
| `signed_note` (Cloudflare) | 0.2.0 | 2026 | Apache-2.0/MIT | n/a | **Compose**; C2SP checkpoint primitives |
| `rekor-tiles-rs` (Prudent, new) | unreleased | — | Apache-2.0 | n/a | **Build**: read-and-verify layer + STH cache. See `REKOR_V2.md` |
| `minisketch-rs` | 0.1.9 | 2020-05-17 | Apache-2.0 | n/a | Vendor / fork into `mesh-routing-aem` |
| `ssi` | 0.16.0 | 2026-04-16 | Apache-2.0 | n/a | Pin |
| `did-web` | 0.5.0 | 2026-02-13 | Apache-2.0 | n/a | Pin (via `ssi`) |
| `oid4vci` (impierce) | — | 2023-06-12 | Apache-2.0 | n/a | **Do not use** — hand-roll |
| `cddl` | 0.10.5 | 2026-04-02 | MIT | n/a | Pin (build/dev-dep + CI tool) |
| `proptest` | 1.11.0 | 2026-03-24 | Apache-2.0 / MIT | n/a | Pin (dev-dep) |
| `insta` | 1.47.2 | 2026-03-30 | Apache-2.0 | n/a | Pin (dev-dep) |
| `zeroize` | 1.8.2 | 2025-09-29 | Apache-2.0 / MIT | n/a (it _is_ zeroize) | Pin |

## 3. At-risk dependencies — recommendations

**E. Rekor v2 read-and-verify client (highest impact, refined 2026-05-17).**
Compose three existing crates and build the missing layer: depend on
`sigstore-rekor` (prefix-dev, v2 submission types), `tlog_tiles` (Cloudflare,
C2SP tile primitives), and `signed_note` (Cloudflare, C2SP checkpoint
primitives); on top of these, write the tile-fetching HTTP client, RFC-6962
inclusion/consistency proof reconstruction from tiles, C2SP signed-note
checkpoint verification, and the STH cache with monotonic-advance + 24h/30d
freshness rules per `ADMISSION §3.4`. Effort: ~6.4 engineer-weeks total
(critical path is the RFC-6962 tile arithmetic; everything else is plumbing
or delegation). Publish as standalone `rekor-tiles-rs` under `@prudent`,
Apache-2.0. Outreach posture per `REKOR_V2.md`: week 0 discussion thread in
`sigstore/rekor-tiles/discussions`; week 4 coordination issue to
`prefix-dev/sigstore-rust`; PR to `sigstore-rs` proposing absorption at
Phase-1A exit.

**C. `ml-dsa` 0.1.0 maturity.** Pin **exactly** `=0.1.0`. Phase 0 exit
criterion: every locked KAT vector for ML-DSA-44 and ML-DSA-65 round-trips
identically through `ml-dsa` and `pqcrypto-mldsa` (FFI-PQClean). Any divergence
blocks Phase-0 exit. Track upstream issues at `rustcrypto/signatures`; we
should expect at least one breaking 0.2 release inside Phase 1. Budget one
engineer-week for the migration when it happens.

**F. `minisketch-rs` staleness.** The Rust wrapper is dormant but Wuille's C
library is stable. Vendor `minisketch-rs` into `crates/mesh-routing-aem/vendor/`
on first import, add `-Werror`-clean build.rs, and pin to a specific git commit.
Effort: 2 engineer-days. Long-term: write a pure-Rust port and submit it back.

**G. VC-CWT (RFC 9596).** Hand-roll on top of `coset` + `dcbor` inside
`crates/credentials/`. RFC 9596 is small (12 pages, no new crypto). Effort:
1–2 engineer-weeks including conformance vectors. Not worth waiting for a
third-party crate.

**J. OID4VCI.** Hand-roll inside `crates/oid4vci`. Implement only the
Pre-Authorized Code Flow + offline-offer subset that `ADMISSION §11` requires.
Defer Wallet Attestation, dynamic-discovery, and DPoP to Phase 2. Effort:
~3 engineer-weeks for the Phase-1 subset. Re-evaluate `impierce/openid4vc`
at Phase 2 exit.

## 4. Current workspace dependency block

```toml
[workspace.dependencies]
dcbor             = { version = "0.25.2", default-features = false }
unicode-normalization = { version = "=0.1.25", default-features = false }
coset             = { version = "0.4.2",  default-features = false }
ed25519-dalek     = { version = "3.0.0",  default-features = false, features = ["zeroize", "rand_core", "pkcs8", "pem", "digest"] }
x25519-dalek      = { version = "3.0.0",  default-features = false, features = ["static_secrets", "zeroize"] }
sha2              = { version = "0.11.0", default-features = false, features = ["oid"] }
sha1              = { version = "0.11.0", default-features = false }
hkdf              = { version = "0.13.0", default-features = false }
chacha20poly1305  = { version = "0.10.1", default-features = false, features = ["alloc"] }
zeroize           = { version = "1.8.2",  default-features = false, features = ["derive"] }
rand_core         = { version = "0.10.1", default-features = false }
rand_chacha       = { version = "0.10", default-features = false }
base32            = { version = "0.5" }
ml-dsa            = { version = "=0.1.0", default-features = false, features = ["zeroize", "alloc", "pkcs8"] }
ml-kem            = { version = "=0.3.2", default-features = false, features = ["zeroize", "pkcs8", "pem", "alloc"] }
libcrux-ml-dsa    = { version = "=0.0.13", default-features = false, features = ["mldsa44", "mldsa65"] }
libcrux-ml-kem    = { version = "=0.0.13", default-features = false, features = ["mlkem768"] }
quinn             = { version = "0.11.9", default-features = false, features = ["rustls", "runtime-tokio"] }
rustls            = { version = "0.23.46", default-features = false, features = ["std", "tls12", "prefer-post-quantum", "aws_lc_rs"] }
rcgen             = { version = "=0.14.12", default-features = false, features = ["aws_lc_rs", "zeroize"] }
x509-cert         = { version = "0.2", default-features = false, features = ["std"] }
tokio             = { version = "1.53.3", default-features = false, features = ["rt-multi-thread", "macros", "net", "io-util", "sync", "time"] }
reqwest           = { version = "0.13", default-features = false, features = ["rustls", "stream"] }
sigstore-merkle   = { version = "0.7.0" }
sigstore-types    = { version = "0.7.0" }
tlog_checkpoint   = { git = "https://github.com/cloudflare/azul", rev = "a3d84e899a9d5c32b2c2bda8697e1df0ae874ea2" }
signed_note       = { git = "https://github.com/cloudflare/azul", rev = "a3d84e899a9d5c32b2c2bda8697e1df0ae874ea2" }
url               = { version = "2.5.9", default-features = false }
flate2            = { version = "1", default-features = false, features = ["rust_backend"] }
lru               = { version = "0.18.2", default-features = false }
base64            = { version = "0.22", default-features = false, features = ["alloc"] }
hex               = { version = "0.4", default-features = false, features = ["std"] }
futures-util      = { version = "0.3", default-features = false, features = ["std"] }
subtle            = { version = "2.6", default-features = false }
serde-saphyr      = { version = "3.0.0", default-features = false, features = ["serialize"] }
rusqlite          = { version = "=0.44.0", default-features = false, features = ["bundled", "limits"] }
tempfile          = { version = "3" }
madsim            = { version = "0.2.34" }
madsim-tokio      = { version = "0.2.30", default-features = false }
proptest          = { version = "=1.11.0", default-features = false, features = ["std"] }
insta             = { version = "1.47.2", default-features = false, features = ["yaml"] }
thiserror         = { version = "2" }
serde             = { version = "1", features = ["derive"] }
toml              = { version = "0.8", default-features = false, features = ["parse"] }
clap              = { version = "4", features = ["derive"] }
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
serde_bytes       = { version = "0.11" }
mdns-sd           = { version = "0.19", default-features = false }
```

## Notes

- **License audit.** Every pinned crate is Apache-2.0, MIT, BSD-2-Clause,
  BSD-3-Clause, ISC, or BSD-2-Clause-Patent — all Apache-2.0 compatible. No
  GPL/LGPL/AGPL surface.
- **MSRV.** The current workspace declares Rust **1.89** in its manifest and
  `rust-toolchain.toml`; ADR-0005 records the original move from 1.85. ADR-0089
  preserves that floor while updating the affected dependencies.
- **Re-survey cadence.** Phase 0 exit, Phase 1 exit, and any time `ml-dsa`
  publishes a 0.2.x. Update the date stamp on §2 every survey.
