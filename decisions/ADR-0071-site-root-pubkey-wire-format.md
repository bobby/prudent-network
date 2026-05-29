# ADR-0071 — SiteRootPubkey on-disk wire format

**Status:** Accepted
**Date:** 2026-05-28
**Author:** Bobby Calderwood
**Supplements:** ADR-0068 (`prudent-meshd` config / decision 4 — trust anchors at boot); ADR-0069 §6 (admission-trust gating on the production runtime). Touched by 3-D.3c.0a.

## Context

ADR-0068 §4 commits the daemon to loading "Site root pubkey envelope (CBOR per ADR-0001)" from `cfg.site_root_pubkey_path` at startup. ADR-0001 is the license/dependency baseline — the cross-reference is aspirational. No canonical on-disk type, decoder, or CDDL existed before this ADR; the only in-repo `TrustedRoot` (`prudent_admission::verifier::TrustedRoot`) is built in-memory from a derived keyset by every test fixture (`vc_handshake.rs:180` is the only call site).

3-D.3c (admission-trust wiring in `daemon::runtime`) needs the daemon to read a Site root from disk + construct a `Verifier`. This ADR pins the on-disk format before any loader code lands so the format isn't decided implicitly by the first parser written.

## Decision

A `SiteRootPubkey` struct in `prudent_mesh::trust::site_root`, encoded as a single dCBOR map. CDDL at `spec/cddl/admission/site-root-pubkey.cddl`. Six fields:

| Field      | Type            | Notes                                            |
|------------|-----------------|--------------------------------------------------|
| `v`        | `uint`          | format version (= `SITE_ROOT_PUBKEY_VERSION = 1`) |
| `site_did` | `tstr (1..256)` | DID URI for the Site; `MAX_DID_URI_LEN`          |
| `ed25519`  | `bytes .size 32`   | `ED25519_PUBKEY_LEN`                           |
| `mldsa`    | `bytes .size 1312` | `MLDSA44_PUBKEY_LEN`                           |
| `x25519`   | `bytes .size 32`   | `X25519_PUBKEY_LEN`                            |
| `mlkem`    | `bytes .size 1184` | `MLKEM768_PUBKEY_LEN`                          |

L7 cap on the encoded body: 8 KiB (`MAX_SITE_ROOT_PUBKEY_BYTES`). The four pubkeys total 2560 bytes; CBOR framing + the version + the DID URI fit comfortably under 4 KiB. The 8 KiB ceiling absorbs a maximum-length DID URI plus map overhead with margin.

Decoder rejects:
- Body over the L7 cap (codec layer).
- Top-level non-map.
- Missing required field.
- Per-pubkey wrong-length byte string (one variant per field).
- `v != SITE_ROOT_PUBKEY_VERSION` (hard pin — no "accept higher version" tolerance).
- `site_did` failing `DidUri::new`.

`SiteRootPubkey::to_trusted_root()` (gated on the `admission-trust` feature) converts to `prudent_admission::verifier::TrustedRoot`. The struct itself doesn't depend on `prudent-admission`, so tooling that just reads / inspects the file (e.g., a `prudent-meshd dump-site-root` future subcommand) can link without the full admission stack.

### Why no validity window

The spec specifies 10-year Site root validity (per `ADMISSION §5.1`'s Level-3 long-validity credentials), but operators rotate by replacing the on-disk file, not by reading an embedded expiration. An in-band `valid_until` would be observed only by the daemon that read the file — every other consumer (offline auditor, status-bucket signer, federation peer holding a cross-Site TC) gets validity by external means. Skipping the field also means a Site root pubkey file emitted in 2026 doesn't need re-emission in 2036 just to extend the window. Operators wanting time-bounded trust anchors enforce it at the filesystem layer (cron job that removes the file after a date) or via their config-management system. The simpler format is the right v1 trade.

### Why no outer signature

A Site root is THE trust anchor — there is no higher authority to sign it. A self-signature would provide corruption detection only, no security improvement. A bit-flip in the file will fail the dCBOR decode anyway (a wrong byte in e.g. the `mldsa` field changes the length or violates the L7 cap). Deployments that want stronger corruption detection run an external `sha256sum` + their config-management-system audit. Adding a hybrid Ed25519+ML-DSA-65 envelope wrapper would inflate the file by ~5 KiB (the ML-DSA-65 signature alone is 3293 bytes) without changing the trust model.

This is the same reasoning that drives `BootstrapList::load_from_file` (the static unsigned path) — operator fs-trust IS the trust gate.

### Why a hard version pin instead of "accept >= 1"

dCBOR's strict-subset discipline (per ADR-0008 / `MESH_ROUTING §1.3 L2`) means there is no "ignore unknown fields" behavior. A v2 format must be parsed by a v2 parser; pretending to parse it with v1 code would silently mis-interpret unknown fields. The version pin forces forward-compatible deployments to bump the parser alongside the format — caught at startup as `UnsupportedVersion`, not silently in production.

A v2 format ships as a parallel `site-root-pubkey-v2.cddl` + a parallel parse arm; clients explicitly choose which to accept.

## Consequences

**Positive.**
- Trust-anchor file is bounded at well under 4 KiB; the daemon's startup-time `std::fs::read` budget is trivial.
- The L15 binding (four pubkey thumbprint) is recoverable from the file — `KeySetBytes::thumbprint()` works directly.
- Operators with `chmod 0600` get the same trust model as for keyfiles + bootstrap list — uniform fs-trust discipline across all three on-disk artifacts.
- The format is operator-readable (the `dcbor::Cbor` `Debug` output names every field) so a quick `cbor-cli decode` on a misbehaving daemon's file is the first-line diagnostic.

**Negative.**
- No in-band rotation signal — an operator who forgets to remove a stale file deployed in 2026 will trust it indefinitely (until the next config-management sweep). Mitigated by the operator's existing fs lifecycle tooling; not a daemon-side problem to solve.
- A v2 format requires every consumer to bump parsers in lockstep. Same constraint as every other dCBOR strict-subset wire format in the project; this isn't a new burden.

**Neutral / discipline.**
- L3 (explicit `ByteString` at every byte-string field): satisfied. Per-pubkey fields all use `ByteString::from(slice)`.
- L7 (caps everywhere): satisfied. Body cap + per-pubkey exact-length checks + DID URI length cap (via `DidUri::new`).
- L4 (stripping defence): N/A — no signature on the artifact. The trust gate is fs permissions, not a hybrid signature.
- L25 (domain separation on signing inputs): N/A — no signature.

## Alternatives considered

### Outer hybrid Ed25519+ML-DSA-65 envelope

Reject. Self-signed; provides corruption detection only. ~5 KiB file inflation for no security improvement. Operators wanting integrity checks can run an external sha256sum.

### Include `valid_from` / `valid_until` mirroring `BootstrapList`

Reject. See "Why no validity window" above. The `BootstrapList` window is meaningful because the list itself encodes a snapshot of a network's peer set — that snapshot ages. A Site root pubkey is the operator-installed trust anchor; in-band aging just creates a footgun where the operator forgets to re-issue.

### Store `KeySetBytes` as a single concatenated 2560-byte `bytes` field

Reject. Field-per-pubkey is operator-debuggable; a single opaque blob requires manual byte-counting. The CBOR overhead difference is ~16 bytes — irrelevant at this scale.

### Use a `HybridEnvelope65` wrapper with a synthetic self-signature

Reject for the same reason as the explicit outer hybrid envelope — adds 3293-byte ML-DSA-65 sig + framing for corruption-detection-only value.

### Put the type in `prudent-admission::verifier`

Considered, then rejected for v1. The on-disk encoding is a daemon-config concern (the daemon owns the path, the bytes, the load-fail discriminated error). `prudent-admission` consumes the resulting `TrustedRoot` — it doesn't need to know about the disk format. Placing `SiteRootPubkey` in `prudent_mesh::trust::site_root` (where `TrustMode` already lives) keeps the layering correct: prudent-admission ← prudent-mesh::trust ← daemon. The `to_trusted_root()` conversion is feature-gated on `admission-trust` so the disk-only path doesn't drag in the full admission stack.

**v1 placement, revisitable.** This is the right call as long as `prudent-mesh` is the only consumer of the on-disk format. If a future non-mesh consumer materially needs it — e.g., a `prudent-admission-cli` that inspects Site root files without linking `prudent-mesh`, or a sibling `prudent-tools` audit crate — the right move is to lift `SiteRootPubkey` into `prudent_core::credentials::site_root` (one layer below both admission and mesh, alongside `DidUri`) rather than pulling `prudent-mesh` into the audit crate's dep tree. The conversion-via-`to_trusted_root` boundary preserves either placement. Revisit the moment a second consumer appears; until then the daemon-local placement is the simplest correct shape.

## Implementation notes

- `crates/prudent-mesh/src/trust/site_root.rs` — `SiteRootPubkey`, `SiteRootError`, encode/decode/load helpers, unit tests.
- `crates/prudent-mesh/src/trust/mod.rs` — re-exports.
- `spec/cddl/admission/site-root-pubkey.cddl` — wire-format spec.
- 7 unit tests landed: round-trip byte-equality, oversize rejection, unsupported version, per-pubkey wrong-length, missing field, `to_trusted_root` preservation, `load_from_file` round-trip.

3-D.3c.0b is the daemon loader: `daemon::run_daemon` reads `cfg.site_root_pubkey_path` via `SiteRootPubkey::load_from_file` at startup + validates, with `DaemonError::SiteRootLoad` for the failure path.

## References

- ADR-0068 §4 — trust anchors at boot
- ADR-0069 §6 — admission-trust gating (production runtime)
- ADR-0008 — dCBOR strict-subset parser discipline
- L1 — CDDL first (`MESH_ROUTING.md §1.3`)
- L3 — explicit `ByteString` at every byte-string field
- L7 — caps on every adversary-decoded field
- ADR-0064 — signed bootstrap list (parallel structure for the per-network bootstrap artifact)
