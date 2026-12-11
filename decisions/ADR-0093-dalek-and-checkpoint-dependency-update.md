# ADR-0093 — Update Dalek and the pinned C2SP checkpoint implementation

**Maintenance disposition:** ADR-0094 records temporary, exact scopes and a
fail-closed unfiltered audit gate. Scan results below remain historical evidence.

**Status:** Accepted
**Date:** 2026-12-10
**Related:** #84, #74, #76, #79, #81; ADR-0001, ADR-0010, ADR-0091, ADR-0092; L2, L5, L7, L9, L10, L12, L15, L18, L22

## Evidence and decision

After ADR-0092, the retained vulnerability record is RUSTSEC-2026-0620 against
curve25519-dalek 4.1.3. Its AVX-512 condition is narrower than all builds, but
retaining that version and calling the complete dependency graph patched would
be false. Upgrade ed25519-dalek and x25519-dalek to 3.0.0, selecting
curve25519-dalek 5.1.0 throughout the graph. Preserve explicit zeroize features,
algorithm choices, fixed seed lengths/order and the Rust 1.89 MSRV.

The published signed_note/tlog_tiles 0.2 dependencies retain Dalek 2/curve25519 4.
Cloudflare's upstream Azul implementation has already migrated to Dalek 3 and
split its checkpoint parser into tlog_checkpoint. Use signed_note and
tlog_checkpoint 0.4 at exact revision
`a3d84e899a9d5c32b2c2bda8697e1df0ae874ea2`. Add only that upstream repository to
the cargo-deny Git source allowlist; both manifest and lockfile retain the full
commit pin. This is an upstream implementation dependency, not a local fork or
new cryptographic primitive. Review the pin when migrating to a published
compatible release; do not follow a branch tip automatically. The new APIs
compile under Rust 1.89. No new log signature suite is enabled.

Remove unused sigstore-rekor: production Rekor v2 submission uses the bounded
HTTP/DTO adapter from ADR-0091. Keep the RFC 6962 merkle/hash composition pair.
Remove tlog_tiles 0.2 and the digest 0.10 bridge: Dalek 3 and the RustCrypto
hash/signature family now align. Retain the existing deterministic seed
expander and its byte stream; wrap explicit seed/intermediate buffers in
Zeroizing. These changes do not claim erasure of every internal library or RNG
copy, nor complete the key-lifecycle review (#62/#77/#79).

## Checkpoint binding and resource profile

Continue the C2SP Ed25519 note type 0x01 profile. The full log ID remains
SHA-256(name || newline || type || public key); its four-byte hint only selects
the configured verifier. A signature still verifies under the full pinned key.
Only the first two '+' characters delimit the encoded verifier key. The former
right-to-left split rejected otherwise-valid keys with '+' in their base64
material. Independent Go fixtures now exercise this exact production pin path.

Apply the checkpoint input budget in ADMISSION §3.4 before the standard parsers:
16 KiB overall; 100 signatures; key names at most 255 bytes (the upstream
KeyName limit); origins at most 512 bytes; lines at most 4096 bytes; at most
32 extension lines; encoded verifier keys at most 4096 bytes. This is a bounded
profile, not a claim to accept every arbitrarily large generic signed note.
Validate framing, canonical decimal/base64 and fixed lowercase vkey hints;
reject repeated signer-name/key-ID pairs, including unknown witnesses, as
required for checkpoints. Generic signed-note verification alone deduplicates
some such inputs and is insufficient for this checkpoint policy. Unknown
signers cannot substitute for the expected pair. Opaque signed extensions do
not supply observation time or change freshness policy. Historical consistency
and witness policy remain #14 work, not properties established by one note.

Dedicated external log keys remain separate from Prudent root/member signing
operations. Runtime changes verify standard notes; the only new note-signing
helpers produce public synthetic fixtures. No new exception to L25 is granted.

## Classical keyfile interoperability

Dalek 3 moves Ed25519 to PKCS#8 0.11. Adapt the existing RFC 8410 X25519 wrapper
to the shared borrowed DER types. Keep seed bytes, OIDs, file-size caps and
owner-only writer permissions. Reject forbidden AlgorithmIdentifier parameters
(including NULL) and validate an optional X25519 public key against the private
key's actual public projection. Both valid RFC 5958 forms remain standard
keyfiles; no alternate Prudent verifier or protocol compatibility path is added.

Go crypto/x509 independently generates and parses the classical fixtures.
Rust's production four-key loader consumes the Go files; Go parses the Rust
production writer's output. X25519 minimal DER is byte-equal. Ed25519 can carry
an optional public key, so equality of every possible conforming DER encoding
is not claimed. Both implementations reject the NULL-parameter X25519 fixture;
Rust separately tests correct and incorrect optional public-key bindings.
No independent PQ keyfile conformance is claimed here (#74/#79).

## Evidence and remaining gates

The independent Go oracle uses golang.org/x/mod/sumdb/note v0.44.0 and standard
Ed25519/PKCS#8, without Prudent Rust helpers. Twenty-eight Go checkpoint cases
and two reciprocal Rust witnesses cover canonical bindings, delimiter handling,
16/100/101 signatures, bounded fields, duplicate signers and rejection cases.
Shared positive inputs produce byte-identical notes and full log IDs. Fixtures
explicitly distinguish the generic-note oracle's result from the stricter
checkpoint profile; agreement is not fabricated where their scopes differ.
The production observation timestamp remains caller-selected despite metadata.

Run the complete functional matrix, all ten explicit madsim seeds with repeat
checking, isolated parser/no-std crypto builds, all consumer-feature cells,
format/lints/docs, independent Go/upstream Rekor oracles, deterministic fixture
regeneration and current security scans. Report final results in the PR.

The initial scan after the upgrade reports **zero vulnerability records** and
three unaccepted maintenance findings: chrono, paste and proc-macro-error2
through the conformance oracle's cfg(hax) tooling closure. Security gates remain
red until #84 dispositions them. Add no advisory suppressions in this change;
the narrow Git source allowance is not an advisory exception. The existing
simulation-only bincode exception is unchanged. This amendment neither closes
#84 nor establishes complete Go credential conformance (#74), independent
security review (#77), consumer enforcement or pilot readiness.

Sources: [Dalek advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html),
[pinned upstream](https://github.com/cloudflare/azul/tree/a3d84e899a9d5c32b2c2bda8697e1df0ae874ea2),
[C2SP signed notes](https://c2sp.org/signed-note@v1.1.0),
[C2SP checkpoints](https://c2sp.org/tlog-checkpoint@v1.1.0),
[RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html),
[Go note oracle](https://pkg.go.dev/golang.org/x/mod@v0.44.0/sumdb/note).
