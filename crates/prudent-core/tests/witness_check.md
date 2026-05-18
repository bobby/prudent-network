# Locked-vector witness — `PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS`

The `pub const PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS: [u8; 32]` in
`src/thumbprint.rs` carries the L5 locked vector for the four-pubkey
thumbprint per `PROTOCOLS §4.1`. The vector is the SHA-256 over 2560
all-zero bytes (`32 + 1312 + 32 + 1184 = 2560`).

The hand-typed bytes in the constant declaration are the **external
witness** — they were validated against an independent SHA-256 (Python
`hashlib`) and pinned in source.

## Replay

```bash
python3 -c "import hashlib; print(hashlib.sha256(b'\\x00' * 2560).hexdigest())"
# 8ce8ba8e726ee8925e6560d86ac35be1097691d1cfac888e6bd20e804ea9eb15
```

Equivalent shell:

```bash
printf '\0%.0s' $(seq 1 2560) | shasum -a 256
# 8ce8ba8e726ee8925e6560d86ac35be1097691d1cfac888e6bd20e804ea9eb15
```

The 32-byte hex matches the constant in `src/thumbprint.rs`:

```text
[0x8c, 0xe8, 0xba, 0x8e, 0x72, 0x6e, 0xe8, 0x92, 0x5e, 0x65, 0x60, 0xd8, 0x6a, 0xc3, 0x5b, 0xe1,
 0x09, 0x76, 0x91, 0xd1, 0xcf, 0xac, 0x88, 0x8e, 0x6b, 0xd2, 0x0e, 0x80, 0x4e, 0xa9, 0xeb, 0x15]
```

## Self-circularity caveat

The Rust unit test `locked_vector_all_zero_stand_ins` in `src/thumbprint.rs`
asserts that `PubkeyThumbprint::from_pubkeys` over all-zero stand-ins
produces this constant. That catches *Rust-side drift* in the
concatenation order, the component lengths, or the hash function — but
does NOT validate the initial SHA-256 computation. The hand-typed bytes
in the constant declaration are the authoritative source.

The Python/shell command above is the external witness. A future Python
or Go conformance suite reproducing this vector byte-for-byte (see
`spec/cddl/` / `spec/vectors/` once they exist) closes the self-
circularity loop.

## Pedigree

This vector was originally pinned in `crates/sim-actor/src/identity_stub.rs`
during the sim-actor Phase 0.A landing (2026-05-17). The constant moved
verbatim to `crates/identity/` when `identity_stub` was extracted, then
again to `crates/prudent-core/src/identity/` at the Phase-0.D crate
consolidation (ADR-0003, 2026-05-18). Its value MUST NOT change across
any of those moves or any subsequent — the algorithm (SHA-256 over the
four-pubkey concatenation) and the inputs (2560 zero bytes) are
byte-identical, and the constant is the cross-language conformance
canary per L5.
