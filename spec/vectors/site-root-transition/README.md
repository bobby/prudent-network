# Site root transition claim witnesses

`scheduled.cbor` and `recovery.cbor` encode version 1 of the
[Site root transition claim](../../cddl/credentials/site-root-transition.cddl).
They use the same public synthetic inputs except for key 8, the transition kind.
The four successor key fields use repeated test bytes in the registered
concatenation order. These are format fixtures and contain no deployable keys or
approvals. The `.sha256` files contain the corresponding event IDs.

The Go witness encodes and decodes the claims independently from the known
field values and verifies both event IDs. Rust checks shape, canonical bytes, exact epoch
advance, cutover ordering and the same event IDs.

The files in `proofs/` are the two signed bundle witnesses from the
[admission verification fixture](../../../crates/prudent-admission/tests/site_root_transition.rs).
They use public test seeds and a synthetic transparency checkpoint. The Rust
test reproduces and verifies the locked bundles. Go separately derives the
same public fixture keys, signs all approval roles, builds the detached
receipt against its synthetic checkpoint, and reproduces both Rust bundles
byte for byte. Verification uses caller-pinned predecessor and recovery keys,
the exact authenticated checkpoint, and the supplied time. The independent
CDDL oracle checks framing and embedded envelope structures.

The `active-root/` corpus adds one witnessed cutover through the admission
verifier. Rust produces the old and new Member VCs and federation links,
the partner credential, both sets of signed status and the scheduled
transition. The credentials and transition share a signed checkpoint.
The logged membership artifacts and reaffirmation flow use the synthetic
32-byte Admission audience filled with bytes of value 0x31. Go uses its own
verification and protected stores on the same artifacts.

Both verifiers allow only the active root to authorize direct or delegated
peer access. Withholding the transition leaves the predecessor active.
Committing it invalidates an earlier membership decision, requires the
successor status key and rejects a predecessor backup opened with the
successor floor. Both verifiers reopen accepted state and allow the
successor's direct credential and partner delegation through their signed
deadline. Go also checks a cutover committed during status verification.

Regenerate with:

```sh
PRUDENT_REGENERATE_ROOT_CUTOVER=1 cargo test --locked -p prudent-admission \
  --features durable-status --test site_root_transition committed_root_replaces_live_membership_and_federation_authority
```

Rust and Go also reproduce the request, signed challenge, device proof and
signed RAC before and after cutover. Both issuers refuse to release a RAC
while the current status source is unavailable. The valid proof can retry
once status is available, then cannot be redeemed again. The relying party
can check already issued liveness against retained status during an outage.
It refuses an interval that reaches the authority deadline, a RAC under
the retired root, and a RAC whose member has a retained revocation.
