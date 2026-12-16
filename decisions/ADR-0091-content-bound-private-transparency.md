# ADR-0091 — Content-bound transparency with detached private receipts

**Status:** Accepted
**Date:** 2026-12-10
**Related:** #14, #66, #67, #74, #76, #77, #79, #81, #84; ADR-0087, ADR-0090; L1, L5, L7–L12, L15, L18, L22, L25
**Implementation state:** Implemented in this change, with the local evidence below. This is not a deployment-readiness or complete historical-consistency claim.

## Problem

At the assessment baseline, the verifier and issuer logged `vc_id` alone. A freshly issuer-signed
replacement can change subject, capabilities, validity or revocation references
and reuse the original receipt. Signatures authenticate the replacement but
there is no evidence that its assertions were included in the audit log.
Hashing the current complete credential creates a cycle because its signed
payload embeds the inclusion proof. Publicly logging that payload would expose
membership and federation relationships.

## Decision

Use detached receipts around the exact COSE-signed artifact. Remove the embedded
`transparency_proof` from logged credential claim types. Follow
`spec/cddl/credentials/transparency-bundle.cddl`; no legacy or UUID fallback.
The artifact is signed first, committed and logged second, and packaged with its
receipt last. Do not compute a mutable map projection that silently excludes
future authorization fields.

The private commitment preimage is the NUL-terminated tag
`prudent-transparency-v1`, followed by five u64-big-endian-length-prefixed fields:
expected COSE external AAD, authenticated issuer's full four-key thumbprint,
expected log ID, fresh 32-byte opening, and exact encoded COSE bytes. The issuer
key context comes from the keys actually used for signing; verification selects
it from authenticated trust/chain state, not an arbitrary receipt field. Both
COSE legs must independently pass their normal purpose-aware verification.
Changing any envelope byte, issuer key, purpose/binding, opening or log changes
the expected commitment. The original signature covers every credential claim;
the receipt commits to that signature and its protected headers as well.

Generate openings from caller-supplied cryptographic entropy. Keep them private
with the credential and disclose them only to holders and authorized auditors.
Use redacted Debug and zeroizing wrappers for opening/anchor secret material.
Even low-entropy claims resist public guessing without the random opening.
Public log entries disclose a blinded digest and a fresh unprivileged anchor key,
not claims, DIDs, credential UUIDs, stable issuer keys or the opening. Submission
IP, timing, counts and any deliberately disclosed audit openings remain metadata;
this does not provide submission anonymity or erase authorized disclosures.

## Real Rekor v2 binding

Use the stable `hashedrekord` 0.0.2 API, with SHA-512 and `PKIX_ED25519_PH`.
A separate, ephemeral log-anchor key signs the commitment preimage using RFC 8032
Ed25519ph with empty context. It has no membership/issuance authority and is never
an imported root/member key. Its seed is caller supplied and zeroized after use.
This uses an existing primitive and does not change the hybrid credential suite.
The public request carries only the 64-byte prehash, anchor signature and DER
SPKI anchor public key. The server verifies that prehashed signature.

Construct the exact RFC 8785 JSON entry from those fixed fields. Its alphabet
and keys are restricted to ASCII constants and standard padded base64, so no
arbitrary JSON canonicalization convention is introduced. The RFC 6962 Merkle
leaf hashes **that canonical entry**, with the 0x00 prefix. Do not treat the
commitment digest itself as a Rekor leaf. Validate the returned entry against
the locally expected entry and verify inclusion against the pinned log and an
independently authenticated checkpoint. An anchor signature alone authorizes
nothing. Rekor checkpoints/log consistency and trusted time retain their own
explicit requirements; classical anchoring does not make them PQ-secure.

Rekor's experimental identity-log API is excluded. The existing hybrid COSE
signature cannot simply be submitted as a `hashedrekord` signature: stable Rekor
requires an algorithm with an associated prehash. No root key is repurposed to
work around that constraint. The COSE-only L25 amendment remains COSE-only.

## Receipt and lifecycle semantics

The detached proof holds log ID, index, path, and a tree-size/root reference.
The authoritative checkpoint is obtained through the pinned log/cache path;
receipt-controlled times or unverified roots cannot refresh that trust. Export
and offline audit packages must also preserve the authenticated checkpoint and
its verification material. Remove the old unauthenticated STH timestamp/signature
fields rather than carrying them as misleading compatibility metadata.

Openings need not be inside the issuer signature: the receipt authenticates the
opening and complete signed artifact together. Re-logging an unchanged signed
artifact with a new opening does not change its issuer, capabilities, validity,
revocation status or issuance time and must not renew any of those properties.
Clients must not equate a later log observation with a new issuance. Issuance
retries retain the same pending signed artifact/opening/request until confirmed;
failed logging must not silently return an unlogged normal credential.
Disaster issuance remains explicitly bounded and reconciles complete signed
batches through this same commitment/receipt mechanism after connectivity returns.

Apply the convention to Member VCs, federation trust/group/delta artifacts,
retained logged status mutations, and disaster reconciliation. A claim's log
receipt does not replace its signature, status, capability, chain or time checks.
The old in-memory "tree size 1, index increments" shortcut is removed; test
submitters must build actual consistent Merkle trees over real Rekor entry bytes.

A disaster batch preserves every complete COSE_Sign1 log-entry artifact,
including its signature. Decoded claims are projections of those retained
artifacts; batch construction verifies the original entry signatures and chain
under the actual Site signing key before producing the hybrid batch. Dropping
entry signatures during reconciliation would lose part of the audit evidence.

Status mutations use the issuing Site and catalogue binding specified in
[Admission §8.1](../ADMISSION.md#81-pre-distributed-status-snapshots). The same
binding authenticates both the signature and the private commitment.
Verification selects the Site DID and full keys from authenticated authority
state and the catalogue from subscriber policy. A signature or receipt for a
different Site or catalogue fails even when the signing keys are reused
(L15/L25).

## Exit evidence

- Independent Rust/Go commitment, Ed25519ph, canonical Rekor entry and leaf vectors.
- Production issuer → signed artifact → real-format submitter → detached bundle →
  verifier roundtrip with pinned checkpoint, including multi-entry inclusion.
- Independently re-signed changed subject/keys/capabilities/validity/status/issuer
  and changed key/purpose/log cannot reuse the old proof.
- Bounded HTTP adapter validates real v2 response shapes and signed checkpoints;
  no actual public-log writes during tests. Verify against upstream Rekor code or
  a local real Rekor deployment, not a shape-only echo fixture.
- Every retained family, consumer, generator and locked vector migrated; no old
  UUID path or embedded proof acceptance. Full Rust feature and deterministic
  lanes, independent witnesses, and current security review remain required.

## Local implementation evidence

- `verifier_e2e::rejects_freshly_signed_changed_claims_with_original_log_receipt`
  checks changed subject, scope, validity, status reference, issuer DID and
  authenticated KEM-key context. Both issuer signature legs remain valid;
  rejection comes from content binding.
- `content_transparency` exercises production OID4VCI issuance, bundle codec,
  real-format loopback HTTP submission, pinned signed C2SP checkpoint, and the
  admission verifier; it also checks multi-entry paths and Site-bound mutations.
- `oid4vci_e2e` checks identical pending-request retries after log failure,
  validate-before-consume for invalid proofs/PINs, single-use completion and
  bounded token inputs. Secret-derived store lookup equality is constant time.
- `disaster_e2e` preserves and verifies original signed log records; freshly
  signed changed batches cannot reuse receipts. Mesh recovery returns the audit
  bundle and exposes a missing submitter as a failure.
- Rust/Go reciprocal digest, Ed25519ph, canonical-entry and leaf witnesses pass;
  upstream Rekor v2.4.9 accepts both implementations and rejects altered digests.
  The locked Ruby CDDL oracle accepts empty/nonempty paths and rejects all four
  negative bundle shapes, including 33 hashes. Rust CDDL 0.10.5 remains the
  compile/COSE-shape tool; it does not enforce this bounded-array corpus correctly.
- Full release tests: 1,429 passed / 15 skipped. No-default release tests with
  `RUSTFLAGS="-C debug-assertions=on"`: 1,247 passed / 12 skipped. Ten explicit
  madsim seeds with repeat checks, isolated parser/no_std builds, all consumer
  feature/test-build combinations, formatting, clippy and docs passed locally.

The full Go credential-authorization/every-vector peer (#74), historical
consistency/tile/witness/freshness and durable runtime integration (#14),
federation revocation/transitivity policy (#67), complete PQ profiles (#79),
dependency advisories (#84), independent review (#77), and physical pilot gates
remain separate work. In-process retry state is not a durable multi-process
issuance backend. No public log entries were uploaded for these checks.

Sources: [Rekor v2 client contract](https://github.com/sigstore/rekor-tiles/blob/v2.4.9/CLIENTS.md),
[hashedrekord validation and canonical entry hashing](https://github.com/sigstore/rekor-tiles/blob/v2.4.9/pkg/types/hashedrekord/hashedrekord.go),
[RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html),
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html),
[RFC 6962](https://www.rfc-editor.org/rfc/rfc6962.html).
