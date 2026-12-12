# ADR-0139 — Redeem offline offers atomically within issuer scope

- Status: Accepted
- Date: 2026-12-11
- Applies to: #62, #63 and #81
- Lessons: L7, L11, L12 and L23

After verifying the pinned issuer, expiry and COSE signature, the
offline offer validator atomically claims the pair of issuer DID and
offer ID. Concurrent callers sharing a store get one successful claim.
An issuer changing its signing key preserves the redemption namespace.
Different issuers may allocate the same offer ID independently.

A storage failure denies redemption. The reference in-memory store
retains up to 4,096 claims for its lifetime and rejects new claims at
capacity. It never deletes a claim on the basis of wall-clock time.
Deployments that require single use across restart or several receivers
must share a durable store providing the same atomic operation. An
isolated receiver's decision covers the store it can access.

The offer signature profile, payload, and inclusive `expires_at` check
remain as specified in Admission §6.2. A successful redemption returns
the embedded credential for normal admission verification. Trusted time
and reconciliation across disconnected receivers remain #63 work.
