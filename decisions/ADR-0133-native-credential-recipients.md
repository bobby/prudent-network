# ADR-0133 — Require explicit native credential recipients

- Status: Accepted
- Date: 2026-12-11
- Applies to: #61, #67, #72 and #81
- Lessons: L7, L8, L9, L11, L12, L15, L23 and L28

The stock daemon requires an explicit local recipient set before
disclosing an admission credential. Each entry is the full 32-byte
device thumbprint. The daemon obtains the remote identity from the
authenticated QUIC TLS connection and checks the set before opening
or responding on the credential stream. The same check applies to
incoming and outgoing connections. The empty set authorizes no
disclosure. A denied connection closes and increments an aggregate
counter without identifying the peer in a log.

Operators provision the recipient identities through their existing
trusted enrollment channel. An address, discovery record or bootstrap
destination grants no authority to receive a credential. A recipient
pin grants permission to receive the presentation. The connection
still requires mutual credential verification, status, scope and
transparency checks before packet forwarding. Restart both ends after
changing their configured recipient identities.

At the native runtime boundary, a QUIC regression compares a listed
identity against a different authenticated device whose full
thumbprint differs in only the last byte. It checks the remote stream
for zero bytes and the local side for no connection registration.
The existing mutual admission and withdrawal tests explicitly
provision the intended device identities.

This is an operator-managed device list. The membership and account
recovery model, a scalable distribution mechanism, outbound
recipient-specific federation evidence, and disclosure policy for
standalone SDK uses and bootstrap artifacts remain open.
