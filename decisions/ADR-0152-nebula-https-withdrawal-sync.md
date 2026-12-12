# ADR-0152 — Pull signed Nebula withdrawals over private HTTPS

**Status:** Accepted for implementation
**Related:** #61, #71, #72, #78, ADR-0149–0151. L7, L11, L12, L23.

Distribute the existing immutable COSE artifact using an operator-managed
HTTPS endpoint with client certificate authentication. Configure a dedicated
transport CA bundle and a receiver transport certificate. The receiver checks
server identity against the configured URL and configured CA. The publisher
controls which client certificates can read the inventory. Neither transport
login nor successful transfer supplies authority to replace the inventory.
The pinned COSE publisher, deployment binding and receiver generation floor
remain required.

Use one bounded poll per invocation. Require TLS 1.3, a successful response
with a declared, bounded artifact size, and no redirect or proxy traversal.
Complete the download and COSE verification before acquiring the receiver
state lock. Validate the generation against the local floor under that lock
and apply the existing atomic receiver update. A failed transfer leaves the
receiver's retained generation and blocklist available. Operators may schedule
polling with their existing service manager and observe local apply results.

Publisher access records reveal receiver fetch activity. Configure the
publisher without per-receiver access histories. Keep TLS keys and bearer
secrets out of logs and do not expose inventory artifacts publicly. The
withdrawal signer and receiver certificates serve different purposes. The
transport certificate profile gets its guarantees from deployed TLS, while
hybrid COSE authenticates the snapshot itself. Fleet enrolment, expiry and
rotation policy, external rollback continuity and mobile application remain
operational gates.
