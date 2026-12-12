# ADR-0150 — Apply Nebula withdrawals through the receiver control socket

**Status:** Accepted for implementation
**Related:** #71, #72, ADR-0104, ADR-0149. L7, L9, L11, L12, L23.

The locally trusted issuance inventory emits a generation and a complete list
of its recorded withdrawal fingerprints. A receiver requires a consistent
way to install it and report whether its running process accepted the reload.
Use Nebula v1.12.0's local control socket for that acknowledgement. Keep the
receiver's operator-owned configuration and deny entries in a separate file
in the same directory. Nebula combines the blocklists from the files.

Serialize this tool's operations under a receiver-local lock. Persist the
incoming generation and full managed list before replacing the managed
configuration fragment. Require generations and their lists to advance
monotonically. On retry, repair any missing managed fragment from the retained
state. Compare equal generations by content and repeat the reload to obtain
an acknowledgement from the live process. A failed reload leaves the stronger
fragment and pending generation on disk. It does not report success or restore
access. An acknowledgement identifies a successful reload requested by this
tool. Separate traffic probes establish when access actually stops.

When a snapshot contains withdrawn subjects with missing issuance records,
apply the known denies, retain the count and return an incomplete result.
The caller must reconcile issuance coverage to know the full intended effect.

The tool assumes a single trusted inventory feed provisioned by the operator
and protected local config/state paths. The operator's other reloads and
administrative tools share the same trust boundary. Remote authentication,
fleet transport, a rollback anchor outside the receiver filesystem and mobile
application are separate gates. [Nebula control socket](https://nebula.defined.net/docs/guides/local-control-and-info-api/)
