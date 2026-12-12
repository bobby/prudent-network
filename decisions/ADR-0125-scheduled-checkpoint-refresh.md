# ADR-0125 — Schedule aggregate checkpoint refresh in the native daemon

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #61, #63, #80 and #81
- Lessons: L7, L11, L12, L18, L22, L23 and L26

An optional `checkpoint_history.refresh_url` configures hourly refresh
from the C2SP log namespace in ADR-0123. Without a configured URL the
operator commands remain the way to advance the store. The same pinned
store instance serves the verifier and the refresh worker.

The first scheduled attempt runs one hour after startup. Attempts are
serial. After an attempt finishes, the worker waits another hour. A configured mirror can serve all
requests without involving the authoritative log in routine reads.
The requests have the same log-wide inputs and bounded I/O as the manual
command and are independent of enrollment, connection, and traffic events.
Failure leaves the retained history and its deadline intact. The next
scheduled attempt can recover it. Expiry still denies new admission.
SIGHUP reports changes to the source configuration for restart. Daemon
shutdown stops new attempts and cancels outstanding network work.

The ancestry window from ADR-0124 is bounded to 32 prior roots. Choose
a receipt distribution cadence that keeps deployed receipts in that
window, accounting for both automatic and manual advances. Larger-scale
receipt distribution, authenticated clock uncertainty and explicit
disaster/outage policy remain separate gates.
