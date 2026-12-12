# ADR-0125 — Schedule aggregate checkpoint refresh in the native daemon

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #61, #63, #80 and #81
- Lessons: L7, L11, L12, L18, L22, L23 and L26

An optional `checkpoint_history.refresh_url` configures periodic refresh
from the C2SP log namespace in ADR-0123. Without a configured URL the
operator commands remain the way to advance the store. The same pinned
store instance serves the verifier and the refresh worker.

The default interval is one hour. With a configured mirror, operators can
choose `checkpoint_history.refresh_interval_seconds` between 60 and 3600
seconds to recover sooner after intermittent source failures. This is a
deployment-wide cadence. Configure it for the mirror's capacity and the
required recovery time. The first scheduled attempt happens after one
interval. Attempts are serial and each completes before the next interval
begins. A mirror can serve routine reads independently of the authoritative log.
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
