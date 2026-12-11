# Cached RAC verification and local status (ADR-0106)

Authenticate complete membership evidence with the production verifier before
caching `AuthenticatedMembership`. Its private state retains the exact checked
VC/TC/Delta/Group status references and original authority/time ceiling. It is
bound to that verifier policy context; clones share the context, a separately
constructed verifier does not. It is not an application scope grant.

Every `verify_rac` call verifies the RAC and rereads those references from the
provider's retained local state. It does not fetch a remote status source. A
known revoked bit, unknown observation, corrupt/unauthenticated record or clock
regression fails closed. A shorter retained status expiry tightens the result.
Freshly observed unrevoked state cannot extend the original cached authority or
signed RAC deadline. An already returned result keeps its own original deadline.

For async callers, use `verify_rac_async(envelope, Arc<AuthenticatedMembership>,
expected_issuer, DecisionTime)`. It dispatches blocking local history work and
checks time again after joining; madsim runs identical memory policy inline.
The synchronous API remains for blocking callers. `check_time()` checks time
only; call the verifier again for a new local-status decision.

`StatusBucketProvider` implementors must supply `check_known`, without a default
or network fallback. Inputs are validated immutable `KnownStatusReferences`
with 1–97 issuer/reference entries and the normal per-field caps. The stock
signed provider uses its configured `StatusHistory`: one lock for memory, one
read transaction for SQLite, with per-transaction decoding of selected records
and reauthentication against configured pins. Independent connections see the
latest committed snapshot; no long-lived row cache hides another writer's
revocation. The `KnownStatusCeiling` result is an additional restriction, never
a fresh authorization grant. Expired records still deny known revoked bits.

The query writes no new history, publication timestamp or member activity
journal. The typed in-memory provider is explicitly an unauthenticated fixture;
it is not a production fallback when durable history fails.

The check describes one local snapshot. It cannot learn a remote revocation
while disconnected or prevent a later update after its read point. It does not
automatically evict sessions, discover omitted restrictive Deltas, authenticate
time or protect a whole-store/config restoration. Full outage policy, source
completeness, recovery/key migration, effective session withdrawal, full Go
semantics, independent review and the physical pilot remain milestone gates.
