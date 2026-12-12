# ADR-0147 — Isolate disaster verification from checkpoint policy

**Status:** Accepted
**Date:** 2026-12-11
**Deciders:** Implementation maintainers
**Related:** #63, #72, #79, ADR-0022, ADR-0062, ADR-0103, ADR-0141. L11, L12, L18, L23, L26.

A valid Site and officer authorization establishes a local disaster-issued
claim. An ordinary admission still needs its separately configured status
and transparency evidence. Previously the verification method changed the
shared cache to a longer checkpoint TTL, affecting unrelated members and
federation paths. The change could outlast the authorization being checked.

Make claim verification independent of the checkpoint cache. It checks a
half-open credential validity interval and returns the verified claim, with
no activation side effect. The stock durable history uses the nominal
24-hour ceiling. The explicitly selected mesh snapshot verifier creates a
separate process-local cache with its fixed 30-day ceiling. An ordinary
cache, a clone sharing it, and the durable checkpoint history cannot switch
freshness profiles in place.

Network and Site operators still need an authorized outage policy under
ADR-0141. This change does not give the snapshot age alone authority, extend
signed status lifetime, or implement emergency activation, trusted time or
federated acceptance.
