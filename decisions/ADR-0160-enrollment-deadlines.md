# ADR-0160 — Enforce issuer-local enrollment deadlines

**Status:** Accepted

**Date:** 2026-12-13

**Related:** #63, #74, #263, ADR-0019, ADR-0103, ADR-0141

The issuer supplies the time used to create and check both pre-authorized
offers and access tokens. Extending that window for wallet clock skew allowed
the issuer to accept a code and release a credential after their deadlines.

Offer creation, token exchange and credential issuance use the injected live
decision clock. Each offer expires at the earlier of its ten-minute default
lifetime and the witnessed credential deadline. Access tokens and their
challenges use the earlier of their five-minute default lifetime and that
same credential deadline. All expiry checks deny at equality. The token
response advertises the remaining lifetime in whole seconds. A zero or
overflowing configured lifetime fails closed.

During an exchange the issuer validates the offer, reserves an access token,
then rechecks time before consuming the offer. If reservation fails or
validation subsequently fails before consumption, the offer remains
unconsumed. The issuer drops a reservation if it cannot release a timely
response. A consumed offer stays consumed. Credential issuance also rechecks
time at the log and response boundaries. Stores evict at the same exclusive
deadline. This supersedes the local skew allowance in ADR-0019.

The injected clock detects observed regression. The pilot still requires
Site-approved time sources and independent evidence for time uncertainty
and restart. The change preserves the credential wire encoding.

Production API tests exercise exact expiry, a slow token reservation, clock
regression, and credential release after transparency work. The HTTPS test
checks the shorter lifetime returned for a short witnessed window.

Lessons L7, L11, L12, L18, L26.
