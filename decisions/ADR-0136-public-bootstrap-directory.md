# ADR-0136 — Publish bootstrap endpoints without credential evidence

- Status: Accepted
- Date: 2026-12-11
- Applies to: #61, #78 and #81
- Lessons: L1, L2, L7, L9, L11, L12, L23, L25 and L26

A Site can publish a canonical `BootstrapList` in a direct hybrid
`COSE_Sign` envelope. Publish only the full thumbprints and addresses
of peers intended for public discovery, plus the network identifier
and validity window. The signer rejects entries with comments. The
directory carries no member credentials, federation evidence or
transparency receipts.

The receiving operator provisions the Site and network pins separately
from the directory. Both signatures use the `BootstrapList` COSE purpose
with the binding `b"prudent-public-bootstrap-v1\0" || UTF8(site_did)`.
This binding gives the public directory its own authenticated context
within the bootstrap purpose. The daemon checks both signatures,
canonical payload, expected network and the half-open validity window
before loading the endpoints. The full peer pin is still used at the
transport boundary. The directory grants no membership or access.

The stock daemon takes the provisioned directory from a file. It verifies
freshness when loading the file at startup and during the SIGHUP probe.
Replacing the file takes effect at restart. The runtime reuses the
verification clock and checks the same deadline before each directory
dial and when the handshake returns. Expiry or an observed clock
regression retires the directory from further dialing until restart.
Already established connections continue to use the admission and
session policies. Local discovery remains available. The member-signed DID-discoverable SDK format in ADR-0097 carries credential
evidence and is for restricted distribution. Operators should use the
public directory for publicly readable distribution.
