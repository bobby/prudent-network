# ADR-0135 — Assemble native recipient presentations with the stock daemon

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #61, #67 and #81
- Lessons: L7, L11, L12 and L23

Operators can assemble the file described by ADR-0134 with
`prudent-meshd build-credential-presentation`. Supply a logged member
credential, an ordered list of logged trust links and any logged Group
bundles. The command reuses the startup loader's structural validation.
It checks the link order, member issuer, receipt log identity and byte
and count caps before publishing the file.

The command writes the complete canonical bytes to a mode-0600 temporary
file in the output directory, then publishes it without overwrite.
Operators choose the recipient and configure the resulting file through
`credential_presentations`. The recipient authorizes the evidence at
connection time.

The CLI regression reproduces the locked federation fixture byte for
byte. It also checks output permissions, overwrite denial and that
ordered-path or count failures leave no output file.
