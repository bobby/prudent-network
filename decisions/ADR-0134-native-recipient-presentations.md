# ADR-0134 — Select native federation evidence per device

- Status: Accepted
- Date: 2026-12-11
- Applies to: #61, #67, #72 and #81
- Lessons: L1, L7, L8, L9, L11, L12, L15 and L23

The stock admission-enabled daemon can provision a different presentation
for each device already named in `credential_recipients`. It selects the
presentation using the full TLS-authenticated thumbprint after the
recipient check. A listed device without an override receives the
configured member bundle with empty path and Group arrays. There is no
search for alternative evidence or retry with another presentation.

The operator's file uses the existing bounded
[`vc-presentation` schema](../spec/cddl/trust/vc-presentation.cddl).
Each override must carry the same signed member credential configured
for the daemon. Its detached receipt may differ. The loader checks the
types, the ordering and tail of any trust path, and consistent log
identifiers. Per-file and total byte caps apply before reading each
artifact. Invalid configuration fails startup. Restart to apply changes.

The authorized recipient still verifies the complete presentation under
its own trust policy. The sender's local loader establishes file shape
and consistency for disclosure. The receiver establishes the authority
of the included credentials, receipts, and status, and required scope.

A real QUIC test checks that two listed devices receive different exact
presentations from the same local runtime. One gets a configured path
and Group bundle. The other receives only the default member bundle.
Artifact distribution, operator review of recipient identity and
bootstrap visibility remain separate requirements.
