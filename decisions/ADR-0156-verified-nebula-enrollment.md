# ADR-0156 — Project a witnessed enrollment through the configured verifier

**Status:** Accepted for implementation

**Related:** #62, #63, #71, ADR-0085, ADR-0141, ADR-0149, L7, L11, L12, L15

The pilot issuer needs an operator entry point for projecting an actual
verified member into the Nebula inventory signer. Build
`prudent-meshd` with `nebula-enrollment` to enable
`project-nebula-enrollment`. Use the Site's configured normal-mode
admission authority, status history, and authenticated checkpoint history.
Use the bounded credential presentation format and the same verifier and
required peer scope as the daemon's admission path.

The operator independently witnesses the device's possession of the
enrollment key and passes the full device thumbprint. Require the verified
credential's subject to match all 32 bytes of that thumbprint. Derive scopes and the absolute maximum certificate time from the verified
decision. Verify the separately authorized X25519 host key under ADR-0159. The command projects membership for the operator to use in the
separate issuer and inventory workflow. The correspondent verification and
device possession checks take place in the witnessed enrollment.

Authenticate the current signed log head and each required receipt when
checkpoint refresh is configured. In HTTPS status mode, require a successful
signed observation for every bucket used in the decision. Operators using
explicitly configured file sources supply the current signed status and
checkpoint publications. Missing, invalid, expired or revoked admission
evidence denies projection. The command never automatically enables emergency
issuance or widens the signed deadlines.

The operator can apply a stricter status age with `--status-max-age-ms`.
The deadline for each required bucket is the earlier of its signed expiry
and its signed issue time plus the configured age. The shortest dependency
bounds the projected certificate. Signed observations and their age remain
separate from source reachability and the issuer's local certificate cap.

For federated enrollment, the operator repeats
`--federation-publication-site` with the host-only `did:web` of each issuing
Site, including the local Site if it issued a link. Projection confirms each
exact trust-link carrier via that Site's current HTTPS publication under
*Prudent Admission* §5.2. This one-shot command requires each pull to succeed.
The verifier checks signatures, status and receipts before the pulls and
rechecks the full decision afterward, keeping the earlier authorization
deadline if a source updates during the pulls. Check live status coverage
before contacting the log mirror or federation publishers. Directly issued
membership needs no publication pull.

[ADR-0168](ADR-0168-nebula-delta-set.md) adds the issuing Site's complete
Delta set as an independent, time-bounded projection input. Restrict
the verified decision to that approval deadline before writing outputs.

Publish a mode-0600 manifest at a new path, then use the inventory signer's
absolute deadline and locally approved certificate cap when issuing. Keep
the configuration, checkpoints, presentations and manifests in
operator-controlled storage. Production time-source acceptance, audience
scoping, physical enrollment and effective withdrawal are separate pilot
criteria.
