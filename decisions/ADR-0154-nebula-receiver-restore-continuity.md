# ADR-0154 — Retain Nebula receiver state outside configuration backups

**Status:** Accepted for implementation
**Related:** #63, #71, #72, #78, ADR-0150 through ADR-0153. L11, L12, L23.

The receiver stores its last target, publisher binding, and reload
acknowledgement in an operator-provisioned directory outside its Nebula
configuration. Keep that directory on storage with independent recovery
custody. Initialize it explicitly, either on a receiver with no managed
state or from a locally acknowledged generation whose managed fragment
matches the target. Initialization refuses replacement of an existing
retained state.

An initialized empty store cannot start Nebula or accept live updates.
Before first start, an operator stages a signed snapshot and supplies its
independently approved SHA-256 digest. Verify the digest against the same
bounded bytes that the pinned publisher and deployment signature check
consumes. Staging records a pending target in the independent store. It
creates neither a live reload acknowledgement nor a weaker route around an
already retained generation. The startup hook installs that target's denies
before Nebula listens, and the subsequent live sync acknowledges the reload.

When a signed update is applied, the receiver locks both directories and
persists the accepted target to the independent directory before replacing
the managed config and asking Nebula to reload. The same state records the
acknowledgement after the live reload. A process failure between writes
keeps the stronger target available. Offline startup opens the retained
state and reinstalls its complete deny list into an absent or older
managed fragment before Nebula listens. Missing retained state and a
managed fragment with additional, unexplained fingerprints stop startup.
Operator deny entries remain in the operator config files.

Status reports the last live acknowledgement and indicates pending work
when the current fragment differs from the retained target. Startup
preparation marks the retained target pending before writing the fragment,
even when that fragment already matches. The previous acknowledgement is
historical until the new process acknowledges a reload. A transfer failure
can trigger a local retry of
a pending target already retained under the same publisher pin and deployment.
The retry runs under the receiver locks and records an acknowledgement only
after the control socket confirms reload. The sync still reports the failed
transfer, and the retained generation changes only through a verified update.

Each fleet check uses a new operator-generated collection ID. A receipt
with an earlier ID cannot satisfy a subsequent check for the same generation.
Receipts are gathered over an authenticated operator channel or at the
receiver console. The collection ID associates each file with that request.

Ordinary startup repairs an older receiver configuration using the retained
state. If both were restored, the operator keeps the daemon and sync timer
stopped and stages the latest complete signed publication with
`recover-signed`. The operator obtains that publication and its approved SHA-256
digest from independent custody. Recovery verifies the pinned publisher
and deployment, checks the candidate against both restored deny records,
and refuses generation rollback or same-generation conflicts. It stages
a pending target and clears the restored acknowledgement. The existing
startup hook installs that target before Nebula listens. A live reload
must acknowledge it afterward.

Recovery depends on operators recognizing a joint restore and obtaining the
current publication independently. The restored host cannot establish that
a digest from the same backup is current. For loss of the independent
state, use `recover-signed --state-lost` with the separately approved complete
publication. It requires the state file to be absent, keeps the surviving
fragment and any local continuity record as additional constraints, and
leaves the target pending until the new process acknowledges live reload.
The Linux systemd example provides the startup and
timer hooks. Field operators verify the independence of their storage and
whether their receiver platform runs the equivalent startup check.
