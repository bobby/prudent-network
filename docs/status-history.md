# Durable status history (ADR-0102)

Seeded `prudent-meshd` admission requires a protected existing history store.
The admission gate and session poller share one status provider and history
handle. Transactions compare the latest committed signed publication.
Known revocations and accepted-time floors survive normal restart and process
crash. This is an implementation gate, not approval for a community pilot.

## First initialization

Create an absolute local directory owned by the daemon account, mode 0700.
Run the admission-enabled binary as that account:

```bash
prudent-meshd init-status-history --out /var/lib/prudent/status-history.sqlite
```

The command exclusively creates a mode-0600 store and prints `store_id=<hex>`.
It refuses overwrite and has no force/reset flag. Configure the printed ID:

```toml
admission_snapshot_path = "/etc/prudent/admission-snapshot.cbor"
native_admission_audience = "<64 lowercase hexadecimal digits from the deployment policy>"

[status_history]
path = "/var/lib/prudent/status-history.sqlite"
id = "<the printed 64 lowercase hexadecimal characters>"
```

The ID is a public namespace identifier, not a password. Configure Site trust
pins separately through the existing daemon trust-anchor configuration; records
on disk never supply new trust keys. Do not reuse the example placeholder.
The native audience must match the issuer's scope for the membership and
federation evidence. Set it independently of the history ID and routing GID.
The optional `prudent-admission/durable-status` feature supplies SDK persistence;
`prudent-mesh/daemon` enables it when admission trust is enabled. TOFU-only builds
do not acquire admission or SQLite merely by enabling the daemon.

## Additional status publishers

The local Site key authenticates local status by default. A verifier that
accepts cross-Site credential paths can also pin the status keys for each
remote issuer whose publications it consumes. Add the operator-verified
Site public-key files to the existing status history table:

```toml
[status_history]
path = "/var/lib/prudent/status-history.sqlite"
id = "<the printed 64 lowercase hexadecimal characters>"
issuer_key_paths = ["/etc/prudent/site-keys/remote-site.cbor"]
```

Provide at most 64 absolute paths. Each file supplies one Site DID and
its Ed25519 status verification key. A DID can appear only once, including
the implicit local pin. Use the same status catalogue or snapshot format
for local and remote buckets. The credential reference still selects the
issuer, full URL and bucket. The admission anchor remains the configured
local Site, and remote credentials need their signed federation evidence.

The daemon loads publisher keys at startup. Restart to apply changes.
Existing history is checked against the new configured pins on open.
Removing or changing a pin with retained observations can require an
authorized history migration.

## Authoritative HTTPS status

Set `status_source = "https"` alongside `admission_snapshot_path` to have
the daemon periodically refresh the exact canonical HTTPS URLs from the
signed catalogue. The first sweep starts immediately. Subsequent sweeps
start 15 seconds after the previous one finishes. Requests are independent
of credential presentations and carry no member credential.

Admission and session polling use the last authenticated durable observation
for each bucket. HTTPS startup works with retained data during an outage.
A bucket with missing or expired evidence denies admission until a valid
publication arrives. An unavailable or rejected remote response preserves
the previous observation and its original signed expiry. HTTPS catalogue
bytes supply identity only. Use `status_source = "snapshot"` to read
authority from the separately configured local status file. Changing the
mode or HTTPS catalogue requires a restart.

Scheduled refresh logs count observed and unavailable buckets. Withdrawal
reconciliation reports unavailable refreshes and status lookup failures
as counts. Bucket URLs and issuer identifiers from individual refresh
errors stay out of these diagnostics, including at debug level.
Explicit provisioning commands can still report validation errors to the
operator.

With an authenticated interval, both bounds must be inside the candidate
publication's validity window before the file-backed provider commits the
observation. This applies when seeding admission at startup and when reading
a replacement snapshot during normal operation. A rejected publication
leaves the previous durable generation and time floor intact. Scheduled HTTPS
refresh applies the same check before committing fetched publications.

### Inspect a retained status observation

Use the local daemon account to inspect one bucket after a failed refresh or
during an outage. The mesh operator supplies the exact expected issuer,
canonical bucket URL and bucket number. The enrollment operator uses the
issuer's single configured bucket.

```bash
prudent-meshd status-history-inspect --config /etc/prudent/config.toml \
  --issuer "$bucket_issuer_did" --bucket-url "$bucket_url" --bucket "$bucket_number"
prudent-enrollmentd status-history-inspect --config /etc/prudent/enrollment.toml
```

The report contains the last accepted generation, signed issue and expiry
times, local observation time, and allocation freeze flag. A missing
observation prints `null`. The command reads and authenticates the protected
history without refreshing the source or changing the recorded time floor.
It can show expired evidence. Use the approved clock and live traffic
observations to evaluate current authorization. Bucket contents and member
status bits stay in the store.

## Credential recipients

Set the top-level `credential_recipients` array to the full, lowercase,
64-character hex device thumbprints of peers permitted to receive this
node's admission credential. Read the thumbprint with
`prudent-meshd node-info --keys-dir <dir>` on the device. Verify that
identity through a trusted enrollment channel and configure both ends
of each link. With
an empty or absent list, the admission-enabled daemon starts and closes
peer connections before sharing credentials. Discovery and bootstrap
continue to locate peers. The node confirms the full identity against
the certificate authenticated by the live TLS handshake before sending
any credential evidence. All ordinary admission checks still apply.
Restart to apply recipient changes.


Select a different presentation for a listed recipient by adding its
full thumbprint and an absolute path to `[credential_presentations]`.

```toml
[credential_presentations]
"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" = "/etc/prudent/federation/peer.cbor"
```

The file contains a canonical `VcPresentation` body with the configured
signed member credential, its detached receipt, the ordered trust path
and any applicable Federation Group bundles. Assemble it from previously
issued logged bundles:

```bash
prudent-meshd build-credential-presentation \
  --member /etc/prudent/member.cbor \
  --chain /etc/prudent/federation/link-1.cbor \
  --chain /etc/prudent/federation/link-2.cbor \
  --group /etc/prudent/federation/group.cbor \
  --out /etc/prudent/federation/peer.cbor
```

Supply `--chain` in anchor-to-issuer order and omit optional evidence
that the recipient does not require. The command validates structure and
writes a new mode-0600 file. It refuses to overwrite an existing output.
A listed recipient without an override
receives the local member bundle alone. The daemon checks the files at
startup. Each file is limited to 512 KiB and the full table to 16 MiB
of retained presentation data.

## Partial status failure

The active-member publication succeeds only after a complete positive check.
When a bucket is unavailable, the current generation and its original observation
remain in place. The independent withdrawal scan can still confirm denials
through healthy buckets and retained authenticated withdrawals. The native
daemon records unavailable buckets and invalid references separately. Nebula
reconciliation reports the same aggregate categories and requires a complete
check before producing issuance manifests. Operators should verify receiver
application and actual traffic denial separately.
[Failure policy](../decisions/ADR-0117-native-status-failure-isolation.md#consumer-policy)

## Pinned checkpoint history

Both status modes require a separate protected checkpoint history when
the native daemon uses seeded admission. Add to the same TOML file:

```toml
[checkpoint_history]
path = "/var/lib/prudent/checkpoint.sqlite"
origin = "<exact C2SP signed note origin>"
verifier_key = "<trusted C2SP checkpoint verifier key>"
```

Provision the pin independently. Its derived full log ID must match the
snapshot log ID. Regenerate older snapshots that carry an `sth` field using
the [status-only schema](../spec/cddl/admission/admission-snapshot.cddl).
Set `member_vc_paths` to the issuer's logged credential
bundle, including its detached receipt.

Create the database as the daemon account after obtaining the correct
signed checkpoint and establishing when it was originally observed.
Use the original observation time in Unix seconds:

```bash
prudent-meshd init-checkpoint-history --config /etc/prudent/mesh.toml \
  --note /path/to/signed-checkpoint --observed-at-seconds "$observed_at_seconds"
```

To advance the existing floor, obtain the new signed note and an RFC 6962
consistency proof against the current floor. Supply the ordered siblings
as consecutive binary 32-byte hashes:

```bash
prudent-meshd advance-checkpoint-history --config /etc/prudent/mesh.toml \
  --note /path/to/new-signed-checkpoint --proof /path/to/proof.bin
```

For a tiled log, the command can fetch the signed checkpoint and
reconstruct the consistency proof directly from the C2SP HTTPS prefix:

```bash
prudent-meshd refresh-checkpoint-history --config /etc/prudent/mesh.toml \
  --log-url https://logs.example/site/
```

To enable scheduled refresh, set `refresh_url` in the
`[checkpoint_history]` table to the same HTTPS prefix. The interval defaults
to one hour. With the URL set, `refresh_interval_seconds` accepts 60 to
3600 seconds. The first attempt waits one interval, and each later
interval starts when the preceding attempt finishes. The daemon keeps the
last committed head during failures and applies its original deadline.
A scheduled failure logs a fixed reason, such as source failure or
checkpoint rejection. Scheduled logs omit publisher URLs, returned origin
strings, and raw error details. The manual command remains available for
immediate recovery and gives the operator the validation error. A source
configuration change takes effect on restart.

The refresh requests depend on tree sizes. They carry no member
credential or entry index. The log may observe who refreshes the floor
and when.

The daemon observes committed database advances without a restart. A new
admission can use a receipt against the signed head or one of up to 32
prior roots linked to it by local consistency proofs. Unobserved or pruned
roots require updated receipts. On a new installation, start with a trusted
checkpoint that covers the receipts in use. Restart a presenting daemon
after updating its local logged credential bundle.

An established admission keeps the deadline it already received, even
after the floor advances. Re-ingesting the same root preserves its original
observation time. The earlier pre-release checkpoint store layout is rejected.
Reprovision using the independently trusted signed head and its original
observation time. Trusted time, cross-Site rollout and receipt distribution
beyond the retention window remain open.

### Verify a checkpoint history restore

Quiesce checkpoint writers and record the authenticated history fingerprint
in custody independent of the database and backup. Record it again when the
approved recovery point changes.

```sh
prudent-meshd checkpoint-history-fingerprint --config /etc/prudent/mesh.toml
```

With writers still stopped, point the approved configuration at the restored
copy and compare against the independently recorded value before starting the
daemon.

```sh
prudent-meshd checkpoint-history-fingerprint --config /etc/prudent/mesh.toml \
  --expected "$CHECKPOINT_HISTORY_SHA256"
```

A mismatch exits with an error. The check covers the signed note, original
observation time and every retained consistency link under the configured
log pin. Checkpoint freshness is evaluated separately during operation.

The Go reference checkpoint store exports the same digest through
`DurableFingerprint`. Use `VerifyRecovery` with the independently retained
checkpoint floor and digest. The fingerprint describes authenticated
history across the two implementations. Their database files use different
storage formats.

## Operation and failure handling

Normal startup only opens the existing store. Missing/empty/corrupt state,
wrong ID, changed signing pins, insecure permissions or unknown local schema
fail closed. Do not delete/reinitialize history to make an error disappear.
Treat these failures as loss of trusted state requiring operator investigation.
An initialization failure may leave a partial file; do not use that file as an
established history. Automatic repair, restore and key migration are not supplied.

Keep the database, `-wal`, and `-shm` together in the protected directory on a
local filesystem whose storage stack honors synchronous commits. Durable mode
currently supports Unix filesystem permissions. SQLite WAL/FULL transactions
commit the signed bucket and accounting/time floor before returning evidence.
Concurrent writers may get an explicit busy error; no background sleep or
automatic admission retry hides that failure. An indeterminate commit poisons
that handle; restart/reopen through SQLite recovery after investigating storage.
The stricter observation may already have committed. Never compensate by reset.

Retained expired buckets prevent rollback without authorizing expired
credentials. Rejected updates preserve history. The active-member snapshot
stays atomic, while the native poller applies confirmed withdrawals across
failures in other buckets (ADR-0117). The store retains at most
1024 identities / 16 MiB inflated bits, with a 64 MiB main-database bound and
bounded local CBOR values. Reaching a cap fails closed without eviction. The
store records no member IDs or authentication event journal. Updating an
observation time can still produce filesystem write timing visible to the host.

Changing history path/ID on SIGHUP is refused for the active instance; restart
with an authorized state transition instead. No authorized migration procedure
is implemented yet. Call asynchronous `Verifier::verify_async` and
`RevocationPoller::tick_async` from production async tasks so synchronous source
and history I/O runs on the blocking pool. Their synchronous APIs remain for
explicit blocking callers; memory policy executes directly under madsim.

## Check status history during supervised recovery

For each pilot Site, record the approved status catalogue and issuer pins,
checkpoint mirror and log pin, permitted federation publication Sites and
time policy in the [private pilot approval](pilot-field-acceptance.md).
Record SHA-256 digests for the deployed authority configuration, catalogue
and separately provisioned public pin files. Keep the approved source
settings and recovery references with the second operator, outside the backup.
Compare the actual configuration, catalogue and pin files with that record
before allowing the restored issuer to refresh sources. Confirm the effective
log mirror, federation Sites and time policy if supplied separately.

Quiesce writes before taking a consistent backup. On the trusted system,
record this fingerprint through an authenticated channel and keep the
approved value independently of the database and its configuration.

```bash
prudent-meshd status-history-fingerprint --config /etc/prudent/config.toml
```

Check the restored copy with the independently retained value before
bringing the affected issuer or verifier back into service.

```bash
prudent-meshd status-history-fingerprint --config /etc/prudent/config.toml \
  --expected "$approved_status_history_fingerprint"
```

The Site enrollment service has its own recovery fingerprint. It combines
the authenticated status history with the exact indexed reservation records.
It binds them to the configured Site keys, Admission audience, status
namespace and slot capacity. Stop the issuer
and quiesce the writers before capturing or verifying a backup. Save the
fingerprint outside the backup. The issuer holds the slot namespace lock
while serving. A second issuer or fingerprint command using that namespace
fails while the lock is held.

```bash
prudent-enrollmentd enrollment-state-fingerprint --config /etc/prudent/enrollment.toml
prudent-enrollmentd enrollment-state-fingerprint --config /etc/prudent/enrollment.toml \
  --expected "$approved_enrollment_state_fingerprint"
prudent-enrollmentd serve --config /etc/prudent/enrollment.toml \
  --expected-state-fingerprint "$approved_enrollment_state_fingerprint"
```

The service compares both restored stores before binding either socket.
Record a new fingerprint and backup after the issuer accepts another
publication or reserves another slot. Keep each backup with the independent
fingerprint for that recovery point.

Reconfirm the [issuing Site’s current Delta set](delta-revocation.md#witnessed-nebula-enrollment)
through the independent operator channel after recovery. For the first
witnessed Nebula projection after a restore, also supply both
`--expected-status-fingerprint` and `--expected-checkpoint-fingerprint` to
`prudent-meshd project-nebula-enrollment`. Use the matching pair kept by the
operator outside the restored databases. Projection compares both histories
before refreshing either source or writing a manifest or withdrawal record.
For a native admission-gated mesh receiver, supply the same pair to
`prudent-meshd run`. It checks the actual opened stores before refreshing
either source or binding the listener. Other writers must stay quiesced
until the recovery check completes.

The command authenticates all records against the configured status pins
and hashes one consistent snapshot. The digest covers the namespace,
accounting, time floor and exact retained publications. Rust and Go use
the same canonical snapshot for this comparison. If the fingerprint
differs or the approved value is missing, keep the affected authority
closed until Site-approved reconciliation establishes current state.
Keep writes stopped between the verification and activation. Verify
checkpoint continuity, clock bounds and any later known withdrawals
through their own procedures. The fingerprint supplies the exact local
state against which the operators compare the restore.

## Remaining protection gaps

Protect backups as trusted state. Do not copy just the live main database while
WAL writers are active. A database-consistent backup alone still does not prove
that a restored backup is the latest state. Restoring an entire older database
and its matching configuration is not detectable from that same restored disk.
Automated external monotonic anchors, reconciliation after a mismatch, key
epochs, trusted time and complete cold-start provenance remain #80/#63/#14.
ADR-0106's `check_known` reads only retained local state in one memory/SQLite
snapshot. It rejects missing or unauthenticated observations and known revoked
bits, including expired retained revocations. Its returned `KnownStatusCeiling`
can only tighten the original authentication/RAC bounds. It neither fetches a
source nor creates a fresh observation or activity journal. An update after the
snapshot is a later event requiring consumer renewal/withdrawal.

There is no automatic expiry extension in disaster mode. Complete outage policy,
authoritative live feeds and existing-session withdrawal remain separate
milestone gates.

### Independent Go HTTPS sweep

The Go reference reads the same signed bucket catalogue and uses only its
configured canonical HTTPS URLs. It compares the exact issuer, URL and bucket,
authenticates each response, and measures time before the sweep and at commit.
It commits the accepted observations together in one protected-file replacement.
Rejected and unavailable buckets retain their original bytes and signed expiry.
If nothing is accepted, the history and its floor stay unchanged.

The caller supplies the independently retained floor and retains the returned
floor before using fresh admission. An error during the local commit requires
reopening against the independently held floor or following the recovery
procedure. Reconciliation uses the retained denial path for an earlier
authenticated revocation. Refresh output reports aggregate counts.

The [shared HTTPS status corpus](../spec/vectors/status-list/https-refresh)
runs the Rust and Go sources against the same signed buckets and bounded
clock intervals. It compares refresh counts, current status, retained
revocation and the set of requested bucket URLs.
