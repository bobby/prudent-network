# Durable status history (ADR-0102)

Seeded `prudent-meshd` admission requires a protected existing history store.
The admission gate and revocation poller independently connect to the same
configured store; transactions compare the latest committed signed publication.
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

[status_history]
path = "/var/lib/prudent/status-history.sqlite"
id = "<the printed 64 lowercase hexadecimal characters>"
```

The ID is a public namespace identifier, not a password. Configure Site trust
pins separately through the existing daemon trust-anchor configuration; records
on disk never supply new trust keys. Do not reuse the example placeholder.
The optional `prudent-admission/durable-status` feature supplies SDK persistence;
`prudent-mesh/daemon` enables it when admission trust is enabled. TOFU-only builds
do not acquire admission or SQLite merely by enabling the daemon.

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

Retained expired buckets prevent rollback; they do not authorize expired
credentials. Rejected updates preserve history, and poller failures retain the
existing all-or-nothing publication policy (#57). The store retains at most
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

## Remaining protection gaps

Protect backups as trusted state. Do not copy just the live main database while
WAL writers are active. A database-consistent backup alone still does not prove
that a restored backup is the latest state. Restoring an entire older database
and its matching configuration is not detectable from that same restored disk.
External monotonic anchors, authorized restore/reconciliation, key epochs,
trusted time/uncertainty and complete cold-start provenance remain #80/#63/#14.
ADR-0106's `check_known` reads only retained local state in one memory/SQLite
snapshot. It rejects missing or unauthenticated observations and known revoked
bits, including expired retained revocations. Its returned `KnownStatusCeiling`
can only tighten the original authentication/RAC bounds. It neither fetches a
source nor creates a fresh observation or activity journal. An update after the
snapshot is a later event requiring consumer renewal/withdrawal.

There is no automatic expiry extension in disaster mode. Complete outage policy,
authoritative live feeds and existing-session withdrawal remain separate
milestone gates.
