# Synthetic federation observation testbed

ADR-0104 supersedes the earlier gate/readiness claims in ADR-0029. This
instrument drives five mock Site rosters, observes poller revocation deltas and
projects artifacts through the four adapter agents. The apply scripts **only log
filenames**. Installing upstream binaries in an image does not run them or prove
that they deny a revoked member's traffic.

The full consumer obligations are in
[`docs/consumer-enforcement.md`](../../docs/consumer-enforcement.md). Actual
upstream application from Prudent artifacts, receiver acknowledgements, outage
recovery and the physical pilot remain open.

## Run the isolated Nebula receiver probe

The receiver probe exercises Nebula v1.12.0 with actual TUN interfaces and an
application TCP echo service. It requires Linux user and network namespaces,
`/dev/net/tun`, Python 3.10+ with PyYAML and SQLite 3.37+, `ip`, `unshare`,
`nsenter`, and the two pinned
[upstream binaries](https://github.com/slackhq/nebula/releases/tag/v1.12.0).
Verify the archive against the release asset's digest before extracting it.

```sh
python3 dev/federation-testbed/scripts/probe-nebula-receiver.py --bin-dir /path/to/nebula-v1.12.0
```

The probe generates temporary certificates and starts four nodes behind an
isolated bridge with no internet route. Both synthetic certificates for the
removed member and a retained control first exchange traffic. The probe applies
both fingerprints at the receiver, keeps testing the established TCP session,
and checks fresh handshakes after a restart. The removed member's certificates
share one public key and come from two trusted CAs. Distinct overlay addresses
let both certificates participate in the same run. The retained control must
still exchange traffic.
The JSON report distinguishes a completed reload from tunnel teardown and from
the observed application outcomes. The work directory and logs are temporary.

The probe uses synthetic Prudent manifests and a removal marker. It verifies
and records both certificates in a fresh durable inventory before producing the
receiver blocklist. It exercises the local applier against one Linux receiver,
including an unavailable control socket, a successful retry, and restart.
This first command is the local apply control. The signed consumer CI job
below exercises authenticated distribution to both receivers. Mobile and
physical field validation remain under #263 and #78.

The consumer evidence workflow also runs the stock Nebula enrollment and
withdrawal commands against a synthetic HTTPS authority on loopback. The
test requires both the signed checkpoint and current signed status for new
enrollment. It checks that a source outage prevents issuance even with
retained positive status. During withdrawal, a valid configured sibling
bucket returns HTTP 503 while the affected bucket serves a fresh signed
revocation. Reconciliation reports the failed refresh and emits the
withdrawal marker. When the sibling recovers, the failure counts clear
and the withdrawal remains in force. A previously authenticated withdrawal
still publishes during a full status outage. Two isolated Linux receivers
then apply those signed publications. Each receiver first accepts traffic from
two overlapping certificates for one admitted device. The certificates use
independently authorized host keys and two trusted CAs. The retirement
publication stops the old key's established TCP stream and fresh IPv4 TCP
and UDP probes while the replacement and control still deliver. A subsequent
device withdrawal also stops the replacement. Both receivers check that
the old key stays blocked on both transports.

The separate dual-stack withdrawal drill records each receiver's
acknowledgement, established IPv4 and IPv6 TCP denial and the time when
fresh TCP and UDP probes on both address families have all failed. Missing
and outdated acknowledgements keep the fleet result incomplete.
[Measurement contract](../../docs/consumer-enforcement.md#nebula-measurement-evidence)

The signed enrollment drill also runs the production receiver time guard
with a private synthetic time publisher. After observing guard readiness, the
lab starts stock Nebula and checks its retained withdrawals. It tests
established TCP and fresh TCP and UDP over IPv4 and IPv6 during holdover
and after it shuts down the receiver on guard exit. The sibling stays
reachable. Restart requires usable time and the same withdrawal checks.
The lab launcher handles process stop. The deployed units use systemd for
that coupling.

## Operate the local Nebula issuance inventory

Use a private directory owned by the inventory operator, with mode `0700`.
Keep the signing key, trusted CA bundle, and agent manifest and withdrawal
spool under operator control. Use the manifest emitted by the local admission
agent. Supply every approved endpoint address including its prefix. Repeat
`--network` for a multi-address endpoint.

Use `issue` to derive the certificate's public key and groups from the
manifest, cap its duration, verify the resulting certificate against the
receiver CA bundle, and commit its fingerprint before emitting the certificate
PEM. Before and after the commit, it checks recorded withdrawals, recorded
host-key retirements, and the local withdrawal marker. A deny first observed
after the commit suppresses certificate output and keeps the committed
fingerprint available for the blocklist. The member already holds the
corresponding device private key.

Initialize one inventory per deployment with its nonzero deployment ID.
The ID must match the value used when projecting manifests and markers and
when signing publications. A mismatched inventory refuses the operation
before the publisher reconciles records or signs a snapshot.

Verify the signer's clock before initializing its inventory. The issuer checks
time both before and after the inventory commit. If the clock regresses
or the certificate expires across that commit, the issuer withholds the
certificate bytes and keeps the committed fingerprint available for
withdrawal. Local withdrawal remains available. The revised inventory schema
records each certificate's public host key. Earlier pre-release inventories lack
that information and cannot be opened by the new signer. Retain them as
restricted evidence and retire the earlier deployment's CA trust before
reprovisioning a fresh inventory and receiver baseline.

```sh
inventory=dev/federation-testbed/scripts/nebula-issuance-inventory.py
python3 "$inventory" --inventory "$private_dir/nebula.sqlite" --deployment "$deployment_id" issue \
  --manifest "$manifest" --withdrawal-dir "$marker_dir" \
  --signing-ca "$signing_ca" --signing-key "$signing_key" --ca "$ca_bundle" \
  --nebula-cert "$nebula_cert" --network 10.252.0.5/24 \
  --max-duration-seconds "$approved_lifetime_seconds" > "$staged_certificate"
```

Deliver the certificate only after the command succeeds. If delivery fails
after commit, retain the inventory entry so future withdrawal still covers the
certificate. Use `record` to import certificates signed elsewhere before
relying on the inventory.

```sh
inventory=dev/federation-testbed/scripts/nebula-issuance-inventory.py
python3 "$inventory" --inventory "$private_dir/nebula.sqlite" --deployment "$deployment_id" init
python3 "$inventory" --inventory "$private_dir/nebula.sqlite" --deployment "$deployment_id" record \
  --manifest "$manifest" --certificate "$host_certificate" --ca "$ca_bundle" \
  --nebula-cert "$nebula_cert" --network 10.252.0.5/24
python3 "$inventory" --inventory "$private_dir/nebula.sqlite" --deployment "$deployment_id" withdraw --marker "$marker"
python3 "$inventory" --inventory "$private_dir/nebula.sqlite" --deployment "$deployment_id" snapshot
```

Include all certificates that may already be in use before relying on this
inventory. A reported `withdrawn_subjects_without_records` greater than zero
requires reconciliation with the issuing inventory. An empty snapshot alone
cannot establish coverage. `snapshot` outputs a generation and a receiver
`pki.blocklist` object, with the count of withdrawals that lack issuance
records. Integrators must merge the fingerprint list with existing receiver
configuration and preserve other denies. Publishing the snapshot gives no
receiver apply acknowledgement. [ADR-0149](../../decisions/ADR-0149-nebula-issuance-inventory.md)

### Retire a host key after rotation

Verify the replacement certificate reaches the required receivers before
retiring the old key. Verify the old certificate fingerprint separately
against the approved rotation record.

```sh
python3 "$inventory" --inventory "$live_inventory" --deployment "$deployment_id" retire-host-key \
  --fingerprint "$old_certificate_fingerprint"
```

The command finds the issued device and host key in the inventory and
records a permanent retirement for that pair. Every recorded certificate
for the pair enters the blocklist, and the issuer refuses new certificates
under that key. An imported certificate for the retired key is recorded
directly into the blocklist. Publish the updated generation, confirm both
effective denial and retained access with the replacement, and retain the
new inventory backup separately. Use full member withdrawal for a lost
or untrusted membership device.

### Export a pilot credential roster

Before the withdrawal exercise, back up the issuance inventory after recording
the test device's initial certificate and renewals. Retain the backup digest
separately. Export that device's still-valid certificate fingerprints from
the exact backup. Use the planned baseline time minus the approved clock
uncertainty for the earliest baseline time, in Unix milliseconds.

Use the full device thumbprint compared in person. Keep it in a private
file as 64 lowercase hexadecimal characters with an optional final newline.
The exporter derives the [deployment-scoped certificate name](../../decisions/ADR-0157-nebula-enrollment-withdrawal-record.md)
and writes that name as the roster's `subject`. Compare it with the name
in the approved issuance manifest. If you already have this scoped name,
`--subject` accepts it directly. Supplying a raw thumbprint to that option
will look for the wrong inventory record.

```sh
(
  umask 077
  python3 "$inventory" --inventory "$pre_withdrawal_backup" --deployment "$deployment_id" \
    pilot-credentials --reference-sha256 "$approved_backup_sha256" \
    --witnessed-device-stdin --earliest-baseline-ms "$earliest_baseline_ms" \
    < "$private_witness_file" > "$private_credential_roster"
)
```

Keep the SQLite backup with the issuer and share only the selected device's
roster through the restricted evidence channel. Record its exact SHA-256 in
the field plan approval. Include every fingerprint in the roster when planning
the traffic observations. The export checks the backup digest and deployment
and rejects a backup that already records withdrawal for this device.

### Rehearse an issuance inventory restore

Create a consistent SQLite backup in a private directory and retain a recent
copy independently of the live host. The backup command reports the SHA-256
digest of the completed SQLite file. Retain that digest with the operator's
approval in separate custody. Use distinct backup names so an older
restore cannot overwrite the comparison point. Pause issuance and publication
while evaluating a candidate restore. Have the second operator check it against
the latest independently retained copy before restoring service.

```sh
inventory=dev/federation-testbed/scripts/nebula-issuance-inventory.py
python3 "$inventory" --inventory "$live_inventory" --deployment "$deployment_id" backup --out "$new_backup"
python3 "$inventory" --inventory "$candidate_restore" --deployment "$deployment_id" check-recovery \
  --reference "$independently_retained_inventory" --reference-sha256 "$approved_inventory_digest"
```

The check requires both inventories to use the approved deployment ID and
every certificate record, recorded withdrawal and key retirement from the
reference to survive unchanged. The signer time floor
must be at least as recent. It reports only inventory generations. Reconcile
issuance and withdrawal decisions recorded since the comparison copy, then
verify the signed publication and each receiver's acknowledgement. Preserve
its last applied blocks through the rehearsal and measure actual denial and
retained-client traffic before resuming. The reference and any later records
require operator custody independently of the restored host.

## Apply a trusted snapshot on a Linux receiver

Run Nebula v1.12.0 with `-config` pointing at a private directory owned by the
same operator who applies withdrawals. Use an operator config such as
`10-operator.yaml` in that directory. Enable the local control socket at a
private path for this receiver. Reserve `90-prudent-withdrawals.yaml` for the
applier and keep other blocklist entries in the operator config. Additional
operator config must load before the managed fragment and preserve its
`disconnect_invalid` setting. Give the applier the same configuration directory
as the daemon. The pinned Nebula CLI finds the local socket from that config.

Install the snapshot through an approved local administrator path. The applier
expects the JSON output of the issuance inventory.

```sh
applier=dev/federation-testbed/scripts/nebula-receiver-apply.py
python3 "$applier" --config-dir "$receiver_config_dir" apply \
  --nebula "$nebula" --snapshot "$inventory_snapshot"
python3 "$applier" --config-dir "$receiver_config_dir" status
```

On failure, `status` shows the retained target, the last acknowledged
generation, and whether the reload remains pending. Retry the same snapshot
once the receiver is available. Older generations and changes to a retained
fingerprint list that remove a deny are rejected. A nonzero count of withdrawn
subjects with missing issuance records gives an incomplete outcome after the
known denies are applied. A reload acknowledgement records only the receiver's
configuration result. Check application traffic for effective denial. The
configuration and state directory keep their normal operator trust boundary.
Use [ADR-0150](../../decisions/ADR-0150-nebula-local-receiver-apply.md) and the
[Nebula control-socket reference](https://nebula.defined.net/docs/guides/local-control-and-info-api/).

## Verify snapshots distributed between hosts

Use a dedicated Prudent publisher keyset and provision the same publisher pin
and deployment ID at each receiver. The publisher pin uses the existing
`SiteRootPubkey` public file format. A deployment ID is a nonzero 32-byte value
represented as 64 lowercase hexadecimal digits. It is a public scope value.
With `prudent-meshd` built using its `daemon` feature, sign the inventory output
and deliver the resulting binary artifact over your normal transport.

```sh
prudent-meshd sign-nebula-withdrawals --snapshot "$inventory_snapshot" \
  --deployment "$deployment_id" --publisher "$publisher_pin" \
  --keys-dir "$publisher_keys" --out "$signed_snapshot"
python3 "$applier" --config-dir "$receiver_config_dir" apply-signed \
  --nebula "$nebula" --snapshot "$signed_snapshot" --deployment "$deployment_id" \
  --publisher "$publisher_pin" --prudent-meshd "$prudent_meshd"
```

The applier verifies the artifact with the configured public pin before
staging a generation. A receiver with existing local state can move to the
signed feed if it preserves that receiver's generation and deny list. After
binding the signed feed, the receiver refuses unsigned input and any other
publisher or deployment. The signature authenticates the inventory snapshot.
Receiver restart, actual traffic denial, fleet acknowledgements, and key
rotation retain their own evidence requirements. [ADR-0151](../../decisions/ADR-0151-authenticated-nebula-withdrawals.md)

Serve the immutable artifact from a private HTTPS origin that requires client
certificates. Give each receiver its own transport key and certificate, plus
the operator's transport CA bundle.

The [dedicated Caddy configuration](caddy/withdrawals.Caddyfile), exercised
with standard Caddy v2.11.9, serves `GET` and `HEAD` on `/withdrawals.cose`.
It requires both a trusted client certificate chain and an explicitly approved
receiver leaf certificate. The listener omits HTTP request logs, including
request error records, and disables the admin API. Set these environment
variables for a standalone Caddy invocation. For Linux service deployment,
use the [publisher and origin units below](#schedule-publication-and-receiver-pulls-on-linux).

| Variable | Value |
| --- | --- |
| `PRUDENT_NEBULA_ORIGIN_HOST` | Private DNS name in the server certificate SAN, reachable by the receivers on both planned network paths. |
| `PRUDENT_NEBULA_ORIGIN_PORT` | Private listener port, for example `8443`. |
| `PRUDENT_NEBULA_ORIGIN_BIND` | Private interface address. Use an explicit address. |
| `PRUDENT_NEBULA_ORIGIN_CERT`, `PRUDENT_NEBULA_ORIGIN_KEY` | Server certificate chain and private key files. |
| `PRUDENT_NEBULA_ORIGIN_CLIENT_CA` | PEM bundle of trusted receiver transport CA certificates. |
| `PRUDENT_NEBULA_ORIGIN_RECEIVERS` | PEM bundle of approved receiver leaf certificates. Include each approved receiver's public certificate. |
| `PRUDENT_NEBULA_ORIGIN_DIRECTORY` | Read-only for the listener account. The publisher writes `withdrawals.cose` here. |

Run `caddy validate --config /path/to/withdrawals.Caddyfile --adapter caddyfile`
with the service's environment and permissions. Start the dedicated service
with `caddy run` and the same options. Once validated, restart the dedicated
service to apply changes to the approved leaf bundle. For routine rotation,
approve both leaves during the handoff, then remove the old one. Check that
removed transport certificates fail and approved receivers still fetch.
The receiver URL is `https://<private-name>:<port>/withdrawals.cose`.

The one-shot receiver command can run under the operator's usual scheduler.
It verifies the HTTPS server identity and then verifies the signed artifact
before updating the receiver. The endpoint must speak HTTP/1.1 over TLS 1.3
and provide a `Content-Length` for the binary artifact. If the transfer fails
and independent continuity storage contains a pending target for the
configured publisher and deployment, the receiver retries that retained
reload. The sync still exits unsuccessfully to report the failed transfer.
Use `status` to check whether the retained generation is now acknowledged.

```sh
python3 "$applier" --config-dir "$receiver_config_dir" sync-signed \
  --nebula "$nebula" --prudent-meshd "$prudent_meshd" \
  --url "$withdrawal_https_url" --deployment "$deployment_id" \
  --publisher "$publisher_pin" --transport-ca "$transport_ca_bundle" \
  --client-cert "$receiver_tls_cert" --client-key "$receiver_tls_key"
```

The opt-in integration test uses OpenSSL to create throwaway TLS credentials
and starts a mutual TLS publisher in isolated network namespaces. Both Linux
receivers fetch the same signed publication. Set `PRUDENT_NEBULA_LAB_CADDY` to
the Caddy binary to also exercise the deployment configuration. The live
receiver stages the withdrawal from Caddy, and the probe checks that a
same-CA unlisted certificate, a listed foreign certificate, and a client
without a certificate cannot fetch it. The probe disconnects one
receiver's dedicated publisher link before the issuer withdraws the member.
The isolated receiver's pull fails while its prior acknowledgement and
application access still hold. After the link returns, the probe measures
time to acknowledgement and actual denial on the established connection.
It also checks fresh-access denial, an unaffected member, and denial after
receiver restart. A deterministic lab issuer signs
two Prudent membership credentials and status updates. The production verifier,
poller and Nebula agent generate the manifests used to issue both overlapping
certificates, then produce the removal marker from the signed revocation. The
lab pins a synthetic transparency checkpoint. Live issuer and log operation,
fleet enrolment, and mobile enforcement remain deployment gates. [ADR-0152](../../decisions/ADR-0152-nebula-https-withdrawal-sync.md)

```sh
cargo build -p prudent-admission --features agent-nebula --example prudent-nebula-lab-authority
PRUDENT_NEBULA_LAB_BIN_DIR=/path/to/nebula-v1.12.0 \
  PRUDENT_NEBULA_LAB_AUTHORITY="$PWD/target/debug/examples/prudent-nebula-lab-authority" \
  cargo test -p prudent-mesh --features daemon --test nebula_withdrawals_cli -- --include-ignored
```

## Schedule publication and receiver pulls on Linux

The publication command consumes the real Nebula agent's `.revoked.yaml`
files, snapshots the private issuance inventory, and writes the next signed
artifact atomically. It verifies the current artifact before replacing it.
Repeated runs at the same generation leave the current file in place. The
publisher reports any withdrawn subjects with no issuance record even though
it publishes the known deny entries.

```sh
python3 -B "$publisher_program" --inventory "$issuance_inventory" \
  --withdrawal-dir "$nebula_agent_directory" --prudent-meshd "$prudent_meshd" \
  --deployment "$deployment_id" --publisher "$publisher_pin" \
  --keys-dir "$publisher_keys" --out "$https_publication_file"
```

Use `--initialize` on the first publication of a new deployment. The
scheduled command requires a retained publication. If the publication was
lost or the publisher storage was restored, stop the publication timer
and verify the restored private inventory against its independent reference
as in the [issuance inventory restore](#rehearse-an-issuance-inventory-restore).
Then use the regular publisher command with the approved signed publication,
its digest, and the separately retained private inventory and its approved
digest.

```sh
--recover-from "$independently_retained_publication" --expected-sha256 "$approved_publication_digest" \
  --reference-inventory "$independently_retained_inventory" \
  --reference-inventory-sha256 "$approved_inventory_digest"
```

The command verifies the exact recovery publication under the configured
publisher and deployment. The new inventory must preserve the generation
and denies from both the recovery publication and any existing publication.
It also checks the issuance, withdrawal, host-key retirement and signer
time history against the reference inventory in the same SQLite read
transaction that produces the snapshot for signing. It copies the selected
reference backup into private temporary storage, checks the complete file
against its approved digest, and reads the verified copy. Keep both
references and both approved digests outside the publisher backup. Keep the inventory
reference in private storage outside the served directory.
Continue checking reconciliation and receiver acknowledgements before the
Site resumes normal service.

The [systemd examples](systemd/) use `/usr/local/lib/prudent-nebula` for the
Python tools, including `nebula_withdrawal_io.py`, and `/usr/local/bin` for
Nebula, `prudent-meshd` and Caddy. Set up the dedicated system accounts
`prudent-nebula-publisher` and `prudent-nebula-origin`. The publisher needs
its protected agent output, keys and pin, and write access to inventory and
publication state. The origin only needs access to its transport credentials
and the published artifact. The supplied units use a separate setgid
publication directory so every replacement artifact inherits the origin's
group. The publisher writes the artifact with mode `0640`.

```sh
sudo install -d -o prudent-nebula-publisher -g prudent-nebula-origin -m 2750 /srv/prudent-nebula-withdrawals
sudo install -d -o root -g prudent-nebula-origin -m 0750 /etc/prudent-nebula-origin
sudo install -o root -g prudent-nebula-origin -m 0640 \
  dev/federation-testbed/caddy/withdrawals.Caddyfile /etc/prudent-nebula-origin/withdrawals.Caddyfile
```

Install `server.pem`, `server.key`, `receiver-ca.pem` and `receivers.pem`
in `/etc/prudent-nebula-origin` with ownership `root:prudent-nebula-origin`
and mode `0640`. Put only the private DNS name, bind address and unprivileged
port in the root-owned `/etc/prudent-nebula-origin/origin.env`. Supply
`PRUDENT_NEBULA_ORIGIN_HOST`, `PRUDENT_NEBULA_ORIGIN_BIND` and
`PRUDENT_NEBULA_ORIGIN_PORT`. Keep the name resolvable from each receiver
when its upstream DNS is unavailable. The service validates the Caddyfile
under the origin account before starting. Restart the service to apply
changes to the allowlist or the server certificate.

The publisher unit uses a `prudent-meshd` build with `nebula-enrollment`
and the Site's issuer configuration at
`/etc/prudent-nebula-publisher/issuer.toml`. Give the publisher a private
`/var/lib/prudent-nebula-publisher/enrollments` directory for its verified
`.json` records, a private `markers` spool, and an `authority` directory
for the configured protected status history. Keep these paths out of the
served publications directory. Each activation scans enrollment records
once before publishing. It compares valid records with the device and
credential pairs with unexpired certificates in the issuance inventory,
excluding recorded device withdrawals and host-key retirements. Check the aggregate report for missing credentials, invalid
records, unavailable sources, and new issuances that arrived during the
scan. Confirmed withdrawals still publish. The service returns a nonzero
result when reconciliation is incomplete, including when it cannot read the
issuance roster. Previous records without a credential identifier must be
recreated from verified enrollment evidence. Preserve the existing receiver
blocklists while doing so.
[Reconciliation coverage](../../decisions/ADR-0162-nebula-reconciliation-coverage.md)

The publisher environment file sets `NEBULA_WITHDRAWAL_DEPLOYMENT`. The
receiver file sets that value and `NEBULA_WITHDRAWAL_URL`. The receiver service
must use the same private `/etc/nebula` directory and operating-system account
as the running Nebula daemon. Configure its TLS files and publisher pin as in
the HTTPS example above. Start the origin and verify the receiver can fetch
the generation produced by the publisher. Start each service manually on
its assigned host before enabling startup or timers. Adjust the example
cadence to the pilot's measured withdrawal budget.

Provision `/var/lib/prudent-nebula/withdrawals` as a private directory
owned by the receiver's operating-system account. Protect this directory
from restores of `/etc/nebula`. Initialize a new receiver, or move the
local floor of an existing receiver after its current reload is acknowledged:

```sh
sudo -u "$nebula_account" python3 -B /usr/local/lib/prudent-nebula/nebula-receiver-apply.py \
  --config-dir /etc/nebula --continuity-dir /var/lib/prudent-nebula/withdrawals init-continuity
```

For a fresh receiver, obtain the current signed publication and its approved
SHA-256 digest through independent operator custody. The receiver can stage
it with the publisher pin over an offline transfer:

```sh
sudo -u "$nebula_account" python3 -B /usr/local/lib/prudent-nebula/nebula-receiver-apply.py \
  --config-dir /etc/nebula --continuity-dir /var/lib/prudent-nebula/withdrawals stage-signed \
  --snapshot "$approved_snapshot" --expected-sha256 "$approved_snapshot_sha256" \
  --deployment "$deployment_id" --publisher /etc/prudent-nebula/publisher.cbor \
  --prudent-meshd /usr/local/bin/prudent-meshd
```

Install the [Nebula startup drop-in](systemd/nebula.service.d/20-prudent-withdrawals.conf)
before starting or restarting the receiver. It installs the retained denies
before Nebula begins listening. A missing or unstaged independent state stops
startup. The drop-in marks the retained generation pending on every start.
A previous acknowledgement remains visible as history. The next sync can
confirm the new daemon's reload even when the publisher is unreachable. Use
the same `--continuity-dir` in apply, sync, and status commands. Keep a trusted
recovery copy of the latest independent state in separate custody.
[Receiver restore design](../../decisions/ADR-0154-nebula-receiver-restore-continuity.md)

Publisher and receiver failures are visible in their systemd service results.
Use `systemctl status` to check execution and the receiver applier's `status`
to compare its target generation and last acknowledgement. Use the actual
traffic probe to establish effective denial, including when publication or a
receiver update is delayed. During repair, keep the last known publication
and receiver blocklist. Restore service with a consistent current inventory
and publication after checking each receiver's floor. A signer and inventory
recovered from backup still need the deployment's independent continuity
check. [ADR-0153](../../decisions/ADR-0153-nebula-withdrawal-publication.md) · [systemd timers](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html)

### Require authenticated time on receivers

For each Linux ingress in the approved pilot, install the release's
`prudent-enrollmentd` with the `enrollment-service` feature. Provision a
dedicated `prudent-nebula-time` service account and give it read access to
`/etc/prudent/receiver-time.toml`. Use the Site's approved public time policy
from the [receiver time configuration](../../docs/site-enrollment-service.md#publish-authenticated-time-on-a-receiver-host).

Install the [time source unit](systemd/prudent-nebula-time-source.service),
the [time guard unit](systemd/prudent-nebula-time-guard.service), and the
[Nebula time drop-in](systemd/nebula.service.d/30-prudent-receiver-time.conf)
alongside the withdrawal startup drop-in. Reload systemd and restart the
receiver. The guard reports ready when the authenticated interval contains the
receiver's wall-clock reading and the observation can cover another 2.5 seconds
of boot-clock time. A backward step observed in the running guard also stops
it, even within the authenticated interval. When the guard fails, systemd
stops the dependent Nebula service, including its established flows. Keep
the supplied one-second bounds for the guard watchdog and the Nebula stop.
The margin also reserves time for
scheduling and stop propagation. Choose a refresh period that leaves the
margin available during normal operation.

Time-source loss alone leaves the receiver running while usable holdover
remains. When the guard stops the receiver, restore its approved time sources
and start Nebula again so the withdrawal startup checks run before it listens.
Inventory withdrawal recording remains usable while the receiver is down.
The gate checks the host clock used by stock Nebula. Measure the actual stop
times, including resume from suspend where applicable, and record traffic
outcomes in the [field worksheet](../../docs/pilot-field-acceptance.md#record-the-measured-two-site-outage).

Install the [publisher time unit](systemd/prudent-nebula-publisher-time.service)
and put the approved `[authenticated_time]` policy in
`/etc/prudent-nebula-publisher/time.toml`. The withdrawal publisher starts
that service and defaults to its private
`/run/prudent-nebula-publisher-time/time.sock` socket. Set
`NEBULA_AUTHORITY_TIME_SOCKET` in `publisher.env` to select a different
private socket. Use the same Linux time namespace as the
publisher. A separate publishing account can run `serve-time` with the
approved public time policy and its own private socket. Keep the issuer's
offer-creation socket under the issuer account. The publisher passes the
time socket to reconciliation. If usable time is unavailable, reconciliation
consults only previously authenticated withdrawals, skips source refresh,
and reports incomplete coverage. Publication can still carry confirmed
withdrawal markers. Pass `--authority-time-socket` to set the socket for an
individual publishing run.


## Recover a restored Nebula receiver offline

If the receiver configuration and its separate continuity directory both
came from backup, keep Nebula and its sync timer stopped. On a trusted
console obtain the current, complete signed withdrawal publication and its
approved SHA-256 digest independently of the backup. Use the provisioned
deployment and publisher pin. Run the command as the receiver account.

```sh
python3 -B /usr/local/lib/prudent-nebula/nebula-receiver-apply.py \
  --config-dir /etc/nebula --continuity-dir /var/lib/prudent-nebula/withdrawals \
  recover-signed --snapshot "$approved_snapshot" --expected-sha256 "$approved_digest" \
  --prudent-meshd "$prudent_meshd" --publisher "$publisher_pin" --deployment "$deployment_id"
```

If the independent state file is absent, provision its private directory if
needed and add `--state-lost` to the same command. This option requires a
complete signed publication and refuses to replace any existing state file.
Preserve the surviving configuration fragment. Recovery checks that the
approved publication includes every deny that still appears there.

A successful command stages the target with reload pending and clears the
restored acknowledgement. It leaves the configuration fragment for
`prepare-start` to install before Nebula listens. Start through the configured
startup hook, then confirm denied and retained traffic and collect a fresh live
reload acknowledgement. A failed publisher fetch can still reload the staged
target while reporting the fetch failure. If the approved publication or digest
is unavailable, keep the receiver stopped and resolve the record with the
Site operator.

## Check a complete set of Nebula receiver acknowledgements

Assign each expected receiver a short synthetic label before the drill.
Generate one new random collection ID at the start of each fleet check,
including after any restart or restore. Use that same ID on every receiver
through an authenticated operator channel or at the local console. Run the
receiver command once on each receiver with its assigned label. Keep the
receipt files in the restricted operator record.

```sh
collection_id=$(python3 -c 'import secrets; print(secrets.token_hex(32))')

sudo -u "$nebula_account" python3 -B /usr/local/lib/prudent-nebula/nebula-receiver-apply.py \
  --config-dir /etc/nebula --continuity-dir /var/lib/prudent-nebula/withdrawals \
  status --receipt site-a --collection-id "$collection_id" > site-a.json

python3 -B ./scripts/nebula-check-acknowledgements.py \
  --snapshot "$approved_snapshot" --deployment "$deployment_id" \
  --publisher "$publisher_pin" --prudent-meshd "$prudent_meshd" \
  --collection-id "$collection_id" \
  --expect-receiver site-a --expect-receiver site-b \
  --receipt site-a=site-a.json --receipt site-b=site-b.json
```

The collector verifies the signed publication against the pinned deployment
and compares each receipt to its exact inventory and publisher binding. It
exits unsuccessfully for a missing, pending, mismatched, or incomplete
receipt. A receipt from an earlier collection fails even when the inventory
is unchanged. Receipts describe the retained target and reload
acknowledgement. Keep using an authenticated operator channel to verify
their origin and measure actual denial and unaffected traffic separately.
[Receiver runbook](../../docs/pilot-operator-runbook.md)

## Run an observation smoke

Prerequisites: Docker Compose, Python 3.10+, Bash and jq. From the repository root:

```sh
dev/federation-testbed/scripts/run-smoke.sh
```

The default run produces synthetic revokes at one per minute for one hour, stops
the chaos producer, allows the final 60-second observation window to drain and
collects a final report. The script exits successfully only for a complete
passing **observation** report. Success says `OBSERVATION SMOKE PASSED` and
`enforcement not measured`. Change duration/rate/threshold explicitly:

```sh
SMOKE_DURATION_SECS=300 CHAOS_RATE=2 dev/federation-testbed/scripts/run-smoke.sh
```

`run-7-day.sh` extends the same instrument to seven days. It is an observation
soak, not the real-consumer release gate. Neither command has been run as part
of ADR-0104; the CLI's regression fixtures use synthetic local logs.

## Inputs and correlation

`bootstrap.sh` creates `configs/site0` through `configs/site4`, a mock
100-member roster and `.shared/chaos.json`. Each Compose Site appends JSON tick
records to `.shared/site-logs/did_web_siteN.testbed.log`. The host-side
`chaos.sh` updates the shared revoked set and appends decisions to
`.shared/chaos.log`. No real federation chains, authoritative status feed or
application traffic are exercised.

`measure.sh` invokes the stdlib-only `scripts/measure.py`. One-shot exits:

- **0:** complete passing poller observations;
- **1:** incomplete coverage, rejected input, no events or failed latency target;
- **2:** configuration/output failure.

Always require both a successful exit and `observation_gate_pass: true` from
that invocation. An unwritable report destination cannot invalidate an old file;
its failed invocation is never a success. The summary is atomically replaced;
a collection-incomplete marker invalidates an earlier success before reading.
There is one report writer in the smoke. Do not run an additional writer against
the same report paths.

`measure.sh --watch` retries every 60 seconds, including after a failed sample.
For a different topology set `EXPECTED_SITES` to comma-separated Site DIDs:

```sh
EXPECTED_SITES=did:web:site0.testbed,did:web:site1.testbed \
  dev/federation-testbed/scripts/measure.sh
```

The default expected roster is **all five Compose Sites**. It is never inferred
from logs present. `CHAOS_LOG`, `SITE_LOGS_DIR`, `OUT_RECORDS`, `OUT_P95` and
`P95_TARGET_MS` can override paths/threshold. The old `SITE_LOG_GLOB` inference
and generic `gate_pass` field are removed.

Only the JSON `revoked_this_tick` field counts as observation. Match its first
timestamp at or after an effective revoke and strictly before the next restore.
Repeated revoke requests while already revoked count as no-ops. A later
restore/revoke needs a new observation; a prior match cannot satisfy it. A
restore that a Site never sees can therefore produce a missing observation,
which must not be hidden. Missing logs/outcomes, malformed/truncated JSON,
wrong-Site lines, clock regression and ambiguous same-time restore boundaries
fail the report. Inputs have explicit line/byte/count and retained-memory caps;
seven days at the default rate/cadence fit those caps.

The synthetic clocks are comparable host/container epoch clocks. The instrument
detects observed regressions but does not authenticate clocks, prove remote
ordering for equal-millisecond events or establish real federation latency.

## Outputs and evidence limits

`.shared/measurements.jsonl` includes every effective revoke/expected-Site pair,
with `outcome: observed` or `missing`; missing timestamps/latencies are null.
`.shared/p95.json` follows
[`observation.schema.json`](observation.schema.json). Its versioned summary has:

- `measurement: poller_observation`, `enforcement: not_measured`;
- expected Sites/events/pairs, observed/missing counts and missing Site names;
- input errors and a separate count of reported agent failures;
- nearest-rank p95 only when coverage is complete and inputs are valid;
- `observation_gate_pass`, requiring nonzero events, complete coverage, no input
  errors and p95 strictly below `target_ms` (default 60,000).

Agent failures remain visible even when poller observation succeeds. They do not
turn this report into projection or enforcement evidence. No output claims that
a consumer applied a configuration. The JSON Schema also describes the explicit
failed/incomplete report used when collection cannot produce a full summary.

Run the shell and CLI regression fixtures with Python 3.11 or newer. The fixtures run without Docker.

```sh
python3 -m unittest discover -s dev/federation-testbed/tests -v
```

CI runs these fixtures, including missing Sites/observations, stale prior
success, correlation, malformed data and p95 boundaries. It does not start
upstream consumers or replace their required traffic fixtures.

The Rust Tokio CI lane additionally builds the real example and runs
`check-example-observation.py --daemon target/release/examples/prudent-site-daemon`.
This launches the actual verifier-free mock-view daemon, waits for successful
projection, revokes a synthetic member, and feeds its original JSON output into
the measurement CLI. It covers the real emitter/reader contract and the emitted
Nebula removal intent; it still does not exercise an upstream consumer.

## Historical reports

`last-pass.txt`, `last-pass-p95.json` and `last-pass-measurements.jsonl` retain
their original contents. They were produced by the old parser and the
logging-only apply path. The old parser omitted missing Sites/observations and
used an unrestricted text match. Those artifacts establish neither complete
observation, actual consumer enforcement nor a seven-day release gate. They
have not been regenerated, relabeled as new runs or re-attested.

For a new observation run, archive the exact source commit, image ID, configured
expected roster, raw chaos/Site logs and both current outputs under a distinct
run directory. Label it **synthetic poller observation**. Failures must retain
missing outcomes and errors. For actual pilot/security readiness use the
consumer enforcement fixture and evidence requirements linked above.


## Disconnected SimpleX application control

The pilot scope compares Prudent networking with a plain LAN. This control
uses three isolated Linux network namespaces for two Chat clients and a
local SMP/XFTP relay. The control has no route out of the test LAN before or
after the exchange. It creates fresh synthetic profiles, exchanges a full
invitation, compares and verifies both contact codes, delivers text in both
directions and checks the downloaded 128 KiB file byte for byte. It discards
the chat databases, relay state and certificates on exit. The driver uses
the client automation API on each client's own loopback. The output contains
the measured outcomes without invitation links or contact codes.
[Proposed pilot scope](../../decisions/ADR-0085-trusted-community-pilot-scope.md)

Use Linux x86-64 with Python 3.11+, iproute2, OpenSSL and unprivileged user
and network namespaces. Stage the release assets before taking the test
environment offline. The script verifies their SHA-256 digests before use.
The published Chat v7.1.7 asset reports `v7.1.6.0` at runtime.
[Chat release](https://github.com/simplex-chat/simplex-chat/releases/tag/v7.1.7)
[SMP and XFTP releases](https://github.com/simplex-chat/simplexmq/releases/tag/v6.5.0)

```sh
mkdir -p /path/to/simplex-pilot-assets
gh release download v7.1.7 --repo simplex-chat/simplex-chat \
  --pattern simplex-chat-ubuntu-24_04-x86_64 --dir /path/to/simplex-pilot-assets
gh release download v6.5.0 --repo simplex-chat/simplexmq \
  --pattern smp-server-ubuntu-24_04-x86-64 --pattern xftp-server-ubuntu-24_04-x86-64 \
  --dir /path/to/simplex-pilot-assets
chmod u+x /path/to/simplex-pilot-assets/*-ubuntu-24_04-x86*
python3 -m venv /path/to/simplex-pilot-venv
/path/to/simplex-pilot-venv/bin/pip install 'websocket-client==1.9.0'
/path/to/simplex-pilot-venv/bin/python -B dev/federation-testbed/scripts/probe-simplex-local.py \
  --bin-dir /path/to/simplex-pilot-assets
```

With `--group-check`, the receiving client also checks that a second
contact's real verification code cannot verify the first contact. The
correct code must still verify before the group trial continues. This
checks that verification is specific to the conversation. It also creates two
private groups. The contact invited to only one group receives its messages
and can use verified direct chat. The app rejects joining the other group by
name, and no messages from that group reach the uninvited contact during the
eight-second observation. The same check uses two fresh contact identities
with the same displayed profile name. Both are verified independently and
send identical text to one group. The receiver matches each delivery's
group member identity to the corresponding verified direct contact.
The field drill
still checks the binding to witnessed human/device enrollment and the
operator and member workflow when a device or app key changes.

The LAN control and signed Nebula drill also inspect the relay files before
the recipient retrieves the attachment. They first require an actual queued
XFTP payload. They then check the SMP and XFTP logs, configuration and
on-disk state for the exact synthetic messages and byte samples from the
attachment. The receiver still verifies the complete file after retrieval.
The report counts inspected relay files and omits the messages and file
samples. This checks on-disk exposure in the selected configuration. It
leaves in-memory behavior, network metadata and field retention to the
independent review and field trial.

To exercise both relay retention checks, add
`--relay-expiry-check /usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1`
on Ubuntu x86-64 with the distribution's `libfaketime` package installed.
Supply only a trusted local library. The isolated lab advances one relay's
wall clock at a time and verifies the timestamp on each startup sweep.
Clients and the host stay on normal time. The Consumer evidence workflow
runs both checks. Use `--xftp-expiry-check` with the same path for XFTP alone.

For SMP, Alice sends a message while Bob is offline. After the sender
reports completion, Alice stops too. The pinned in-memory SMP server
saves pending messages on SIGINT. In a separate SIGTERM trial the queued
message was lost even though fresh delivery worked after restart.

The `smp_expiry` check exercises the 21-day startup policy with separate
batches of pending records for the same contact. At 20 simulated days the
relay must restore the records. At 22 days it must expire them all. After
each sweep the drill restores normal time, restarts both clients, checks
their contact code and delivers a fresh message. Bob must receive the
early queued text. The late text must remain absent through eight seconds
of observation after fresh delivery. After each simulated sweep the
`smp-server-messages.log.bak` file still matches the saved input byte for
byte, even when the active queue is empty. Treat backups as retained data.

The XFTP drill keeps the pinned server's 48-hour setting.
With the XFTP clock advanced 24 hours it
checks the queued chunks and downloads a 128 KiB attachment. At 50 hours
the payload directory must be empty. After restarting on normal time, the
second pending offer must return an explicit XFTP refusal without writing
attachment bytes. The same clients must then transfer a fresh file. The
report includes aggregate `xftp_expiry` results.

This exercises startup cleanup at two simulated ages. It leaves the precise
deletion deadline, unattended cleanup on a running service, metadata, backups
and client copies for the [Site retention trial](../../docs/pilot-field-acceptance.md#record-privacy-and-retention-at-each-site).

Use `--restart-check` to stop both local relays and the original clients. The
probe restarts from the same relay configuration and client database, checks
that the listeners actually stopped and that the relay identities and
correspondent code stay the same, then exchanges fresh text and verifies a
fresh file transfer. The namespace never has an internet route. The hosted
Consumer evidence job runs the restart and group checks together. This
exercise covers orderly local process restarts. The two-site drill also
needs powered physical links and recovery from unexpected interruption.

The LAN restart drill and the signed Nebula drill also exercise
`changed-app-key` from the field worksheet. A second, empty SimpleX database
runs alongside the original on the same network node with the same display
name. In the Nebula drill both use the same running tunnel and certificate.
Both endpoints must reject the previous contact code and verify the new
one before the probe sends text. The probe restarts both clients,
checks both contacts still have their own verified codes, and sends fresh
messages to each. The `changed_app_key.direct_ratchets` results cover send
and receive at both endpoints before and after restart.
This models a profile reset. The original profile stays online as a control.
The field trial still requires people to compare codes on their devices.

Use `--egress-check` on Linux with nftables to check where the pinned
clients and local relays attempt to send traffic. A separate isolated bridge
routes IPv4 and IPv6 through a local output guard with no uplink. The guard
allows the lab's SMP/XFTP traffic and local automation sockets. It blocks
other TCP and UDP traffic and records only packet counts. Synthetic IPv4
and IPv6 probes verify the counter on every node before the apps start.
The check observes initial connection, text and file delivery, an
eight-second relay outage with a retry to the configured relay, and
delivery of the queued message once the relay resumes. The count excludes
the synthetic guard controls. The field trial still checks real device
and OS behavior, including mobile notifications and resolver paths.

Use `--two-site-check` for a two-LAN rehearsal. Each bridge has two
SimpleX clients and local SMP/XFTP services. Cross-site participants pin the
partner XFTP relay for downloads while their local relay handles uploads.
There is one intersite link and no internet route. The probe checks cross-site
text and file delivery before cutting the link. A separate synthetic
attachment exercises storage integrity. The probe checks relay files for
plaintext markers, changes one fixture chunk in the relay's storage, and
requires the receiving client to report a digest mismatch and publish
no attachment bytes. Before cutting the link, the probe applies 90 ms of
delay, 5% packet loss, and an immediate-send gap of six packets on each
inter-Site interface with Linux netem. A numbered datagram control observes
delay, loss, and reordered arrivals in each direction. With the same queues
still in place, SimpleX delivers fresh text and byte-verified files both ways.
Use a Linux kernel with `sch_netem` for the two-Site check.
[Linux netem reference](https://man7.org/linux/man-pages/man8/tc-netem.8.html)

While the link is down, both LANs still exchange text
and verify a local file transfer. Both cross-site senders accept a synthetic
message and attachment. Each recipient has an eight-second observation
window for unexpected delivery. After reconnecting, both receivers must get
the pending text and verify the downloaded attachment bytes. A fresh reply
must use the existing correspondent code. The hosted Consumer evidence job
runs this rehearsal. Real mobile clients, independent Site authorities,
and physical connectivity and power remain field checks.

### SimpleX over Nebula with signed withdrawal

The routed relay integrity case uses two endpoints separate from the SMP and
XFTP host. The client behind the additional router keeps its pinned Nebula
identity and the lab verifies the remote contact at both ends. The clients
exchange synthetic messages and file data through the live relays. The test
inspects only relay-owned paths for the fixture plaintext, checks that the
receiver rejects a modified queued attachment without publishing bytes, and
verifies a healthy attachment in the reverse direction. The contact code
remains stable through both transfers.


The signed drill also checks ordinary dual-stack unicast independently of SimpleX.
Its v2 Nebula host certificates carry approved IPv4 and IPv6 overlay addresses.
The underlay remains IPv4. Linux endpoints send TCP echo traffic and UDP
datagrams to literal IPv4 and IPv6 addresses at each receiver. Both overlapping
certificates and a retained control must work before withdrawal. After each
receiver applies the signed withdrawal, established TCP streams on both
address families must stop carrying traffic. Both withdrawn certificates
must lose fresh TCP and UDP access on each address family. The lab repeats
fresh denial after restart and requires the retained control to deliver
on both transports at each checkpoint.
Physical dual-stack client and site configuration still need field evidence.

Use the same staged SimpleX assets and virtual environment for the live
Nebula drill. This adds nftables in the isolated Linux relay namespace.
The SMP and XFTP ports accept ingress only through Nebula and loopback.
The drill checks that the raw underlay cannot be used to reach those ports.
One enrolled Linux endpoint runs on a separate LAN behind a router. Nebula
and the SimpleX profile run on the enrolled endpoint, and the probe checks
the routed underlay path and the correspondent code on the endpoint. It cuts
the routed LAN link while the sender queues a message, checks that the
recipient does not observe delivery in five seconds, and verifies fresh
traffic for a retained device. After healing, the pending message and a
fresh reply must arrive using the same correspondent code. The signed
withdrawal and receiver restart checks then run against the same routed
endpoint. The routed client's egress guard allows the provisioned Nebula
peer addresses, the overlay relays, the local test API, and the isolated
traffic probes. IPv4 and IPv6 test packets to unapproved destinations must
hit its deny counter. The counter must then stay flat through link loss,
withdrawal, and restart. Only aggregate TCP and UDP counts are retained.
Before withdrawing network access, the probe checks the same
separation with an enrolled Nebula client and then exercises SimpleX group
removal twice. In each group the departing and retained members share a
display name. The owner checks that the two verified contacts each sent one
copy of the same text, then removes the routed member. The first removal
occurs online. In the second case, the routed member's link is down when
the owner removes it and the remaining members
exchange messages. After the link returns, the client receives the removal
notice. The probe stops that client, reopens its original database, and checks
that fresh group sends are still rejected and that no post-removal messages
arrive during the eight-second observation. The original direct contact code
and delivery are preserved, and the remaining members still exchange group
messages. Both recipients download the same synthetic attachment before
removal. A retained member then verifies a fresh 128 KiB attachment byte
for byte after online removal, during the routed link cut, and after the
removed client restarts. The removed client receives no matching attachment
offer during the eight-second watches after removal, reconnection, and
restart. The removed client still verifies a direct attachment of the
same size in each phase. The same-named retained profile runs on a
separate Nebula endpoint.

The signed Nebula drill queues two attachments on the XFTP relay while the
departing client is still admitted. It attempts one download after withdrawal
and the other after receiver restart. Each phase requires the retained client
to download a fresh, byte-verified control file. The lab observes no completed
download or destination payload bytes on the withdrawn client during each
eight-second window. This exercise covers files still on the relay at
withdrawal time.

After network withdrawal and CA retirement, a newly enrolled Linux device
joins with a fresh Prudent key set and a certificate issued by the current
Nebula CA. Both receivers grant it access while the retired device's
renewal certificate stays blocked. The new device uses a fresh SimpleX
profile with the old display name. The correspondent sees it as distinct
and unverified, rejects the old verification code, and verifies the new
one before exchanging text. A queued message addressed to the old contact
stays out of the new conversation during the eight-second observation.
The probe reopens both clients from the original databases, checks that the
verified contacts retain their separate identities, then exchanges fresh text
both ways. The replacement receives neither the earlier test item queued for
the old contact nor a fresh item addressed to that old contact during the
post-restart observation. The signed drill reports `direct_ratchets` under
`simplex`, `simplex.changed_app_key` and `simplex.replacement_after_withdrawal`
for the original, changed and replacement connections respectively.
The separate `simplex.active_contacts` samples cover two simultaneously
reachable clients with the same display name on different Nebula nodes.
The verifier rejects the original code for the new contact and verifies the
new code independently. The drill exchanges text with both clients, restarts
all three, and repeats the exchanges. It checks direct reply attribution,
contact and code continuity, and both clients' ratchet states. Only the
per-role ratchet outcomes appear in this section of the report.

These clients use synthetic lab credentials. The [device addition
trial](../../docs/pilot-field-acceptance.md#witness-a-second-active-device)
also requires the original device's signed approval, witnessed possession of
the new keys, and two concurrently current memberships.

These direct results say nothing about private-group ratchets.
The field trial still covers witnessed human and
device enrollment and the mobile app workflow.

```sh
/path/to/simplex-pilot-venv/bin/pip install 'PyYAML==6.0.3'
cargo build -p prudent-admission --features agent-nebula --example prudent-nebula-lab-authority
go -C crates/reference-impl-go test -mod=readonly -c -o "$PWD/target/prudent-nebula-go-witness" ./credentials
PRUDENT_NEBULA_GO_WITNESS="$PWD/target/prudent-nebula-go-witness" \
PRUDENT_NEBULA_LAB_BIN_DIR=/path/to/nebula-v1.12.0 \
PRUDENT_NEBULA_LAB_AUTHORITY="$PWD/target/debug/examples/prudent-nebula-lab-authority" \
PRUDENT_NEBULA_LAB_PYTHON=/path/to/simplex-pilot-venv/bin/python \
PRUDENT_SIMPLEX_LAB_BIN_DIR=/path/to/simplex-pilot-assets \
  cargo test -p prudent-mesh --features nebula-enrollment \
    --test nebula_withdrawals_cli --test nebula_enrollment_cli \
    -- --include-ignored --nocapture
```

The enrollment CLI test also sends an actual projected manifest directly to
the inventory signer. The pinned Nebula binary verifies the resulting host
certificate and reports the same device key, groups and approved address.
The certificate expires by the manifest's signed-status deadline. The test
records a withdrawal in the inventory, checks the actual certificate
fingerprint in the deny list, and verifies that the signer refuses the
same manifest while its original validity window is open. The Go witness
checks the same logged Member VC, checkpoint history, host authorizations,
signed status and both upstream certificates. It independently signs the
initial, rotation and withdrawal snapshots and checks exact equality with
the Rust publisher. The production receiver then loads the Go snapshots
and verifies traffic through both stock Nebula receivers.

The signed authority fixture uses three independent synthetic Site roots.
The two participating Sites sign reciprocal grants limited to `mesh.peer`.
The home verifier admits the partner member with its grant, denies a scope
outside the grant, and denies the third-Site member even though its credential
is valid at its own Site. The approved partner's certificates carry actual
application traffic before its issuer publishes a signed withdrawal. The
reverse grant is exercised by the second Site's verifier. Separate field
operators, production sources and a second issuing deployment still need
physical pilot evidence.

The withdrawn device and one retained device establish contacts before
withdrawal. The withdrawn device exchanges text and receives a verified file.
Before withdrawal, SimpleX rejects the retained contact's verification code
when used for the contact about to be withdrawn, then verifies the correct
code. After the first receiver applies the signed withdrawal and again after the
Nebula daemons restart, its SimpleX client still accepts a new message locally.
The intended recipient observes no delivery during each eight-second check,
while the retained device can exchange new messages in both directions.
The independent TCP checks verify rejection of fresh connections from both
overlapping certificates at both receivers. SimpleX contact state remains
on the devices, so restore or re-enrolment policy must account for messages
that a client has already queued.

The signed receiver drill verifies a federated member whose signed status
bucket expires after 25 seconds. The member credential and trust grant have
longer deadlines. Prudent projects the shorter status deadline into the
Nebula manifest. The inventory signer issues a certificate that expires
within two seconds before that deadline. Both receivers sustain established
traffic while the publisher is offline and the certificate is current. After
expiry, established traffic stops, fresh connections fail after receiver
restart, and the unexpired control still connects. The signer also refuses
to issue from the same manifest after the deadline. The pilot still needs to
approve the time policy and measure cutoff using the actual receivers.

A final CA rotation rehearsal renews a receiver certificate during the
overlap. Both receivers then remove the old CA while the old test client
certificate is still valid. The drill checks that active and fresh traffic
from the old certificate is denied, a previously blocklisted certificate
under the renewed CA stays denied, and an unexpired control keeps access.
After the old client receives a renewal certificate and trusts only the
new CA, it must establish a fresh tunnel to both receivers. The retained
SimpleX contact exchanges fresh messages after the cutoff.
[Nebula CA rotation](https://nebula.defined.net/docs/guides/rotating-certificate-authority/)

### SimpleX over native Prudent Mesh

The `--behind-gateways` run includes the same relay integrity case through
the native TUN interfaces. Both test clients sit behind separate gateways
and use the admitted node routes to the lab relays. The evidence covers
application encryption and integrity, with link encryption ending at each
native hop.


The native comparison starts three stock `prudent-meshd` processes with real
Linux kernel TUNs, operator-provisioned bootstrap lists, per-peer credential
recipient lists, and separate local histories. A synthetic issuer signs the
member credentials and status bucket. A separate lab log key signs the
checkpoint for the model log's detached receipts. The fixture uses the
daemon's real enrollment and status-verification paths with local inputs.

Use the staged SimpleX assets and virtual environment above. The test also
requires `/dev/net/tun`, iproute2, nftables, and unprivileged user, network and
mount namespaces. It supplies a relay hostname through a private mount of
`/etc/hosts` and confines SMP/XFTP to the native TUN and loopback.

```sh
cargo build -p prudent-mesh --features daemon,admission-trust \
  --bin prudent-meshd --example prudent-native-lab-authority
/path/to/simplex-pilot-venv/bin/python -B dev/federation-testbed/scripts/probe-simplex-native.py \
  --bin-dir /path/to/simplex-pilot-assets \
  --daemon target/debug/prudent-meshd \
  --authority target/debug/examples/prudent-native-lab-authority
```

The script tests contact-code verification, text in both directions and a
128 KiB file. It also checks that a missing audience prevents startup, that
the same signed credentials are denied by a daemon expecting a different
audience, and that the approved configuration restores access. It then
publishes a signed status change and tests fresh TCP
denial and the same two eight-second SimpleX delivery checks used with Nebula.
The retained member must still exchange text after withdrawal and restart.
The comparison uses directly attached mesh nodes. Keep the client-behind-gateway,
physical two-site, mobile and live log tests as separate pilot gates.

For the client-behind-gateway comparison, add `--behind-gateways` to the same
command. Each SimpleX device sits on its own IPv6-only LAN, connected through
a separate Prudent gateway. Each gateway advertises only its LAN's /64 and its
fixture credential carries `mesh.federation`. The lab uses static routes and
the devices have no mesh keys or internet route.

The withdrawal applies to the enrolled gateway. It tests whether the LAN
behind that gateway loses its remote application path while the other LANs
continue to exchange messages. A deployment that needs to revoke one device
while leaving its shared LAN connected still needs a device-level control.

### Application group membership

Add `--group-check` to either the plain-LAN or native SimpleX command. The
drill creates a three-member group and verifies delivery to every
member before the owner removes one member. Both recipients download and
verify a group attachment before removal. The removed client's group send
must then be rejected, and the retained members must exchange fresh group
messages and verify a new 128 KiB group attachment. The probe watches for
either a fresh message or an attachment offer on the removed client for
eight seconds.

The removed client still exchanges direct messages and downloads a verified
direct attachment through the same relays after removal. The probe uses synthetic
profiles and records outcomes without message bodies or contact codes. The
native probe checks group removal before its separate signed-network
withdrawal. The group check does not measure removal of previously delivered
content or a field operator's device recovery workflow.
[Upstream group commands](https://simplex.chat/docs/cli.html#groups)

### Temporary loss of a gateway's upstream link

Use `--behind-gateways --partition-check` with the native command. The drill
takes down one gateway's upstream interface while leaving its client LAN
link up. A local ping still reaches the isolated gateway, and the connected
LANs continue their SimpleX exchange. The isolated client's relay connection
fails and its new message is accepted locally. The recipient watches for
early delivery for eight seconds.

The probe restores the link, then requires fresh relay access, delivery of
that same queued message, and a new reply over the existing contacts. The
daemon, relay and clients keep running throughout this phase. The trial uses
one virtual gateway link and pre-provisioned peers. Longer partitions,
stable-root reconvergence, and local service at both physical sites need
their own evidence.

### HTTPS status outages and receiver restart

Add `--https-status` to the native command. This starts a local TLS publisher
on an additional isolated underlay node and sets `status_source = "https"`
on the stock daemons. The test uses OpenSSL to create a throwaway CA and
server certificate. The CA bundle is local to each test daemon process.
The configured snapshot supplies the expected issuer, canonical URL, and
bucket identity. The publisher serves a separate issuer-signed status object.

The lab starts with the source returning HTTP 503 and requires cold peers
to deny relay access. It restores HTTPS, establishes the contacts, makes
the source unavailable again while current signed status is retained, then
checks bidirectional chat. Next it publishes the signed withdrawal via HTTPS
while preserving the original catalogue on disk. Both fresh-access denial and
retained-client messaging must still hold after restarting the daemons with
the source unavailable. The previously retained status remains within its
signed validity during the trial.

Use `--status-expiry-check` for a longer HTTPS outage. This option enables
`--https-status` and runs before the audience and withdrawal checks. It
works directly and with `--behind-gateways`. Run checkpoint drills separately
so their timing does not consume the short status window.

The initial signed bucket expires after 150 seconds. All three members
share it and their credentials last an hour. The probe requires working
chat during the outage before the deadline, then checks fresh SMP and XFTP
connections from both remote clients after expiry. It sends a message in
an established conversation and watches for delivery for eight seconds.
It restarts the sender's daemon with the same history, serves the expired
bytes again, requires an HTTP 200 to that node, and repeats the access and
delivery checks. It then publishes a newer signed bucket without changing
the configured catalogue. Both remote clients must reach both ports, and
the queued message and a fresh reply must arrive.

This exercise uses the lab clock and a pinned local model checkpoint.
The observations bound delivery during the sampled windows. They do not
measure the precise cutoff instant or establish field clock continuity.
[HTTPS catalogue decision](../../decisions/ADR-0126-https-status-catalogue-refresh.md)

Add `--checkpoint-check` to the native command to include a tiled HTTPS
checkpoint advance. This also enables the HTTPS status exercise. The model
log starts with the three member receipts and appends a fourth synthetic
entry. The stock `refresh-checkpoint-history` command checks the signed head
and obtains the four-entry C2SP partial tile over TLS.

The test first withholds that tile and checks that the growth fails and
the old floor remains. It then makes the tile available, verifies that all
three histories advance, and checks that rereading either unchanged head
preserves its original observation time. After restart, the retained
member still uses its original receipt from the earlier, consistent head.
This test uses the normal operator command against an isolated model.
Production Rekor operation and a real deployment's log governance remain
separate checks.

Use `--scheduled-checkpoint-check` in place of `--checkpoint-check` to
exercise the daemon's background worker. The lab configures a fixed
60-second interval through the stock daemon configuration. The test
checks that the first request waits, withholds the consistency tile for
the first attempt, and then lets the worker recover on its next attempt.
A third attempt re-reads the unchanged head and must preserve its
original observation. The test takes several minutes because it uses
the actual daemon timer.
