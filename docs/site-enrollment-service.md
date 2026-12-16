# Run the Site enrollment service

`prudent-enrollmentd` is the Site operator's issuer for witnessed mobile
enrollment. It reads the configured Site signing keys, the operator selects a
status-list slot for each witnessed device, and the service logs the issued
credential through the configured Rekor endpoint. The phone independently
verifies its credential, including the status and checkpoint evidence.

## Configure one issuer

Build and install the binary on the Site's issuer host.

```sh
cargo build --release --locked -p prudent-admission --features enrollment-service \
  --bin prudent-enrollmentd
```

Use the Site's approved signing host and signing account. The account needs
access to the active Site's four private key files. Use a protected absolute
key directory, a persistent private slot directory, and a separate private
runtime directory for the operator socket. The binary accepts those
directories with mode `0700`. Give the HTTPS proxy group access only to the
wallet socket directory. On Linux a setgid directory with mode `2750` can
provide that access. The service creates the wallet socket with mode `0660`
and the operator socket with mode `0600`.

```toml
issuer_did = "did:web:site.example"
issuer_url = "https://site.example/enroll/"
admission_audience = "<approved deployment ID as 64 hexadecimal characters>"
site_keys = "/etc/prudent/site-keys"
wallet_socket = "/run/prudent-wallet/wallet.sock"
admin_socket = "/run/prudent-operator/admin.sock"
slot_directory = "/var/lib/prudent-enrollment/slots"
member_scope = "mesh.peer"
member_validity_hours = 24
status_url = "https://site.example/status/0.cbor"
status_bucket = 0
status_capacity = 131072
status_snapshot = "/etc/prudent/enrollment-status.cbor"
status_history = "/var/lib/prudent-enrollment/status.sqlite"
status_history_id = "<printed store_id>"
log_submit_url = "https://log.example/api/v2/log/entries"
log_tls_root_der = "/etc/prudent/log-tls-root.der"
log_origin = "log.example/site"
log_verifier_key = "<approved C2SP verifier key>"
```

Initialize the status history using the [protected history
procedure](status-history.md#first-initialization). Save the printed store ID
in the service configuration. Supply a current Site-signed bucket in the
admission snapshot and update that file by atomic replacement. Configure the
canonical URL, bucket number and capacity for the selected issuance list.

Configure a single Admission audience per issuer endpoint. For Nebula, use
the approved deployment ID, which is also the projection command's
`--deployment` value. Each new Member VC and its transparency commitment use
that audience. Generate a fresh enrollment recovery fingerprint for the
audience-bound configuration and re-enroll from approved offers at cutover.

Select an unused clear slot in an unfrozen bucket. The issuer verifies the
signed bucket and checks the slot before reserving it. It checks current
status again when exchanging the offer and before and after logging a
credential. Missing, expired or rolled-back status stops issuance. A
temporary status failure after logging leaves the same request available
for retry within its existing deadlines. Preserve the slot directory and
status history in the Site's protected backups. A reserved slot remains
reserved after a failed offer or service restart.

Set `status_max_age_ms` to the approved retained authority age for issuance.
The service requires the full current-time interval to precede both the
bucket's signed expiry and its signed issue time plus this limit. It uses
that ceiling at slot allocation, token exchange and credential release.
Re-fetching unchanged status, including after restart, leaves its age
unchanged. A fresh publication can support a later retry while the original
offer or token remains valid. With this setting omitted, the signed bucket
expiry remains in force.

The status history and private slot directory form one issuer recovery set.
Capture their [enrollment state fingerprint](status-history.md#check-status-history-during-supervised-recovery)
with the service stopped and keep it outside the backup. During supervised
restore, require the recorded value on startup before accepting another offer.
The check covers the reserved slots even when their status bits are clear.

To refresh this bucket directly from its configured HTTPS URL, replace
`status_snapshot` with an absolute TLS root path:

```toml
status_tls_root_der = "/etc/prudent/status-tls-root.der"
```

The service uses that root for background HTTPS requests to the configured
bucket URL. The first refresh starts at startup. Subsequent refreshes start
15 seconds after each request finishes. If authenticated time is configured
and unavailable when a refresh is due, the service checks the local clock
once per second until it has a usable interval. It makes no HTTPS request
while waiting. The status provider still checks the time before requesting
the bucket and before retaining a publication.

Offers, token exchange, and credential issuance read the
protected local history. The service authenticates each publication with the
Site's pinned signing key and checks the configured bucket identity before
updating history. During an outage, existing signed observations are usable
until the earlier of their signed expiry and the configured age limit. A cold
start with no current retained observation can serve the sockets, but issuance
waits for an authenticated publication. Configure one status source. Logs report
transitions in source availability without including the publication URL, slot,
or device.

Set `max_clock_deviation_ms` to the positive allowance approved for the
Site host to check clock continuity. The service compares each wall-clock
observation with elapsed time from the original process anchor. Timing
disagreement pauses new offers, token exchange, credential release, and
adoption of new HTTPS status observations. Correcting the clock can resume
an operation within its original deadlines. The guard covers changes
observed by a running process. Startup and recovery still require an
independently approved time source, and suspend behavior depends on the
platform. See the [Rust monotonic clock reference](https://doc.rust-lang.org/std/time/struct.Instant.html).

For authenticated enrollment time on Linux, configure three independently
operated Roughtime v1 servers and remove `max_clock_deviation_ms`. Use their
approved TCP addresses and hex-encoded Ed25519 public keys. Replace the
documentation addresses and examples below with the Site's approved values.

```toml
[authenticated_time]
refresh_ms = 10000
max_round_trip_ms = 500
max_radius_seconds = 2
max_holdover_ms = 60000
max_uncertainty_ms = 6000
max_drift_ppm = 100

[[authenticated_time.servers]]
tcp_address = "192.0.2.10:5319"
public_key = "<first approved Ed25519 public key>"

[[authenticated_time.servers]]
tcp_address = "198.51.100.10:5319"
public_key = "<second approved Ed25519 public key>"

[[authenticated_time.servers]]
tcp_address = "203.0.113.10:5319"
public_key = "<third approved Ed25519 public key>"
```

The issuer waits for a complete authenticated measurement after each restart.
It can continue using a recent measurement through source loss within the
configured age and uncertainty bounds, using a suspend-inclusive elapsed
clock. After the bounds are exceeded, offers, token exchange, credential
release, and new status adoption stop until authenticated time returns.
The poller contacts only the configured addresses, retries failed measurements
with backoff, and logs local failure and recovery without sending reports.
HTTPS certificate validation continues to use the host clock. Keep the host
clock maintained for TLS even when enrollment time is authenticated.

Start `prudent-enrollmentd serve --config /etc/prudent/enrollment.toml` under
the Site operator account. Have the service supervisor own the socket paths
and clear stale sockets only after it has confirmed the process has exited.
Outstanding offers and tokens live in process memory. A restart invalidates
them and leaves the status-slot reservations intact.
When bringing back a restored status database, start with the
[independently retained status fingerprint](status-history.md#check-status-history-during-supervised-recovery).

### Check routine issuer diagnostics

During the synthetic enrollment drill, check both streams from the running
`prudent-enrollmentd serve` process. The issuer writes no routine stdout.
File-backed status checks run silently. HTTPS status polling reports
unavailability and recovery on stderr. Authenticated time polling reports
recovery or a fixed failure reason, including clock regression and
contradictory measurement order. Keep these events local. The supervisor
can still associate them with the host and event time.

Exercise a successful offer and redemption, an unavailable status source,
recovery, and restart. Confirm the outage and recovery messages appear
when using HTTPS refresh. Reject unexpected fields, including device IDs,
URLs, observation bounds, offer codes and tokens. A successful `offer`
writes the private output file silently. A refused operator HTTP request
reports the status code. Check the [explicit inspection report](status-history.md#inspect-a-retained-status-observation)
separately. Its generation, three times and freeze flag belong to the
operator. Restrict access to configuration errors and recovery reports too.

Check the actual supervisor, reverse proxy, command history and backup
destinations at each Site. Command arguments can include device identifiers.
Keep captures restricted and delete them within the approved retention
period. Record only the outcome and evidence reference in the field
worksheet. The local regression runs the stock issuer with synthetic inputs.

```sh
cargo test --locked -p prudent-admission --features enrollment-service --test enrollment_service
```

## Publish only the wallet routes over HTTPS

Use the Site certificate and a dedicated HTTPS reverse proxy. Route the two
wallet requests to the wallet socket after removing the issuer URL prefix.
The operator socket stays local. Omit access logging of wallet requests and
restrict the service to the approved enrollment network.

```caddyfile
site.example {
    tls /etc/prudent/tls/issuer-chain.pem /etc/prudent/tls/issuer-key.pem
    @wallet path /enroll/token /enroll/credential
    handle @wallet {
        uri strip_prefix /enroll
        reverse_proxy unix//run/prudent-wallet/wallet.sock
    }
    respond 404
}
```

The [Caddy reverse proxy reference](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
describes Unix socket upstreams. Configure the phone's issuer base URL with
the same `/enroll/` prefix and the independently approved issuer TLS root.

## Create a witnessed offer

Verify the phone holder in person and compare the full device thumbprint. As
the Site operator, write the offer to a fresh file in a private directory.
The optional PIN file contains six to 64 decimal digits. Deliver the PIN
through a separate private channel.

```sh
prudent-enrollmentd offer \
  --admin-socket /run/prudent-operator/admin.sock \
  --witnessed-device "$full_device_thumbprint" \
  --status-index "$reserved_for_this_issue" \
  --pin-file "$private_pin_file" \
  --out "$new_private_offer_json"
```

The offer is a one-time secret with a ten-minute lifetime. Send it through
the approved private channel and import it into the phone's enrollment app.
After independent verification, the phone exports the logged member
credential and the separate Nebula host authorization for the normal operator
issuance flow. Convert the exported member bundle to the stock operator
presentation before projecting it.

Obtain the [current issuer Delta approval](delta-revocation.md#witnessed-nebula-enrollment)
independently for every projection, including after recovery. Use the
approved candidate's `retained_authority_max_age_ms` for each required
status and the issuer's Delta approval. This example
assumes an explicitly approved empty set. For active Deltas add one
`--delta FILE` per logged bundle in issuer order to the projection command.

```sh
prudent-meshd build-credential-presentation --member "$phone_credential" \
  --out "$new_private_presentation"
prudent-meshd project-nebula-enrollment --config "$issuer_admission_config" \
  --presentation "$new_private_presentation" --witnessed-device "$full_device_thumbprint" \
  --status-max-age-ms "$retained_authority_max_age_ms" \
  --expected-delta-fingerprint "$approved_delta_fingerprint" \
  --delta-issued-at-ms "$delta_start" --delta-valid-until-ms "$delta_end" \
  --deployment "$deployment_id" --withdrawal-record "$private_withdrawal_record" \
  --host-key-authorization "$phone_host_authorization" --out "$new_private_manifest"
```

When the issuer uses authenticated time, add
`--authority-time-socket /run/prudent-operator/admin.sock` to
`project-nebula-enrollment`. Run the operator command in the same Linux
time namespace as the issuer. The private socket supplies the original
observation and its remaining authority. Projection stops if the socket is
unavailable or the observation expires before publication. After switching
clock sources, the earliest authenticated time must reach the retained
status and checkpoint floors before projection resumes. The command
does not contact the time servers.

Pass the same `--authority-time-socket` option before the inventory command's
`init`, `issue`, or `reconciliation-roster` subcommand. For an operator job
that invokes these commands together, set `NEBULA_AUTHORITY_TIME_SOCKET`
to that socket path. Issuance stops if the observation is unavailable,
its earliest time is below the retained signer floor, or its latest time
reaches the certificate's expiry. Nebula still stamps the certificate with
its host clock, so the signer requires that clock to agree with the
authenticated bounds and checks the resulting signed times. Inventory
withdrawal recording remains available when time is unavailable. Running
Nebula receivers still use their local clocks.

### Publish authenticated time on a receiver host

Run the time-only mode on a Linux receiver that needs a local authenticated
observation. Its TOML file contains only the `[authenticated_time]` table
and the three approved server entries shown above. It uses the same polling,
holdover and uncertainty checks as the Site service. This mode needs no Site
keys, credential stores or enrollment sockets.

```sh
prudent-enrollmentd serve-time \
  --config /etc/prudent/receiver-time.toml \
  --socket /run/prudent-receiver-time/time.sock
```

Create the socket directory with mode `0700` for the local account that will
read the observation. The socket is mode `0600` and serves `GET /authority-time`.
The endpoint is unavailable until the host obtains a usable observation. A
consumer in the same Linux time namespace can project the original observation
until its holdover or uncertainty limit is reached. Install the
[receiver time units](../dev/federation-testbed/README.md#require-authenticated-time-on-receivers)
to gate Nebula startup. The guard requires the host clock to stay within
current authenticated time without any observed backward step, and it
reserves the shutdown margin from the current observation.

The Go reference consumer uses `roughtime.LoadOperatorTime` on Linux and
checks the original time namespace, observation age, uncertainty and shutdown
margin. Both consumers use the host's suspend-inclusive boot clock. A newly
started consumer reads the live socket, and a restarted publisher obtains
fresh signed time from its configured authorities before serving an anchor.

The conformance drill starts the stock time service against synthetic signed
time authorities and reads its socket from Rust and Go. It exercises the
original holdover window, an injected suspend-inclusive clock gap and
publisher restart with the authorities unavailable and then restored.

Witnessed Nebula projection first checks that the presented keys match the
witnessed device and that those keys authorize the Nebula host key for the
selected deployment. A missing, invalid, or wrongly scoped proof stops
projection before it contacts the status, checkpoint, or federation sources.
Issuance still requires current membership and authority evidence.

Before refreshing HTTPS status, projection verifies the membership signature
and any issuer chain against the locally trusted Site roots. Projection then
refreshes the complete configured catalogue without sending the credential's
status slot. The verifier checks the signed, current publication for each
member and federation status reference. Projection also requires a successful observation
for every bucket the decision consumed in that sweep. If a required bucket
was unavailable, projection stops before requesting checkpoint or federation
evidence, even if retained status is current. An unrelated unavailable bucket
does not prevent projection.

For the selected pilot, set `--status-max-age-ms` to the approved retained
authority age. Measure the limit from the earliest of the required
status buckets’ signed issue times and the issuer’s Delta approval start,
including for an empty set. Every signed expiry and the approval end
still apply. Re-fetching the same publication does not restart its age.
Projection denies an enrollment at the limit and carries the resulting
earlier deadline into the certificate manifest. Use a separate local
certificate lifetime cap if the deployment calls for a shorter lifetime.

With HTTPS checkpoint refresh enabled, witnessed Nebula projection checks
the credentials, statuses and receipt paths before requesting checkpoint
evidence. It checks the Member receipt and every applicable trust link and
Group receipt against one current signed log head. If a receipt predates the
retained history, projection checks its consistency proof using public hash
tiles from the configured mirror. The mirror receives the checkpoint and
tile requests and sees their timing. It receives no credential, leaf index,
or subject identifier. The recovered proofs stay in the current verification,
and every receipt must succeed before projection produces an output. A status
renewal received during checkpoint retrieval cannot extend the deadline
already established for that projection.

For federated enrollment, pass `--federation-publication-site did:web:<host>`
for each approved trust-link issuer. Projection confirms each presented
link against its issuer's current publication over same-origin HTTPS.
An unavailable publication or missing link prevents issuance. The issuing
Sites receive requests for their DID documents and bundles and can observe
their timing. The requests contain no member credential or device
identifier. Direct enrollment needs no publication flags.

Record device replacement and actual network acceptance using the
[pilot operator runbook](pilot-operator-runbook.md#qualify-the-phone-enrollment-path).

### Authorize an additional device

The existing device signs its approval for the full new device thumbprint,
the exact unused status slot and the configured deployment. Use the
[device addition claim](scoped-identity-wire.md#adding-a-device-at-one-site)
and keep the approving device's private keys on that device. The Site
operator witnesses the second device and receives the signed approval
alongside the existing device's logged Member VC through the private channel.

On iOS or Android, open the enrolled phone's verified wallet and choose
**Approve another device**. Compare the complete thumbprint on the new phone
in person and enter the unused slot supplied by the Site witness. The wallet
takes the status bucket and URL from its saved signed credential. Save the
signed approval and give it to your witness through the same private channel
as the exported member credential. The new phone's seed is generated on that
phone and the approving phone keeps its own seed in its platform key store.
The approval can be signed offline. The Site checks current membership
before accepting it.

With the existing device's local key directory, run the approval command on
that device. It reads the exact current credential and writes a private
approval file for the Site operator.

```sh
prudent-enrollmentd approve-device-addition --member "$old_member_credential" \
  --device-keys "$local_device_keys" --audience "$deployment_id" \
  --new-device "$new_device_thumbprint" --status-url "$status_url" \
  --status-bucket "$status_bucket" --status-index "$unused_slot" \
  --out "$private_signed_approval"
```

Set `device_addition_checkpoint_history` in the Site service config to an
existing authenticated checkpoint-history file for that Site's configured
log. Keep it current through the operator's authenticated checkpoint
procedure. Use the private enrollment socket to issue the offer.

```sh
prudent-enrollmentd offer --admin-socket "$admin_socket" \
  --witnessed-device "$new_device_thumbprint" --status-index "$unused_slot" \
  --approving-credential "$old_member_credential" \
  --addition-approval "$private_signed_approval" --out "$private_offer"
```

The new device uses the same wallet enrollment path as other witnessed
devices. The approving device must remain authorized until the response
is released. The issued credential has separate status. Repeat the
application's correspondent verification for the new device.

### Rotate a witnessed device

On the enrolled phone, open the verified wallet and choose **Approve device
rotation**. Compare the fresh device's full thumbprint with the witness and
enter the unused slot supplied by the Site. Save the rotation approval and
give it to the witness with the exported member credential over the approved
private channel. The existing phone keeps its private keys. On a desktop,
run `prudent-enrollmentd approve-device-rotation` with the same arguments as
the addition signer above.

Prepare the rotation while the old signed membership and approval are
current. Use an authenticated checkpoint history as for device addition.

```sh
prudent-enrollmentd prepare-device-rotation --admin-socket "$admin_socket" \
  --witnessed-device "$new_device_thumbprint" --status-index "$unused_slot" \
  --approving-credential "$old_member_credential" \
  --rotation-approval "$private_signed_rotation"
```

Confirm withdrawal of every prior status slot using the selected Site's
signed status and confirm that consumers have enforced it. Complete the
rotation for the same device and reserved slot.

```sh
prudent-enrollmentd offer --admin-socket "$admin_socket" \
  --witnessed-device "$new_device_thumbprint" --status-index "$unused_slot" \
  --complete-rotation --out "$private_offer"
```

Keep the Site root and grant scope fixed through this procedure. The new
device must redeem the offer before the preparation's authority deadline,
which can be earlier than the approval's ten-minute maximum. It proves
possession of its own keys. The Site allows one release of the offer and
keeps the reservation across restart. A prepared rotation with an elapsed
deadline cannot issue an offer.

#### Recover an interrupted rotation

If no offer was committed, cancel the exact prepared rotation using the
witnessed successor thumbprint and its reserved slot.

```sh
prudent-enrollmentd cancel-device-rotation --admin-socket "$admin_socket" \
  --witnessed-device "$new_device_thumbprint" --status-index "$unused_slot"
```

Repeating the same cancellation succeeds. The Site retains the cancelled
slot and keys as unavailable. It releases the old device's successor
reservation without changing signed status. If the old credential is still
authorized, prepare a fresh rotation. If it was already withdrawn, use
witnessed replacement with independently generated keys and a fresh slot.

If the Site committed the offer, treat it as potentially delivered. Identify
the committed successor with the private reservation report. Publish and
confirm withdrawal of all slots for that successor, then use witnessed
replacement with fresh keys and a fresh slot. Use the committed successor as
the predecessor in the replacement command. This also covers a committed
offer whose response was lost. Keep the retired device's signed withdrawal
in effect and reverify the new correspondent on each application endpoint.

### Authorize a witnessed replacement

Stop the Site enrollment service before reading its private reservations.
Export the reserved slots for the exact old device thumbprint using the
selected issuer configuration. The output goes in an absolute directory
accessible only to the Site operator.

```sh
prudent-enrollmentd device-reservations --config /etc/prudent/enrollment.toml \
  --device "$old_device_thumbprint" --out "$private_reservation_report"
```

The report lists the configured bucket URL and number, the device's reserved
slots in numerical order, and whether a successor slot has already been
reserved. A device reserved through rotation also reports its state
(`prepared`, `committed`, or `cancelled`). Keep it in restricted Site records. It describes local reservations
and carries no status publication or proof of successful credential delivery.

Publish revocation for every listed slot and confirm withdrawal in the
selected consumers. Restart the enrollment service and witness the new
device with fresh local keys. Choose one listed slot as the predecessor
reference and add both replacement options to the existing offer command.

```sh
prudent-enrollmentd offer --admin-socket "$admin_socket" \
  --witnessed-device "$new_device_thumbprint" --status-index "$unused_slot" \
  --replaces-device "$old_device_thumbprint" --replaces-status-index "$old_slot" \
  --out "$private_offer"
```

Use the same Site, deployment and bucket for this operation. The Site needs
one current signed bucket publication withdrawing every reserved slot for
the old device in that deployment. It refuses a second successor even when
the request names another slot for the same device. All reservations survive
restart. Existing pre-release reservation formats require fresh provisioning in a
fresh bucket namespace. Keep the prior status publication
available for its existing credentials. If the device also enrolled under
other buckets or deployments, withdraw it there through their own authorities.
Repeat correspondent verification on each application endpoint. [Scoped replacement contract](scoped-identity-wire.md#witnessed-device-replacement-at-one-site)

### Stage a DID document companion

Run `prudent-enrollmentd sign-did-document --config site.toml --document did.json --out did.json.sig`
with the configured Site root keys. The command prints the SHA-256 of the
exact signed JSON and refuses to overwrite an existing output. Publish the
companion beside the unchanged body. Provision the approved revision digest
and current Site pin through the relying verifier's trusted configuration
before using the offline discovery API.
