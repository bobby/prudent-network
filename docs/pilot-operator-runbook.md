# Operator runbook for the two-site pilot

Use this procedure with the [field acceptance record](pilot-field-acceptance.md)
and synthetic profiles and files. Each Site operator completes the deployment
on their own equipment. The second operator repeats recovery from the written
record and compares observations before either Site signs off.
[Approved scope](../decisions/ADR-0085-trusted-community-pilot-scope.md)

## Stage and check the deployment

1. Record the pinned commit, release digests, installed versions and fallback
   versions. Run the [Consumer evidence workflow](../.github/workflows/consumer-evidence.yml)
   on the candidate commit. Keep binaries, configuration and recovery tools
   available on each local network before disconnecting any uplink.
2. Assign the LAN, the local DNS and the Nebula endpoint addresses. Record the
   expected SMP and XFTP endpoints on both sites, their allowed ingress paths,
   and the powered router, access point and relay at each site. Use local
   console access for the recovery operator.
3. Record who can issue admission credentials, operate the Nebula CA, sign the
   withdrawal publication, deploy a receiver and administer each relay. Give
   each service access to the keys and private state it needs. Keep member
   device and conversation keys on the devices. Record the issuer,
   log, status source and time policy per Site. Confirm that the issuing tool
   receives current manifests from the Site's approved admission agent.
4. Start with the single-authority control. For the federation run, establish
   the two independent Site roots out of band and approve the exact reciprocal
   peer scope. Record the local trust anchors, grants, expected issuer status
   and checkpoint sources. Confirm the application path for an approved
   partner and the expected denial for an unapproved authority before exposing
   pilot services to member devices.
   [Authority acceptance cases](pilot-field-acceptance.md#record-one-result-per-expected-receiver)

## Bring up the local services

- Set up the upstream SMP and XFTP relays under their dedicated service
  accounts. Save their identities, configurations and state using the
  approved backup procedure. Configure the site-local names and ports, and
  test reachability with public DNS unavailable.
  [SMP guide](https://simplex.chat/docs/server.html) · [XFTP guide](https://simplex.chat/docs/xftp-server.html)
- Configure Nebula with approved CA files, the enrolled device certificate,
  and the device-held key. Pre-provision the addresses required for local
  discovery. Apply relay port rules at every reachable ingress. Keep local
  console access while testing receiver changes.
  [Nebula PKI](https://nebula.defined.net/docs/config/pki/) · [Static host map](https://nebula.defined.net/docs/config/static-host-map/)
- Use a fresh SimpleX test profile per device. Set the approved SMP and XFTP
  endpoints, verify the queues and file relays actually used by the test
  contacts, disable public presets and push notifications, and check attempts
  to reach external destinations. Test foreground messages and file transfers
  on the enrolled devices.
  [SimpleX app settings](https://simplex.chat/docs/guide/app-settings.html) · [Notification settings](https://simplex.chat/docs/guide/notifications.html)

## Qualify the phone enrollment path

Mobile Nebula v0.12.0 can generate a Nebula host key in the manual Site
setup and share the public PEM. Keep that setup open until the certificate
is installed. Opening a new setup page generates another key. Install the
returned certificate against the original key using paste, file import or
QR where supported. The app checks that the certificate matches the
private key. Transfer only the host public key and the returned certificate
and CA material. Use the manual flow and the approved local endpoints.
[Pinned key generation](https://github.com/DefinedNet/mobile_nebula/blob/17f882a2b95b2f79cf97e05b5b36ac955f0cd5f5/lib/screens/siteConfig/site_config_screen.dart#L55-L61)
· [Pinned certificate exchange](https://github.com/DefinedNet/mobile_nebula/blob/17f882a2b95b2f79cf97e05b5b36ac955f0cd5f5/lib/screens/siteConfig/add_certificate_screen.dart#L99-L143)
· [Pinned key match check](https://github.com/DefinedNet/mobile_nebula/blob/17f882a2b95b2f79cf97e05b5b36ac955f0cd5f5/lib/screens/siteConfig/add_certificate_screen.dart#L259-L268)

Prudent separately requires the witnessed device's member keys to authorize
that exact Nebula public key for the approved deployment. The current
authorization command below is a desktop/server CLI. The pinned Mobile
Nebula flow only supplies the Nebula key and certificate exchange. Before
counting a phone as enrolled, demonstrate a same-device Prudent signer that
keeps the member keys on that phone. Send the signed enrollment evidence and host authorization to the issuer
through the approved private channel. Keep a phone with an unproven
signer in the plain-LAN control and mark its Nebula enrollment incomplete.
A router's own enrollment covers its network path. Every endpoint behind it
still needs its own witnessed identity and correspondent verification.
[Host key authorization](../decisions/ADR-0159-nebula-host-key-authorization.md)
· [Correspondent check](pilot-field-acceptance.md#verify-the-correspondent-at-the-device)
· [Mobile signer delivery #263](https://github.com/bobby/prudent-network/issues/263)

On each phone platform, record the installed app and embedded Nebula
versions, witness and sign one synthetic enrollment, and verify the
certificate import and reconnect after restart. Repeat with a replacement
key and certificate, then measure effective denial for the retired device
at every reachable ingress while its certificate remains valid. Approve
the phone setup only after actual delivery and denial are observed. A
[synthetic Android rehearsal](https://github.com/bobby/prudent-network/issues/263)
verified stock Mobile Nebula v0.12.0 certificate import and replacement
through the [Android enrollment app](../crates/prudent-mobile/platform/android/witness-app/README.md#witness-the-phone-and-authorize-its-vpn-key).
Both certificates survived app restarts. Physical phones, VPN traffic and
withdrawal at each receiver still need field verification.
[Pinned mobile backend](https://github.com/DefinedNet/mobile_nebula/blob/17f882a2b95b2f79cf97e05b5b36ac955f0cd5f5/nebula/mobileNebula.go#L486-L521)
· [Field acceptance](pilot-field-acceptance.md)

For witnessed mobile issuance, start the
[Site enrollment service](site-enrollment-service.md) and create the one-time
offer only after the witness compares the full device thumbprint.

Also exercise [approval of a second device](site-enrollment-service.md#authorize-an-additional-device)
on each phone platform. Use an existing verified wallet to sign for the new
phone's witnessed thumbprint and the unused slot supplied by the Site. Confirm
that both devices can enroll and that the added device completes its own
SimpleX correspondent verification. Record the outcome without retaining the
approval, thumbprints or contact codes in the field report.

## Exercise issuance and publication

Use a `prudent-meshd` build with `nebula-enrollment` and the approved
normal-mode admission configuration. Build the presentation from the
member's logged credential and any required trust and Group bundles.
Witness the device and record its full thumbprint independently of the
presentation. For HTTPS sources, the command verifies current refresh
results. For an operator-managed file source, prepare the current signed
status and checkpoint publications before executing it.

```sh
nebula-cert keygen -out-key "$device_nebula_key" -out-pub "$device_nebula_public_key"
prudent-meshd authorize-nebula-host-key --deployment "$deployment_id" \
  --member-keys-dir "$enrolled_device_keys" --nebula-public-key "$device_nebula_public_key" \
  --out "$host_key_authorization"
```

Generate and authorize the host key on the enrolled device and keep both
sets of private keys there. Transfer only the authorization and enrollment
presentation to the issuer. Use a separately generated host key for each
deployment. The issuer verifies both member signatures and can use the
authorization again for renewal with current membership only if the host
key stays the same. In the stock Android v0.12.0 **Replace certificate**
flow the app generated a new public key. Compare it with the previous
one. When it changes, repeat the witnessed host authorization and issue
against the new key. After confirming replacement access, follow
[host key retirement](#retire-the-old-nebula-host-key).
[Host key authorization](../decisions/ADR-0159-nebula-host-key-authorization.md)

Obtain the [current issuer Delta approval](delta-revocation.md#witnessed-nebula-enrollment)
independently for every projection, including after recovery. Set
`retained_authority_max_age_ms` from the approved candidate record. It
limits each required status bucket and the Delta approval independently.
This example assumes an explicitly approved empty set. For active Deltas add one
`--delta FILE` per logged bundle in issuer order to the projection command.

```sh
prudent-meshd project-nebula-enrollment --config "$issuer_config" \
  --presentation "$verified_evidence_input" --witnessed-device "$witnessed_thumbprint" \
  --status-max-age-ms "$retained_authority_max_age_ms" \
  --expected-delta-fingerprint "$approved_delta_fingerprint" \
  --delta-issued-at-ms "$delta_start" --delta-valid-until-ms "$delta_end" \
  --deployment "$deployment_id" --withdrawal-record "$private_enrollment_record" \
  --host-key-authorization "$host_key_authorization" --out "$new_private_manifest"
```

For federated enrollment, repeat `--federation-publication-site did:web:<host>`
for each approved Site that issued a link in the presented path. Each Site must
currently publish its link over HTTPS for projection to succeed. Direct
enrollment needs no publication flags.

Use the operator's private inventory and the resulting issuance manifest
for each witnessed device. Issue with the approved lifetime and address
assignment and install the certificate only after the issuing command succeeds.
Keep all original and renewal fingerprints in the inventory. Use the same
deployment ID for enrollment and reconciliation. For a pre-release trial
that used unscoped certificate names, retire that CA trust and reprovision
the enrollment and withdrawal records before using this profile. Run the contact
verification on the receiving device before recording a conversation as verified.
[Verified enrollment](../decisions/ADR-0156-verified-nebula-enrollment.md) · [Issuance commands](../dev/federation-testbed/README.md#operate-the-local-nebula-issuance-inventory) · [Correspondent check](pilot-field-acceptance.md#verify-the-correspondent-at-the-device)

Store each private withdrawal record as a `.json` file in the publisher's
protected enrollment directory alongside the issuance reference. Retain
the records for overlapping certificates and include them in protected
recovery custody. For each active issuance record, use the Site's
configured signed status source to reconcile withdrawals into the private
spool used by the inventory publisher.

```sh
prudent-meshd reconcile-nebula-withdrawal --config "$issuer_config" \
  --deployment "$deployment_id" --withdrawal-record "$private_enrollment_record" \
  --spool "$private_withdrawal_spool"
```

The command writes a marker only for an authenticated revoked reference.
Its report counts unavailable sources and invalid references, so review
those counts even when the command succeeds. A previously authenticated
denial can still produce a marker during an outage. Publish and apply the
resulting inventory changes using the receiver workflow below.
[Withdrawal records](../decisions/ADR-0157-nebula-enrollment-withdrawal-record.md)

The scheduled publisher uses the same deployment identifier to reconcile the
whole enrollment directory before consuming the spool. Check that it reports
zero missing credentials and no unavailable coverage. If a record is missing,
re-project it from verified enrollment evidence and repeat publication.
Verify any known withdrawals that published during the incomplete run.
[Publisher reconciliation](../decisions/ADR-0158-nebula-publisher-reconciliation.md)

Install the [unit templates](../dev/federation-testbed/systemd/) on their
assigned hosts and set their documented pins, environment files, paths and
service accounts. Initialize the independent receiver state and install the
Nebula startup drop-in. On a fresh receiver, stage the current signed
publication using the independently approved digest before first start. Install
the Caddy origin on the publisher host with its own service account, private
listener and approved receiver certificates. Set the receiver URL to its
private DNS name and verify that the name resolves from the local network
during an upstream DNS outage. The receiver uses the same Nebula directory
and account as its running daemon.
[Publisher and receiver setup](../dev/federation-testbed/README.md#schedule-publication-and-receiver-pulls-on-linux)

Create the initial signed publication before starting the publisher unit.
Start the services manually before enabling timers. Before trusting a
receiver acknowledgement, check its target generation, its last
acknowledged generation, and whether a reload remains pending.

```sh
# Publisher host
sudo systemctl start prudent-nebula-withdrawals-publish.service
sudo systemctl show prudent-nebula-withdrawals-publish.service -p Result -p ExecMainStatus
sudo systemctl start prudent-nebula-withdrawals-origin.service
sudo systemctl is-active prudent-nebula-withdrawals-origin.service

# Each Linux receiver host, with nebula_account set to the daemon's account
sudo systemctl start prudent-nebula-withdrawals-sync.service
sudo systemctl show prudent-nebula-withdrawals-sync.service -p Result -p ExecMainStatus
sudo -u "$nebula_account" python3 -B /usr/local/lib/prudent-nebula/nebula-receiver-apply.py \
  --config-dir /etc/nebula --continuity-dir /var/lib/prudent-nebula/withdrawals status
```

Generate a fresh collection ID and use it when requesting one receipt from
each expected receiver. Compare the set against the signed publication.
Start a new collection after a restart or restore. Keep the roster fixed
through the drill, including receivers that are unavailable.
[Receiver acknowledgement check](../dev/federation-testbed/README.md#check-a-complete-set-of-nebula-receiver-acknowledgements)

Record one timed traffic result per expected receiver. Measure new access
and established-session denial separately from the reload acknowledgement.
Keep an unaffected device as a control. Repeat after receiver restart and with both valid
certificates during a renewal overlap. Enable the origin service at boot and
the publisher and receiver timers only after the manual runs pass and the
cadence satisfies the approved denial budget.

## Retire the old Nebula host key

Verify access with the replacement key and certificate before selecting the
old certificate fingerprint for retirement. Record the decision and check
that the next signed publication blocks the old key at every affected
receiver. Check fresh and established traffic with both certificates.
Retain the resulting inventory backup separately.
[Host key retirement](../dev/federation-testbed/README.md#retire-a-host-key-after-rotation)

## Retire the old Nebula CA

Stage the approved new CA alongside the active CA before replacing host
certificates. Record each renewal in the issuance inventory and verify
reachability under the overlapping bundle. Rotate both receivers' own
certificates before removing the old CA from their trust. Preserve their
applied blocklists throughout the change.

Use an unexpired, synthetic old-CA-only client to measure established and
fresh access at each receiver after the cutoff. Check that the renewed
control can still transfer traffic and that a previously withdrawn client
with a current certificate remains denied. Confirm a fresh connection from
a client that trusts only the new CA. Track the separate Prudent Site root
and status authority changes in the field acceptance record.
[Nebula CA rotation](https://nebula.defined.net/docs/guides/rotating-certificate-authority/)

## Exercise outage and return to service

On a Linux native mesh receiver, put the same approved `[authenticated_time]`
server pins and holdover policy in the `prudent-meshd` TOML. With this section
configured, startup requires a signed time observation before it loads
admission authority. The daemon refreshes the observation independently of
peer traffic. Reconnect, installed-session deadlines, and withdrawal polling
use the authenticated interval. During a time-source outage the receiver can
use its current holdover until its original time or uncertainty limit. An
expired holdover stops new admission and ends time-bound sessions.

Checkpoint initialization, checkpoint advancement, and Site-root cutover use
the receiver's configured time policy. During source loss, use the history
fingerprint and inspection commands to compare retained state with the
independently saved floor. These reads remain available while fresh time is
unavailable.

1. Record a successful baseline on both sites. Disconnect the approved
   uplinks and cellular fallback while leaving local infrastructure powered.
   Test local delivery after a relay and endpoint restart. Record the status of
   messages for an unreachable site and check their fate after reconnection.
   Use the [outage worksheet](pilot-field-acceptance.md#record-the-measured-two-site-outage)
   to capture the shared disconnection interval, each Site's local connectivity
   and both clock uncertainty bounds.
2. Use an unexpired certificate as a control against a certificate that expires
   during publisher loss. Measure authorization and traffic outcomes against
   the approved time policy. Publish a withdrawal while one site is isolated.
   Keep the Site's local application path available when isolating its
   publisher link. Attempt a pull and record the fetch result, last applied
   generation, and observed access within the approved offline window.
   On reconnect, measure time to apply and time until established and fresh
   access are denied. Confirm unaffected local traffic at each stage.
   [Isolated receiver rehearsal](../dev/federation-testbed/README.md#verify-snapshots-distributed-between-hosts)
3. If delivery, effective denial, or correspondent verification fails, stop
   expanding the trial and preserve the last applied receiver blocklists.
   Keep observations for the second operator and reviewer in restricted
   storage. The [field record](pilot-field-acceptance.md) defines what to share.

## Restore or roll back

Stop the issuing workflow and publication timer while evaluating a candidate
restore. When restoring Prudent Mesh authority state for the lab comparison,
follow the [status history comparison](status-history.md#check-status-history-during-supervised-recovery)
and [checkpoint history comparison](status-history.md#verify-a-checkpoint-history-restore)
using the separately retained values. Preserve the existing signed
publication, each receiver's deny state, and all current device and relay
identity files. Keep the independent
receiver state outside the receiver configuration restore. Before bringing
Nebula up, its startup check must rebuild the managed fragment from that
current state. After restart, run the receiver sync and verify that the
retained generation has a live reload acknowledgement with no reload
pending. If the continuity directory was also restored or its state file
is missing, keep Nebula and its sync timer stopped. Use the independently retained current publication and
its approved digest to run the [offline receiver recovery](../dev/federation-testbed/README.md#recover-a-restored-nebula-receiver-offline)
procedure before first start. Retest a withdrawn device's fresh access and
the retained device's delivery. Compare the restored
inventory with the independently held reference and reconcile later
issuances and withdrawals before returning it to service. If the publisher
also lost its signed output, use the [publisher recovery options](../dev/federation-testbed/README.md#schedule-publication-and-receiver-pulls-on-linux)
with the separately approved publication and private inventory backup.
Supply an independently retained digest for each.
[Inventory restore commands](../dev/federation-testbed/README.md#rehearse-an-issuance-inventory-restore)

Have the second operator restore the chosen application and relay release
using the pinned versions and reviewed, compatible state. Recheck relay
identity and correspondent codes, effective denial for the withdrawn device,
and local messaging and file transfer for retained devices. Verify the signed
publication and each receiver's acknowledgement again before re-enabling
normal publication. Record any steps that required the original operator or
access to the internet and resolve those gaps before sign-off.
[Independent review and retest](independent-pilot-review.md)
