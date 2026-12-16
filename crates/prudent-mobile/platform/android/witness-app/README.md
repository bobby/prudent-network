# Android enrollment app

This app creates or opens the phone's Prudent identity, displays its full
thumbprint for an in-person witness, redeems the witnessed credential offer,
and verifies the returned credential against the approved Site sources. It
signs the stock Mobile Nebula app's public key for the approved deployment.
Both private key sets stay on the phone in their respective apps.

## Build and distribute the pilot APK

Install the [Android build prerequisites](../runtime-test/README.md#build-on-linux),
including the pinned D8 jar in `PRUDENT_ANDROID_R8_JAR`, plus CMake
and Python 3.10 or later. Use a signing key controlled by the Site
operator and retain it for updates. Prepare the wallet profile described
below. Pass the same deployment ID used by `project-nebula-enrollment` and
the Site issuer's `admission_audience` setting. The app uses that ID to verify
the credential and log commitment for new enrollments and saved responses.

```sh
PRUDENT_ANDROID_DEPLOYMENT="$deployment_id" \
PRUDENT_ANDROID_WALLET_PROFILE="$wallet_profile_directory" \
PRUDENT_ANDROID_KEYSTORE="$site_app_signing_keystore" \
PRUDENT_ANDROID_KEY_ALIAS="$site_app_signing_alias" \
  crates/prudent-mobile/platform/android/build-apk.sh witness-app arm64-v8a "$new_output_directory"
```

The signing tool prompts for the keystore password and verifies the resulting
`prudent-enrollment.apk`. Distribute the APK through the approved channel.
Compare the full deployment ID shown by the installed app with the operator
record. The app opens the identity and wallet histories for that deployment
only. Upgrades for the same deployment reuse that state. A deployment change
requires fresh witnessed enrollment against the new deployment. Retire the
previous credential through the Site's withdrawal process.

## Prepare the signed app profile

Create a directory that contains only the following profile inputs. The APK
bundles these public trust pins and initial observation stores. Keep issuer
private keys, witness offers, PINs, and member credentials outside the profile.

| File | Contents |
| --- | --- |
| `site.json` | Seven strings and the integer status age shown below. Replace each example with the approved Site value. |
| `site-ed25519.pub`, `site-mldsa.pub`, `site-x25519.pub`, `site-mlkem.pub` | Raw byte strings from the approved Site root public key artifact, in the matching algorithm files. |
| `issuer-tls-root.der`, `status-tls-root.der`, `log-tls-root.der` | One approved DER root certificate for each HTTPS service. |
| `status-catalogue.cbor` | Signed bucket catalogue from the configured Site. Its log ID must match the independent log pin. |
| `status-history.sqlite` | Initial status history created by `prudent-meshd init-status-history`. Copy the emitted store ID into `site.json`. |
| `checkpoint.sqlite` | Initial checkpoint history created by `prudent-meshd init-checkpoint-history` using the original trusted observation time. |

```json
{
  "issuer_did": "did:web:site.example",
  "issuer_url": "https://site.example/enroll/",
  "required_capability": "mesh.peer",
  "status_max_age_ms": 30000,
  "status_history_id": "<64 lowercase hexadecimal characters>",
  "log_origin": "log.example/pilot",
  "log_verifier_key": "<approved C2SP verifier key>",
  "log_tiles_url": "https://log.example/pilot/"
}
```

Set `status_max_age_ms` to the jointly approved `retained_authority_max_age_ms`
as an integer from 1 to 86,400,000. The example is illustrative. Missing
values stop packaging. Check **Maximum status age** on the installed app
against the approval before enrollment and after restart.

Follow the [history initialization procedure](../../../../../docs/status-history.md)
and close both databases before packaging. The app checks the bundled histories
before creating the first identity, then opens the app-private copies on later
runs. Upgrades preserve those copies. If a history is missing or damaged, use
the Site's recovery process. The APK has network access for offer redemption
and configured authority refresh. All enrollment network destinations come
from the signed profile. Use the [Site issuer service](../../../../../docs/site-enrollment-service.md)
to create witnessed offers and present the approved HTTPS wallet routes.

## Witness the phone and authorize its VPN key

1. Keep the Mobile Nebula manual Site setup open after it generates the host
   key. Stay on the original **Certificate** page. Starting a new setup
   generates a different key. Never share the private key.
2. With the witness present, open an existing Prudent identity or choose
   **Create identity with witness** for a fresh phone. The witness compares
   and records the full thumbprint shown on the device.
3. Save the witness's offer JSON to a private local location. Choose **Redeem
   witnessed offer**, select the JSON file, and enter the PIN if supplied.
   Choose **Verify credential**. If the Site sources are temporarily
   unavailable, retry verification. After an app restart, open the same
   identity to resume the saved response. The app holds one pending response
   in private storage outside backups. It restores the response into the current
   wallet and checks its device, Site and log binding before refreshing authority. A verified save clears the pending
   copy. Discard it explicitly to request a new offer.
4. Choose **Save verified member credential**. Return to Mobile Nebula,
   tap **Share Public Key** and select **Prudent Enrollment**. Choose
   **Open existing identity**, check the device and deployment again,
   then tap **Review shared Mobile Nebula key**. If the phone supports
   saving a public PEM locally, you can instead open Prudent Enrollment
   from the launcher and use **Authorize Mobile Nebula public key** to
   select that file. Avoid mail, cloud storage and other share targets.
5. Compare all 44 characters of the public key with the middle line shown
   by Mobile Nebula. Check the deployment against the approved Site record.
   Cancel if either differs or the original setup is gone. Choose **Authorize**
   and save the signed authorization. Send both artifacts to the operator
   through the approved private channel. Delete temporary local copies
   after the approved handoff.
6. The operator builds the normal credential presentation and runs
   `project-nebula-enrollment` with it, the signed host authorization, and the
   independently witnessed thumbprint. Install the issued certificate in the
   original Mobile Nebula setup.

## Check installation and replacement

For a synthetic trial, cancel the confirmation once and check that no save
picker opens. Repeat the review and confirm. Back in the same Mobile Nebula
setup choose **File**, import the issued client certificate and save it.
Install the approved CA separately. Save the Site, restart Mobile Nebula
and compare the full public key and certificate fingerprint in **Details**
→ **Configuration** → **Certificate** with the issuance record.

In v0.12.0 **Replace certificate** can generate another key. If the key
changes, repeat steps 4–6 with the new key. Keep the old certificate in
the issuer inventory and follow the [retirement procedure](../../../../../docs/pilot-operator-runbook.md#retire-the-old-nebula-host-key).
Check both certificates at every receiver. Saving the replacement on the
phone leaves the old certificate valid until expiry or effective withdrawal.

After restart, reopen the same identity to export a previously verified
credential. The wallet checks the saved credential against the device keys,
Site signature and log before export or Mobile Nebula authorization. The
check works offline. If the saved credential is damaged or belongs to a
different device, ask your witness for a fresh offer. The operator checks
current membership during normal Nebula issuance. A lost phone's identity and existing certificates require
withdrawal and a witnessed replacement. Record the actual installation,
traffic, denial, and recovery outcomes in the
[physical field acceptance procedure](../../../../../docs/pilot-field-acceptance.md).

Before confirming a new or changed SimpleX contact, use
[Recheck membership](../../../README.md#recheck-membership-for-a-witnessed-comparison)
on both enrolled phones. Compare the codes in SimpleX and keep them on the
endpoints.

## Approve a second device or rotate this device

Open the verified wallet on the original phone. Choose **Approve another
device** to keep both devices active. For a planned handoff choose **Approve
device rotation**. Rotation requires withdrawal of the original membership
before the successor can receive its offer.

Compare all 64 hexadecimal characters of the new device thumbprint in
person. Enter the unused status slot supplied by the Site as up to ten
decimal digits without spaces or punctuation. If either entry is rejected,
compare the complete values again before retrying. Give the signed approval
and original credential to the witness through the approved private channel.
Follow the [Site procedure](../../../../../docs/site-enrollment-service.md#authorize-an-additional-device)
and verify the new SimpleX contact independently.
