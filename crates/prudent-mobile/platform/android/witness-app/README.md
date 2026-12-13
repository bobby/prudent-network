# Android enrollment witness app

This app displays the full device thumbprint for an in-person witness. It
signs a Mobile Nebula public key for the deployment approved when the APK was
built. Android Keystore-backed storage retains the Prudent identity across
restarts. The device never needs to export either private key. The APK uses
the system file picker and requests no network or storage permissions.

## Build and distribute the pilot APK

Install the [Android build prerequisites](../runtime-test/README.md#build-on-linux).
Use a signing key controlled by the Site operator and retain it for updates.
Pass the same deployment ID used by `project-nebula-enrollment`.

```sh
PRUDENT_ANDROID_DEPLOYMENT="$deployment_id" \
PRUDENT_ANDROID_KEYSTORE="$site_app_signing_keystore" \
PRUDENT_ANDROID_KEY_ALIAS="$site_app_signing_alias" \
  crates/prudent-mobile/platform/android/build-apk.sh witness-app arm64-v8a "$new_output_directory"
```

The signing tool prompts for the keystore password and the build verifies the
resulting `prudent-enrollment.apk`. Distribute the APK through the Site's
approved channel. Confirm the full deployment ID shown by the installed app
against the ID in the operator record. The app has one identity and one
approved deployment per installation.

## Witness the phone and authorize its VPN key

1. Keep the Mobile Nebula manual Site setup open after it generates the host
   key. Save the public PEM to local storage through the phone's share sheet.
2. With the witness present, open an existing Prudent identity or choose
   **Create identity with witness** for a fresh phone. The witness compares
   and records the full thumbprint shown on the device.
3. Choose **Authorize Mobile Nebula public key**, select the exported PEM,
   and save `nebula-host-authorization.cbor` to local storage. Deliver the
   authorization to the operator using the approved private channel.
4. The operator passes that file to `project-nebula-enrollment` alongside the
   logged member credential presentation and the independently witnessed
   thumbprint. Install the issued certificate in the original Mobile Nebula
   setup. A new setup generates a different key.

This app covers the witness and Nebula authorization steps. The pilot still
requires credential-offer redemption on the phone, certificate installation
with the stock VPN app, and the
[physical field acceptance steps](../../../../../docs/pilot-field-acceptance.md).
If the identity cannot be opened, use the Site's witnessed replacement
process. A lost phone's identity and certificate need withdrawal.
