# iOS enrollment app

The app displays the phone's full device thumbprint, redeems an in-person
witnessed offer, and verifies the returned credential against the Site's
independently configured authority sources. The member seed stays in the
phone's private Keychain. Histories and verified credential files use
unlocked-only app storage excluded from backups.

## Build on macOS

Use Xcode with the iOS SDK, CMake, Python 3.10 or later, and the matching Rust target.
Start with the same approved Site profile that the
[Android build uses](../../android/witness-app/README.md#prepare-the-signed-app-profile).
Use the served issuer URL and the approved TLS roots. The
[Site issuer service](../../../../../docs/site-enrollment-service.md) supplies
witnessed offers and the wallet endpoints. Use its configured
`admission_audience` as the deployment ID below. The app uses that ID to verify
the credential and log commitment for new enrollments and saved responses.

```sh
export PRUDENT_IOS_DEPLOYMENT="$deployment_id"
export PRUDENT_IOS_WALLET_PROFILE="$wallet_profile_directory"
export PRUDENT_IOS_BUNDLE_ID="$app_bundle_identifier"
crates/prudent-mobile/platform/ios/build-app.sh simulator "$new_output_directory"
```

Use `aarch64-apple-ios-sim` on Apple Silicon, `x86_64-apple-ios` on an Intel
Mac, and `aarch64-apple-ios` for a physical phone. For physical devices add
`PRUDENT_IOS_SIGNING_IDENTITY` and `PRUDENT_IOS_PROVISIONING_PROFILE` and
select `device` instead of `simulator`. Use a provisioning profile for the
exact bundle identifier that includes the test device. Provision physical
devices and signing material through the Site's authorized Apple account.
[Apple device provisioning](https://developer.apple.com/documentation/xcode/distributing-apps-to-your-development-devices)

Install `PrudentEnrollment.app` through the simulator tools or install the
provisioned build on an iPhone through Xcode's Devices and Simulators window.
Set `status_max_age_ms` in the shared profile to the approved
`retained_authority_max_age_ms`. Compare the app's displayed deployment ID
and **Maximum status age** with the operator record before enrollment and
after restart.

The hosted iOS workflow links a synthetic arm64 build against the iPhoneOS
SDK and checks its Mach-O platform. To reproduce that check on macOS with a
disposable profile, select `device` and append `--build-only`. Use the
provisioned build for installation.

## Witness and enroll the phone

1. In Mobile Nebula, open the manual Site setup and save the public PEM to
   local Files. Keep the original setup open until the operator returns the
   certificate for that exact key.
2. Open or create the Prudent identity with the witness present. The witness
   compares and records the full device thumbprint.
3. Save the witnessed offer JSON in a private local location. Choose **Redeem
   witnessed offer**, select it, and enter the PIN if supplied. Choose **Verify
   credential**. If authority is unavailable or the app restarts, open the
   same identity and retry verification. The app protects one pending response
   with iOS Complete Protection and excludes it from backups. It restores the
   response into the current wallet and checks its device, Site and log binding
   before refreshing authority. A verified save
   clears the pending copy. Discard it explicitly to request a new offer.
4. Save the verified member credential. Then choose **Authorize Mobile Nebula
   public key** and select the exact public PEM from the original setup. Send
   the two exports to the operator through the approved private channel.
5. The operator verifies current membership and uses the witnessed thumbprint
   and host authorization to issue the Nebula certificate. Install it in the
   original Mobile Nebula setup and complete the
   [physical acceptance procedure](../../../../../docs/pilot-field-acceptance.md).

A restart or update for the same deployment preserves its identity, histories,
and verified credential. A deployment change requires fresh witnessed
enrollment. Retire the previous credential through the Site's withdrawal
process. Before export or Mobile Nebula authorization, the wallet checks the saved credential
against the same device keys, Site signature and log without contacting the
Site. If only the saved credential is damaged or mismatched, ask the witness
for a fresh offer. Missing or damaged identity or history state requires the
Site's witnessed recovery workflow. The initial
bundled histories are installed only before the first creation of the device
identity.

Before confirming a new or changed SimpleX contact, use
[Recheck membership](../../../README.md#recheck-membership-for-a-witnessed-comparison)
on both enrolled phones. Compare the codes in SimpleX and keep them on the
endpoints.
