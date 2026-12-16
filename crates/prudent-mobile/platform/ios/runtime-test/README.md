# iOS enrollment storage runtime test

The disposable simulator app exercises the production Keychain wrapper and
native signer under a separate bundle identifier. It creates two synthetic
identities for deployments that differ only in the last byte. After checking
duplicate creation, the runner terminates the app, shuts down the simulator
and boots the same simulator again.

On the first launch after restart, the runner supplies the first identity’s
thumbprint for both deployments. The app must reject the mismatch before
publishing the pending wallet. The next launch must reproduce both original
thumbprints and reopen the pending and verified wallets separately. Each
signer exercises challenge proofs and Mobile Nebula host authorizations
for its own deployment. After another app restart, damaging the first
synthetic Keychain entry must leave the other identity and wallet intact.

Each launch reads the synthetic deployment and 30,000 ms maximum status
age through the witness app's profile reader. The disposable bundle uses
the shared packaging fixture independently of the operator's Site profile.
The fixture exercises configuration loading only. Live membership checks
require the approved Site's signed catalogue and initialized histories.

The same phases exercise the production wallet file store with synthetic
bytes. The pending response and its private permissions survive relaunch.
An oversized verified write preserves the pending response. A successful
write clears it and survives another relaunch. Discarding a new pending
response keeps the previous verified credential.

Use the prerequisites for the [iOS app](../witness-app/README.md). Build with
`--runtime-test` to package the disposable runtime app beside the ordinary
simulator bundle.

```sh
crates/prudent-mobile/platform/ios/build-app.sh simulator "$new_output_directory" --runtime-test
crates/prudent-mobile/platform/ios/runtime-test/run-simulator.sh \
  "$new_output_directory/PrudentEnrollmentRuntime.app"
```

The script creates and removes its own simulator. Run the
[physical enrollment procedure](../witness-app/README.md#witness-and-enroll-the-phone)
for Keychain and Mobile Nebula acceptance on the actual pilot device.
