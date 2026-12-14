# iOS enrollment identity runtime test

The disposable simulator app exercises the production Keychain wrapper and
native signer under a separate bundle identifier. It creates a synthetic
identity, checks duplicate creation, terminates and relaunches the app to
check the same thumbprint, and confirms that damaged Keychain data fails
explicitly. The reopened identity must still produce challenge proofs and
Mobile Nebula host authorizations.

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
