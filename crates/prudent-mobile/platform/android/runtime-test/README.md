# Android enrollment storage runtime test

This package exercises the Android identity store and native signer inside a
disposable app with no network permission. It generates a synthetic identity
inside Android Keystore-backed storage. It checks that duplicate creation
cannot replace it, that reopening it after an Android process restart
preserves the full thumbprint, and that damaged storage fails explicitly.
It also requests both deployment-scoped issuer challenge proofs and Nebula host authorizations
through the generated Kotlin binding.

The create phase also exercises the witness app's Android text fields for
device addition and rotation. It checks the complete thumbprint and slot
and rejects overlong input, nondecimal slots and numeric overflow before
signing. The runtime app uses synthetic values and produces no approval.

The same phases exercise the production wallet file store with synthetic
bytes. A restart preserves the pending response and its private permissions.
An oversized verified write preserves the pending response. A successful
write clears it and survives another restart. Discarding a new pending
response keeps the previous verified credential.

## Continuous integration

The [Android workflow](../../../../../.github/workflows/mobile-android.yml)
runs the signed x86-64 runtime APK on a fresh API 34 emulator. It requests
a reboot after creating two deployments whose identifiers differ only in
the last byte. One wallet has a pending response and the other has a
verified credential. The runner waits for Android to finish booting and
requires the global boot count to advance by exactly one before reopening
the wallets. The test compares both full thumbprints with the values from
creation. After a further app restart, damaging one synthetic identity must
leave the other signer and its verified credential intact.

The ARM64 builds check packaging. Physical enrollment, Mobile Nebula
certificate import and traffic require the separate two-Site field trial.

## Build on Linux

Use Android SDK Platform 34, Build Tools 35.0.0, Android NDK r28 or later,
Kotlin 2.3.0, R8 8.13.19 and the JNA 5.18.1 Android AAR. Set `ANDROID_SDK_ROOT`,
`ANDROID_NDK_HOME`, `KOTLIN_HOME`, and `JNA_ANDROID_AAR` to the installed
tools and local archive. Add the Rust target for the device under test.
Use `x86_64-linux-android` for an x86-64 emulator and
`aarch64-linux-android` for an ARM64 emulator or test device.

Both Android builds use the [D8 version required by Kotlin 2.3](https://developer.android.com/build/kotlin-support)
from Google's R8 jar. The D8 bundled with Build Tools 35 cannot read
Kotlin 2.3 metadata. Stage the jar once on the build host and set
`PRUDENT_ANDROID_R8_JAR` to its path for offline builds. The build script
verifies its SHA-256 before use and treats D8 warnings as errors.

```sh
export PRUDENT_ANDROID_R8_JAR="$PWD/r8lib-8.13.19.jar"
curl -fSL https://storage.googleapis.com/r8-releases/raw/8.13.19/r8lib.jar \
  -o "$PRUDENT_ANDROID_R8_JAR"
crates/prudent-mobile/platform/android/runtime-test/build-apk.sh x86_64 "$new_output_directory"
```

The build creates a locally signed test APK and retains intermediate files
in the new output directory.

## Run on a disposable Android installation

Download the matching ARM64 or x86-64 APK from a successful
[Android enrollment build](https://github.com/bobby/prudent-network/actions/workflows/mobile-android.yml)
or use the locally signed output. Only the isolated test APK is published.

Use a disposable test phone or emulator and select its serial explicitly
from `adb devices`. The runner expects a fresh fixture installation and
refuses to replace a test package already on the selected device. Its final
phase deliberately damages only this package's synthetic identity.

```sh
crates/prudent-mobile/platform/android/runtime-test/run-device.sh \
  "$test_device_serial" "$new_output_directory/prudent-enrollment-runtime-test.apk"
```

By default the runner stops the app between phases and leaves Android
running. For the CI reboot exercise, use a fresh disposable emulator with
a persistent data partition, GNU `timeout` and the matching APK from the
same checkout. The following command restarts the entire selected emulator.

```sh
crates/prudent-mobile/platform/android/runtime-test/run-device.sh \
  --reboot-emulator emulator-5554 "$new_output_directory/prudent-enrollment-runtime-test.apk"
```

Record physical enrollment and VPN outcomes through the
[field acceptance procedure](../../../../../docs/pilot-field-acceptance.md).
