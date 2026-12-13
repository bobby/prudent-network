# Android enrollment storage runtime test

This package exercises the Android identity store and native signer inside a
disposable app with no network permission. It generates a synthetic identity
inside Android Keystore-backed storage. It checks that duplicate creation
cannot replace it, that reopening it after an Android process restart
preserves the full thumbprint, and that damaged storage fails explicitly.
It also requests both issuer challenge proofs and Nebula host authorizations
through the generated Kotlin binding.

## Build on Linux

Use Android SDK Platform 34, Build Tools 35.0.0, Android NDK r28 or later,
Kotlin 2.3.0, and the JNA 5.18.1 Android AAR. Set `ANDROID_SDK_ROOT`,
`ANDROID_NDK_HOME`, `KOTLIN_HOME`, and `JNA_ANDROID_AAR` to the installed
tools and local archive. Add the Rust target for the device under test.
Use `x86_64-linux-android` for an x86-64 emulator and
`aarch64-linux-android` for an ARM64 emulator or test device.

```sh
crates/prudent-mobile/platform/android/runtime-test/build-apk.sh x86_64 "$new_output_directory"
```

The build creates a locally signed test APK and retains intermediate files
in the new output directory.

## Run on a disposable Android installation

Use a fresh emulator or test device and select its serial explicitly. The
last phase deliberately damages this fixture app's synthetic identity.

```sh
adb -s "$emulator_serial" install "$new_output_directory/prudent-enrollment-runtime-test.apk"
adb -s "$emulator_serial" shell am instrument -w -e phase create \
  org.prudent.mobile.runtimetest/.EnrollmentRuntimeTest
adb -s "$emulator_serial" shell am force-stop org.prudent.mobile.runtimetest
adb -s "$emulator_serial" shell am instrument -w -e phase reopen \
  -e thumbprint "$created_thumbprint" \
  org.prudent.mobile.runtimetest/.EnrollmentRuntimeTest
adb -s "$emulator_serial" shell am instrument -w -e phase corrupt \
  org.prudent.mobile.runtimetest/.EnrollmentRuntimeTest
```

Use the `thumbprint` printed by the create phase. Each phase must report
`result=pass`. This covers the Android storage and signing path. Record
full phone enrollment and VPN outcomes through
[the field acceptance procedure](../../../../../docs/pilot-field-acceptance.md).
