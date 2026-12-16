#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf '%s\n' 'Usage: build-app.sh <simulator|device> <new-output-directory> [--runtime-test|--build-only]' >&2
    exit 2
}
[[ $# = 2 || $# = 3 ]] || usage
runtime_test=false
build_only=false
case "$1:${3:-}" in
    simulator:|device:) ;;
    simulator:--runtime-test) runtime_test=true ;;
    device:--build-only) build_only=true ;;
    *) usage ;;
esac
[[ $(uname -s) == Darwin ]] || { printf '%s\n' 'Build the iOS app on macOS with Xcode.' >&2; exit 1; }
mode=$1
minimum_ios=17.0
case "$mode" in
    simulator)
        sdk=iphonesimulator
        platform=iPhoneSimulator
        case "$(uname -m)" in
            arm64) target=aarch64-apple-ios-sim; architecture=arm64 ;;
            x86_64) target=x86_64-apple-ios; architecture=x86_64 ;;
            *) usage ;;
        esac
        swift_target="$architecture-apple-ios$minimum_ios-simulator"
        ;;
    device)
        sdk=iphoneos
        platform=iPhoneOS
        target=aarch64-apple-ios
        swift_target="arm64-apple-ios$minimum_ios"
        if [[ $build_only == false ]]; then
            : "${PRUDENT_IOS_SIGNING_IDENTITY:?Set PRUDENT_IOS_SIGNING_IDENTITY to the authorized Apple signing identity}"
            : "${PRUDENT_IOS_PROVISIONING_PROFILE:?Set PRUDENT_IOS_PROVISIONING_PROFILE to the explicit app profile}"
        fi
        ;;
    *) usage ;;
esac

: "${PRUDENT_IOS_DEPLOYMENT:?Set PRUDENT_IOS_DEPLOYMENT to the approved deployment ID}"
: "${PRUDENT_IOS_WALLET_PROFILE:?Set PRUDENT_IOS_WALLET_PROFILE to the approved wallet profile directory}"
: "${PRUDENT_IOS_BUNDLE_ID:?Set PRUDENT_IOS_BUNDLE_ID to the approved bundle identifier}"
[[ $PRUDENT_IOS_BUNDLE_ID =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || usage

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(git -C "$source_dir" rev-parse --show-toplevel)
profile=$(cd -- "$PRUDENT_IOS_WALLET_PROFILE" && pwd)
sdk_root=$(xcrun --sdk "$sdk" --show-sdk-path)
mkdir -- "$2"
out=$(cd -- "$2" && pwd)
app="$out/PrudentEnrollment.app"
mkdir -p "$app" "$out/generated"
python3 "$source_dir/../pack_profile.py" "$PRUDENT_IOS_DEPLOYMENT" "$profile" "$app"
python3 - "$app/Info.plist" "$PRUDENT_IOS_BUNDLE_ID" "$minimum_ios" "$platform" <<'PY'
import plistlib
import sys

path, bundle_id, minimum, platform = sys.argv[1:]
with open(path, 'wb') as plist:
    plistlib.dump({
        'CFBundleExecutable': 'PrudentEnrollment',
        'CFBundleIdentifier': bundle_id,
        'CFBundleDisplayName': 'Prudent Enrollment',
        'CFBundleName': 'PrudentEnrollment',
        'CFBundlePackageType': 'APPL',
        'CFBundleShortVersionString': '1.0',
        'CFBundleVersion': '1',
        'CFBundleSupportedPlatforms': [platform],
        'MinimumOSVersion': minimum,
        'NSLocalNetworkUsageDescription': 'Connect to the approved Site enrollment services on your local network.',
        'UIDeviceFamily': [1, 2],
        'UILaunchScreen': {},
    }, plist)
PY

if [[ $mode = device && $build_only == false ]]; then
    /usr/bin/security cms -D -i "$PRUDENT_IOS_PROVISIONING_PROFILE" -o "$out/profile.plist"
    /usr/bin/plutil -extract Entitlements xml1 -o "$out/entitlements.plist" "$out/profile.plist"
    /usr/bin/python3 - "$out/profile.plist" "$PRUDENT_IOS_BUNDLE_ID" <<'PY'
import plistlib
import sys

with open(sys.argv[1], 'rb') as stream:
    profile = plistlib.load(stream)
identifier = profile['Entitlements']['application-identifier']
if identifier.split('.', 1)[-1] != sys.argv[2] or not profile.get('ProvisionedDevices'):
    raise SystemExit('Use a device provisioning profile for the exact app bundle identifier.')
PY
    cp "$PRUDENT_IOS_PROVISIONING_PROFILE" "$app/embedded.mobileprovision"
fi

export CARGO_TARGET_DIR="$out/cargo"
cd "$repo"
cargo build --locked -p prudent-mobile --features bindgen-cli,wallet-https
"$CARGO_TARGET_DIR/debug/prudent-mobile-bindgen" generate --no-format --language swift \
    --out-dir "$out/generated" "$CARGO_TARGET_DIR/debug/libprudent_mobile.dylib"
cp "$out/generated/prudent_mobileFFI.modulemap" "$out/generated/module.modulemap"
SDKROOT="$sdk_root" IPHONEOS_DEPLOYMENT_TARGET="$minimum_ios" \
    cargo rustc --color never --locked --release -p prudent-mobile --lib --features wallet-https \
    --crate-type staticlib --target "$target" -- --print native-static-libs 2>&1 | tee "$out/rust-link.log"
link_flags=$(awk '/^note: native-static-libs: / {sub(/^note: native-static-libs: /, ""); print; exit}' "$out/rust-link.log")
[[ -n $link_flags ]] || { printf '%s\n' 'Rust did not report its native link libraries.' >&2; exit 1; }
read -r -a libraries <<< "$link_flags"
write_simulator_entitlements() {
    local entitlements=$1 bundle_id=$2
    # The simulator reads its private Keychain identifier from the linked
    # entitlement section. Device builds get their identity from provisioning.
    python3 - "$entitlements" "PRUDENTSIM.$bundle_id" <<'PYTHON'
import plistlib
import sys

with open(sys.argv[1], "wb") as stream:
    plistlib.dump({"application-identifier": sys.argv[2]}, stream)
PYTHON
}
link_app() {
    local output=$1 bundle_id=$2
    shift 2
    local entitlements="$out/$bundle_id.entitlements.plist"
    local simulator_link_args=()
    if [[ $mode == simulator ]]; then
        write_simulator_entitlements "$entitlements" "$bundle_id"
        simulator_link_args=(-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$entitlements")
    fi
    xcrun --sdk "$sdk" swiftc -sdk "$sdk_root" -target "$swift_target" -O -swift-version 5 \
        -I "$out/generated" -parse-as-library ${simulator_link_args[@]+"${simulator_link_args[@]}"} \
        "$out/generated/prudent_mobile.swift" "$source_dir/EnrollmentIdentityStore.swift" \
        "$source_dir/WalletCredentialFiles.swift" \
        "$@" "$CARGO_TARGET_DIR/$target/release/libprudent_mobile.a" "${libraries[@]}" \
        -o "$output"
}
link_app "$app/PrudentEnrollment" "$PRUDENT_IOS_BUNDLE_ID" \
    "$source_dir/witness-app/WalletProfile.swift" "$source_dir/witness-app/EnrollmentApp.swift"
if [[ $build_only == true ]]; then
    printf '%s\n' 'Built the iPhone executable for inspection. Device installation requires an authorized signed build.' >&2
    printf '%s\n' "$app"
    exit 0
fi
if [[ $mode = simulator ]]; then
    /usr/bin/codesign --force --sign - "$app"
else
    /usr/bin/codesign --force --sign "$PRUDENT_IOS_SIGNING_IDENTITY" \
        --entitlements "$out/entitlements.plist" "$app"
fi
/usr/bin/codesign --verify --strict "$app"
if [[ $runtime_test == true ]]; then
    test_app="$out/PrudentEnrollmentRuntime.app"
    mkdir "$test_app"
    cp "$app/Info.plist" "$test_app/Info.plist"
    test_bundle_id=org.prudent.enrollment.runtimetest
    /usr/bin/plutil -replace CFBundleIdentifier -string "$test_bundle_id" "$test_app/Info.plist"
    /usr/bin/plutil -replace CFBundleDisplayName -string 'Prudent Enrollment Runtime Test' "$test_app/Info.plist"
    /usr/bin/plutil -remove NSLocalNetworkUsageDescription "$test_app/Info.plist"
    # The disposable app gets only synthetic assets, independent of the operator's profile.
    python3 -B "$source_dir/../packaging-fixture.py" "$out/runtime-profile"
    python3 -B "$source_dir/../pack_profile.py" \
        3131313131313131313131313131313131313131313131313131313131313131 "$out/runtime-profile" "$test_app"
    link_app "$test_app/PrudentEnrollment" "$test_bundle_id" \
        "$source_dir/witness-app/WalletProfile.swift" "$source_dir/runtime-test/EnrollmentRuntimeTest.swift"
    /usr/bin/codesign --force --sign - "$test_app"
    /usr/bin/codesign --verify --strict "$test_app"
fi
printf '%s\n' "$app"
