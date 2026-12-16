#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf '%s\n' 'Usage: build-apk.sh <runtime-test|witness-app> <x86_64|arm64-v8a> <new-output-directory>' >&2
    exit 2
}
[[ $# = 3 ]] || usage
mode=$1
kotlin_support=()
phone_toolchain=()
host_features=bindgen-cli
phone_features=()
case "$mode" in
    runtime-test)
        kotlin_source=EnrollmentRuntimeTest.kt
        apk=prudent-enrollment-runtime-test.apk
        ;;
    witness-app)
        kotlin_source=WitnessActivity.kt
        apk=prudent-enrollment.apk
        host_features=bindgen-cli,wallet-https
        phone_features=(--features wallet-https)
        : "${PRUDENT_ANDROID_WALLET_PROFILE:?Set PRUDENT_ANDROID_WALLET_PROFILE to the approved wallet profile directory}"
        : "${PRUDENT_ANDROID_DEPLOYMENT:?Set PRUDENT_ANDROID_DEPLOYMENT to the approved deployment ID}"
        : "${PRUDENT_ANDROID_KEYSTORE:?Set PRUDENT_ANDROID_KEYSTORE to the app signing keystore}"
        : "${PRUDENT_ANDROID_KEY_ALIAS:?Set PRUDENT_ANDROID_KEY_ALIAS to the app signing key alias}"
        [[ $PRUDENT_ANDROID_DEPLOYMENT =~ ^[0-9a-f]{64}$ ]] || {
            printf '%s\n' 'The deployment ID must be exactly 64 lowercase hexadecimal characters.' >&2
            exit 2
        }
        signing_keystore=$(realpath -e "$PRUDENT_ANDROID_KEYSTORE")
        wallet_profile=$(realpath -e "$PRUDENT_ANDROID_WALLET_PROFILE")
        ;;
    *) usage ;;
esac
case "$2" in
    x86_64)
        abi=x86_64
        target=x86_64-linux-android
        linker_var=CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER
        ;;
    arm64-v8a)
        abi=arm64-v8a
        target=aarch64-linux-android
        linker_var=CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER
        ;;
    *) usage ;;
esac

: "${ANDROID_SDK_ROOT:?Set ANDROID_SDK_ROOT to an installed Android SDK}"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to an installed Android NDK}"
: "${KOTLIN_HOME:?Set KOTLIN_HOME to a Kotlin compiler distribution}"
: "${PRUDENT_ANDROID_R8_JAR:?Set PRUDENT_ANDROID_R8_JAR to the pinned R8 8.13.19 jar}"
: "${JNA_ANDROID_AAR:?Set JNA_ANDROID_AAR to the local JNA Android AAR}"

sdk=$(realpath "$ANDROID_SDK_ROOT")
ndk=$(realpath "$ANDROID_NDK_HOME")
kotlin=$(realpath "$KOTLIN_HOME")
jna=$(realpath "$JNA_ANDROID_AAR")
r8=$(realpath "$PRUDENT_ANDROID_R8_JAR")
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(git -C "$source_dir" rev-parse --show-toplevel)
package_dir="$source_dir/$mode"
build_tools="$sdk/build-tools/35.0.0"
android_jar="$sdk/platforms/android-34/android.jar"
toolchain_bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
linker="$toolchain_bin/${target}26-clang"
compiler_target=${target//-/_}

for file in "$android_jar" "$linker" "$build_tools/aapt2" "$r8" \
    "$build_tools/zipalign" "$build_tools/apksigner" "$kotlin/bin/kotlinc" "$jna"; do
    [[ -f "$file" ]] || { printf 'Missing build input %s\n' "$file" >&2; exit 1; }
done

# Build Tools 35 ships a D8 that cannot read Kotlin 2.3 metadata.
r8_sha256=7712edbae6a71f35937ffc1bd5f4c202919ef2a5e58d3c3544015a868a3cf457
if [[ $(sha256sum < "$r8") != "$r8_sha256  -" ]]; then
    printf '%s\n' 'Expected the approved R8 8.13.19 jar. Check PRUDENT_ANDROID_R8_JAR.' >&2
    exit 1
fi

mkdir -- "$3"
out=$(realpath "$3")
stage="$out/stage"
mkdir -p "$stage/generated" "$stage/dex/lib/$abi"
export CARGO_TARGET_DIR="$out/cargo"
cd "$repo"
asset_args=()
if [[ $mode = witness-app ]]; then
    mkdir "$stage/assets"
    python3 "$source_dir/../pack_profile.py" "$PRUDENT_ANDROID_DEPLOYMENT" "$wallet_profile" "$stage/assets"
    asset_args=(-A "$stage/assets")
    kotlin_support=("$package_dir/WalletProfile.kt")
    cat > "$stage/android-wallet.cmake" <<'CMAKE'
set(ANDROID_ABI "$ENV{PRUDENT_ANDROID_TARGET_ABI}" CACHE STRING "Android ABI")
set(ANDROID_PLATFORM android-26 CACHE STRING "Minimum Android API")
include("$ENV{ANDROID_NDK_ROOT}/build/cmake/android.toolchain.cmake")
CMAKE
    phone_toolchain=(
        "ANDROID_NDK_ROOT=$ndk"
        "PRUDENT_ANDROID_TARGET_ABI=$abi"
        "CMAKE_TOOLCHAIN_FILE_$compiler_target=$stage/android-wallet.cmake"
    )
fi
cargo build --locked -p prudent-mobile --features "$host_features"
"$CARGO_TARGET_DIR/debug/prudent-mobile-bindgen" generate --no-format --language kotlin \
    --out-dir "$stage/generated" "$CARGO_TARGET_DIR/debug/libprudent_mobile.so"
env "$linker_var=$linker" "CC_$compiler_target=$linker" "AR_$compiler_target=$toolchain_bin/llvm-ar" \
    "${phone_toolchain[@]}" cargo rustc --locked --release -p prudent-mobile --lib "${phone_features[@]}" \
    --crate-type cdylib --target "$target"
cp "$CARGO_TARGET_DIR/$target/release/libprudent_mobile.so" "$stage/dex/lib/$abi/"
unzip -p "$jna" classes.jar > "$stage/jna.jar"
unzip -p "$jna" "jni/$abi/libjnidispatch.so" > "$stage/dex/lib/$abi/libjnidispatch.so"

"$kotlin/bin/kotlinc" -Werror -jvm-target 1.8 -classpath "$android_jar:$stage/jna.jar" \
    "$stage/generated/uniffi/prudent_mobile/prudent_mobile.kt" \
    "$source_dir/EnrollmentIdentityStore.kt" "$source_dir/WalletCredentialFiles.kt" \
    "$source_dir/DeviceApprovalFields.kt" "$package_dir/$kotlin_source" "${kotlin_support[@]}" \
    -d "$stage/app.jar"
java -cp "$r8" com.android.tools.r8.D8 --map-diagnostics warning error \
    --min-api 26 --lib "$android_jar" --output "$stage/dex" \
    "$stage/app.jar" "$stage/jna.jar" "$kotlin/lib/kotlin-stdlib.jar"
"$build_tools/aapt2" link --manifest "$package_dir/AndroidManifest.xml" -I "$android_jar" \
    "${asset_args[@]}" -o "$stage/unsigned.apk"
(
    cd "$stage/dex"
    zip -q -0 "$stage/unsigned.apk" classes*.dex "lib/$abi/"*.so
)
"$build_tools/zipalign" -P 16 4 "$stage/unsigned.apk" "$stage/aligned.apk"
if [[ $mode = runtime-test ]]; then
    keytool -genkeypair -keystore "$stage/test.p12" -storetype PKCS12 \
        -storepass android -alias enrollment-runtime-test -keyalg RSA -keysize 2048 \
        -validity 30 -dname "CN=Prudent local Android runtime test" >/dev/null
    signing_args=(--ks "$stage/test.p12" --ks-key-alias enrollment-runtime-test --ks-pass pass:android)
else
    signing_args=(--ks "$signing_keystore" --ks-key-alias "$PRUDENT_ANDROID_KEY_ALIAS")
fi
"$build_tools/apksigner" sign "${signing_args[@]}" --out "$out/$apk" "$stage/aligned.apk"
"$build_tools/apksigner" verify "$out/$apk"
printf '%s\n' "$out/$apk"
