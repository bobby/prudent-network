#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ! -f "$2" || $(basename -- "$2") != prudent-enrollment-runtime-test.apk ]]; then
    printf '%s\n' 'Usage: run-device.sh <adb-serial> <prudent-enrollment-runtime-test.apk>' >&2
    exit 2
fi
serial=$1
apk=$2
package=org.prudent.mobile.runtimetest
adb=(adb -s "$serial")
if [[ $("${adb[@]}" get-state) != device ]]; then
    printf '%s\n' 'Select an authorized Android installation with adb devices.' >&2
    exit 1
fi
installed=$("${adb[@]}" shell pm list packages "$package")
if awk -v package="package:$package" '$1 == package { found = 1 } END { exit !found }' <<< "$installed"; then
    printf '%s\n' 'The test package already exists. Use a disposable Android installation with fresh test state.' >&2
    exit 1
fi
"${adb[@]}" install "$apk" >&2

run_phase() {
    local phase=$1 output
    shift
    output=$("${adb[@]}" shell am instrument -w -e phase "$phase" "$@" \
        "$package/.EnrollmentRuntimeTest") || return 1
    if ! awk '
        { sub(/\r$/, "") }
        $0 == "INSTRUMENTATION_RESULT: result=pass" { pass++ }
        $0 == "INSTRUMENTATION_CODE: -1" { success++ }
        END { exit !(pass == 1 && success == 1) }
    ' <<< "$output"; then
        printf '%s\n%s\n' "Android enrollment phase failed: $phase" "$output" >&2
        return 1
    fi
    awk '
        { sub(/\r$/, "") }
        /^INSTRUMENTATION_RESULT: thumbprint=/ {
            sub(/^INSTRUMENTATION_RESULT: thumbprint=/, "")
            print
        }
    ' <<< "$output"
}

thumbprint=$(run_phase create)
if [[ ! $thumbprint =~ ^[0-9a-f]{64}$ ]]; then
    printf '%s\n' 'The create phase did not return one full device thumbprint.' >&2
    exit 1
fi
"${adb[@]}" shell am force-stop "$package"
run_phase reopen -e thumbprint "$thumbprint" >/dev/null
"${adb[@]}" shell am force-stop "$package"
run_phase corrupt >/dev/null
printf '%s\n' 'Android Keystore and wallet storage restart checks passed'
