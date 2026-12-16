#!/usr/bin/env bash
set -euo pipefail

reboot_emulator=false
if [[ ${1:-} == --reboot-emulator ]]; then
    reboot_emulator=true
    shift
fi
if [[ $# != 2 || ! -f "$2" || $(basename -- "$2") != prudent-enrollment-runtime-test.apk ]]; then
    printf '%s\n' 'Usage: run-device.sh [--reboot-emulator] <adb-serial> <prudent-enrollment-runtime-test.apk>' >&2
    exit 2
fi
serial=$1
apk=$2
package=org.prudent.mobile.runtimetest
adb=(adb -s "$serial")
if [[ $reboot_emulator == true && ! $serial =~ ^emulator-[0-9]+$ ]]; then
    printf '%s\n' 'The reboot check requires an explicitly selected disposable emulator.' >&2
    exit 2
fi
if [[ $("${adb[@]}" get-state) != device ]]; then
    printf '%s\n' 'Select an authorized Android installation with adb devices.' >&2
    exit 1
fi
installed=$("${adb[@]}" shell pm list packages "$package")
if awk -v package="package:$package" '$1 == package { found = 1 } END { exit !found }' <<< "$installed"; then
    printf '%s\n' 'The test package already exists. Use a disposable Android installation with fresh test state.' >&2
    exit 1
fi
boot_count() {
    timeout 5 "${adb[@]}" shell settings get global boot_count | tr -d '\r'
}

if [[ $reboot_emulator == true ]]; then
    initial_boot=$(boot_count)
    if [[ ! $initial_boot =~ ^[1-9][0-9]{0,8}$ ]]; then
        printf '%s\n' 'Cannot establish the initial Android boot count.' >&2
        exit 1
    fi
fi
"${adb[@]}" install "$apk" >&2

restart_emulator() {
    local deadline=$((SECONDS + 180)) current
    timeout 15 "${adb[@]}" reboot
    while (( SECONDS < deadline )); do
        # ADB may still answer on the old boot or reconnect before Android is ready.
        if [[ $(timeout 5 "${adb[@]}" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r') == 1 ]] &&
            current=$(boot_count 2>/dev/null) && [[ $current == "$((initial_boot + 1))" ]]; then
            timeout 10 "${adb[@]}" shell wm dismiss-keyguard
            printf '%s\n' 'Android emulator reboot confirmed'
            return 0
        fi
        sleep 2
    done
    printf '%s\n' 'Android did not complete one verified reboot in time.' >&2
    return 1
}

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
    if [[ $phase == create ]]; then
        awk -F= '
            { sub(/\r$/, "") }
            $1 == "INSTRUMENTATION_RESULT: thumbprint" { first=$2; n++ }
            $1 == "INSTRUMENTATION_RESULT: otherThumbprint" { second=$2; m++ }
            END { if (n != 1 || m != 1) exit 1; print first, second }
        ' <<< "$output"
    fi
}

identities=$(run_phase create)
if [[ ! $identities =~ ^([0-9a-f]{64})[[:space:]]([0-9a-f]{64})$ || ${BASH_REMATCH[1]} == "${BASH_REMATCH[2]}" ]]; then
    printf '%s\n' 'The create phase must return two distinct full device thumbprints.' >&2
    exit 1
fi
expected=(-e thumbprint "${BASH_REMATCH[1]}" -e otherThumbprint "${BASH_REMATCH[2]}")
"${adb[@]}" shell am force-stop "$package"
if [[ $reboot_emulator == true ]]; then
    restart_emulator
fi
run_phase reopen "${expected[@]}"
"${adb[@]}" shell am force-stop "$package"
run_phase corrupt "${expected[@]}"
printf '%s\n' 'Android Keystore and wallet storage restart checks passed'
