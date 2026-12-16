#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ! -d "$1" ]]; then
    printf '%s\n' 'Usage: run-simulator.sh <PrudentEnrollmentRuntime.app>' >&2
    exit 2
fi
app=$1
bundle=org.prudent.enrollment.runtimetest
bundle_id=$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$app/Info.plist")
[[ $bundle_id == "$bundle" ]] || { printf '%s\n' 'Select the isolated runtime test app.' >&2; exit 2; }

runtime=$(xcrun simctl list runtimes available --json | python3 -c '
import json
import sys

runtimes = [
    runtime for runtime in json.load(sys.stdin)["runtimes"]
    if runtime["identifier"].startswith("com.apple.CoreSimulator.SimRuntime.iOS-")
    and runtime.get("isAvailable")
]
def version(runtime):
    return tuple(int(part) for part in runtime["version"].split("."))

if not runtimes:
    sys.exit("No compatible iOS simulator runtime installed")
selected = max(runtimes, key=version)
if version(selected) < (17,):
    sys.exit("The enrollment runtime test requires iOS 17 or later")
print(selected["identifier"])
')
# The runtime test owns this simulator and can safely delete its synthetic state.
device=$(xcrun simctl create 'Prudent Enrollment Runtime Test' com.apple.CoreSimulator.SimDeviceType.iPhone-16 "$runtime")
cleanup() {
    xcrun simctl shutdown "$device" >/dev/null 2>&1 || true
    xcrun simctl delete "$device"
}
trap cleanup EXIT
xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" "$app"
run_phase() {
    local phase=$1 first=${2:-} second=${3:-} outcome=${4:-pass} container report
    container=$(xcrun simctl get_app_container "$device" "$bundle" data) || return 1
    report="$container/Documents/runtime-report.json"
    rm -f -- "$report"
    printf 'Starting iOS runtime phase %s (expected %s)\n' "$phase" "$outcome" >&2
    if ! SIMCTL_CHILD_PRUDENT_RUNTIME_PHASE="$phase" SIMCTL_CHILD_PRUDENT_RUNTIME_THUMBPRINT="$first" \
        SIMCTL_CHILD_PRUDENT_RUNTIME_OTHER_THUMBPRINT="$second" \
        xcrun simctl launch "$device" "$bundle" >&2; then
        xcrun simctl spawn "$device" log show --last 1m --style compact \
            --predicate "eventMessage CONTAINS '$bundle'" | tail -60 >&2 || true
        return 1
    fi
    if ! python3 - "$phase" "$report" "$outcome" "$first" "$second" <<'PY'
import json
import re
from pathlib import Path
import sys
import time

phase, path = sys.argv[1], Path(sys.argv[2])
deadline = time.monotonic() + 30
while not path.exists():
    if time.monotonic() >= deadline:
        sys.exit(f"{phase}: no simulator report")
    time.sleep(0.25)
report = json.loads(path.read_text())
if report.get("phase") != phase:
    sys.exit("Unexpected simulator phase")
if sys.argv[3] == "changedIdentity":
    if report.get("result") != "fail" or report.get("reason") != "changedIdentity":
        sys.exit("The substituted identity did not produce the expected rejection")
else:
    if report.get("result") != "pass":
        sys.exit(f"{phase}: {report.get('reason', 'missing result')}")
    pair = [report.get("thumbprint"), report.get("otherThumbprint")]
    if not all(isinstance(t, str) and re.fullmatch("[0-9a-f]{64}", t) for t in pair) or pair[0] == pair[1]:
        sys.exit("Expected two distinct full thumbprints")
    if phase == "create":
        print(*pair)
    elif pair != sys.argv[4:]:
        sys.exit(f"{phase}: deployment identity changed")
PY
    then
        return 1
    fi
    xcrun simctl terminate "$device" "$bundle" >&2
}
identities=$(run_phase create)
read -r first second <<< "$identities"
# Preserve the same Keychain and app container through a full simulator restart.
xcrun simctl shutdown "$device"
xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" -b
# A different secondary identity must fail before the pending wallet is published.
run_phase reopen "$first" "$first" changedIdentity
run_phase reopen "$first" "$second"
run_phase corrupt "$first" "$second"
printf '%s\n' 'iOS Keychain and wallet storage restart checks passed'
