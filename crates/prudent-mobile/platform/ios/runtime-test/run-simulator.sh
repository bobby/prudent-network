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
container=$(xcrun simctl get_app_container "$device" "$bundle" data)
report="$container/Documents/runtime-report.json"

run_phase() {
    local phase=$1 thumbprint=${2:-}
    rm -f -- "$report"
    printf 'Starting iOS runtime phase %s\n' "$phase" >&2
    if ! SIMCTL_CHILD_PRUDENT_RUNTIME_PHASE="$phase" SIMCTL_CHILD_PRUDENT_RUNTIME_THUMBPRINT="$thumbprint" \
        xcrun simctl launch "$device" "$bundle" >&2; then
        xcrun simctl spawn "$device" log show --last 1m --style compact \
            --predicate "eventMessage CONTAINS '$bundle'" | tail -60 >&2 || true
        return 1
    fi
    if ! python3 - "$phase" "$report" <<'PY'
import json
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
if report.get("phase") != phase or report.get("result") != "pass":
    sys.exit(str(report))
print(report.get("thumbprint", ""))
PY
    then
        return 1
    fi
    xcrun simctl terminate "$device" "$bundle" >&2
}
thumbprint=$(run_phase create)
[[ $thumbprint =~ ^[0-9a-f]{64}$ ]]
[[ $(run_phase reopen "$thumbprint") == "$thumbprint" ]]
run_phase corrupt >/dev/null
printf '%s\n' 'iOS Keychain creation, reopen and damaged-state checks passed'
