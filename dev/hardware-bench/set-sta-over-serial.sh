#!/usr/bin/env bash
# set-sta-over-serial.sh — configure a bench board's Wi-Fi STA uplink
# (wpa_supplicant-sta.conf + netmgr.env STA_SSID) over the serial console
# WITHOUT the PSK ever touching the chat transcript, argv (`ps`), or shell
# history — on either side.
#
# How the secret is handled:
#   • read with `read -s` locally → never echoed, never in your shell history.
#   • carried to the board base64-wrapped via an ENV VAR (not argv), so it
#     doesn't show in `ps`.
#   • the board's shell history is disabled for the write, and the config lands
#     0600 at /etc/prudent-mesh/wpa_supplicant-sta.conf (where wpa_supplicant
#     needs it plaintext anyway).
#
# RUN IT YOURSELF (interactively) — the agent can't type into a `read -s`
# prompt. Use the `!` prefix or a normal shell:
#   ./set-sta-over-serial.sh [--port /dev/cu.usbmodem114302] [--ssid "Hotspot"]
#
# Then unplug the board's Ethernet so prudent-netmgr switches wlan0 to STA and
# joins the hotspot.
set -euo pipefail

PORT=/dev/cu.usbmodem114302
SSID=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --port) PORT="$2"; shift 2 ;;
        --ssid) SSID="$2"; shift 2 ;;
        *) echo "set-sta-over-serial.sh: unknown arg $1" >&2; exit 1 ;;
    esac
done

[[ -e "$PORT" ]] || { echo "serial device not found: $PORT (ls /dev/cu.usbmodem*)" >&2; exit 1; }
[[ -n "$SSID" ]] || read -rp "Hotspot SSID: " SSID
[[ -n "$SSID" ]] || { echo "empty SSID" >&2; exit 1; }
read -rsp "Hotspot password (hidden): " PSK; echo
[[ -n "$PSK" ]] || { echo "empty password" >&2; exit 1; }

# Build the STA config, base64 it, scrub the plaintext secret from the shell.
_conf="$(cat <<EOF
ctrl_interface=/run/wpa_supplicant
update_config=1
country=US

network={
    ssid="$SSID"
    psk="$PSK"
    key_mgmt=WPA-PSK SAE
    ieee80211w=1
}
EOF
)"
unset PSK
export _B64_CONF="$(printf '%s\n' "$_conf" | base64 | tr -d '\n')"
unset _conf
export _B64_SSID="$(printf 'STA_SSID=%q\n' "$SSID" | base64 | tr -d '\n')"

python3 - "$PORT" <<'PY'
import serial, sys, os, time
port = sys.argv[1]
conf = os.environ["_B64_CONF"]
ssid = os.environ["_B64_SSID"]

ser = serial.Serial(port, 1500000, timeout=0.3)
def run(cmd, settle=0.4):
    ser.write((cmd + "\r\n").encode()); ser.flush()
    time.sleep(settle); ser.read(8192)

# Disable history for this session so the base64 (which decodes to the PSK)
# does not persist in the board's shell history.
run("set +o history 2>/dev/null; export HISTFILE=/dev/null", 0.3)
run("install -d -m0755 /etc/prudent-mesh")
run("umask 077; echo %s | base64 -d > /etc/prudent-mesh/wpa_supplicant-sta.conf" % conf)
run("chmod 600 /etc/prudent-mesh/wpa_supplicant-sta.conf")
run("touch /etc/prudent-mesh/netmgr.env; sed -i '/^STA_SSID=/d' /etc/prudent-mesh/netmgr.env")
run("echo %s | base64 -d >> /etc/prudent-mesh/netmgr.env" % ssid)

# Verify WITHOUT printing any secret: counts only.
ser.reset_input_buffer()
ser.write(b"echo VERIFY ssid=$(grep -c '^STA_SSID=' /etc/prudent-mesh/netmgr.env) "
          b"psk=$(grep -c '^[[:space:]]*psk=' /etc/prudent-mesh/wpa_supplicant-sta.conf) "
          b"perm=$(stat -c %a /etc/prudent-mesh/wpa_supplicant-sta.conf)\r\n")
ser.flush(); time.sleep(0.7)
out = ser.read(8192).decode("utf-8", "replace")
for line in out.splitlines():
    if line.startswith("VERIFY ") or "ssid=1" in line:
        print(line.strip())
ser.close()
PY

unset _B64_CONF _B64_SSID
echo
echo "STA config written to the board (password shown nowhere)."
echo "Expect 'VERIFY ssid=1 psk=1 perm=600' above."
echo
echo "Next: unplug the board's Ethernet so prudent-netmgr switches wlan0 to STA"
echo "and joins the hotspot. (netmgr re-evaluates within ~20s, or run:"
echo "  python3 /tmp/sercmd.py $PORT 'systemctl restart prudent-netmgr' )"
