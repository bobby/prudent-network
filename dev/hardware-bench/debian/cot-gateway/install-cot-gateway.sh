#!/usr/bin/env bash
# install-cot-gateway.sh — install the ATAK CoT gateway on a running Prudent node.
# Run on the node (root). For fresh images the seed pipeline bakes this in; use
# this script to install/update on an already-booted board.
#
#   ./install-cot-gateway.sh [PEER_OVERLAY_ADDR ...]
#
# Any args are written as COT_PEERS (the other nodes' prdt0 addresses). With no
# args the gateway installs idle (configure /etc/prudent-mesh/cot-gateway.env later).
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
SBIN=/usr/local/sbin/prudent-cot-gateway
ENVF=/etc/prudent-mesh/cot-gateway.env
UNIT=/etc/systemd/system/prudent-cot-gateway.service

install -D -m0755 "$SRC_DIR/cot_gateway.py" "$SBIN"

if [ ! -f "$ENVF" ]; then
	install -D -m0644 "$SRC_DIR/cot-gateway.env" "$ENVF"
fi
if [ "$#" -gt 0 ]; then
	peers="$*"
	if grep -q '^COT_PEERS=' "$ENVF"; then
		sed -i -E "s|^COT_PEERS=.*|COT_PEERS=\"${peers}\"|" "$ENVF"
	else
		echo "COT_PEERS=\"${peers}\"" >> "$ENVF"
	fi
	echo "cot-gateway: COT_PEERS=\"${peers}\""
fi

install -D -m0644 "$SRC_DIR/../systemd/prudent-cot-gateway.service" "$UNIT"

systemctl daemon-reload
systemctl enable --now prudent-cot-gateway.service
systemctl --no-pager status prudent-cot-gateway.service | head -5 || true
echo "cot-gateway installed. Logs: journalctl -u prudent-cot-gateway -f"
