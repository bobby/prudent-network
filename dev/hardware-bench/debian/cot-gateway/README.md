# prudent-cot-gateway — ATAK over the Prudent Mesh overlay

Per-node service that lets unmodified ATAK / iTAK / WinTAK clients on different
mesh nodes share situational awareness (SA) and chat across the Prudent Mesh.
This is `hardware/DESIGN.md` **milestone M2** — the "stopgap unicast fan-out"
transport that rides the existing `prdt0` data plane with **no daemon changes**.

## How it works

```
  ATAK (phone on Node A WiFi)                    ATAK (phone on Node B WiFi)
        │ multicast 239.2.3.1:6969 (SA)                  ▲ multicast (re-injected)
        ▼ 224.10.10.1:17012 (chat)                       │
  cot-gateway A ── unicast UDP :6970 over prdt0 ──▶ cot-gateway B
        (zlib + fragment to <1280 MTU)        (reassemble + decompress)
```

Each node's gateway joins ATAK's two multicast groups on the AP interface
(`COT_MCAST_IFACE`, e.g. `wlan0`), and relays every CoT datagram as **unicast UDP
to each peer node's `prdt0` overlay address** (`COT_PEERS`). The receiving gateway
re-injects to its own local multicast. ATAK needs no configuration — it stays in
default multicast mode. Loop-free by design: `IP_MULTICAST_LOOP=0` plus a payload
dedup cache, and a node never re-forwards what it re-injects.

Ported from Haven MANET's `integrations/atak/cot_bridge.py` (MIT) — the multicast
intercept, CoT/CHAT detection, and zlib+fragmentation framing are kept; Haven's
Reticulum link transport is replaced with `prdt0` unicast.

## Install (already-booted board)

```bash
# On each node, passing the OTHER nodes' prdt0 overlay addresses:
ssh root@<node> 'ip -6 addr show prdt0'            # discover each node's prdt0 addr
./install-cot-gateway.sh <peerB-prdt0> <peerC-prdt0>
```

For fresh images the seed/pair pipeline bakes the service in and populates
`COT_PEERS`; see `seed-armbian-image.sh` / `pair-nodes.sh`.

## Config

`/etc/prudent-mesh/cot-gateway.env` — see `cot-gateway.env` for all keys. The one
you must set is `COT_PEERS` (space/comma-separated peer **prdt0** addresses — not
the HaLow ULAs, not this node's own prdt0 address).

## Verify

```bash
journalctl -u prudent-cot-gateway -f        # TX/RX log lines
# or run the live dashboard interactively:
systemctl stop prudent-cot-gateway
COT_DASHBOARD=1 /usr/local/sbin/prudent-cot-gateway
```

Pass (G2): an ATAK client on Node A and one on Node B see each other's SA + chat,
with ATAK in default multicast config.

## Firewall

The overlay CoT port (`COT_OVERLAY_PORT`, default `6970/udp`) must be accepted on
the mesh-facing path. The bench firewall (`debian/firewall/nftables.conf`) opens
it on `prdt0`.

## Next milestone

M3 replaces the per-peer unicast fan-out with the ADR-0078 MLS-keyed,
tree-replicated group channel (true group semantics, PQ, admission-gated). The
multicast edge here is unchanged; only the overlay transport swaps.
