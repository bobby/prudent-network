# Host networking layer — `prudent-netmgr` (ADR-0077 Part B)

The host side of the internet-gateway feature. The mesh daemon (`prudent-meshd`)
advertises `is_gateway` and egresses non-member traffic (ADR-0077 Part A); this
layer decides **when** a board is a gateway, drives the single Wi-Fi radio
between AP and STA roles, and wires the NAT / NAT64 / default-route plumbing the
daemon deliberately does **not** touch (L26 — the daemon never probes interfaces
or mutates host routing).

## The state machine (`prudent-netmgr.sh`)

One AIC8800 radio (`wlan0`) → one role at a time:

| Condition                                   | `wlan0` role | Uplink        | Gateway |
|---------------------------------------------|--------------|---------------|---------|
| Ethernet (`end1`) carrier up                | Liahona **AP** | Ethernet    | yes     |
| No Ethernet, configured Wi-Fi reachable     | **STA**      | Wi-Fi (`wlan0`) | yes   |
| No Ethernet, configured Wi-Fi unreachable   | Liahona **AP** | none        | no      |

Re-evaluated on every `ip monitor` link/addr/route event (debounced) and on a
periodic safety tick. Role + uplink transitions are edge-triggered (no hostapd /
wpa_supplicant churn when nothing changed).

## What a gateway turns on

When an uplink exists, `prudent-netmgr`:

1. writes `gateway = true` into `/etc/prudent-mesh/config.toml` and restarts
   `prudent-meshd` (only on change) → the daemon advertises `is_gateway`;
2. enables IPv4+IPv6 forwarding;
3. writes `/etc/prudent-mesh/nft-uplink.conf` (`define UPLINK = "<iface>"`) and
   loads `nftables.conf` → masquerade for the Liahona subnet, the mesh overlay
   (`prdt0`), and the NAT64 pool out the current uplink;
4. starts **NAT64** (`prudent-nat64.service` → tayga, `64:ff9b::/96`) and
   **DNS64** (`prudent-dns64.service` → unbound on loopback:5353) so the
   IPv6-only mesh + Liahona phones reach the IPv4 internet;
5. removes the mesh default route (a gateway keeps its own uplink default).

A **non-gateway** node does the inverse: `gateway = false`, NAT/NAT64 off, and
installs `::/0 dev prdt0` (metric 1024) so its internet-bound traffic flows into
the mesh toward whichever peer is a gateway (Part A forwards it there).

## Units (all but `prudent-netmgr` are netmgr-managed, no boot symlinks)

- `prudent-netmgr.service` — the loop (enabled at boot).
- `prudent-liahona-ap.service` — hostapd (Liahona AP).
- `prudent-liahona-dhcp.service` — dnsmasq DHCP for `10.74.99.0/24`.
- `prudent-wifi-sta.service` — wpa_supplicant STA on the configured Wi-Fi.
- `prudent-nat64.service` — tayga NAT64 (gateway-only).
- `prudent-dns64.service` — unbound DNS64 (gateway-only).

## Provisioning

`prudent-firstboot.sh` templates `/etc/prudent-mesh/netmgr.env` (the STA uplink
SSID + iface names) and the STA client config from `device.toml`
(`sta_ssid` / `sta_psk`). An empty `sta_ssid` disables the STA arm — the board
then stays in Liahona-AP mode whenever there is no Ethernet.

## Pure-IPv6 phone path (works without NAT64/DNS64)

A phone on a **non-gateway** board's Liahona AP reaches the IPv6 internet
end-to-end with no NAT64/DNS64:

- the AP hands the phone an IPv6 ULA (`fd74:9900::/64`) via SLAAC + RA, a default
  route (the board), and a public IPv6 resolver (RDNSS) — see
  `dnsmasq-liahona.conf`;
- `setup_liahona_v6` (in `prudent-netmgr.sh`) enables IPv6 forwarding and
  installs a **NAT66** rule masquerading the Liahona prefix onto the board's own
  `prdt0` (mesh) address, in a dedicated `ip6 prudent_liahona` table.

The NAT66 is the load-bearing trick: the mesh routes **member** addresses (L15
hybrid-key IIDs), not the phone's subnet, so the phone is masqueraded to look
like it originates from the board (a member). Replies route back to the board
as a normal peer; the board un-NATs to the phone. On a gateway the phone
egresses via the uplink instead (the `ip6 nat` uplink-masquerade fires by output
interface), so the same rules cover both roles. Path:

```
iPhone (fd74:9900::x) → board A (NAT66 → A's mesh addr) → HaLow → board B
  → (NAT66 → B's global IPv6) → IPv6 internet → … → back
```

Use a dual-stack / IPv6 test site (`test-ipv6.com`, `ipv6.google.com`).

## Known follow-up

**IPv4-only sites** from any non-gateway phone still need NAT64 + DNS64 returning
`64:ff9b::` addresses. Cross-node DNS64 orchestration (a non-gateway resolver
forwarding to a gateway's unbound over the mesh) is deferred; the pure-IPv6 path
above covers dual-stack sites today, and every board with its own uplink (the
two locked bench use-cases) gets full IPv4+IPv6 via its local NAT64/DNS64.
