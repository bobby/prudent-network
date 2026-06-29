#!/usr/bin/env python3
"""prudent-cot-gateway — bridge ATAK CoT multicast across the Prudent Mesh overlay.

Per-node service. Terminates ATAK's localhost multicast (situational-awareness +
chat), and relays each CoT datagram as unicast UDP over the Prudent overlay
interface (`prdt0`) to every configured peer node; the peer's cot-gateway
re-injects it onto its own local multicast, where its ATAK clients pick it up.
ATAK runs unmodified in its default multicast configuration.

This is the `hardware/DESIGN.md` milestone-M2 "stopgap unicast fan-out": it rides
the existing `prdt0` data plane with **no daemon changes**. A later milestone
(the ADR-0078 group channel) replaces the per-peer fan-out with an MLS-keyed,
tree-replicated group channel — at which point this gateway keeps its multicast
edge and only its overlay transport changes.

Ported from Haven MANET's `integrations/atak/cot_bridge.py` (MIT). The multicast
intercept, CoT/CHAT detection, and zlib+fragmentation framing are kept; Haven's
Reticulum `RNS.Link` transport is replaced with `prdt0` unicast UDP.

Configuration is read from the environment (see cot-gateway.env):

  COT_PEERS          space/comma-separated peer overlay (prdt0) IPv6 addresses.
                     Empty => the gateway idles (intercepts but forwards nowhere).
  COT_OVERLAY_PORT   UDP port used between nodes on prdt0 (default 6970).
  COT_MCAST_IFACE    interface facing the ATAK clients (the AP, e.g. wlan0).
                     Multicast is joined on, and re-injected to, this interface.
                     Unset => INADDR_ANY (default-route interface), Haven behaviour.
  COT_SA_GROUP/PORT  ATAK SA multicast    (default 239.2.3.1 / 6969).
  COT_CHAT_GROUP/PORT ATAK GeoChat multicast (default 224.10.10.1 / 17012).
  COT_MAX_PAYLOAD    fragment threshold; sized under the 1280 prdt0 MTU (default 1100).
  COT_DASHBOARD      "1" => live terminal dashboard; else periodic log lines.
"""

import hashlib
import os
import socket
import struct
import sys
import threading
import time
import zlib

# ── Configuration (env-driven) ─────────────────────────────────────────────
def _env(name, default):
    v = os.environ.get(name)
    return v if v is not None and v != "" else default

def _peers(raw):
    return [p for p in raw.replace(",", " ").split() if p]

SA_GROUP = _env("COT_SA_GROUP", "239.2.3.1")
SA_PORT = int(_env("COT_SA_PORT", "6969"))
CHAT_GROUP = _env("COT_CHAT_GROUP", "224.10.10.1")
CHAT_PORT = int(_env("COT_CHAT_PORT", "17012"))
OVERLAY_PORT = int(_env("COT_OVERLAY_PORT", "6970"))
MCAST_IFACE = _env("COT_MCAST_IFACE", "")          # AP iface facing ATAK clients
PEERS = _peers(_env("COT_PEERS", ""))              # peer prdt0 IPv6 addresses
MAX_PAYLOAD = int(_env("COT_MAX_PAYLOAD", "1100"))  # under the 1280 prdt0 MTU
DASHBOARD = _env("COT_DASHBOARD", "0") == "1"
DEDUP_TTL = 30.0
MAX_LOG_LINES = 12

try:
    HOSTNAME = socket.gethostname()
except OSError:
    HOSTNAME = "unknown"

ZLIB_MAGIC = (b"\x78\x9c", b"\x78\x01", b"\x78\xda")

# ── Shared state ───────────────────────────────────────────────────────────
_lock = threading.Lock()
_tx_pkts = _rx_pkts = _tx_bytes = _rx_bytes = 0
_event_log = []
_frag_buffer = {}          # msg_id_hex -> {frags, total, time}
_seen = {}                 # payload digest -> expiry (loop/dup guard)
_start = time.monotonic()


def _ts():
    return time.strftime("%H:%M:%S")


def log(msg):
    line = f"  {_ts()}  {msg}"
    with _lock:
        _event_log.append(line)
        if len(_event_log) > MAX_LOG_LINES:
            _event_log.pop(0)
    if not DASHBOARD:
        print(line.strip(), flush=True)


def _seen_recently(payload):
    """True if this exact CoT payload was handled within DEDUP_TTL (defence in
    depth against any duplicate fan-out path; the primary loop guard is
    IP_MULTICAST_LOOP=0 + the no-relay design — a node never re-forwards what it
    re-injects)."""
    digest = hashlib.blake2b(payload, digest_size=16).digest()
    now = time.monotonic()
    with _lock:
        for k, exp in list(_seen.items()):
            if exp < now:
                del _seen[k]
        if digest in _seen:
            return True
        _seen[digest] = now + DEDUP_TTL
    return False


# ── Sockets ────────────────────────────────────────────────────────────────
def _ifindex():
    if not MCAST_IFACE:
        return 0
    try:
        return socket.if_nametoindex(MCAST_IFACE)
    except OSError as e:
        log(f"WARN COT_MCAST_IFACE={MCAST_IFACE!r} not found ({e}); using default iface")
        return 0


def make_mcast_socket(group, port, ifindex):
    """Receive socket joined to `group`:`port` on the ATAK-facing interface."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    # ip_mreqn: 4s multiaddr + 4s local-addr(any) + i ifindex — binds the join to
    # a specific interface so we hear the ATAK clients, not whatever the default
    # route happens to be.
    mreq = struct.pack("=4s4si", socket.inet_aton(group), b"\x00\x00\x00\x00", ifindex)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    if ifindex:
        # Re-injected multicast egresses the ATAK-facing interface, not prdt0.
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                     struct.pack("=4s4si", b"\x00\x00\x00\x00", b"\x00\x00\x00\x00", ifindex))
    s.settimeout(0.2)
    return s


def make_overlay_socket():
    """Bidirectional UDP socket on prdt0 carrying CoT between nodes."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::", OVERLAY_PORT))
    s.settimeout(0.2)
    return s


# ── CoT helpers (kept from Haven's bridge) ─────────────────────────────────
def detect_type(data):
    sample = data[:512]
    if b"GeoChat" in sample or b"__chat" in sample:
        return "CHAT"
    return "CoT"


def maybe_decompress(data):
    if data[:2] in ZLIB_MAGIC:
        try:
            return zlib.decompress(data)
        except zlib.error:
            return data
    return data


def reassemble(msg_id_hex, seq, total, data):
    entry = _frag_buffer.setdefault(msg_id_hex, {"frags": {}, "total": total, "time": time.monotonic()})
    entry["frags"][seq] = data
    if len(entry["frags"]) == entry["total"]:
        full = b"".join(entry["frags"][i] for i in range(entry["total"]))
        del _frag_buffer[msg_id_hex]
        return full
    return None


# ── Overlay TX: local multicast -> peers ───────────────────────────────────
def forward_to_peers(overlay_sock, data, label):
    global _tx_pkts, _tx_bytes
    if not PEERS:
        return
    if _seen_recently(data):
        return
    compressed = zlib.compress(data, 9)
    with _lock:
        _tx_pkts += 1
        _tx_bytes += len(data)
    if len(compressed) <= MAX_PAYLOAD:
        payloads = [compressed]
        desc = f"{len(compressed)}b"
    else:
        msg_id = hashlib.md5(data).digest()[:4]
        frag = MAX_PAYLOAD - 7
        chunks = [compressed[i:i + frag] for i in range(0, len(compressed), frag)]
        total = len(chunks)
        payloads = [b"F" + msg_id + bytes([seq, total]) + c for seq, c in enumerate(chunks)]
        desc = f"{len(compressed)}b/{total}frags"
    for peer in PEERS:
        for p in payloads:
            try:
                overlay_sock.sendto(p, (peer, OVERLAY_PORT))
            except OSError as e:
                log(f"TX ERR -> {peer}: {e}")
    log(f"> {label} {len(data)}b -> zlib {desc} -> {len(PEERS)} peer(s)")


# ── Overlay RX: peers -> local multicast ───────────────────────────────────
def reinject(out_sock, payload):
    out_sock.sendto(payload, (SA_GROUP, SA_PORT))
    out_sock.sendto(payload, (CHAT_GROUP, CHAT_PORT))


def overlay_rx_loop(overlay_sock, sa_sock, chat_sock):
    global _rx_pkts, _rx_bytes
    while True:
        try:
            message, _ = overlay_sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError as e:
            log(f"RX ERR {e}")
            time.sleep(0.2)
            continue
        try:
            if message[:1] == b"F" and len(message) > 7:
                msg_id_hex = message[1:5].hex()
                seq, total = message[5], message[6]
                full = reassemble(msg_id_hex, seq, total, message[7:])
                if full is None:
                    continue
                payload = maybe_decompress(full)
            else:
                payload = maybe_decompress(message)
            if _seen_recently(payload):
                continue
            label = detect_type(payload)
            with _lock:
                _rx_pkts += 1
                _rx_bytes += len(payload)
            reinject(sa_sock, payload)
            log(f"< {label} {len(payload)}b -> ATAK")
        except OSError as e:
            log(f"RX inject ERR {e}")

        now = time.monotonic()
        for k, v in list(_frag_buffer.items()):
            if now - v["time"] > DEDUP_TTL:
                del _frag_buffer[k]


# ── Dashboard (optional) ───────────────────────────────────────────────────
W = 62

def _dash_loop():
    sys.stdout.write("\033[?25l\033[2J")
    sys.stdout.flush()
    rowf = lambda t="": "  | " + t[:W].ljust(W) + " |"
    sepf = lambda c="=": "  +" + c * (W + 2) + "+"
    while True:
        time.sleep(2)
        up = int(time.monotonic() - _start)
        m, s = divmod(up, 60)
        h, m = divmod(m, 60)
        with _lock:
            tx, rx, txb, rxb, logs = _tx_pkts, _rx_pkts, _tx_bytes, _rx_bytes, list(_event_log)
        lines = [
            sepf("="), rowf(f"Prudent CoT Gateway -- {HOSTNAME}"), sepf("="), rowf(),
            rowf(f"Overlay port   {OVERLAY_PORT}/udp on prdt0"),
            rowf(f"ATAK iface     {MCAST_IFACE or '(default)'}"),
            rowf(f"Peers          {len(PEERS)}: {', '.join(PEERS) or '(none)'}"[:W]),
            rowf(f"Uptime         {h}h {m}m {s}s" if h else f"  Uptime         {m}m {s}s".strip()),
            rowf(),
            rowf(f"TX (ATAK > overlay)   {tx:<6} pkts   {txb/1024:.1f} KB"),
            rowf(f"RX (overlay > ATAK)   {rx:<6} pkts   {rxb/1024:.1f} KB"),
            rowf(), sepf("-"),
        ]
        lines += [rowf(l.strip()) for l in logs]
        lines += [rowf() for _ in range(MAX_LOG_LINES - len(logs))]
        lines += [sepf("="), "  Ctrl+C to exit"]
        sys.stdout.write("\033[H" + "".join(l + "\033[K\n" for l in lines) + "\033[J")
        sys.stdout.flush()


# ── Main ───────────────────────────────────────────────────────────────────
def main():
    ifindex = _ifindex()
    sa_sock = make_mcast_socket(SA_GROUP, SA_PORT, ifindex)
    chat_sock = make_mcast_socket(CHAT_GROUP, CHAT_PORT, ifindex)
    overlay_sock = make_overlay_socket()

    log(f"cot-gateway up: {len(PEERS)} peer(s), overlay :{OVERLAY_PORT}, iface {MCAST_IFACE or '(default)'}")
    if not PEERS:
        log("WARN no COT_PEERS configured — intercepting locally but forwarding nowhere")

    threading.Thread(target=overlay_rx_loop, args=(overlay_sock, sa_sock, chat_sock), daemon=True).start()
    if DASHBOARD:
        threading.Thread(target=_dash_loop, daemon=True).start()

    try:
        while True:
            for sock, label in ((sa_sock, "CoT"), (chat_sock, "CHAT")):
                try:
                    data, _ = sock.recvfrom(8192)
                except socket.timeout:
                    continue
                except OSError as e:
                    log(f"mcast ERR {e}")
                    continue
                if data:
                    forward_to_peers(overlay_sock, data, label)
    except KeyboardInterrupt:
        if DASHBOARD:
            sys.stdout.write("\033[?25h")
        print("\n  cot-gateway shutting down")


if __name__ == "__main__":
    main()
