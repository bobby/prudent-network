"""Exercise the pinned SimpleX clients and relays with an isolated egress guard."""

from contextlib import ExitStack
import json
import subprocess
import sys

from lab_network import eventually, namespace, network_node, run
from simplex_lab import (
    CHAT_API_PORT, connect_contacts, exchange, has_message, open_chat, relay, require, verify_transfer,
)

RELAY_HOST = "192.0.2.1"
SMP_PORT = 5223
XFTP_PORT = 5443
WATCH_SECONDS = 8
# The pinned SimpleX client allows 45 s for a background connect and 30 s
# for a background request. Leave room for both and short retry backoff.
# https://github.com/simplex-chat/simplexmq/blob/30d3edf0e272c2da0af64f83dce9b7d53a5f1eb2/src/Simplex/Messaging/Client.hs#L423-L435
RECOVERY_SECONDS = 90
TABLE = "prudent_egress"


def packet_count(node, name):
    result = json.loads(run(*namespace(node, "nft", "-j", "list", "counter", "inet", TABLE, name)))
    counter, = (entry["counter"] for entry in result["nftables"] if "counter" in entry)
    require(counter["name"] == name and type(counter["packets"]) is int, "invalid egress counter")
    return counter["packets"]


def install_guard(node, index):
    rules = f"""
table inet {TABLE} {{
    counter denied {{}}
    counter relay_requests {{}}
    chain output {{
        type filter hook output priority 0; policy accept;
        meta l4proto != {{ tcp, udp }} return
        oifname "lo" ip daddr 127.0.0.1 tcp dport {CHAT_API_PORT} accept
        oifname "lo" ip daddr 127.0.0.1 tcp sport {CHAT_API_PORT} ct state established accept
        ip daddr {RELAY_HOST} tcp dport {{ {SMP_PORT}, {XFTP_PORT} }} counter name relay_requests accept
        ip saddr {RELAY_HOST} ip daddr {{ 192.0.2.2, 192.0.2.3 }} tcp sport {{ {SMP_PORT}, {XFTP_PORT} }} ct state established accept
        counter name denied drop
    }}
}}
"""
    subprocess.run(namespace(node, "nft", "-f", "-"), input=rules, text=True, check=True, timeout=8)
    # Give packets a route inside the throwaway bridge so the output hook
    # can count them. The guard is installed before either default route.
    run(*namespace(node, "ip", "-6", "addr", "add", f"2001:db8:1::{index}/64", "dev", "upstream", "nodad"))
    run(*namespace(node, "ip", "-4", "route", "add", "default", "dev", "upstream"))
    run(*namespace(node, "ip", "-6", "route", "add", "default", "dev", "upstream"))
    return verify_guard_controls(node)


def verify_guard_controls(node):
    run(*namespace(node, sys.executable, "-c", """
import socket
for family, destination in ((socket.AF_INET, '198.51.100.1'), (socket.AF_INET6, '2001:db8:2::1')):
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        try:
            probe.sendto(b'synthetic egress control', (destination, 53))
        except PermissionError:
            pass  # The counter below must still prove the packet hit the guard.
"""))
    baseline = packet_count(node, "denied")
    require(baseline == 2, "egress guard did not count both synthetic controls")
    return baseline


def verify_approved_egress(directory, assets):
    directory = directory / "egress"
    directory.mkdir(mode=0o700)
    bridge = "egress-lab"
    run("ip", "link", "add", bridge, "type", "bridge")
    run("ip", "link", "set", bridge, "up")
    chat, smp_binary, xftp_binary = assets
    with ExitStack() as stack:
        nodes = [network_node(stack, index, bridge=bridge) for index in (1, 2, 3)]
        relay_node, alice_node, bob_node = nodes
        denied_before = [install_guard(node, index) for index, node in enumerate(nodes, 1)]
        relay_stack = stack.enter_context(ExitStack())
        smp = relay(relay_stack, relay_node, smp_binary, directory, "smp", RELAY_HOST, SMP_PORT)
        xftp = relay(relay_stack, relay_node, xftp_binary, directory, "xftp", RELAY_HOST, XFTP_PORT)
        alice = open_chat(stack, alice_node, directory, chat, "Alice", smp, xftp)
        bob = open_chat(stack, bob_node, directory, chat, "Bob", smp, xftp)
        alice.ready()
        bob.ready()
        connect_contacts(alice, bob, "Alice", "Bob")
        exchange(alice, bob, "Bob", "synthetic-egress-control-text")
        transferred, _ = verify_transfer(directory, alice, bob, "Bob")

        relay_stack.close()
        listeners = run(*namespace(relay_node, "ss", "-H", "-lnt"))
        require(not any(f":{port} " in listeners for port in (SMP_PORT, XFTP_PORT)),
                "relay remained available during egress observation")
        requests_before = packet_count(alice_node, "relay_requests")
        marker = "synthetic-egress-during-relay-loss"
        sent = alice.command(f"@Bob {marker}")
        require(sent["type"] == "newChatItems" and has_message(sent, marker),
                "client did not accept the synthetic queued message")
        require(bob.observe("newChatItems", lambda event: has_message(event, marker), seconds=WATCH_SECONDS) is None,
                "message arrived while the configured relays were stopped")
        eventually(lambda: packet_count(alice_node, "relay_requests") > requests_before,
                   "client did not retry its configured relay during the outage")

        resumed_smp = relay(relay_stack, relay_node, smp_binary, directory, "smp", RELAY_HOST, SMP_PORT, restart=True)
        resumed_xftp = relay(relay_stack, relay_node, xftp_binary, directory, "xftp", RELAY_HOST, XFTP_PORT, restart=True)
        require((resumed_smp, resumed_xftp) == (smp, xftp), "relay identities changed during recovery")
        recovered = bob.observe("newChatItems", lambda event: has_message(event, marker),
                                seconds=RECOVERY_SECONDS)
        require(recovered is not None,
                f"the queued message did not arrive within {RECOVERY_SECONDS}s of relay recovery")
        exchange(bob, alice, "Alice", "synthetic-egress-after-relay-recovery")
        denied_after = [packet_count(node, "denied") for node in nodes]
        require(denied_after == denied_before, "an unapproved TCP or UDP packet reached the egress guard")

    return {
        "guard_controls": "ipv4_and_ipv6_counted",
        "unapproved_tcp_or_udp_packets": 0,
        "outage_observation_seconds": WATCH_SECONDS,
        "queued_text_after_recovery": "delivered",
        "xftp_bytes_verified": transferred,
    }
