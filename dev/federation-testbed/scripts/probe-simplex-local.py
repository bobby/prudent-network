#!/usr/bin/env python3
"""Run a synthetic SimpleX conversation on a disconnected virtual LAN."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile

from lab_network import network_node, run

from simplex_lab import (
    check_disconnected, checked_assets, connect_contacts, exchange, open_chat, relay, require,
    verify_transfer,
)


def conduct(directory, assets):
    chat, smp_binary, xftp_binary = assets
    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "link", "set", "lab", "up")
    with ExitStack() as stack:
        relay_node, alice_node, bob_node = (network_node(stack, i) for i in (1, 2, 3))
        check_disconnected((relay_node, alice_node, bob_node))
        smp = relay(stack, relay_node, smp_binary, directory, "smp", "192.0.2.1", 5223)
        xftp = relay(stack, relay_node, xftp_binary, directory, "xftp", "192.0.2.1", 5443)
        alice = open_chat(stack, alice_node, directory, chat, "Alice", smp, xftp)
        bob = open_chat(stack, bob_node, directory, chat, "Bob", smp, xftp)
        alice.ready()
        bob.ready()
        connect_contacts(alice, bob, "Alice", "Bob")
        exchange(alice, bob, "Bob", "synthetic-local-text-alpha")
        exchange(bob, alice, "Alice", "synthetic-local-text-beta")
        size = verify_transfer(directory, alice, bob, "Bob")

        check_disconnected((relay_node, alice_node, bob_node))
        return {
            "client": run(chat, "--version").splitlines()[0],
            "smp": run(smp_binary, "--version"),
            "xftp": run(xftp_binary, "--version"),
            "internet_route": "absent_ipv4_and_ipv6",
            "direct_chat_code": "matched_and_verified_on_both_clients",
            "direct_messages_received": 2,
            "xftp_bytes_verified": size,
            "application_path": "SMP_and_XFTP_on_isolated_LAN",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.parent_netns_fd is None:
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        os.set_inheritable(parent, True)
        os.execvp("unshare", ("unshare", "--user", "--map-root-user", "--net", "--",
                             sys.executable, "-B", str(Path(__file__).resolve()),
                             "--bin-dir", str(args.bin_dir.resolve()),
                             "--parent-netns-fd", str(parent)))
    parent = os.readlink(f"/proc/self/fd/{args.parent_netns_fd}")
    require(parent.startswith("net:[") and parent != os.readlink("/proc/self/ns/net"),
            "refusing to run outside a new network namespace")
    os.close(args.parent_netns_fd)
    assets = checked_assets(args.bin_dir)
    with tempfile.TemporaryDirectory(prefix="prudent-simplex-local-") as temporary:
        print(json.dumps(conduct(Path(temporary), assets), sort_keys=True))


if __name__ == "__main__":
    main()
