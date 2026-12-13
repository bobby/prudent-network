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
    reject_other_contact_code, verify_contact, verify_group_removal, verify_transfer,
)


def conduct(directory, assets, group_check):
    chat, smp_binary, xftp_binary = assets
    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "link", "set", "lab", "up")
    with ExitStack() as stack:
        relay_node, alice_node, bob_node = (network_node(stack, i) for i in (1, 2, 3))
        nodes = [relay_node, alice_node, bob_node]
        if group_check:
            carol_node = network_node(stack, 4)
            nodes.append(carol_node)
        check_disconnected(nodes)
        smp = relay(stack, relay_node, smp_binary, directory, "smp", "192.0.2.1", 5223)
        xftp = relay(stack, relay_node, xftp_binary, directory, "xftp", "192.0.2.1", 5443)
        alice = open_chat(stack, alice_node, directory, chat, "Alice", smp, xftp)
        bob = open_chat(stack, bob_node, directory, chat, "Bob", smp, xftp)
        if group_check:
            carol = open_chat(stack, carol_node, directory, chat, "Carol", smp, xftp)
            carol.ready()
        alice.ready()
        bob.ready()
        connect_contacts(alice, bob, "Alice", "Bob")
        alpha, beta = "synthetic-local-text-alpha", "synthetic-local-text-beta"
        exchange(alice, bob, "Bob", alpha)
        exchange(bob, alice, "Alice", beta)
        size, relay_files = verify_transfer(directory, alice, bob, "Bob", relay_messages=(alpha, beta))

        group = None
        if group_check:
            connect_contacts(alice, carol, "Alice", "Carol")
            reject_other_contact_code(alice, "Bob", "Carol")
            verify_contact(alice, bob, "Alice", "Bob")
            group = verify_group_removal(alice, bob, carol)
            group["other_contact_code"] = "rejected_before_group_trial"
        check_disconnected(nodes)
        report = {
            "client": run(chat, "--version").splitlines()[0],
            "smp": run(smp_binary, "--version"),
            "xftp": run(xftp_binary, "--version"),
            "internet_route": "absent_ipv4_and_ipv6",
            "direct_chat_code": "matched_and_verified_on_both_clients",
            "direct_messages_received": 2,
            "xftp_bytes_verified": size,
            "relay_files_without_fixture_plaintext": relay_files,
            "application_path": "SMP_and_XFTP_on_isolated_LAN",
        }
        if group is not None:
            report["group"] = group
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--group-check", action="store_true")
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.parent_netns_fd is None:
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        os.set_inheritable(parent, True)
        command = ("unshare", "--user", "--map-root-user", "--net", "--",
                             sys.executable, "-B", str(Path(__file__).resolve()),
                             "--bin-dir", str(args.bin_dir.resolve()),
                             "--parent-netns-fd", str(parent))
        if args.group_check:
            command += ("--group-check",)
        os.execvp("unshare", command)
    parent = os.readlink(f"/proc/self/fd/{args.parent_netns_fd}")
    require(parent.startswith("net:[") and parent != os.readlink("/proc/self/ns/net"),
            "refusing to run outside a new network namespace")
    os.close(args.parent_netns_fd)
    assets = checked_assets(args.bin_dir)
    with tempfile.TemporaryDirectory(prefix="prudent-simplex-local-") as temporary:
        print(json.dumps(conduct(Path(temporary), assets, args.group_check), sort_keys=True))


if __name__ == "__main__":
    main()
