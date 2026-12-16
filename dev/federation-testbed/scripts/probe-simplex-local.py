#!/usr/bin/env python3
"""Run a synthetic SimpleX conversation on a disconnected virtual LAN."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile

from lab_network import namespace, network_node, run
from simplex_egress import verify_approved_egress
from simplex_two_site import verify_two_site_partition

from simplex_lab import (
    CHAT_API_PORT, SEPARATE_PRIVATE_GROUP, check_disconnected, checked_assets, connect_contacts, exchange, has_message,
    open_chat, private_group_pq_ratchet, relay, require, reject_other_contact_code, verify_contact,
    verify_direct_pq_ratchet, verify_group_removal, verify_group_separation, verify_group_sender_attribution,
    restart_chat, verify_changed_app_key, verify_transfer,
)


def conduct(directory, assets, group_check, restart_check):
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
        relay_stack = stack.enter_context(ExitStack())
        alice_stack = stack.enter_context(ExitStack())
        bob_stack = stack.enter_context(ExitStack())
        smp = relay(relay_stack, relay_node, smp_binary, directory, "smp", "192.0.2.1", 5223)
        xftp = relay(relay_stack, relay_node, xftp_binary, directory, "xftp", "192.0.2.1", 5443)
        alice = open_chat(alice_stack, alice_node, directory, chat, "Alice", smp, xftp)
        bob = open_chat(bob_stack, bob_node, directory, chat, "Bob", smp, xftp)
        if group_check:
            carol_stack = stack.enter_context(ExitStack())
            carol = open_chat(carol_stack, carol_node, directory, chat, "Carol", smp, xftp)
            carol.ready()
        alice.ready()
        bob.ready()
        connect_contacts(alice, bob, "Alice", "Bob")
        alpha, beta = "synthetic-local-text-alpha", "synthetic-local-text-beta"
        exchange(alice, bob, "Bob", alpha)
        exchange(bob, alice, "Alice", beta)
        direct_ratchet = verify_direct_pq_ratchet(alice, bob, "Alice", "Bob")
        size, relay_files = verify_transfer(directory, alice, bob, "Bob", relay_messages=(alpha, beta))

        group = None
        separate_group = None
        sender_attribution = None
        if group_check:
            connect_contacts(alice, carol, "Alice", "Carol")
            reject_other_contact_code(alice, "Bob", "Carol")
            verify_contact(alice, bob, "Alice", "Bob")
            separate_group = verify_group_separation(alice, bob, carol, relay_directory=directory)
            group = verify_group_removal(alice, bob, carol, directory=directory)
            group["other_contact_code"] = "rejected_before_group_trial"
            profile = directory / "same-name-group-sender"
            profile.mkdir(mode=0o700)
            with ExitStack() as namesake_stack:
                namesake = open_chat(namesake_stack, carol_node, profile, chat, "Bob", smp, xftp,
                                     api_port=CHAT_API_PORT + 1)
                namesake.ready()
                sender_attribution = verify_group_sender_attribution(alice, bob, namesake)
        check_disconnected(nodes)
        report = {
            "client": run(chat, "--version").splitlines()[0],
            "smp": run(smp_binary, "--version"),
            "xftp": run(xftp_binary, "--version"),
            "internet_route": "absent_ipv4_and_ipv6",
            "direct_chat_code": "matched_and_verified_on_both_clients",
            "direct_messages_received": 2,
            "direct_reported_pq_ratchet": direct_ratchet,
            "xftp_bytes_verified": size,
            "relay_files_without_fixture_plaintext": relay_files,
            "application_path": "SMP_and_XFTP_on_isolated_LAN",
        }
        if group is not None:
            report["group"] = group
            report["separate_group"] = separate_group
            report["group_sender_attribution"] = sender_attribution
        if restart_check:
            prior_code = alice.command("/code Bob")["connectionCode"]
            alice_stack.close()
            bob_stack.close()
            if group_check:
                carol_stack.close()
            relay_stack.close()
            listeners = run(*namespace(relay_node, "ss", "-H", "-lnt"))
            require(not any(f":{port} " in listeners for port in (5223, 5443)),
                    "a relay was still listening after shutdown")
            check_disconnected(nodes)
            resumed_smp = relay(relay_stack, relay_node, smp_binary, directory,
                                "smp", "192.0.2.1", 5223, restart=True)
            resumed_xftp = relay(relay_stack, relay_node, xftp_binary, directory,
                                 "xftp", "192.0.2.1", 5443, restart=True)
            require((smp, xftp) == (resumed_smp, resumed_xftp), "relay identities changed on restart")
            alice = open_chat(alice_stack, alice_node, directory, chat, "Alice", smp, xftp)
            alice.ready()
            restarted_bob = open_chat(bob_stack, bob_node, directory, chat, "Bob", smp, xftp)
            restarted_bob.ready()
            require(alice.command("/code Bob")["connectionCode"] == prior_code
                    and restarted_bob.command("/code Alice")["connectionCode"] == prior_code,
                    "the existing contact changed on restart")
            exchange(alice, restarted_bob, "Bob", "synthetic-text-after-restart-alpha")
            exchange(restarted_bob, alice, "Alice", "synthetic-text-after-restart-beta")
            resumed_ratchet = verify_direct_pq_ratchet(alice, restarted_bob, "Alice", "Bob")
            for name in ("synthetic-transfer.bin", "received-transfer.bin"):
                (directory / name).unlink()
            resumed_bytes, _ = verify_transfer(directory, alice, restarted_bob, "Bob")
            check_disconnected(nodes)
            report["restart_recovery"] = {
                "existing_contact_code_preserved": True,
                "relay_identities_preserved": True,
                "direct_messages_received": 2,
                "direct_reported_pq_ratchet": resumed_ratchet,
                "xftp_bytes_verified": resumed_bytes,
            }
            if group_check:
                carol = open_chat(carol_stack, carol_node, directory, chat, "Carol", smp, xftp)
                carol.ready()
                private = f"#{SEPARATE_PRIVATE_GROUP}"
                for sender, receiver, tag in ((alice, carol, "alpha"), (carol, alice, "beta")):
                    message = f"synthetic-private-after-restart-{tag}"
                    sender.command(f"{private} {message}")
                    receiver.event("newChatItems", lambda event: has_message(event, message))
                report["restart_recovery"]["sampled_group_pair_reported_pq_ratchet"] = private_group_pq_ratchet(
                    alice, carol, private, "Alice", "Carol",
                )
            alice, report["changed_app_key"] = verify_changed_app_key(
                alice, restarted_bob, bob_node, directory, chat, smp, xftp,
                lambda: restart_chat(alice_stack, alice_node, directory, chat, "Alice", smp, xftp),
            )
            check_disconnected(nodes)
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--group-check", action="store_true")
    parser.add_argument("--restart-check", action="store_true")
    parser.add_argument("--two-site-check", action="store_true")
    parser.add_argument("--egress-check", action="store_true")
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
        if args.restart_check:
            command += ("--restart-check",)
        if args.two_site_check:
            command += ("--two-site-check",)
        if args.egress_check:
            command += ("--egress-check",)
        os.execvp("unshare", command)
    parent = os.readlink(f"/proc/self/fd/{args.parent_netns_fd}")
    require(parent.startswith("net:[") and parent != os.readlink("/proc/self/ns/net"),
            "refusing to run outside a new network namespace")
    os.close(args.parent_netns_fd)
    assets = checked_assets(args.bin_dir)
    with tempfile.TemporaryDirectory(prefix="prudent-simplex-local-") as temporary:
        directory = Path(temporary)
        report = conduct(directory, assets, args.group_check, args.restart_check)
        if args.two_site_check:
            report["two_site_partition"] = verify_two_site_partition(directory, assets)
        if args.egress_check:
            report["approved_egress"] = verify_approved_egress(directory, assets)
        print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
