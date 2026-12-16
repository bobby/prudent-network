#!/usr/bin/env python3
"""Run a synthetic SimpleX conversation on a disconnected virtual LAN."""

import argparse
from contextlib import ExitStack
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

from lab_network import eventually, namespace, network_node, run
from simplex_egress import verify_approved_egress
from simplex_two_site import verify_two_site_partition

from simplex_lab import (
    CHAT_API_PORT, SEPARATE_PRIVATE_GROUP, check_disconnected, checked_assets, connect_contacts, exchange, has_message,
    offer_transfer, open_chat, private_group_pq_ratchet, receive_transfer, relay, require, reject_other_contact_code,
    verify_contact,
    verify_direct_pq_ratchet, verify_group_removal, verify_group_separation, verify_group_sender_attribution,
    restart_chat, verify_changed_app_key, verify_transfer,
)


def restart_for_expiry(directory, services, node, binary, protocol, original, library, hours):
    port, sweep_pattern = {
        "xftp": (5443, rb"Expiration check:"),
        "smp": (5223, rb"messages stored: ([0-9]+), expired: ([0-9]+),"),
    }[protocol]
    log = directory / f"{protocol}.log"
    offset = log.stat().st_size
    started = int(time.time())
    address = relay(services, node, binary, directory, protocol, "192.0.2.1", port,
                    restart=True, expiry_clock=(library, hours) if hours else None)
    require(address == original, f"{protocol} identity changed during expiry check")

    # The listener can open before the startup sweep log is flushed.
    # Only accept a timestamp written by this specific process.
    def sweep():
        with log.open("rb") as stream:
            stream.seek(offset)
            sample = stream.read(64 * 1024)
        return re.search(rb"NOTE ([0-9-]+ [0-9:]+ [+-][0-9]{4}) [^\n]+\] " + sweep_pattern, sample)

    match = eventually(sweep, f"{protocol} did not report a startup expiration check")
    observed = datetime.strptime(match[1].decode("ascii"), "%Y-%m-%d %H:%M:%S %z").timestamp()
    require(started <= observed - hours * 3600 <= time.time(), f"unexpected {protocol.upper()} expiration clock")
    return tuple(map(int, match.groups()[1:]))


def verify_smp_expiry(directory, services, node, binary, original, library, days, marker):
    settings = (directory / "smp-config" / "smp-server.ini").read_text().splitlines()
    require({"store_messages = memory", "restore_messages = on", "expire_messages_days = 21",
             "expire_messages_on_start = on"}.issubset(settings), "unexpected SMP expiry policy")
    path = directory / "smp-state" / "smp-server-messages.log"
    services.close()
    require(0 < path.stat().st_size <= 1024 * 1024, "missing or oversized SMP queue fixture")
    saved = path.read_bytes()
    require(marker.encode() not in saved, "SMP message store exposed the queued text")
    stored, expired = restart_for_expiry(directory, services, node, binary, "smp", original, library, days * 24)
    if days < 21:
        require(stored > 0 and expired == 0, "SMP lost messages before expiry")
    else:
        require(stored == 0 and expired > 0, "SMP did not expire the queue")
    services.close()
    require(path.with_suffix(".log.bak").read_bytes() == saved, "unexpected SMP startup backup")
    require(bool(path.stat().st_size) == bool(stored), "unexpected SMP active queue after restart")
    restored = restart_for_expiry(directory, services, node, binary, "smp", original, library, 0)
    require(restored == (stored, 0), "SMP queue changed after clock restore")
    return {"stored": stored, "expired": expired, "startup_backup_matches_input": True}


def verify_xftp_expiry(directory, sender, receiver, services, node, binary, original, library):
    settings = directory / "xftp-config" / "file-server.ini"
    require("expire_files_hours = 48" in settings.read_text().splitlines(), "unexpected XFTP expiry policy")

    def chunks():
        return {p: p.stat().st_size for p in (directory / "queued-files").rglob("*") if p.is_file()}

    def stage(label):
        before = chunks()
        path = directory / f"synthetic-{label}.bin"
        data = hashlib.shake_256(label.encode("ascii")).digest(131072)
        path.write_bytes(data)
        file_id = offer_transfer(sender, receiver, "Bob", path)
        receiver.event("rcvFileDescrReady", lambda event: event["rcvFileTransfer"]["fileId"] == file_id)
        added = sum(size for path, size in chunks().items() if path not in before)
        require(added >= len(data), "missing XFTP expiry fixture")
        return file_id, data

    def restart(hours=0):
        restart_for_expiry(directory, services, node, binary, "xftp", original, library, hours)

    early, early_data = stage("early")
    late, _ = stage("late")
    staged = chunks()
    services.close()
    restart(24)
    require(chunks() == staged, "XFTP chunks changed before expiry")
    receive_transfer(receiver, early, directory / "early.bin", early_data)
    services.close()
    restart(50)
    remaining = len(chunks())
    require(remaining == 0, "expired XFTP payloads remained in the queue")
    services.close()
    restart()
    require(not chunks(), "expired XFTP payloads returned after restart")
    destination = directory / "late.bin"
    response = receiver.command(f"/fr {late} {destination}")
    require(response["type"] == "rcvFileAccepted", "recipient did not attempt the expired download")
    event = receiver.event("rcvFileError", lambda update: update["rcvFileTransfer"]["fileId"] == late)
    error = event["agentError"]
    require(error["type"] == "XFTP" and error["xftpErr"]["type"] == "AUTH",
            "expected an explicit XFTP refusal for the expired attachment")
    require(not destination.exists() or destination.stat().st_size == 0, "expired attachment returned data")
    fresh, fresh_data = stage("fresh")
    receive_transfer(receiver, fresh, directory / "fresh.bin", fresh_data)
    return {
        "configured_hours": 48,
        "simulated_24h_bytes_verified": len(early_data),
        "simulated_50h_chunks_remaining": remaining,
        "expired_download_after_clock_restore": "refused",
        "fresh_bytes_verified": len(fresh_data),
    }


def conduct(directory, assets, group_check, restart_check, expiry_library, smp_check):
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
        xftp_stack = stack.enter_context(ExitStack())
        alice_stack = stack.enter_context(ExitStack())
        bob_stack = stack.enter_context(ExitStack())
        smp = relay(relay_stack, relay_node, smp_binary, directory, "smp", "192.0.2.1", 5223)
        xftp = relay(xftp_stack, relay_node, xftp_binary, directory, "xftp", "192.0.2.1", 5443)
        alice = open_chat(alice_stack, alice_node, directory, chat, "Alice", smp, xftp)
        bob = open_chat(bob_stack, bob_node, directory, chat, "Bob", smp, xftp)
        alice.ready()
        bob.ready()
        connect_contacts(alice, bob, "Alice", "Bob")
        alpha, beta = "synthetic-local-text-alpha", "synthetic-local-text-beta"
        exchange(alice, bob, "Bob", alpha)
        exchange(bob, alice, "Alice", beta)
        direct_ratchet = verify_direct_pq_ratchet(alice, bob, "Alice", "Bob")
        smp_expiry = {}
        if smp_check:
            code = alice.command("/code Bob")["connectionCode"]
            for days in (20, 22):
                bob_stack.close()
                marker = f"synthetic-queued-{days}"
                alice.command(f"@Bob {marker}")
                alice.event("chatItemsStatusesUpdated", lambda event: any(
                    item["chatItem"]["meta"]["itemText"] == marker
                    and item["chatItem"]["meta"]["itemStatus"] == {"type": "sndSent", "sndProgress": "complete"}
                    for item in event["chatItems"]
                ))
                alice_stack.close()
                trial = verify_smp_expiry(directory, relay_stack, relay_node, smp_binary, smp,
                                          expiry_library, days, marker)
                bob = restart_chat(bob_stack, bob_node, directory, chat, "Bob", smp, xftp)
                alice = restart_chat(alice_stack, alice_node, directory, chat, "Alice", smp, xftp)
                require(alice.command("/code Bob")["connectionCode"] == code
                        and bob.command("/code Alice")["connectionCode"] == code,
                        "contact changed during SMP expiry check")
                exchange(alice, bob, "Bob", f"synthetic-fresh-{days}")
                delivered = bob.observe("newChatItems", lambda event: has_message(event, marker), seconds=8)
                require((delivered is not None) == (days < 21), "unexpected queued message delivery")
                trial.update(queued_delivered=delivered is not None, fresh_delivered=True)
                smp_expiry[f"simulated_{days}d"] = trial
            check_disconnected(nodes)
        if group_check:
            carol_stack = stack.enter_context(ExitStack())
            carol = open_chat(carol_stack, carol_node, directory, chat, "Carol", smp, xftp)
            carol.ready()
        size, relay_files = verify_transfer(directory, alice, bob, "Bob", relay_messages=(alpha, beta))

        expiry = None
        if expiry_library:
            expiry = verify_xftp_expiry(directory, alice, bob, xftp_stack, relay_node, xftp_binary, xftp,
                                        expiry_library)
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
        if smp_check:
            report["smp_expiry"] = {"configured_days": 21, **smp_expiry}
        if expiry is not None:
            report["xftp_expiry"] = expiry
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
            xftp_stack.close()
            relay_stack.close()
            listeners = run(*namespace(relay_node, "ss", "-H", "-lnt"))
            require(not any(f":{port} " in listeners for port in (5223, 5443)),
                    "a relay was still listening after shutdown")
            check_disconnected(nodes)
            resumed_smp = relay(relay_stack, relay_node, smp_binary, directory,
                                "smp", "192.0.2.1", 5223, restart=True)
            resumed_xftp = relay(xftp_stack, relay_node, xftp_binary, directory,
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
    expiry = parser.add_mutually_exclusive_group()
    expiry.add_argument("--relay-expiry-check", type=Path, metavar="LIBFAKETIME",
                        help="test queued SMP messages and XFTP files using a local libfaketime.so.1")
    expiry.add_argument("--xftp-expiry-check", type=Path, metavar="LIBFAKETIME",
                        help="test queued file expiry using a local libfaketime.so.1")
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
        if args.relay_expiry_check:
            command += ("--relay-expiry-check", str(args.relay_expiry_check.resolve(strict=True)))
        if args.xftp_expiry_check:
            command += ("--xftp-expiry-check", str(args.xftp_expiry_check.resolve(strict=True)))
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
        report = conduct(directory, assets, args.group_check, args.restart_check,
                         args.relay_expiry_check or args.xftp_expiry_check, bool(args.relay_expiry_check))
        if args.two_site_check:
            report["two_site_partition"] = verify_two_site_partition(directory, assets)
        if args.egress_check:
            report["approved_egress"] = verify_approved_egress(directory, assets)
        print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
