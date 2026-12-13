"""Exercise local delivery and cross-site recovery on two isolated LANs."""

from contextlib import ExitStack

from lab_network import network_node, run
from simplex_lab import (
    check_disconnected, connect_contacts, exchange, has_message, open_chat, relay,
    require, verify_transfer,
)


def open_site(stack, directory, assets, bridge, relay_index, names):
    directory.mkdir()
    chat, smp_binary, xftp_binary = assets
    nodes = tuple(network_node(stack, relay_index + offset, bridge=bridge)
                  for offset in range(3))
    address = f"192.0.2.{relay_index}"
    smp = relay(stack, nodes[0], smp_binary, directory, "smp", address, 5223)
    xftp = relay(stack, nodes[0], xftp_binary, directory, "xftp", address, 5443)
    clients = tuple(open_chat(stack, node, directory, chat, name, smp, xftp)
                    for node, name in zip(nodes[1:], names, strict=True))
    for client in clients:
        client.ready()
    connect_contacts(*clients, *names)
    return nodes, clients


def verify_two_site_partition(directory, assets):
    for bridge in ("site-a", "site-b"):
        run("ip", "link", "add", bridge, "type", "bridge")
        run("ip", "link", "set", bridge, "up")
    run("ip", "link", "add", "site-link-a", "type", "veth", "peer", "name", "site-link-b")
    for side in ("a", "b"):
        run("ip", "link", "set", f"site-link-{side}", "master", f"site-{side}")
        run("ip", "link", "set", f"site-link-{side}", "up")

    first_site = directory / "site-a"
    second_site = directory / "site-b"
    with ExitStack() as stack:
        first_nodes, (alice, bob) = open_site(stack, first_site, assets, "site-a", 21, ("Alice", "Bob"))
        second_nodes, (carol, dave) = open_site(stack, second_site, assets, "site-b", 24, ("Carol", "Dave"))
        check_disconnected(first_nodes + second_nodes)
        connect_contacts(alice, carol, "Alice", "Carol")
        exchange(alice, carol, "Carol", "synthetic-cross-site-before-cut")
        exchange(carol, alice, "Alice", "synthetic-cross-site-reply-before-cut")
        verified_code = alice.command("/code Carol")["connectionCode"]

        run("ip", "link", "set", "site-link-a", "down")
        pending = "synthetic-cross-site-pending"
        sent = alice.command(f"@Carol {pending}")
        require(sent["type"] == "newChatItems" and has_message(sent, pending),
                "cross-site message was not accepted by the local client")
        exchange(alice, bob, "Bob", "synthetic-site-a-during-cut")
        exchange(bob, alice, "Alice", "synthetic-site-a-reply-during-cut")
        exchange(carol, dave, "Dave", "synthetic-site-b-during-cut")
        exchange(dave, carol, "Carol", "synthetic-site-b-reply-during-cut")
        bytes_a, _ = verify_transfer(first_site, alice, bob, "Bob")
        bytes_b, _ = verify_transfer(second_site, carol, dave, "Dave")
        early = carol.observe("newChatItems", lambda event: has_message(event, pending), seconds=8)
        require(early is None, "cross-site message was delivered with the link down")
        check_disconnected(first_nodes + second_nodes)

        run("ip", "link", "set", "site-link-a", "up")
        carol.event("newChatItems", lambda event: has_message(event, pending))
        exchange(carol, alice, "Alice", "synthetic-cross-site-reply-after-heal")
        require(alice.command("/code Carol")["connectionCode"] == verified_code
                and carol.command("/code Alice")["connectionCode"] == verified_code,
                "cross-site correspondent code changed after heal")
        check_disconnected(first_nodes + second_nodes)
        return {
            "local_text_both_directions_during_cut": True,
            "xftp_bytes_verified_during_cut": {"site_a": bytes_a, "site_b": bytes_b},
            "cross_site_delivery_during_cut": "not_observed",
            "pending_message_delivered_after_heal": True,
            "cross_site_contact_code_preserved": True,
        }
