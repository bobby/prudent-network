"""Exercise local delivery and cross-site recovery on two isolated LANs."""

from contextlib import ExitStack
from hashlib import shake_256
import json

from lab_network import network_node, run
from simplex_lab import (
    check_disconnected, connect_contacts, exchange, has_message, open_chat, receive_transfer,
    offer_transfer, relay, require, transfer_file_id, verify_relay_storage, verify_transfer,
)
from simplex_link import impaired_link, link_counters, observe_impaired_link, prime_relay_path

ISOLATION_OBSERVATION_SECONDS = 8
RECOVERY_SECONDS = 90


def receive_pending_exchange(recipient, text, source):
    text_seen = False
    file_id = None

    def outstanding(event):
        return ((not text_seen and has_message(event, text))
                or (file_id is None and transfer_file_id(event, source.name) is not None))

    # The client may report the text and attachment in a single event.
    for _ in range(2):
        update = recipient.event("newChatItems", outstanding)
        text_seen = text_seen or has_message(update, text)
        if file_id is None:
            file_id = transfer_file_id(update, source.name)
        if text_seen and file_id is not None:
            break
    require(text_seen and file_id is not None, "pending text or attachment was missing after heal")
    source_data = source.read_bytes()
    destination = source.with_name(f"received-{source.name}")
    receive_transfer(recipient, file_id, destination, source_data, seconds=RECOVERY_SECONDS)
    return len(source_data)


def install_partner_xftp_pin(client, smp, local_xftp, partner_xftp):
    # The partner pin allows downloads from the approved source. Only the
    # local XFTP relay is enabled for placing newly sent attachments.
    user_id = client.command("/u")["user"]["userId"]
    servers = client.command(f"/_servers {user_id}")["userServers"]
    require(len(servers) == 1 and not servers[0].get("operator"),
            "unexpected SimpleX relay operator configuration")
    profile = servers[0]
    require([server["server"] for server in profile["smpServers"]] == [smp]
            and [server["server"] for server in profile["xftpServers"]] == [local_xftp],
            "unexpected SimpleX relay pins in the initial profile")
    profile["xftpServers"].append({
        "server": partner_xftp, "preset": False, "enabled": False, "roles": {}, "deleted": False,
    })
    result = client.command(f"/_servers {user_id} {json.dumps(servers)}")
    require(result["type"] == "cmdOk", "SimpleX did not install the partner XFTP pin")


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
    return nodes, clients, smp, xftp


def verify_attachment_integrity(directory, relay_directory, sender, receiver, peer):
    queued = relay_directory / "queued-files"
    earlier = {path for path in queued.rglob("*") if path.is_file()}
    directory.mkdir()
    source = directory / "synthetic-integrity.bin"
    data = shake_256(b"Prudent attachment integrity fixture").digest(131072)
    source.write_bytes(data)
    file_id = offer_transfer(sender, receiver, peer, source)
    receiver.event("rcvFileDescrReady", lambda event: event["rcvFileTransfer"]["fileId"] == file_id)
    chunks = [path for path in queued.rglob("*") if path.is_file() and path not in earlier]
    require(chunks and sum(chunk.stat().st_size for chunk in chunks) >= len(data),
            "the fixture did not stage the XFTP attachment")
    files = verify_relay_storage(relay_directory, (data[:32], data[-32:]))

    # Inject a storage fault into a new chunk from the disposable fixture.
    chunk = max(chunks, key=lambda path: path.stat().st_size)
    with chunk.open("r+b") as stream:
        original = stream.read(1)
        require(len(original) == 1, "missing staged attachment bytes")
        stream.seek(0)
        stream.write(bytes([original[0] ^ 1]))

    destination = directory / "received-corruption.bin"
    response = receiver.command(f"/fr {file_id} {destination}")
    require(response["type"] == "rcvFileAccepted", "SimpleX did not attempt the fixture download")
    event = receiver.event("rcvFileError", lambda update: update["rcvFileTransfer"]["fileId"] == file_id)
    error = event["agentError"]
    require(error["type"] == "BROKER" and error["brokerErr"] == {"type": "RESPONSE", "respErr": "DIGEST"},
            "the receiving client did not report an attachment digest mismatch")
    require(not destination.exists() or destination.stat().st_size == 0,
            "the client published bytes for the corrupted attachment")
    return files


def verify_impaired_delivery(directory, first_relay, second_relay, alice, carol):
    directions = (
        ("a_to_b", first_relay, second_relay, "192.0.2.24"),
        ("b_to_a", second_relay, first_relay, "192.0.2.21"),
    )
    for _, source, _, target in directions:
        prime_relay_path(source, target)
    with impaired_link():
        controls = {
            label: observe_impaired_link(source, receiver, target)
            for label, source, receiver, target in directions
        }
        before = link_counters()
        require(all(drops > 0 for _, drops in before), "the impairment queues did not record packet drops")
        transfers = {}
        for direction, sender, receiver, peer in (
            ("a_to_b", alice, carol, "Carol"), ("b_to_a", carol, alice, "Alice"),
        ):
            exchange(sender, receiver, peer, f"synthetic-impaired-link-{direction}")
            path = directory / direction
            path.mkdir(parents=True)
            transfers[direction], _ = verify_transfer(path, sender, receiver, peer)
        after = link_counters()
        require(all(finished > started for (started, _), (finished, _) in zip(before, after, strict=True)),
                "the app exchange did not exercise both impairment queues")
    return {
        "link_controls": controls,
        "text_delivered_both_directions": True,
        "xftp_bytes_verified": transfers,
    }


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
        first_nodes, (alice, bob), smp_a, xftp_a = open_site(
            stack, first_site, assets, "site-a", 21, ("Alice", "Bob"),
        )
        second_nodes, (carol, dave), smp_b, xftp_b = open_site(
            stack, second_site, assets, "site-b", 24, ("Carol", "Dave"),
        )
        install_partner_xftp_pin(alice, smp_a, xftp_a, xftp_b)
        install_partner_xftp_pin(carol, smp_b, xftp_b, xftp_a)
        check_disconnected(first_nodes + second_nodes)
        connect_contacts(alice, carol, "Alice", "Carol")
        exchange(alice, carol, "Carol", "synthetic-cross-site-before-cut")
        exchange(carol, alice, "Alice", "synthetic-cross-site-reply-before-cut")
        verified_code = alice.command("/code Carol")["connectionCode"]
        connected = directory / "connected-delivery"
        for name, sender, receiver, peer in (
            ("a_to_b", alice, carol, "Carol"), ("b_to_a", carol, alice, "Alice"),
        ):
            path = connected / name
            path.mkdir(parents=True)
            verify_transfer(path, sender, receiver, peer)

        integrity_files = verify_attachment_integrity(
            directory / "attachment-integrity", first_site, alice, carol, "Carol",
        )

        degraded = verify_impaired_delivery(directory / "impaired-delivery", first_nodes[0], second_nodes[0],
                                            alice, carol)

        run("ip", "link", "set", "site-link-a", "down")
        pending = {}
        for direction, sender, receiver, peer, site in (
            ("a_to_b", alice, carol, "Carol", first_site),
            ("b_to_a", carol, alice, "Alice", second_site),
        ):
            message = f"synthetic-cross-site-pending-{direction}"
            source = site / f"synthetic-cross-site-{direction}.bin"
            source.write_bytes(shake_256(direction.encode()).digest(131072))
            sent = sender.command(f"@{peer} {message}")
            require(sent["type"] == "newChatItems" and has_message(sent, message),
                    "cross-site message was not accepted by the local client")
            offered = sender.command(f"/f @{peer} {source}")
            require(offered["type"] == "newChatItems" and transfer_file_id(offered, source.name) is not None,
                    "cross-site attachment was not accepted by the local client")
            pending[direction] = (receiver, message, source)
        exchange(alice, bob, "Bob", "synthetic-site-a-during-cut")
        exchange(bob, alice, "Alice", "synthetic-site-a-reply-during-cut")
        exchange(carol, dave, "Dave", "synthetic-site-b-during-cut")
        exchange(dave, carol, "Carol", "synthetic-site-b-reply-during-cut")
        bytes_a, _ = verify_transfer(first_site, alice, bob, "Bob")
        bytes_b, _ = verify_transfer(second_site, carol, dave, "Dave")
        for receiver, message, source in pending.values():
            early = receiver.observe(
                "newChatItems",
                lambda event: has_message(event, message) or transfer_file_id(event, source.name) is not None,
                seconds=ISOLATION_OBSERVATION_SECONDS,
            )
            require(early is None, "cross-site text or attachment was delivered with the link down")
        check_disconnected(first_nodes + second_nodes)

        run("ip", "link", "set", "site-link-a", "up")
        recovered_bytes = {
            direction: receive_pending_exchange(*delivery)
            for direction, delivery in pending.items()
        }
        exchange(carol, alice, "Alice", "synthetic-cross-site-reply-after-heal")
        require(alice.command("/code Carol")["connectionCode"] == verified_code
                and carol.command("/code Alice")["connectionCode"] == verified_code,
                "cross-site correspondent code changed after heal")
        check_disconnected(first_nodes + second_nodes)
        return {
            "impaired_link": degraded,
            "local_text_both_directions_during_cut": True,
            "xftp_bytes_verified_during_cut": {"site_a": bytes_a, "site_b": bytes_b},
            "cross_site_delivery_during_cut": "not_observed",
            "observation_seconds_per_direction": ISOLATION_OBSERVATION_SECONDS,
            "pending_text_delivered_both_directions_after_heal": True,
            "pending_xftp_bytes_verified_after_heal": recovered_bytes,
            "cross_site_contact_code_preserved": True,
            "relay_files_without_attachment_fixture_plaintext": integrity_files,
            "corrupted_relay_attachment_rejected": True,
        }
