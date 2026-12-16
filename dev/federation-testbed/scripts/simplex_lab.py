"""Reusable SimpleX clients and relays for isolated synthetic drills."""

from contextlib import ExitStack, closing, nullcontext
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time

from lab_network import eventually, namespace, run, start
from pilot_simplex import paired_state

ASSETS = {
    "simplex-chat-ubuntu-24_04-x86_64":
        "83267cd1aad0eabdf62b431d96a7732ba6f14047e64f4edab7ad49632f6ecb27",
    "smp-server-ubuntu-24_04-x86-64":
        "0ec0984a9f15d8a140c96e0c84948e37f581ed0a0140e6fc1d5677dcc9e5144c",
    "xftp-server-ubuntu-24_04-x86-64":
        "79b7a79ece0647c83c326f5101c57cf3df832e1b17cbca84ef89ad6c73e716be",
}
RTS = ("+RTS", "-N2", "-RTS")
CHAT_API_PORT = 5225


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def checked_assets(directory):
    result = []
    for name, expected in ASSETS.items():
        path = directory / name
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        require(digest == expected, f"checksum mismatch for {name}")
        require(os.access(path, os.X_OK), f"missing execute permission for {name}")
        result.append(path)
    return result


def chat_api_pipe(port):
    # The released client exposes its automation socket on this node's own
    # loopback. Stdin/stdout connect the lab driver to that namespace.
    import websocket

    api = eventually(lambda: connect_api(websocket, port), "SimpleX client API did not start", seconds=35)
    print("ready", flush=True)
    with closing(api):
        for line in sys.stdin:
            command = json.loads(line)
            api.settimeout(command["timeout"])
            if command["request"] is not None:
                api.send(json.dumps(command["request"]))
            try:
                print(api.recv(), flush=True)
            except websocket.WebSocketTimeoutException:
                print("null", flush=True)


def connect_api(websocket, port):
    try:
        return websocket.create_connection(f"ws://127.0.0.1:{port}",
                                           timeout=25, http_no_proxy=["127.0.0.1"])
    except ConnectionRefusedError:
        return None


class ChatClient:
    def __init__(self, stack, node, command, api_port):
        self.counter = 0
        self.events = []
        start(stack, *command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
              stderr=subprocess.DEVNULL)
        self.pipe = start(stack, *namespace(node, sys.executable, "-B",
                                             Path(__file__).resolve(), str(api_port)),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def ready(self):
        require(self.read() == b"ready", "SimpleX client API did not start")

    def read(self, *, timeout=38):
        require(select.select([self.pipe.stdout], [], [], timeout)[0], "SimpleX API response timed out")
        response = self.pipe.stdout.readline(256 * 1024)
        require(response.endswith(b"\n"), "SimpleX API pipe closed or returned an oversized response")
        return response.rstrip(b"\n")

    def receive(self, request=None, timeout=25):
        command = {"request": request, "timeout": timeout}
        self.pipe.stdin.write(json.dumps(command).encode() + b"\n")
        self.pipe.stdin.flush()
        # Let the child report its WebSocket timeout before timing out the pipe.
        return json.loads(self.read(timeout=max(38, timeout + 5)))

    def command(self, text, *, expect_rejection=False):
        self.counter += 1
        corr_id = str(self.counter)
        packet = self.receive({"corrId": corr_id, "cmd": text})
        for _ in range(64):
            require(packet, "SimpleX did not answer the command")
            if packet.get("corrId") == corr_id:
                response = packet["resp"]
                rejected = response["type"] == "chatCmdError"
                require(rejected == expect_rejection,
                        f"unexpected SimpleX response for {text.split()[0]}: {response['type']}")
                return response
            self.events.append(packet["resp"])
            packet = self.receive()
        raise RuntimeError("too many intervening SimpleX events")

    def event(self, event_type, matches=lambda _: True):
        result = self.observe(event_type, matches, seconds=25)
        require(result is not None, f"missing SimpleX event {event_type}")
        return result

    def observe(self, event_type, matches, *, seconds):
        deadline = time.monotonic() + seconds
        for _ in range(64):
            for index, response in enumerate(self.events):
                if response["type"] == event_type and matches(response):
                    return self.events.pop(index)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            queued = self.receive(timeout=remaining)
            if queued is None:
                return None
            self.events.append(queued["resp"])
        raise RuntimeError(f"too many intervening events while waiting for {event_type}")


def check_disconnected(nodes):
    for node in nodes:
        for family, target in (("-4", "198.51.100.254"), ("-6", "2001:db8::1")):
            route = subprocess.run(namespace(node, "ip", family, "route", "get", target),
                                   capture_output=True, timeout=8, check=False,
                                   env=os.environ | {"LC_ALL": "C"})
            require(route.returncode != 0 and b"Network is unreachable" in route.stderr,
                    "lab node can route outside its isolated LAN")


def prepare_relay(node, binary, directory, protocol, host, port, env):
    if protocol == "smp":
        options = ("--password", "synthetic-lab", "--disable-web", "--yes")
        settings_file = "smp-server.ini"
        default_ports = "5223,443"
    else:
        files = directory / "queued-files"
        files.mkdir()
        options = ("--path", files, "--quota", "25mb")
        settings_file = "file-server.ini"
        default_ports = "443"
    # Mesh addresses use a lab-local hostname so application invitations
    # carry a resolvable name and preserve its non-default port.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        host_flag = "--fqdn"
    else:
        host_flag = "--ip"
    subprocess.run(namespace(node, binary, "init", host_flag, host, *options, *RTS),
                   env=env, capture_output=True, timeout=25, check=True)
    settings = directory / f"{protocol}-config" / settings_file
    text = settings.read_text()
    changed, count = re.subn(rf"(?m)^port = {default_ports}$", f"port = {port}", text)
    require(count == 1, f"unexpected {protocol} default port")
    settings.write_text(changed)


def relay(stack, node, binary, directory, protocol, host, port, *, restart=False, expiry_clock=None):
    config_dir = directory / f"{protocol}-config"
    prefix = protocol.upper()
    env = os.environ | {
        f"{prefix}_SERVER_CFG_PATH": str(config_dir),
        f"{prefix}_SERVER_LOG_PATH": str(directory / f"{protocol}-state"),
    }
    if not restart:
        prepare_relay(node, binary, directory, protocol, host, port, env)
    fingerprint = (config_dir / "fingerprint").read_text().strip()
    require(re.fullmatch(r"[a-zA-Z0-9_-]{43}=", fingerprint), f"invalid {protocol} fingerprint")
    auth = ":synthetic-lab" if protocol == "smp" else ""
    log = stack.enter_context((directory / f"{protocol}.log").open("ab"))
    prefix_args = ()
    if expiry_clock is not None:
        library, hours = expiry_clock
        allowed = {"smp": (480, 528), "xftp": (24, 50)}
        require(restart and hours in allowed[protocol], f"invalid {protocol} expiry trial")
        # Only the disposable relay process sees the shifted wall clock.
        prefix_args = ("env", f"LD_PRELOAD={library}", f"FAKETIME=+{hours}h", "FAKETIME_DONT_FAKE_MONOTONIC=1")
    process = start(stack, *namespace(node, *prefix_args, binary, "start", *RTS), env=env,
                    stdout=log, stderr=log)
    if protocol == "smp":
        # The pinned in-memory SMP server saves pending messages on SIGINT.
        # ExitStack still runs the generic stop fallback if graceful shutdown fails.
        def save_messages():
            require(process.poll() is None, "SMP exited before planned shutdown")
            process.send_signal(signal.SIGINT)
            process.wait(timeout=10)

        stack.callback(save_messages)
    eventually(lambda: process.poll() is None and f":{port} " in
               run(*namespace(node, "ss", "-H", "-lnt")),
               f"{protocol} did not start", seconds=12)
    return f"{protocol}://{fingerprint}{auth}@{host}:{port}"


def verify_contact(first, second, first_name, second_name):
    first_code = first.command(f"/code {second_name}")["connectionCode"]
    second_code = second.command(f"/code {first_name}")["connectionCode"]
    require(first_code == second_code, "the contact codes differed")
    for client, peer, code in ((first, second_name, second_code), (second, first_name, first_code)):
        result = client.command(f"/verify {peer} {code}")
        require(result["type"] == "connectionVerified" and result["verified"] is True,
                "SimpleX did not confirm contact verification")


def reported_flag(value):
    if value is None:
        return "unreported"
    require(type(value) is bool, "invalid SimpleX PQ flag")
    return "on" if value else "off"


def endpoint_states(first_connection, second_connection):
    return {
        peer: {"send": reported_flag(connection.get("pqSndEnabled")),
               "receive": reported_flag(connection.get("pqRcvEnabled"))}
        for peer, connection in (("first", first_connection), ("second", second_connection))
    }


def reported_pq_ratchet(states):
    # Preserve the lab's explicit descriptions for fully reported uniform pairs.
    state = paired_state(states)
    return {
        "active": "enabled_in_both_directions_at_both_endpoints",
        "classical": "disabled_in_both_directions_at_both_endpoints",
    }.get(state, state)


def verify_direct_pq_ratchet(first, second, first_name, second_name):
    left = first.command(f"/code {second_name}")
    right = second.command(f"/code {first_name}")
    connections = [side["contact"]["activeConn"] for side in (left, right)]
    require(left["connectionCode"] == right["connectionCode"]
            and all("connectionCode" in connection for connection in connections),
            "direct ratchet observation requires a mutually verified contact")
    observed = reported_pq_ratchet(endpoint_states(*connections))
    require(observed == "enabled_in_both_directions_at_both_endpoints",
            f"pinned direct chat did not report bidirectional PQ ratcheting: {observed}")
    return observed


def reject_other_contact_code(client, expected_contact, other_contact):
    expected_code = client.command(f"/code {expected_contact}")["connectionCode"]
    other_code = client.command(f"/code {other_contact}")["connectionCode"]
    require(expected_code != other_code, "distinct contacts returned the same verification code")
    result = client.command(f"/verify {expected_contact} {other_code}")
    require(result["type"] == "connectionVerified" and result["verified"] is False,
            "SimpleX accepted a different contact's verification code")


def open_chat(stack, node, directory, binary, name, smp, xftp, *, api_port=CHAT_API_PORT):
    command = namespace(node, binary, "--database", directory / name,
                        "--server", smp, "--xftp-server", xftp,
                        "--user-display-name", name, "--smp-proxy", "never",
                        "--chat-server-port", str(api_port), "--yes-migrate", *RTS)
    return ChatClient(stack, node, command, api_port)


def restart_chat(stack, node, directory, binary, name, smp, xftp, *, api_port=CHAT_API_PORT):
    stack.close()
    listeners = run(*namespace(node, "ss", "-H", "-lnt"))
    require(f":{api_port} " not in listeners, "the original SimpleX client is still listening")
    client = open_chat(stack, node, directory, binary, name, smp, xftp, api_port=api_port)
    client.ready()
    return client


def invite_contact(inviting, joining):
    invitation = inviting.command("/c")
    require(invitation["type"] == "invitation", "SimpleX did not create an invitation")
    link = invitation["connLinkInvitation"]["connFullLink"]
    confirmation = joining.command(f"/c {link}")
    require(confirmation["type"] == "sentConfirmation", "SimpleX did not accept the invitation")
    first = inviting.event("contactConnected")["contact"]
    second = joining.event("contactConnected")["contact"]
    return first, second


def connect_contacts(inviting, joining, inviter_name, joining_name):
    invite_contact(inviting, joining)
    verify_contact(inviting, joining, inviter_name, joining_name)


def has_message(event, message):
    return any(item["chatItem"]["meta"]["itemText"] == message for item in event["chatItems"])


def exchange(sender, recipient, peer, message):
    sender.command(f"@{peer} {message}")
    recipient.event("newChatItems", lambda event: has_message(event, message))


def verify_replacement_contact(alice, replacement, restart_clients):
    old = alice.command("/code Bob")
    old_contact = old["contact"]
    require("connectionCode" in old_contact["activeConn"],
            "the retired contact was no longer marked verified")
    queued = "synthetic-message-addressed-to-retired-device"
    sent = alice.command(f"@Bob {queued}")
    require(sent["type"] == "newChatItems" and has_message(sent, queued),
            "the old conversation did not accept the outgoing test item")

    owner_contact, contact = invite_contact(replacement, alice)
    alias = contact["localDisplayName"]
    require(contact["profile"]["displayName"] == old_contact["profile"]["displayName"]
            and contact["contactId"] != old_contact["contactId"] and alias != "Bob",
            "a same-named profile did not appear as a distinct contact")
    current = alice.command(f"/code {alias}")
    require("connectionCode" not in current["contact"]["activeConn"]
            and current["connectionCode"] != old["connectionCode"],
            "the new profile inherited the prior contact verification")
    rejected = alice.command(f"/verify {alias} {old['connectionCode']}")
    require(rejected["type"] == "connectionVerified" and rejected["verified"] is False,
            "the replacement accepted the old correspondent code")
    verify_contact(alice, replacement, "Alice", alias)
    confirmed = alice.command(f"/code {alias}")["contact"]
    prior = alice.command("/code Bob")["contact"]
    require("connectionCode" in confirmed["activeConn"]
            and "connectionCode" in prior["activeConn"]
            and prior["contactId"] == old_contact["contactId"],
            "independent verification did not preserve both distinct contacts")
    exchange(alice, replacement, alias, "synthetic-replacement-direct-message")
    exchange(replacement, alice, "Alice", "synthetic-replacement-direct-reply")
    before = verify_direct_pq_ratchet(alice, replacement, "Alice", alias)
    require(replacement.observe(
        "newChatItems", lambda event: has_message(event, queued), seconds=8,
    ) is None, "the old conversation's queued item reached the replacement profile")
    alice, replacement = restart_clients()
    for client, peer, expected_id, expected_code in (
        (alice, "Bob", old_contact["contactId"], old["connectionCode"]),
        (alice, alias, confirmed["contactId"], current["connectionCode"]),
        (replacement, "Alice", owner_contact["contactId"], current["connectionCode"]),
    ):
        reopened = client.command(f"/code {peer}")
        saved = reopened["contact"]
        require(reopened["connectionCode"] == expected_code and "connectionCode" in saved["activeConn"]
                and saved["contactId"] == expected_id,
                "the verified correspondent changed or lost verification after restart")
    queued_after_restart = "synthetic-message-addressed-to-retired-device-after-restart"
    sent = alice.command(f"@Bob {queued_after_restart}")
    require(sent["type"] == "newChatItems" and has_message(sent, queued_after_restart),
            "the retired conversation did not accept the post-restart test item")
    exchange(alice, replacement, alias, "synthetic-replacement-message-after-restart")
    exchange(replacement, alice, "Alice", "synthetic-replacement-reply-after-restart")
    after = verify_direct_pq_ratchet(alice, replacement, "Alice", alias)
    require(replacement.observe(
        "newChatItems", lambda event: any(has_message(event, text) for text in (queued, queued_after_restart)),
        seconds=8,
    ) is None, "a retired conversation item reached the reopened replacement profile")
    return {
        "same_display_name_separate_contact": True,
        "prior_verification_inherited": False,
        "prior_contact_code": "rejected",
        "direct_ratchets": {"before-restart": before, "after-restart": after},
        "replacement_contact_code": "verified_on_both_endpoints",
        "replacement_direct_delivery": "delivered_both_directions",
        "old_contact_delivery_to_replacement": "not_observed_for_8_seconds",
        "verification_preserved_after_client_restart": True,
        "replacement_delivery_after_client_restart": "delivered_both_directions",
        "old_contact_delivery_after_client_restart": "not_observed_for_8_seconds",
    }


def create_private_group(owner, name, members):
    group = f"#{name}"
    created = owner.command(f"/g {group}")
    require(created["type"] == "groupCreated", "SimpleX did not create the private group")
    group_id = created["groupInfo"]["groupId"]
    member_group_ids = {}
    joined_members = {}
    for member, contact in members:
        invited = owner.command(f"/a {group} @{contact}")
        require(invited["type"] == "sentGroupInvitation", f"SimpleX did not invite {contact}")
        member.event("receivedGroupInvitation")
        joined = member.command(f"/j {group}")
        require(joined["type"] == "userAcceptedGroupSent", f"{contact} could not join the group")
        ack = member.event("userJoinedGroup")
        member_group_ids[contact] = ack["groupInfo"]["groupId"]
        joined_event = owner.event(
            "joinedGroupMember", lambda event: event["groupInfo"]["groupId"] == group_id,
        )
        joined_members[contact] = joined_event["member"]
    return group, member_group_ids, joined_members


SEPARATE_PRIVATE_GROUP = "SeparatePrivateGroup"


def private_group_pq_ratchet(first, second, group, first_name, second_name):
    left = first.command(f"/info {group} @{second_name}")["member"]["activeConn"]
    right = second.command(f"/info {group} @{first_name}")["member"]["activeConn"]
    states = endpoint_states(left, right)
    return {
        "sampled_group_pair_reported_pq_ratchet": reported_pq_ratchet(states),
        "sampled_group_pair_endpoint_states": states,
        # Capability alone says nothing about either active direction.
        "sampled_group_pair_pq_support": {
            "first": reported_flag(left.get("pqSupport")),
            "second": reported_flag(right.get("pqSupport")),
        },
    }


def verify_group_separation(alice, bob, carol, *, relay_directory):
    control, _, _ = create_private_group(alice, "AccessControlGroup", ((bob, "Bob"),))
    private, private_ids, _ = create_private_group(alice, SEPARATE_PRIVATE_GROUP, ((carol, "Carol"),))
    outbound = "synthetic-private-group-only-outbound"
    reply = "synthetic-private-group-only-reply"
    alice.command(f"{private} {outbound}")
    carol.event("newChatItems", lambda event: has_message(event, outbound))
    carol.command(f"/_send #{private_ids['Carol']} text {reply}")
    alice.event("newChatItems", lambda event: has_message(event, reply))

    private_ratchet = private_group_pq_ratchet(alice, carol, private, "Alice", "Carol")

    # The direct connection and a different private group both remain live.
    bob.command(f"/j {private}", expect_rejection=True)
    control_message = "synthetic-separate-group-control"
    alice.command(f"{control} {control_message}")
    bob.event("newChatItems", lambda event: has_message(event, control_message))
    exchange(bob, alice, "Alice", "synthetic-separate-group-direct-control")

    require(bob.observe(
        "newChatItems", lambda event: has_message(event, outbound) or has_message(event, reply), seconds=8,
    ) is None, "a contact outside the private group received its content")
    relay_files = verify_relay_storage(relay_directory, (outbound.encode(), reply.encode()))
    return {
        "relay_files_without_group_fixture_plaintext": relay_files,
        "uninvited_join": "rejected",
        "private_delivery": "delivered_both_directions",
        **private_ratchet,
        "private_delivery_to_uninvited_contact": "not_observed_for_8_seconds",
        "other_group_delivery_to_contact": "delivered",
        "direct_contact_delivery": "delivered",
    }



def verify_namesake_contact(owner, second):
    original = owner.command("/code Bob")["contact"]
    newcomer, _ = invite_contact(owner, second)
    alias = newcomer["localDisplayName"]
    require(newcomer["profile"]["displayName"] == original["profile"]["displayName"]
            and newcomer["contactId"] != original["contactId"] and alias != "Bob",
            "the same-named profile did not receive a distinct contact identity")
    prior = owner.command("/code Bob")["connectionCode"]
    for client, peer in ((owner, alias), (second, "Alice")):
        current = client.command(f"/code {peer}")
        require(current["connectionCode"] != prior and "connectionCode" not in current["contact"]["activeConn"],
                "the new profile inherited the old contact code or verification")
        rejected = client.command(f"/verify {peer} {prior}")
        require(rejected["type"] == "connectionVerified" and rejected["verified"] is False
                and "connectionCode" not in client.command(f"/code {peer}")["contact"]["activeConn"],
                "the new profile accepted the prior contact code")
    verify_contact(owner, second, "Alice", alias)

    return alias


def active_contact_sample(owner, original, additional, alias, phase):
    """Exercise two independently verified, same-named contacts on live endpoints."""
    identities = []
    ratchets = {}
    for role, client, name in (("original", original, "Bob"), ("additional", additional, alias)):
        local = owner.command(f"/code {name}")
        remote = client.command("/code Alice")
        identities.append((local["contact"]["contactId"], remote["contact"]["contactId"], local["connectionCode"]))
        exchange(owner, client, name, f"synthetic-{phase}-{role}-direct")
        reply = f"synthetic-{phase}-{role}-reply"
        client.command(f"@Alice {reply}")
        event = owner.event("newChatItems", lambda update: has_message(update, reply))
        matches = [item for item in event["chatItems"] if item["chatItem"]["meta"]["itemText"] == reply]
        require(len(matches) == 1 and matches[0]["chatInfo"]["type"] == "direct"
                and matches[0]["chatInfo"]["contact"]["contactId"] == local["contact"]["contactId"],
                "direct reply was not attributed to the verified contact")
        ratchets[role] = verify_direct_pq_ratchet(owner, client, "Alice", name)
    require(identities[0][0] != identities[1][0] and identities[0][2] != identities[1][2],
            "the two active contacts shared an identity or verification code")
    return identities, ratchets


def verify_changed_app_key(alice, bob, node, directory, binary, smp, xftp, restart_verifier):
    """Start with an empty chat database on Bob's unchanged network endpoint."""
    prior = alice.command("/code Bob")
    previous = bob.command("/code Alice")
    require(prior["connectionCode"] == previous["connectionCode"]
            and all("connectionCode" in result["contact"]["activeConn"] for result in (prior, previous)),
            "the original correspondent was not verified at both endpoints")
    profile = directory / "changed-app-key"
    profile.mkdir(mode=0o700)
    with ExitStack() as stack:
        args = (stack, node, profile, binary, "Bob", smp, xftp)
        changed = open_chat(*args, api_port=CHAT_API_PORT + 1)
        changed.ready()
        alias = verify_namesake_contact(alice, changed)
        current = alice.command(f"/code {alias}")
        exchange(alice, changed, alias, "synthetic-new-profile-message")
        exchange(changed, alice, "Alice", "synthetic-new-profile-reply")
        before = verify_direct_pq_ratchet(alice, changed, "Alice", alias)
        alice = restart_verifier()
        changed = restart_chat(*args, api_port=CHAT_API_PORT + 1)
        for client, peer, expected in (
            (alice, alias, current), (changed, "Alice", current),
            (alice, "Bob", prior), (bob, "Alice", previous),
        ):
            result = client.command(f"/code {peer}")
            require(result["connectionCode"] == expected["connectionCode"]
                    and "connectionCode" in result["contact"]["activeConn"],
                    "verification did not persist separately across the profile restart")
        exchange(alice, bob, "Bob", "synthetic-original-profile-message")
        exchange(alice, changed, alias, "synthetic-reopened-profile-message")
        exchange(changed, alice, "Alice", "synthetic-reopened-profile-reply")
        after = verify_direct_pq_ratchet(alice, changed, "Alice", alias)
    return alice, {
        "same_network_endpoint": True,
        "prior_verification_inherited": False,
        "prior_code_rejected_at_both_endpoints": True,
        "fresh_verification_preserved_after_restart": True,
        "direct_delivery_after_restart": "delivered_both_directions",
        "direct_ratchets": {"before-restart": before, "after-restart": after},
    }


def verify_group_sender_attribution(owner, first, second):
    alias = verify_namesake_contact(owner, second)
    _, group_ids, joined = create_private_group(
        owner, "SenderAttributionGroup", ((first, "Bob"), (second, alias)),
    )
    return check_group_senders(owner, first, second, alias, group_ids, joined)


def check_group_senders(owner, first, second, alias, group_ids, joined):
    original = owner.command("/code Bob")["contact"]
    newcomer = owner.command(f"/code {alias}")["contact"]
    require(newcomer["profile"]["displayName"] == original["profile"]["displayName"]
            and newcomer["contactId"] != original["contactId"]
            and all("connectionCode" in contact["activeConn"] for contact in (original, newcomer)),
            "expected two verified contacts with one display name")
    expected = {}
    for contact, joined_member in ((original, joined["Bob"]), (newcomer, joined[alias])):
        require(joined_member["memberContactId"] == contact["contactId"],
                "group membership does not link to the verified direct contact")
        expected[joined_member["groupMemberId"]] = (
            joined_member["groupId"], joined_member["memberId"],
            joined_member["memberContactId"], joined_member["localDisplayName"],
        )
    require(len(expected) == 2 and joined["Bob"]["localDisplayName"] != joined[alias]["localDisplayName"],
            "same-named senders did not receive distinct group identities")

    # Identical text makes the receiving event's sender identity the only
    # way to distinguish the two messages. Arrival order is irrelevant.
    marker = "synthetic-identical-content-from-two-group-senders"
    for client, name in ((first, "Bob"), (second, alias)):
        client.command(f"/_send #{group_ids[name]} text {marker}")
    items = []
    while len(items) < len(expected):
        event = owner.event("newChatItems", lambda update: has_message(update, marker))
        items.extend(item for item in event["chatItems"] if item["chatItem"]["meta"]["itemText"] == marker)
    require(len(items) == len(expected), "unexpected number of attributed group messages")
    seen = set()
    for item in items:
        direction = item["chatItem"]["chatDir"]
        require(direction["type"] == "groupRcv", "the item did not arrive as a group message")
        member = direction["groupMember"]
        group_id = item["chatInfo"]["groupInfo"]["groupId"]
        member_id = member["groupMemberId"]
        identity = (group_id, member["memberId"], member["memberContactId"], member["localDisplayName"])
        require(identity == expected.get(member_id) and member_id not in seen,
                "a group message was attributed to the wrong verified contact")
        seen.add(member_id)
    return {
        "same_display_name": True,
        "separately_verified_contacts": len(expected),
        "identical_messages_attributed_to_distinct_group_members": len(seen),
    }

def verify_group_removal(alice, bob, carol, *, directory, name="PilotGroup", member_outage=None,
                         restart_removed_client=None, namesake_alias=None):
    group, member_group_ids, joined = create_private_group(
        alice, name, ((bob, "Bob"), (carol, namesake_alias or "Carol")),
    )
    report = {}
    if namesake_alias is not None:
        report["sender_attribution"] = check_group_senders(
            alice, bob, carol, namesake_alias, member_group_ids, joined,
        )

    all_members = f"synthetic-{name}-before-removal"
    alice.command(f"{group} {all_members}")
    for member in (bob, carol):
        member.event("newChatItems", lambda event: has_message(event, all_members))

    bob_send = f"/_send #{member_group_ids['Bob']} text"
    before = f"synthetic-{name}-bob-before-removal"
    sent = bob.command(f"{bob_send} {before}")
    require(sent["type"] == "newChatItems", "Bob could not send to the group before removal")
    alice.event("newChatItems", lambda event: has_message(event, before))

    verified_attachment(directory, alice, group, f"{name}-before-removal",
                     (("departing", bob), ("retained", carol)))

    after = f"synthetic-{name}-after-removal"
    reply = f"synthetic-{name}-retained-group-reply"
    with member_outage if member_outage is not None else nullcontext():
        removed = alice.command(f"/rm {group} @Bob")
        require(removed["type"] == "userDeletedMembers", "SimpleX did not remove Bob")
        carol.event("deletedMember")
        alice.command(f"{group} {after}")
        carol.event("newChatItems", lambda event: has_message(event, after))
        carol.command(f"{group} {reply}")
        alice.event("newChatItems", lambda event: has_message(event, reply))
        after_file, verified_bytes = verified_attachment(
            directory, alice, group, f"{name}-after-removal", (("retained", carol),),
        )

    bob.event("deletedMemberUser")
    bob.command(f"{bob_send} synthetic-{name}-removed-group-send", expect_rejection=True)

    # Direct contact remains a live transport control after group removal.
    exchange(alice, bob, "Bob", f"synthetic-{name}-direct-still-online")
    exchange(bob, alice, "Alice", f"synthetic-{name}-direct-still-online-reply")
    _, direct_bytes = verified_attachment(
        directory, alice, "@Bob", f"{name}-direct-after-removal", (("departing", bob),),
    )
    require_no_group_delivery(bob, (after, reply), (after_file,))
    report.update({
        "all_members_received_before_removal": True,
        "all_members_downloaded_attachment_before_removal": True,
        "retained_group_attachment_bytes_verified": verified_bytes,
        "new_group_attachment_offer_to_removed_member": "not_observed_for_8_seconds",
        "removed_member_group_send": "rejected",
        "new_group_delivery_to_removed_member": "not_observed_for_8_seconds",
        "remaining_members_group_delivery": "delivered_both_directions",
        "removed_member_direct_delivery": "delivered_both_directions",
        "removed_member_direct_attachment_bytes_verified": direct_bytes,
    })
    if restart_removed_client is not None:
        prior_code = bob.command("/code Alice")["connectionCode"]
        bob = restart_removed_client()
        require(bob.command("/code Alice")["connectionCode"] == prior_code
                and alice.command("/code Bob")["connectionCode"] == prior_code,
                "the removed member's direct contact changed on restart")
        bob.command(f"{bob_send} synthetic-{name}-removed-after-restart", expect_rejection=True)

        restarted = f"synthetic-{name}-retained-after-restart"
        alice.command(f"{group} {restarted}")
        carol.event("newChatItems", lambda event: has_message(event, restarted))
        restarted_reply = f"synthetic-{name}-retained-after-restart-reply"
        carol.command(f"{group} {restarted_reply}")
        alice.event("newChatItems", lambda event: has_message(event, restarted_reply))
        restarted_file, restarted_bytes = verified_attachment(
            directory, alice, group, f"{name}-after-restart", (("retained", carol),),
        )
        exchange(alice, bob, "Bob", f"synthetic-{name}-direct-after-restart")
        exchange(bob, alice, "Alice", f"synthetic-{name}-direct-after-restart-reply")
        _, restarted_direct_bytes = verified_attachment(
            directory, alice, "@Bob", f"{name}-direct-after-restart", (("departing", bob),),
        )
        require_no_group_delivery(
            bob, (after, reply, restarted, restarted_reply), (after_file, restarted_file),
        )
        report["removed_client_restart"] = {
            "direct_contact_code_preserved": True,
            "retained_group_attachment_bytes_verified": restarted_bytes,
            "new_group_attachment_offer_to_removed_member": "not_observed_for_8_seconds",
            "removed_member_group_send": "rejected",
            "new_group_delivery_to_removed_member": "not_observed_for_8_seconds",
            "remaining_members_group_delivery": "delivered_both_directions",
            "removed_member_direct_delivery": "delivered_both_directions",
            "removed_member_direct_attachment_bytes_verified": restarted_direct_bytes,
        }
    return report


def require_no_group_delivery(client, markers, attachments):
    def matches(event):
        return (any(has_message(event, marker) for marker in markers)
                or any(transfer_file_id(event, filename) is not None for filename in attachments))

    require(client.observe("newChatItems", matches, seconds=8) is None,
            "removed contact received a new group message or attachment offer")


def verified_attachment(directory, sender, chat, fixture, recipients):
    source = directory / f"synthetic-{fixture}.bin"
    data = hashlib.shake_256(fixture.encode("ascii")).digest(131072)
    source.write_bytes(data)
    sender.command(f"/f {chat} {source}")
    for label, recipient in recipients:
        event = recipient.event("newChatItems", lambda update: transfer_file_id(update, source.name) is not None)
        destination = directory / f"received-{label}-{source.name}"
        receive_transfer(recipient, transfer_file_id(event, source.name), destination, data)
    return source.name, len(data)


def transfer_file_id(event, name):
    for item in event["chatItems"]:
        transfer = item["chatItem"].get("file", {})
        if transfer.get("fileName") == name:
            return transfer["fileId"]
    return None


def offer_transfer(sender, recipient, peer, source):
    sender.command(f"/f @{peer} {source}")
    event = recipient.event("newChatItems", lambda update: transfer_file_id(update, source.name) is not None)
    return transfer_file_id(event, source.name)


def receive_transfer(recipient, file_id, destination, source_data, *, seconds=25):
    accepted = recipient.command(f"/fr {file_id} {destination}")
    require(accepted["type"] == "rcvFileAccepted", "SimpleX did not accept the file")
    completed = recipient.observe("rcvFileComplete", lambda _: True, seconds=seconds)
    require(completed is not None, f"attachment did not complete within {seconds}s")
    require(destination.read_bytes() == source_data, "downloaded file differed")


def verify_transfer(directory, sender, recipient, peer, *, relay_messages=()):
    source = directory / "synthetic-transfer.bin"
    destination = directory / "received-transfer.bin"
    source.write_bytes(hashlib.shake_256(b"Prudent local synthetic file").digest(131072))
    file_id = offer_transfer(sender, recipient, peer, source)
    source_data = source.read_bytes()
    verified_relay_files = 0
    if relay_messages:
        queued_files = directory / "queued-files"
        eventually(lambda: sum(file.stat().st_size for file in queued_files.rglob("*")
                               if file.is_file()) >= len(source_data),
                   "XFTP did not queue the transferred file for inspection")
        markers = tuple(message.encode() for message in relay_messages)
        markers += (source_data[:32], source_data[-32:])
        verified_relay_files = verify_relay_storage(directory, markers)
    receive_transfer(recipient, file_id, destination, source_data)
    return len(source_data), verified_relay_files


def verify_attachment_integrity(directory, relay_directory, sender, receiver, peer, *, relay_messages=()):
    queued = relay_directory / "queued-files"
    earlier = {path for path in queued.rglob("*") if path.is_file()}
    directory.mkdir()
    source = directory / "synthetic-integrity.bin"
    data = hashlib.shake_256(b"Prudent attachment integrity fixture").digest(131072)
    source.write_bytes(data)
    file_id = offer_transfer(sender, receiver, peer, source)
    receiver.event("rcvFileDescrReady", lambda event: event["rcvFileTransfer"]["fileId"] == file_id)
    chunks = [path for path in queued.rglob("*") if path.is_file() and path not in earlier]
    require(chunks and sum(chunk.stat().st_size for chunk in chunks) >= len(data),
            "the fixture did not stage the XFTP attachment")
    markers = tuple(message.encode() for message in relay_messages)
    files = verify_relay_storage(relay_directory, (*markers, data[:32], data[-32:]))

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


def verify_remote_relay_integrity(directory, sender, recipient, sender_name, recipient_name):
    connect_contacts(sender, recipient, sender_name, recipient_name)
    code = sender.command(f"/code {recipient_name}")["connectionCode"]
    markers = ("synthetic-remote-relay-message", "synthetic-remote-relay-reply")
    exchange(sender, recipient, recipient_name, markers[0])
    exchange(recipient, sender, sender_name, markers[1])
    trial = directory / "remote-relay-integrity"
    trial.mkdir()
    relay_files = verify_attachment_integrity(
        trial / "fault", directory, sender, recipient, recipient_name, relay_messages=markers,
    )
    healthy = trial / "healthy"
    healthy.mkdir()
    size, _ = verify_transfer(healthy, recipient, sender, sender_name)
    require(sender.command(f"/code {recipient_name}")["connectionCode"] == code
            and recipient.command(f"/code {sender_name}")["connectionCode"] == code,
            "the verified correspondent changed during the relay integrity check")
    return {
        "verified_correspondents": 2,
        "relay_files_without_fixture_plaintext": relay_files,
        "corrupted_relay_attachment_rejected": True,
        "healthy_reply_bytes_verified": size,
    }


def verify_relay_storage(directory, markers):
    # Inspect only server-owned paths. The test user's client databases and
    # transfer files share a temporary parent with the servers.
    relay_directories = ("smp-config", "smp-state", "xftp-config", "xftp-state", "queued-files")
    files = [directory / "smp.log", directory / "xftp.log"]
    for relay_directory in relay_directories:
        files.extend(path for path in (directory / relay_directory).rglob("*") if path.is_file())
    for file in files:
        with file.open("rb") as handle:
            data = handle.read(25 * 1024 * 1024 + 1)
        require(len(data) <= 25 * 1024 * 1024, "relay file exceeded the lab inspection limit")
        require(all(marker not in data for marker in markers),
                "a synthetic message or file marker appeared in relay storage")
    return len(files)


if __name__ == "__main__":
    chat_api_pipe(int(sys.argv[1]))
