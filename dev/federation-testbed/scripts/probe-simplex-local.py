#!/usr/bin/env python3
"""Run a synthetic SimpleX conversation on a disconnected virtual LAN."""

import argparse
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile

from lab_network import eventually, namespace, network_node, run, start

ASSETS = {
    "simplex-chat-ubuntu-24_04-x86_64":
        "83267cd1aad0eabdf62b431d96a7732ba6f14047e64f4edab7ad49632f6ecb27",
    "smp-server-ubuntu-24_04-x86-64":
        "0ec0984a9f15d8a140c96e0c84948e37f581ed0a0140e6fc1d5677dcc9e5144c",
    "xftp-server-ubuntu-24_04-x86-64":
        "79b7a79ece0647c83c326f5101c57cf3df832e1b17cbca84ef89ad6c73e716be",
}
RELAY_HOST = "192.0.2.1"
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


def chat_api_pipe():
    # The released client exposes its automation socket on this node's own
    # loopback. Stdin/stdout connect the lab driver to that namespace.
    import websocket

    api = eventually(lambda: connect_api(websocket), "SimpleX client API did not start", seconds=35)
    print("ready", flush=True)
    with closing(api):
        for line in sys.stdin:
            request = json.loads(line)
            if request is not None:
                api.send(json.dumps(request))
            print(api.recv(), flush=True)


def connect_api(websocket):
    try:
        return websocket.create_connection(f"ws://127.0.0.1:{CHAT_API_PORT}",
                                           timeout=25, http_no_proxy=["127.0.0.1"])
    except ConnectionRefusedError:
        return None


class ChatClient:
    def __init__(self, stack, node, command):
        self.counter = 0
        self.events = []
        start(stack, *command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
              stderr=subprocess.DEVNULL)
        self.pipe = start(stack, *namespace(node, sys.executable, "-B", Path(__file__).resolve(),
                                            "--lab-chat-api"),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def ready(self):
        require(self.read() == b"ready", "SimpleX client API did not start")

    def read(self):
        require(select.select([self.pipe.stdout], [], [], 38)[0], "SimpleX API response timed out")
        response = self.pipe.stdout.readline(256 * 1024)
        require(response.endswith(b"\n"), "SimpleX API pipe closed or returned an oversized response")
        return response.rstrip(b"\n")

    def receive(self, request=None):
        self.pipe.stdin.write(json.dumps(request).encode() + b"\n")
        self.pipe.stdin.flush()
        return json.loads(self.read())

    def command(self, text):
        self.counter += 1
        corr_id = str(self.counter)
        packet = self.receive({"corrId": corr_id, "cmd": text})
        for _ in range(64):
            if packet.get("corrId") == corr_id:
                response = packet["resp"]
                require(response["type"] != "chatCmdError", f"SimpleX rejected {text.split()[0]}")
                return response
            self.events.append(packet["resp"])
            packet = self.receive()
        raise RuntimeError("too many intervening SimpleX events")

    def event(self, event_type, matches=lambda _: True):
        for _ in range(64):
            for index, response in enumerate(self.events):
                if response["type"] == event_type and matches(response):
                    return self.events.pop(index)
            self.events.append(self.receive()["resp"])
        raise RuntimeError(f"missing SimpleX event {event_type}")


def check_disconnected(nodes):
    for node in nodes:
        for family, target in (("-4", "198.51.100.254"), ("-6", "2001:db8::1")):
            route = subprocess.run(namespace(node, "ip", family, "route", "get", target),
                                   capture_output=True, timeout=8, check=False,
                                   env=os.environ | {"LC_ALL": "C"})
            require(route.returncode != 0 and b"Network is unreachable" in route.stderr,
                    "lab node can route outside its isolated LAN")


def relay(stack, node, binary, directory, protocol, port):
    config_dir = directory / f"{protocol}-config"
    prefix = protocol.upper()
    env = os.environ | {
        f"{prefix}_SERVER_CFG_PATH": str(config_dir),
        f"{prefix}_SERVER_LOG_PATH": str(directory / f"{protocol}-state"),
    }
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
    subprocess.run(namespace(node, binary, "init", "--ip", RELAY_HOST, *options, *RTS),
                   env=env, capture_output=True, timeout=25, check=True)
    fingerprint = (config_dir / "fingerprint").read_text().strip()
    require(re.fullmatch(r"[a-zA-Z0-9_-]{43}=", fingerprint), f"invalid {protocol} fingerprint")
    auth = ":synthetic-lab" if protocol == "smp" else ""
    settings = config_dir / settings_file
    text = settings.read_text()
    changed, count = re.subn(rf"(?m)^port = {default_ports}$", f"port = {port}", text)
    require(count == 1, f"unexpected {protocol} default port")
    settings.write_text(changed)
    log = stack.enter_context((directory / f"{protocol}.log").open("wb"))
    process = start(stack, *namespace(node, binary, "start", *RTS), env=env,
                    stdout=log, stderr=log)
    eventually(lambda: process.poll() is None and f":{port} " in
               run(*namespace(node, "ss", "-H", "-lnt")),
               f"{protocol} did not start", seconds=12)
    return f"{protocol}://{fingerprint}{auth}@{RELAY_HOST}:{port}"


def verify_contact(alice, bob):
    alice_code = alice.command("/code Bob")["connectionCode"]
    bob_code = bob.command("/code Alice")["connectionCode"]
    require(alice_code == bob_code, "the contact codes differed")
    for client, peer, code in ((alice, "Bob", bob_code), (bob, "Alice", alice_code)):
        result = client.command(f"/verify {peer} {code}")
        require(result["type"] == "connectionVerified" and result["verified"] is True,
                "SimpleX did not confirm contact verification")


def conduct(directory, assets):
    chat, smp_binary, xftp_binary = assets
    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "link", "set", "lab", "up")
    with ExitStack() as stack:
        relay_node, alice_node, bob_node = (network_node(stack, i) for i in (1, 2, 3))
        check_disconnected((relay_node, alice_node, bob_node))
        smp = relay(stack, relay_node, smp_binary, directory, "smp", 5223)
        xftp = relay(stack, relay_node, xftp_binary, directory, "xftp", 5443)

        def open_chat(node, name):
            command = namespace(node, chat, "--database", directory / name,
                                "--server", smp, "--xftp-server", xftp,
                                "--user-display-name", name, "--smp-proxy", "never",
                                "--chat-server-port", str(CHAT_API_PORT),
                                "--yes-migrate", *RTS)
            return ChatClient(stack, node, command)

        alice = open_chat(alice_node, "Alice")
        bob = open_chat(bob_node, "Bob")
        alice.ready()
        bob.ready()
        invitation = alice.command("/c")
        require(invitation["type"] == "invitation", "SimpleX did not create an invitation")
        link = invitation["connLinkInvitation"]["connFullLink"]
        confirmation = bob.command(f"/c {link}")
        require(confirmation["type"] == "sentConfirmation", "SimpleX did not accept the invitation")
        alice.event("contactConnected")
        bob.event("contactConnected")
        verify_contact(alice, bob)

        def exchange(sender, recipient, peer, message):
            sender.command(f"@{peer} {message}")
            recipient.event("newChatItems", lambda event: any(
                item["chatItem"]["meta"]["itemText"] == message for item in event["chatItems"]
            ))

        exchange(alice, bob, "Bob", "synthetic-local-text-alpha")
        exchange(bob, alice, "Alice", "synthetic-local-text-beta")

        source = directory / "synthetic-transfer.bin"
        destination = directory / "received-transfer.bin"
        source.write_bytes(hashlib.shake_256(b"Prudent local synthetic file").digest(131072))
        alice.command(f"/f @Bob {source}")

        def has_transfer(item):
            return item["chatItem"].get("file", {}).get("fileName") == source.name

        items = bob.event("newChatItems", lambda event: any(
            has_transfer(item) for item in event["chatItems"]
        ))["chatItems"]
        file_item = next(item for item in items if has_transfer(item))
        file_id = file_item["chatItem"]["file"]["fileId"]
        accepted = bob.command(f"/fr {file_id} {destination}")
        require(accepted["type"] == "rcvFileAccepted", "SimpleX did not accept the file")
        bob.event("rcvFileComplete")
        require(destination.read_bytes() == source.read_bytes(), "downloaded file differed")

        check_disconnected((relay_node, alice_node, bob_node))
        return {
            "client": run(chat, "--version").splitlines()[0],
            "smp": run(smp_binary, "--version"),
            "xftp": run(xftp_binary, "--version"),
            "internet_route": "absent_ipv4_and_ipv6",
            "direct_chat_code": "matched_and_verified_on_both_clients",
            "direct_messages_received": 2,
            "xftp_bytes_verified": source.stat().st_size,
            "application_path": "SMP_and_XFTP_on_isolated_LAN",
        }


def main():
    if sys.argv[1:] == ["--lab-chat-api"]:
        chat_api_pipe()
        return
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
