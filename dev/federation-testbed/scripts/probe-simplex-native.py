#!/usr/bin/env python3
"""Exercise signed admission and SimpleX over stock Prudent kernel TUNs."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from lab_network import eventually, namespace, network_node, run, start, stop
import simplex_lab as simplex

NETWORK_GID = "a52b57f20a"
RELAY_NAME = "simplex.prudent.invalid"
PORT = 16384
SMP_PORT, XFTP_PORT = 5223, 5443
OBSERVATION_SECONDS = 8
CONNECT = """
import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1).close()
except OSError:
    print("denied")
else:
    print("connected")
"""


def provision(directory, daemon, authority, start_ms):
    pin = json.loads(run(authority, "initial", directory, str(start_ms)))
    slots = {index: directory / f"node-{index}" for index in (1, 2, 3)}
    identities = {
        index: dict(line.split("=", 1) for line in run(
            daemon, "node-info", "--keys-dir", slot / "keys", "--network-gid", NETWORK_GID,
        ).splitlines())
        for index, slot in slots.items()
    }
    for index, slot in slots.items():
        others = [peer for peer in slots if peer != index]
        bootstrap = slot / "bootstrap.cbor"
        peers = [arg for peer in others
                 for arg in ("--peer", f"{identities[peer]['thumbprint']}@192.0.2.{peer}:{PORT}")]
        run(daemon, "gen-bootstrap", "--out", bootstrap, "--network-gid", NETWORK_GID, *peers)
        status = slot / "status.sqlite"
        history_id = run(daemon, "init-status-history", "--out", status).rsplit("\nstore_id=", 1)[1]
        config = slot / "mesh.toml"
        config.write_text(f"""
listen = "192.0.2.{index}:{PORT}"
keys_dir = {json.dumps(str(slot / "keys"))}
site_root_pubkey_path = {json.dumps(str(directory / "site.cbor"))}
bootstrap_list_path = {json.dumps(str(bootstrap))}
member_vc_paths = [{json.dumps(str(slot / "member.cbor"))}]
stats_socket = {json.dumps(str(slot / "stats.sock"))}
credential_recipients = {json.dumps([identities[peer]["thumbprint"] for peer in others])}
admission_snapshot_path = {json.dumps(str(directory / "snapshot.cbor"))}
[status_history]
path = {json.dumps(str(status))}
id = "{history_id}"
[checkpoint_history]
path = {json.dumps(str(slot / "checkpoint.sqlite"))}
origin = {json.dumps(pin["origin"])}
verifier_key = {json.dumps(pin["verifier_key"])}
""")
        run(daemon, "check-config", config)
        run(daemon, "init-checkpoint-history", "--config", config,
            "--note", directory / "checkpoint.note", "--observed-at-seconds", str(start_ms // 1000))
    return slots, identities


def start_daemon(stack, node, daemon, slot, suffix):
    log = stack.enter_context((slot / f"daemon-{suffix}.log").open("wb"))
    process = start(stack, *namespace(node, daemon, "run", "--config", slot / "mesh.toml"),
                    stdout=log, stderr=log)
    eventually(lambda: process.poll() is None and
               "prdt0" in run(*namespace(node, "ip", "-brief", "addr", "show")),
               "stock daemon did not start its kernel TUN", seconds=15)
    return process


def tcp_probe(node, host, port):
    return run(*namespace(node, sys.executable, "-c", CONNECT, host, str(port)))


def check_withdrawal(nodes, clients, phase):
    alice, bob, carol = clients
    blocked = f"synthetic-native-withdrawn-{phase}"
    outgoing = bob.command(f"@Alice {blocked}")
    simplex.require(simplex.has_message(outgoing, blocked), "withdrawn client did not accept the local send")
    simplex.exchange(carol, alice, "Alice", f"synthetic-native-retained-{phase}")
    simplex.exchange(alice, carol, "Carol", f"synthetic-native-reply-{phase}")
    no_delivery = alice.observe("newChatItems", lambda event: simplex.has_message(event, blocked),
                                seconds=OBSERVATION_SECONDS)
    simplex.require(no_delivery is None, f"withdrawn device's text reached SimpleX {phase}")
    for port in (SMP_PORT, XFTP_PORT):
        simplex.require(tcp_probe(nodes[2], RELAY_NAME, port) == "denied",
                        f"withdrawn device regained native TCP access {phase}")


def conduct(directory, daemon, authority, assets):
    chat, smp_binary, xftp_binary = assets
    start_ms = round(time.time() * 1000)
    slots, identities = provision(directory, daemon, authority, start_ms)
    relay_ip = identities[1]["address"]
    hosts = directory / "hosts"
    hosts.write_text(f"127.0.0.1 localhost\n::1 localhost\n{relay_ip} {RELAY_NAME}\n")
    run("mount", "--bind", hosts, "/etc/hosts")
    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "link", "set", "lab", "up")
    with ExitStack() as stack:
        nodes = {i: network_node(stack, i) for i in slots}
        simplex.check_disconnected(nodes.values())
        daemons = {i: start_daemon(stack, nodes[i], daemon, slots[i], "initial") for i in slots}
        for index in (2, 3):
            routing = json.loads(run(*namespace(nodes[index], "ip", "-6", "-j", "route", "get", relay_ip)))
            simplex.require(routing[0]["dev"] == "prdt0", "relay is not routed through the native TUN")
        subprocess.run(namespace(nodes[1], "nft", "-f", "-"), input=f"""
table inet prudent_lab {{
    chain app_ingress {{
        type filter hook input priority 0; policy accept;
        iifname != {{ "lo", "prdt0" }} tcp dport {{ {SMP_PORT}, {XFTP_PORT} }} reject
    }}
}}
""", text=True, check=True, timeout=8)
        smp = simplex.relay(stack, nodes[1], smp_binary, directory, "smp", RELAY_NAME, SMP_PORT)
        xftp = simplex.relay(stack, nodes[1], xftp_binary, directory, "xftp", RELAY_NAME, XFTP_PORT)
        for index in (2, 3):
            for port in (SMP_PORT, XFTP_PORT):
                eventually(lambda: tcp_probe(nodes[index], RELAY_NAME, port) == "connected",
                           "admitted device did not reach the relay over the native TUN", seconds=20)
                simplex.require(tcp_probe(nodes[index], "192.0.2.1", port) == "denied",
                                "lab underlay exposed the application")
        alice, bob, carol = clients = tuple(
            simplex.open_chat(stack, nodes[index], directory, chat, name, smp, xftp)
            for index, name in enumerate(("Alice", "Bob", "Carol"), start=1)
        )
        for client in clients:
            client.ready()
        simplex.connect_contacts(alice, bob, "Alice", "Bob")
        simplex.connect_contacts(alice, carol, "Alice", "Carol")
        simplex.exchange(alice, bob, "Bob", "synthetic-native-before-alpha")
        simplex.exchange(bob, alice, "Alice", "synthetic-native-before-beta")
        simplex.exchange(carol, alice, "Alice", "synthetic-native-retained-before")
        size = simplex.verify_transfer(directory, alice, bob, "Bob")

        run(authority, "withdraw", directory, str(start_ms), str(round(time.time() * 1000)))
        eventually(lambda: tcp_probe(nodes[2], RELAY_NAME, SMP_PORT) == "denied",
                   "native runtime did not withdraw access after the signed publication", seconds=20)
        check_withdrawal(nodes, clients, "after-withdrawal")
        for index, process in daemons.items():
            stop(process)
            daemons[index] = start_daemon(stack, nodes[index], daemon, slots[index], "restart")
        eventually(lambda: tcp_probe(nodes[3], RELAY_NAME, SMP_PORT) == "connected",
                   "retained device could not reach the relay after the restart", seconds=20)
        check_withdrawal(nodes, clients, "after-restart")
        simplex.require(all(process.poll() is None for process in daemons.values()),
                        "a stock native daemon exited")
        simplex.check_disconnected(nodes.values())
    return {
        "application_path": "SMP_and_XFTP_over_Prudent_kernel_TUN",
        "bootstrap": "operator_provisioned",
        "member_checks": "signed_credentials_and_status_with_signed_model_checkpoint",
        "internet_route": "absent_ipv4_and_ipv6",
        "direct_chat_code": "matched_and_verified",
        "pre_withdrawal_xftp_bytes_verified": size,
        "withdrawn_sends": "accepted_locally_delivery_not_observed",
        "observation_seconds_per_phase": OBSERVATION_SECONDS,
        "withdrawn_new_tcp_after_restart": "denied",
        "retained_messages_after_withdrawal_and_restart": "delivered_both_directions",
        "underlay_app_ports": "denied",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--authority", type=Path, required=True)
    parser.add_argument("--parent-namespaces", nargs=2, type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.parent_namespaces is None:
        parents = [os.open(f"/proc/self/ns/{name}", os.O_RDONLY) for name in ("net", "mnt")]
        for parent in parents:
            os.set_inheritable(parent, True)
        os.execvp("unshare", ("unshare", "--user", "--map-root-user", "--net", "--mount",
                             "--propagation", "private", "--", sys.executable, "-B",
                             str(Path(__file__).resolve()), "--bin-dir", str(args.bin_dir.resolve()),
                             "--daemon", str(args.daemon.resolve()), "--authority", str(args.authority.resolve()),
                             "--parent-namespaces", *(str(parent) for parent in parents)))
    for name, fd in zip(("net", "mnt"), args.parent_namespaces, strict=True):
        parent = os.readlink(f"/proc/self/fd/{fd}")
        simplex.require(parent.startswith(f"{name}:[") and parent != os.readlink(f"/proc/self/ns/{name}"),
                        f"refusing to run outside a new {name} namespace")
        os.close(fd)

    with tempfile.TemporaryDirectory(prefix="prudent-simplex-native-") as temporary:
        directory = Path(temporary)
        try:
            result = conduct(directory, args.daemon, args.authority, simplex.checked_assets(args.bin_dir))
        except Exception:
            for log in sorted(directory.glob("node-*/daemon-*.log")):
                print(f"{log.relative_to(directory)}:\n{log.read_text()[-3000:]}", file=sys.stderr)
            raise
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
