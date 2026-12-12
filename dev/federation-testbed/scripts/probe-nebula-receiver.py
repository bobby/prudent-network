#!/usr/bin/env python3
"""Exercise receiver-side withdrawal with the pinned upstream Nebula binaries."""

import argparse
from contextlib import ExitStack
from datetime import datetime
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time

VERSION = "1.12.0"
SERVICE_PORT = 24567
REMOVED_SUBJECT = "ab" * 32
INVENTORY_SCRIPT = Path(__file__).with_name("nebula-issuance-inventory.py")
SERVICE = """
import socketserver
import sys

class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(line)

class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

with Server((sys.argv[1], int(sys.argv[2])), Echo) as server:
    server.serve_forever()
"""
CLIENT = """
import socket
import sys

try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.5) as conn:
        print('connected', flush=True)
        with conn.makefile('rwb') as stream:
            for line in sys.stdin.buffer:
                stream.write(line)
                stream.flush()
                print('echo' if stream.readline() == line else 'denied', flush=True)
except OSError:
    print('denied', flush=True)
"""


def run(*command):
    return subprocess.check_output(command, text=True, timeout=12).strip()


def require_rejected(reason, *command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=12)
    require(result.returncode != 0 and result.stderr.strip() == reason,
            f"inventory did not reject input as expected: {reason}")


def start(stack, *command, **kwargs):
    process = stack.enter_context(subprocess.Popen(command, **kwargs))
    stack.callback(stop, process)
    return process


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def eventually(check, label, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise RuntimeError(label)


def namespace(process, *command):
    if process.poll() is not None:
        raise RuntimeError(f"namespace holder {process.pid} exited")
    return ("nsenter", "--target", str(process.pid), "--net", "--", *command)


def network_node(stack, index):
    parent = os.readlink("/proc/self/ns/net")
    node = start(stack, "unshare", "--net", "--", "cat", stdin=subprocess.PIPE)
    path = f"/proc/{node.pid}/ns/net"
    eventually(lambda: node.poll() is None and os.readlink(path) != parent,
               "child network namespace failed to initialize")
    attached = f"bench{index}"
    run("ip", "link", "add", attached, "type", "veth", "peer", "name", "upstream",
        "netns", str(node.pid))
    run("ip", "link", "set", attached, "master", "lab")
    run("ip", "link", "set", attached, "up")
    run(*namespace(node, "ip", "link", "set", "lo", "up"))
    run(*namespace(node, "ip", "addr", "add", f"192.0.2.{index}/24", "dev", "upstream"))
    run(*namespace(node, "ip", "link", "set", "upstream", "up"))
    return node


def config_path(directory, node):
    return directory / f"nebula-{node}.json"


def write_config(directory, node, fingerprints):
    config = {
        "pki": {
            "ca": str(directory / "trust.crt"),
            "cert": str(directory / f"node-{node}.crt"),
            "key": str(directory / f"node-{node}.key"),
            "blocklist": fingerprints,
            "disconnect_invalid": True,
        },
        "listen": {"host": f"192.0.2.{node}", "port": 4242},
        "static_host_map": {f"10.252.0.{peer}": [f"192.0.2.{peer}:4242"]
                            for peer in range(1, 5) if peer != node},
        "tun": {"dev": "nebula0"},
        "logging": {"format": "json", "level": "debug" if node == 1 else "info"},
        "local_api": {"control": {"enabled": False}},
        "firewall": {
            "outbound": [{"host": "any", "port": "any", "proto": "any"}],
            "inbound": [{"group": "peers", "port": SERVICE_PORT, "proto": "tcp"}],
        },
    }
    path = config_path(directory, node)
    staging = path.with_suffix(".tmp")
    staging.write_text(json.dumps(config), encoding="utf-8")
    staging.replace(path)


def read_line(process):
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(timeout=4):
            raise RuntimeError("application probe did not return an outcome")
        result = process.stdout.readline().strip()
    if result not in {"connected", "echo", "denied"}:
        raise RuntimeError(f"application probe ended without an outcome: {result!r}")
    return result


def ping(process):
    process.stdin.write("synthetic-pilot-probe\n")
    process.stdin.flush()
    return read_line(process)


def open_client(stack, node):
    return start(stack, *namespace(node, sys.executable, "-c", CLIENT,
                                   "10.252.0.1", str(SERVICE_PORT)),
                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def echo_once(node):
    with ExitStack() as stack:
        process = open_client(stack, node)
        return read_line(process) == "connected" and ping(process) == "echo"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def probe(nebula, certificate, directory):
    for ca in ("original", "renewal"):
        run(certificate, "ca", "-name", ca, "-out-crt", directory / f"{ca}.crt",
            "-out-key", directory / f"{ca}.key", "-duration", "1h")
    (directory / "trust.crt").write_bytes((directory / "original.crt").read_bytes()
                                          + (directory / "renewal.crt").read_bytes())
    removed_public = directory / "removed.pub"
    removed_private = directory / "removed.key"
    run(certificate, "keygen", "-out-pub", removed_public, "-out-key", removed_private)

    inventory = (sys.executable, INVENTORY_SCRIPT, "--inventory", directory / "issuance.sqlite")
    run(*inventory, "init")
    fingerprints = []
    recorded_commands = []
    for index, name, ca in ((1, "receiver", "original"), (2, REMOVED_SUBJECT, "original"),
                            (3, REMOVED_SUBJECT, "renewal"), (4, "retained", "renewal")):
        output = directory / f"node-{index}.crt"
        key_path = output.with_suffix(".key")
        if name == REMOVED_SUBJECT:
            key_path.symlink_to(removed_private)
            signing_key_args = ("-in-pub", removed_public)
        else:
            signing_key_args = ("-out-key", key_path)
        run(certificate, "sign", "-ca-crt", directory / f"{ca}.crt", "-ca-key", directory / f"{ca}.key",
            "-name", name, "-duration", "30m", "-networks", f"10.252.0.{index}/24",
            "-groups", "peers", "-out-crt", output, *signing_key_args)
        if name == REMOVED_SUBJECT:
            printed = json.loads(run(certificate, "print", "-json", "-path", output))
            require(len(printed) == 1, "expected one issued certificate")
            cert, = printed
            fingerprints.append(cert["fingerprint"])
            expiry = datetime.fromisoformat(cert["details"]["notAfter"])
            manifest = directory / f"prudent-manifest-{index}.yaml"
            claims = {
                "name": REMOVED_SUBJECT,
                "host_pubkey_x25519_hex": cert["publicKey"],
                "groups": ["peers"],
                "vc_id": f"{index:032x}",
                "duration_secs": 1800,
                "not_after_ms": round(expiry.timestamp() * 1000),
            }
            manifest.write_text(json.dumps(claims))
            record = ("record", "--certificate", output,
                      "--nebula-cert", certificate, "--network", f"10.252.0.{index}/24")
            record_manif = (*record, "--manifest", manifest)
            if index == 2:
                require_rejected("nebula-cert rejected the input", *inventory, *record_manif,
                                 "--ca", directory / "renewal.crt")
                invalid_manifest = directory / "invalid-manifest.yaml"
                for invalid_claim in ({"not_after_ms": claims["not_after_ms"] - 1},
                                      {"host_pubkey_x25519_hex": "11" * 32}):
                    invalid_manifest.write_text(json.dumps(claims | invalid_claim))
                    require_rejected("verified certificate does not match the Prudent manifest and endpoint networks",
                                     *inventory, *record, "--manifest", invalid_manifest,
                                     "--ca", directory / "trust.crt")
            record_manif += ("--ca", directory / "trust.crt")
            run(*inventory, *record_manif)
            recorded_commands.append(record_manif)
        write_config(directory, index, [])
    require(len(set(fingerprints)) == 2, "expected distinct original and renewal fingerprints")
    run(*inventory, *recorded_commands[0])
    require(json.loads(run(*inventory, "snapshot"))["generation"] == 2,
            "re-recording the same certificate changed the inventory generation")

    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "link", "set", "lab", "up")
    with ExitStack() as stack:
        nodes = {index: network_node(stack, index) for index in range(1, 5)}
        def launch_daemon(index, log_name):
            log = stack.enter_context((directory / log_name).open("w"))
            node = nodes[index]
            process = start(stack, *namespace(node, nebula, "-config", config_path(directory, index)),
                            stdout=log, stderr=subprocess.STDOUT)
            eventually(lambda: process.poll() is None and "nebula0" in
                       run(*namespace(node, "ip", "-brief", "addr", "show")),
                       f"Nebula TUN did not start for node {index}")
            return process

        daemons = {index: launch_daemon(index, f"node-{index}.log") for index in nodes}
        start(stack, *namespace(nodes[1], sys.executable, "-c", SERVICE, "10.252.0.1", str(SERVICE_PORT)))
        for index in (2, 3, 4):
            eventually(lambda: echo_once(nodes[index]), f"initial application probe failed for node {index}")
        session = open_client(stack, nodes[2])
        require(read_line(session) == "connected" and ping(session) == "echo", "initial session failed")

        marker = directory / "prudent-withdrawal.yaml"
        marker.write_text(json.dumps({"name": REMOVED_SUBJECT, "revoked_at_ms": round(time.time() * 1000)}))
        run(*inventory, "withdraw", "--marker", marker)
        run(*inventory, "withdraw", "--marker", marker)
        require_rejected("subject already withdrawn", *inventory, *recorded_commands[0])
        published = json.loads(run(*inventory, "snapshot"))
        require(published["pki"]["blocklist"] == sorted(fingerprints),
                "inventory omitted or changed a recorded fingerprint")
        require(published["generation"] == 3 and published["withdrawn_subjects_without_records"] == 0,
                "inventory produced an incomplete withdrawal")
        write_config(directory, 1, published["pki"]["blocklist"])
        receiver_log = directory / "node-1.log"
        reload_requested_at = time.monotonic()
        daemons[1].send_signal(signal.SIGHUP)
        eventually(lambda: "Config reload complete" in receiver_log.read_text(),
                   "receiver did not complete reload")
        continued_after_reload = False

        def session_denied():
            nonlocal continued_after_reload
            outcome = ping(session)
            if outcome == "echo":
                continued_after_reload = True
            return outcome == "denied"

        eventually(session_denied, "established TCP session still delivered after withdrawal", seconds=18)
        observed_denial_ms = round((time.monotonic() - reload_requested_at) * 1000)
        for index in (2, 3):
            require(not echo_once(nodes[index]), f"node {index} retained application access")
        require(echo_once(nodes[4]), "retained member lost application access")
        require(all(process.poll() is None for process in daemons.values()), "a Nebula process exited during the probe")

        events = [json.loads(line) for line in receiver_log.read_text().splitlines()]
        reload_at = next(datetime.fromisoformat(event["time"]) for event in events
                         if event["msg"] == "Config reload complete")
        blocked = {event["fingerprint"]: datetime.fromisoformat(event["time"])
                   for event in events if event["msg"] == "Remote certificate is blocked, tearing down the tunnel"}
        require(blocked.keys() == set(fingerprints), "receiver did not tear down both blocked tunnels")
        # Discard tunnel state on both sides while retaining the exact certificates
        # and the applied receiver configuration. The next TCP probes require new
        # handshakes rather than depending on the old tunnel's teardown.
        for index, daemon in daemons.items():
            stop(daemon)
            daemons[index] = launch_daemon(index, f"node-{index}-restart.log")
        for index in (2, 3):
            require(not echo_once(nodes[index]), f"node {index} gained access after restart")
        eventually(lambda: echo_once(nodes[4]), "retained member failed to reconnect after restart")
        require(all(process.poll() is None for process in daemons.values()), "a Nebula process exited after restart")
        events_after_restart = [json.loads(line) for line in (directory / "node-1-restart.log").read_text().splitlines()]
        rejected_addresses = {
            event["from"]["direct"] for event in events_after_restart
            if event.get("error") == "verify cert: certificate is in the block list"
        }
        require({"192.0.2.2:4242", "192.0.2.3:4242"} <= rejected_addresses,
                "receiver did not report a blocked handshake from both certificates")
        print(json.dumps({"consumer": f"Nebula {VERSION}", "withdrawal": "inventory_receiver_blocklist",
                          "established_session": "denied", "continued_after_reload": continued_after_reload,
                          "retained_certificates": 2, "new_access_after_restart": "denied", "retained_control": "allowed",
                          "reload_request_to_observed_denial_ms": observed_denial_ms,
                          "reload_to_last_tunnel_teardown_ms": round(
                              max((timestamp - reload_at).total_seconds() for timestamp in blocked.values()) * 1000
                          )}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    nebula, certificate = (args.bin_dir.resolve() / binary for binary in ("nebula", "nebula-cert"))
    if args.parent_netns_fd is None:
        expected = f"Version: {VERSION}"
        for binary in (nebula, certificate):
            require(run(binary, "-version") == expected, f"{binary} must be Nebula {VERSION}")
        for name in ("ip", "unshare", "nsenter"):
            require(shutil.which(name), f"missing prerequisite: {name}")
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        os.set_inheritable(parent, True)
        os.execvp("unshare", ("unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
                              str(Path(__file__).resolve()), "--bin-dir", str(args.bin_dir.resolve()),
                              "--parent-netns-fd", str(parent)))
    parent_path = f"/proc/self/fd/{args.parent_netns_fd}"
    require(os.readlink(parent_path).startswith("net:[")
            and os.readlink(parent_path) != os.readlink("/proc/self/ns/net"),
            "refusing to run outside a new network namespace")
    os.close(args.parent_netns_fd)
    with tempfile.TemporaryDirectory(prefix="prudent-nebula-receiver-") as temporary:
        directory = Path(temporary)
        try:
            probe(nebula, certificate, directory)
        except Exception:
            for log in sorted(directory.glob("node-*.log")):
                print(f"{log.name}:\n{log.read_text()[-5000:]}", file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
