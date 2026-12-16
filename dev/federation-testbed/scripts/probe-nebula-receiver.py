#!/usr/bin/env python3
"""Exercise receiver-side withdrawal with the pinned upstream Nebula binaries."""

import argparse
from base64 import b64encode
from contextlib import ExitStack, contextmanager
from datetime import datetime
from hashlib import sha256, shake_256
from http.server import BaseHTTPRequestHandler
import json
from itertools import count
import os
from pathlib import Path
from typing import NamedTuple
from secrets import token_hex
import selectors
import shutil
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

from lab_network import eventually, isolated_node, namespace, network_node, run, start, stop
import simplex_lab
from simplex_egress import TABLE as EGRESS_TABLE, packet_count, verify_guard_controls

VERSION = "1.12.0"
DEPLOYMENT = "21" * 32
SERVICE_PORT = 24567
REMOVED_SUBJECT = "ab" * 32
INVENTORY_SCRIPT = Path(__file__).with_name("nebula-issuance-inventory.py")
RECEIVER_APPLY_SCRIPT = Path(__file__).with_name("nebula-receiver-apply.py")
CHECK_ACKNOWLEDGEMENTS = Path(__file__).with_name("nebula-check-acknowledgements.py")
PUBLISH_SCRIPT = Path(__file__).with_name("nebula-publish-withdrawals.py")
CADDYFILE = Path(__file__).resolve().parent.parent / "caddy" / "withdrawals.Caddyfile"
PUBLISHER_PORT = 24568
ORIGIN_PORT = 24569
ORIGIN_HOST = "withdrawals.test"
PUBLISHER_ADDRESS = "192.0.2.6"
PARTITIONED_PUBLISHER_ADDRESS = "203.0.113.2"
PARTITIONED_RECEIVER_ADDRESS = "203.0.113.1"
PARTITIONED_RECEIVER = 5
SMP_PORT = 5223
XFTP_PORT = 5443
ROUTED_MEMBER = 2
ROUTED_ADDRESS = "198.51.100.2"
ROUTER_LAN_ADDRESS = "198.51.100.1"
ROUTED_OUTAGE_OBSERVATION_SECONDS = 5
PUBLISHER = """
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import ssl
import sys

class Publisher(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', '/inventory-0.cose')
            self.end_headers()
            return
        if self.path == '/oversized':
            self.send_response(200)
            self.send_header('Content-Length', '99999999')
            self.end_headers()
            return
        if self.path == '/truncated':
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'x')
            return
        super().do_GET()

address, port, directory, certificate, key, ca = sys.argv[1:]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.verify_mode = ssl.CERT_REQUIRED
context.load_verify_locations(cafile=ca)
context.load_cert_chain(certificate, key)
with ThreadingHTTPServer((address, int(port)), partial(Publisher, directory=directory)) as server:
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
"""
OPERATOR_BLOCK = "fd" * 32
SERVICE = """
import socket
import socketserver
import sys

class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(line)

class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    address_family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET

with Server((sys.argv[1], int(sys.argv[2])), Echo) as server:
    server.serve_forever()
"""
UDP_SERVICE = """
import socket
import sys

family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as server, open(sys.argv[3], "xb", buffering=0) as receipts:
    server.bind((sys.argv[1], int(sys.argv[2])))
    for _ in range(512):
        data, sender = server.recvfrom(64)
        if len(data) != 16 or receipts.write(data) != 16:
            raise RuntimeError("invalid synthetic UDP receipt")
        server.sendto(data, sender)
    raise RuntimeError("synthetic UDP receipt limit reached")
"""
UDP_CLIENT = """
import socket
import sys

marker = bytes.fromhex(sys.argv[3])
family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as client:
    client.settimeout(1.5)
    try:
        client.connect((sys.argv[1], int(sys.argv[2])))
        client.send(marker)
        print("echo" if client.recv(64) == marker else "invalid")
    except OSError:
        print("denied")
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


def require_rejected(reason, *command, empty_stdout=False):
    result = subprocess.run(command, capture_output=True, text=True, timeout=12)
    require(result.returncode != 0 and result.stderr.strip() == reason,
            f"inventory did not reject input as expected: {reason}")
    if empty_stdout:
        require(not result.stdout, "rejected issuer released certificate bytes")


def config_path(directory, node):
    if node in (1, 5):
        return directory / f"receiver-{node}"
    return directory / f"nebula-{node}.json"


def underlay_address(index):
    return ROUTED_ADDRESS if index == ROUTED_MEMBER else f"192.0.2.{index}"


def attach_routed_member(stack, node_indices):
    router = network_node(stack, ROUTED_MEMBER)
    member = isolated_node(stack)
    run(*namespace(router, "ip", "link", "add", "downstream", "type", "veth",
                   "peer", "name", "upstream", "netns", str(member.pid)))
    run(*namespace(router, "ip", "addr", "add", f"{ROUTER_LAN_ADDRESS}/30", "dev", "downstream"))
    run(*namespace(router, "ip", "link", "set", "downstream", "up"))
    run(*namespace(router, "sysctl", "-qw", "net.ipv4.ip_forward=1"))
    run(*namespace(member, "ip", "addr", "add", f"{ROUTED_ADDRESS}/30", "dev", "upstream"))
    run(*namespace(member, "ip", "link", "set", "upstream", "up"))
    run(*namespace(member, "ip", "route", "add", "192.0.2.0/24", "via", ROUTER_LAN_ADDRESS))
    nodes = {ROUTED_MEMBER: member}
    for index in node_indices:
        if index == ROUTED_MEMBER:
            continue
        node = network_node(stack, index)
        run(*namespace(node, "ip", "route", "add", f"{ROUTED_ADDRESS}/32",
                       "via", f"192.0.2.{ROUTED_MEMBER}"))
        nodes[index] = node
    return router, nodes


def overlay_ipv6(index):
    return f"fdc9:9714:2f00::{index:x}"


def lab_networks(index):
    return (f"10.252.0.{index}/24", f"{overlay_ipv6(index)}/64")


def write_config(directory, node, node_indices, simplex_enabled, *, dual_stack=False):
    config = {
        "pki": {
            "ca": str(directory / "trust.crt"),
            "cert": str(directory / f"node-{node}.crt"),
            "key": str(directory / f"node-{node}.key"),
            "blocklist": [OPERATOR_BLOCK] if node in (1, 5) else [],
            "disconnect_invalid": True,
        },
        "listen": {"host": underlay_address(node), "port": 4242},
        "static_host_map": {f"10.252.0.{peer}": [f"{underlay_address(peer)}:4242"]
                            for peer in node_indices if peer != node},
        "tun": {"dev": "nebula0"},
        "logging": {"format": "json", "level": "debug" if node in (1, 5) else "info"},
        "local_api": {"control": {"enabled": False}},
        "firewall": {
            "outbound": [{"host": "any", "port": "any", "proto": "any"}],
            "inbound": [{"group": "peers", "port": SERVICE_PORT, "proto": "tcp"}],
        },
    }
    if dual_stack:
        config["static_host_map"].update({
            overlay_ipv6(peer): [f"{underlay_address(peer)}:4242"]
            for peer in node_indices if peer != node
        })
        config["firewall"]["inbound"].append({"group": "peers", "port": SERVICE_PORT, "proto": "udp"})
    if simplex_enabled and node == 1:
        config["firewall"]["inbound"].extend(
            {"group": "peers", "port": port, "proto": "tcp"}
            for port in (SMP_PORT, XFTP_PORT)
        )
    path = config_path(directory, node)
    if node in (1, 5):
        path.mkdir(mode=0o700)
        config["local_api"]["control"] = {"enabled": True, "socket": str(path / "ctl.sock")}
        path = path / "10-operator.yaml"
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


def open_client(stack, node, receiver=1, *, ipv6=False):
    address = overlay_ipv6(receiver) if ipv6 else f"10.252.0.{receiver}"
    return start(stack, *namespace(node, sys.executable, "-c", CLIENT, address, str(SERVICE_PORT)),
                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def echo_once(node, receiver=1, *, ipv6=False):
    with ExitStack() as stack:
        process = open_client(stack, node, receiver, ipv6=ipv6)
        return read_line(process) == "connected" and ping(process) == "echo"


def check_udp_receipts(process, receipts, replies):
    # The service records a request before replying. A dropped reply or a late
    # delivery must never turn into evidence that the receiver denied access.
    require(process.poll() is None, "UDP service stopped before the end of the trial")
    stop(process)
    require(receipts.read_bytes() == replies.read_bytes(), "UDP deliveries differ from observed replies")


def start_echo_services(stack, directory, node, receiver):
    for address in (f"10.252.0.{receiver}", overlay_ipv6(receiver)):
        start(stack, *namespace(node, sys.executable, "-c", SERVICE, address, str(SERVICE_PORT)))
        receipts = directory / f"udp-{address}.received"
        replies = directory / f"udp-{address}.echoed"
        replies.touch(exist_ok=False)
        process = start(stack, *namespace(node, sys.executable, "-c", UDP_SERVICE,
                                          address, str(SERVICE_PORT), receipts))
        stack.callback(check_udp_receipts, process, receipts, replies)


def udp_echo(directory, node, receiver, *, ipv6=False):
    address = overlay_ipv6(receiver) if ipv6 else f"10.252.0.{receiver}"
    marker = token_hex(16)
    outcome = run(*namespace(node, sys.executable, "-c", UDP_CLIENT, address, str(SERVICE_PORT), marker))
    require(outcome in ("echo", "denied"), "UDP probe returned unexpected data")
    if outcome == "echo":
        with (directory / f"udp-{address}.echoed").open("ab") as replies:
            replies.write(bytes.fromhex(marker))
    return outcome == "echo"


def check_fresh_withdrawal(directory, nodes, receiver):
    for ipv6 in (False, True):
        for index in (2, 3):
            require(not echo_once(nodes[index], receiver, ipv6=ipv6)
                    and not udp_echo(directory, nodes[index], receiver, ipv6=ipv6),
                    f"withdrawn node {index} retained TCP or UDP at receiver {receiver} (ipv6={ipv6})")
        require(echo_once(nodes[4], receiver, ipv6=ipv6) and udp_echo(directory, nodes[4], receiver, ipv6=ipv6),
                f"retained certificate lost TCP or UDP at receiver {receiver} (ipv6={ipv6})")


def observe_receiver_denial(directory, nodes, receiver, ipv6_session):
    eventually(lambda: ping(ipv6_session) == "denied",
               "receiver did not end the established IPv6 TCP session")
    ipv6_denied_at = time.monotonic()
    check_fresh_withdrawal(directory, nodes, receiver)
    fresh_denied_at = time.monotonic()
    return ipv6_denied_at, fresh_denied_at


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def reload_lab_receiver(nebula, directory, nodes, receiver):
    result = json.loads(run(*namespace(nodes[receiver], nebula, "ctl", "-config",
                                       config_path(directory, receiver), "reload", "-json")))
    require(result.get("ok") is True, f"rotation reload was not acknowledged by receiver {receiver}")


def renew_host_certificate(certificate, directory, index):
    current = directory / f"node-{index}.crt"
    original, = json.loads(run(certificate, "print", "-json", "-path", current))
    details = original["details"]
    public_file = directory / f"node-{index}.pub"
    public_key = b64encode(bytes.fromhex(original["publicKey"])).decode("ascii")
    public_file.write_text(
        f"-----BEGIN NEBULA X25519 PUBLIC KEY-----\n{public_key}\n-----END NEBULA X25519 PUBLIC KEY-----\n"
    )
    renewed_path = directory / f"node-{index}-renewed.crt"
    run(certificate, "sign", "-ca-crt", directory / "renewal.crt",
        "-ca-key", directory / "renewal.key", "-name", details["name"], "-duration", "15m",
        "-networks", ",".join(details["networks"]), "-groups", ",".join(details["groups"]),
        "-in-pub", public_file, "-out-crt", renewed_path)
    renewed, = json.loads(run(certificate, "print", "-json", "-path", renewed_path))
    require(renewed["publicKey"] == original["publicKey"]
            and renewed["details"]["issuer"] != details["issuer"],
            "host renewal did not preserve its key and change its issuing CA")
    renewed_path.replace(current)


def check_ca_retirement(stack, nebula, certificate, directory, nodes, receivers, start_daemon):
    old_index = 8
    old_node = network_node(stack, old_index)
    nodes[old_index] = old_node
    write_config(directory, old_index, tuple(receivers), False)
    old_cert = directory / f"node-{old_index}.crt"
    run(certificate, "sign", "-ca-crt", directory / "original.crt",
        "-ca-key", directory / "original.key", "-name", "old-ca-control",
        "-duration", "15m", "-networks", f"10.252.0.{old_index}/24", "-groups", "peers",
        "-out-crt", old_cert, "-out-key", old_cert.with_suffix(".key"))
    old, = json.loads(run(certificate, "print", "-json", "-path", old_cert))
    expiry = datetime.fromisoformat(old["details"]["notAfter"]).timestamp()

    old_daemon = start_daemon(old_index, "old-ca-control.log")
    old_sessions = {}
    retained_sessions = {}
    for receiver in receivers:
        eventually(lambda: echo_once(old_node, receiver),
                   f"old-CA control could not connect before retirement at receiver {receiver}")
        old_sessions[receiver] = open_client(stack, old_node, receiver)
        retained_sessions[receiver] = open_client(stack, nodes[4], receiver)
        for session in (old_sessions[receiver], retained_sessions[receiver]):
            require(read_line(session) == "connected" and ping(session) == "echo",
                    f"rotation control did not establish traffic at receiver {receiver}")

    renew_host_certificate(certificate, directory, 1)
    reload_lab_receiver(nebula, directory, nodes, 1)
    require(ping(old_sessions[1]) == "echo" and ping(retained_sessions[1]) == "echo",
            "renewing the receiver interrupted traffic during CA overlap")
    outcomes = {}
    for receiver in receivers:
        receivers_config = config_path(directory, receiver)
        rotation_config = receivers_config / "20-ca-rotation.yaml"
        rotation_config.write_text(json.dumps({"pki": {"ca": str(directory / "renewal.crt")}}))
        reload_lab_receiver(nebula, directory, nodes, receiver)
        eventually(lambda: ping(old_sessions[receiver]) == "denied",
                   f"retired CA kept established traffic at receiver {receiver}", seconds=12)
        require(old_daemon.poll() is None and time.time() < expiry,
                "old-CA control stopped or expired during the cutoff")
        require(not echo_once(old_node, receiver),
                f"retired CA could start new traffic at receiver {receiver}")
        require(ping(retained_sessions[receiver]) == "echo" and echo_once(nodes[4], receiver),
                f"renewed client lost access at receiver {receiver}")
        require(not echo_once(nodes[3], receiver),
                f"CA retirement reopened a blocklisted renewal certificate at receiver {receiver}")
        outcomes[receiver] = {
            "old_ca_established": "denied",
            "old_ca_new_access": "denied",
            "renewed_client": "allowed",
        }
    stop(old_daemon)
    renew_host_certificate(certificate, directory, old_index)
    control_config = config_path(directory, old_index)
    config = json.loads(control_config.read_text())
    config["pki"]["ca"] = str(directory / "renewal.crt")
    control_config.write_text(json.dumps(config))
    start_daemon(old_index, "renewal-only-control.log")
    for receiver in receivers:
        eventually(lambda: echo_once(old_node, receiver),
                   f"renewal-only client could not establish a new tunnel at receiver {receiver}")
        outcomes[receiver]["renewal_only_fresh_access"] = "allowed"
    return outcomes


def publisher_address(receiver):
    return PARTITIONED_PUBLISHER_ADDRESS if receiver == PARTITIONED_RECEIVER else PUBLISHER_ADDRESS


def attach_publisher_link(receiver, publisher):
    run(*namespace(receiver, "ip", "link", "add", "publication", "type", "veth",
                   "peer", "name", "publication", "netns", str(publisher.pid)))
    for node, address in ((receiver, PARTITIONED_RECEIVER_ADDRESS),
                          (publisher, PARTITIONED_PUBLISHER_ADDRESS)):
        run(*namespace(node, "ip", "addr", "add", f"{address}/30", "dev", "publication"))
        run(*namespace(node, "ip", "link", "set", "publication", "up"))
    # The second receiver's publication link is its only path to the publisher.
    run(*namespace(receiver, "ip", "route", "add", "unreachable", f"{PUBLISHER_ADDRESS}/32"))


def publisher_credentials(directory):
    credentials = directory / "transport"
    credentials.mkdir(mode=0o700)

    def authority(name):
        ca = credentials / f"{name}.crt"
        key = credentials / f"{name}.key"
        run("openssl", "req", "-x509", "-newkey", "ed25519", "-noenc", "-days", "1",
            "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign", "-keyout", key, "-out", ca)
        return ca, key

    def certificate(name, issuer, purpose, san=None):
        cert = credentials / f"{name}.crt"
        key = credentials / f"{name}.key"
        request = credentials / f"{name}.csr"
        extensions = credentials / f"{name}.ext"
        contents = f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={purpose}\n"
        if san is not None:
            contents += f"subjectAltName={san}\n"
        extensions.write_text(contents)
        run("openssl", "req", "-new", "-newkey", "ed25519", "-noenc", "-subj", f"/CN={name}",
            "-keyout", key, "-out", request)
        run("openssl", "x509", "-req", "-days", "1", "-in", request, "-extfile", extensions,
            "-CA", issuer[0], "-CAkey", issuer[1], "-CAcreateserial", "-out", cert)
        return cert, key

    trusted = authority("fixture-withdrawal-ca")
    untrusted = authority("fixture-untrusted-ca")
    publisher = certificate("fixture-publisher", trusted, "serverAuth",
                            f"IP:{PUBLISHER_ADDRESS},IP:{PARTITIONED_PUBLISHER_ADDRESS},DNS:{ORIGIN_HOST}")
    receivers = {index: certificate(f"fixture-receiver-{index}", trusted, "clientAuth") for index in (1, 5)}
    other_client = certificate("fixture-denied-client", untrusted, "clientAuth")
    unlisted = certificate("fixture-unlisted-client", trusted, "clientAuth")
    return trusted[0], publisher, receivers, untrusted[0], other_client, unlisted


def stage_from_caddy(caddy, publisher_node, receiver, publication_dir, ca, server,
                     receivers, foreign_client, unlisted_client, signed_pull):
    transport = ca.parent
    approved = transport / "approved-receivers.pem"
    # Deliberately list the foreign leaf to exercise CA validation independently.
    approved.write_bytes(b"".join(pair[0].read_bytes() for pair in (*receivers.values(), foreign_client)))
    sibling = publication_dir / "private-fixture.txt"
    sibling.write_text("synthetic file outside the publication route", encoding="utf-8")
    hosts = transport / "origin-hosts"
    hosts.write_text(f"{PUBLISHER_ADDRESS} {ORIGIN_HOST}\n", encoding="utf-8")
    url = f"https://{ORIGIN_HOST}:{ORIGIN_PORT}/withdrawals.cose"
    settings = {
        "HOST": ORIGIN_HOST,
        "PORT": ORIGIN_PORT,
        "BIND": PUBLISHER_ADDRESS,
        "CERT": server[0],
        "KEY": server[1],
        "CLIENT_CA": ca,
        "RECEIVERS": approved,
        "DIRECTORY": publication_dir,
    }
    environment = {**os.environ, **{f"PRUDENT_NEBULA_ORIGIN_{name}": str(value)
                                   for name, value in settings.items()}}
    curl = namespace(receiver, "curl", "--noproxy", "*", "--silent", "--max-time", "2",
                     "--cacert", ca, "--resolve", f"{ORIGIN_HOST}:{ORIGIN_PORT}:{PUBLISHER_ADDRESS}",
                     "--output", os.devnull, "--write-out", "%{http_code}")

    def request(url, credentials=None, *options):
        args = () if credentials is None else ("--cert", credentials[0], "--key", credentials[1])
        return subprocess.run((*curl, *args, *options, url), capture_output=True, text=True, timeout=4)

    with ExitStack() as stack:
        start(stack, *namespace(publisher_node, caddy, "run", "--config", CADDYFILE, "--adapter", "caddyfile"),
              env=environment, stdout=subprocess.DEVNULL)
        eventually(lambda: request(url, receivers[1]).stdout == "200",
                   "approved receiver could not fetch from the Caddy origin")
        require(request(url, receivers[5]).stdout == "200", "second approved receiver was refused")
        for credentials in (None, unlisted_client, foreign_client):
            result = request(url, credentials)
            require(result.returncode != 0 and result.stdout == "000", "unapproved client reached HTTP")
        base = url.removesuffix("withdrawals.cose")
        for other_url in (base, base + sibling.name):
            require(request(other_url, receivers[1]).stdout == "404", "origin exposed another path")
        require(request(url, receivers[1], "--request", "POST").stdout == "404",
                "origin accepted an unsupported method")
        # Give only the real receiver invocation the pilot hostname mapping.
        pull = ("unshare", "--mount", "--propagation", "private", "--", "sh", "-ec",
                'mount --bind "$1" /etc/hosts; shift; exec "$@"', "origin-hosts", hosts)
        require_rejected("Nebula reload was not acknowledged", *pull, *signed_pull(url))


def authority_keys(program, directory):
    import yaml

    authority_directory = directory / "authority"
    authority_directory.mkdir(mode=0o700)
    start_ms = str(round(time.time() * 1000))
    subjects = json.loads(run(program, "initial", authority_directory, start_ms))
    require(subjects.get("federated_admission") is True, "federated admission evidence is missing")
    require(subjects.pop("isolated_status_failure", False) is False,
            "the initial issuance round unexpectedly had an unavailable bucket")
    marker_dir = Path(subjects["marker_dir"])
    keys = {}
    for role in ("removed", "retained"):
        subject = subjects[role]
        manifest = directory / f"{role}-manifest.yaml"
        shutil.copyfile(marker_dir / f"{subject}.yaml", manifest)
        claims = yaml.safe_load(manifest.read_text())
        require(claims["name"] == subject and claims["groups"] == ["peers"],
                "unexpected admission projection")
        public_key = directory / f"{role}.pub"
        encoded = b64encode(bytes.fromhex(claims["host_pubkey_x25519_hex"])).decode("ascii")
        public_key.write_text(
            f"-----BEGIN NEBULA X25519 PUBLIC KEY-----\n{encoded}\n-----END NEBULA X25519 PUBLIC KEY-----\n"
        )
        keys[subject] = (public_key, authority_directory / f"{role}.key", manifest, claims)
    return subjects, keys, (program, "withdraw", authority_directory, start_ms)


def issue_replacement_device(directory, authority, certificate, inventory, withdrawn, marker_dir, index):
    import yaml

    enrollment = directory / "replacement-authority"
    enrollment.mkdir(mode=0o700)
    decision = json.loads(run(authority, "replacement", enrollment, str(time.time_ns() // 1_000_000)))
    subject = decision["subject"]
    require(decision["revoked_subject"] == withdrawn and subject != withdrawn,
            "replacement enrollment changed or reused the revoked subject")
    manifest = enrollment / "markers" / f"{subject}.yaml"
    claims = yaml.safe_load(manifest.read_text())
    require(claims["name"] == subject and claims["groups"] == ["peers"],
            "replacement manifest has the wrong member or group")
    destination = directory / f"node-{index}.crt"
    destination.with_suffix(".key").symlink_to(enrollment / "replacement.key")
    before = json.loads(run(*inventory, "snapshot"))
    destination.write_bytes(subprocess.check_output((
        *inventory, "issue", "--nebula-cert", certificate,
        "--manifest", manifest, "--withdrawal-dir", marker_dir,
        "--ca", directory / "renewal.crt", "--signing-ca", directory / "renewal.crt",
        "--signing-key", directory / "renewal.key",
        "--network", f"10.252.0.{index}/24", "--max-duration-seconds", "900",
    ), timeout=12))
    after = json.loads(run(*inventory, "snapshot"))
    require(after["generation"] == before["generation"] + 1 and after["pki"] == before["pki"],
            "replacement issuance did not preserve the earlier withdrawals")


def install_routed_egress_guard(nodes):
    node = nodes[ROUTED_MEMBER]
    peers = ", ".join(underlay_address(index) for index in nodes if index != ROUTED_MEMBER)
    echo_ipv4 = ", ".join(f"10.252.0.{index}" for index in (1, PARTITIONED_RECEIVER))
    echo_ipv6 = ", ".join(overlay_ipv6(index) for index in (1, PARTITIONED_RECEIVER))
    api = simplex_lab.CHAT_API_PORT
    # Only the fixture's Nebula peers, application relays, loopback APIs
    # and expected TCP/UDP lab probes need to leave the routed client.
    rules = f"""
table inet {EGRESS_TABLE} {{
    counter denied {{}}
    chain output {{
        type filter hook output priority 0; policy accept;
        meta l4proto != {{ tcp, udp }} return
        oifname "lo" ip daddr 127.0.0.1 tcp dport {{ {api}, {api + 1} }} accept
        oifname "lo" ip daddr 127.0.0.1 tcp sport {{ {api}, {api + 1} }} ct state established accept
        oifname "upstream" ip daddr {{ {peers} }} udp sport 4242 udp dport 4242 accept
        oifname "nebula0" ip daddr 10.252.0.1 tcp dport {{ {SMP_PORT}, {XFTP_PORT} }} accept
        oifname "nebula0" ip daddr {{ {echo_ipv4} }} meta l4proto {{ tcp, udp }} th dport {SERVICE_PORT} accept
        oifname "nebula0" ip6 daddr {{ {echo_ipv6} }} meta l4proto {{ tcp, udp }} th dport {SERVICE_PORT} accept
        counter name denied drop
    }}
}}
"""
    subprocess.run(namespace(node, "nft", "-f", "-"), input=rules, text=True, check=True, timeout=8)
    # Only the isolated namespace gets fallback routes. Install them after
    # the guard, to make attempted sends visible even for off-link addresses.
    run(*namespace(node, "ip", "-4", "route", "add", "default", "via", ROUTER_LAN_ADDRESS))
    run(*namespace(node, "ip", "-6", "addr", "add", "2001:db8:1::2/64", "dev", "upstream", "nodad"))
    run(*namespace(node, "ip", "-6", "route", "add", "default", "dev", "upstream"))
    return verify_guard_controls(node)


def finish_routed_egress_guard(node, baseline):
    denied = packet_count(node, "denied") - baseline
    require(denied == 0, "routed client sent unapproved TCP or UDP traffic")
    run(*namespace(node, "ip", "-4", "route", "del", "default", "via", ROUTER_LAN_ADDRESS))
    run(*namespace(node, "ip", "-6", "route", "del", "default", "dev", "upstream"))
    return {"guard_controls": "ipv4_and_ipv6_counted", "unapproved_tcp_or_udp_packets": denied}


class SimplexTrial(NamedTuple):
    alice: simplex_lab.ChatClient
    bob: simplex_lab.ChatClient
    carol: simplex_lab.ChatClient
    alice_stack: ExitStack
    smp: str
    xftp: str
    egress_baseline: int
    evidence: dict


def start_simplex(stack, directory, router, nodes, assets):
    chat, smp_binary, xftp_binary = assets
    application = directory / "simplex"
    application.mkdir(mode=0o700)
    simplex_lab.check_disconnected([router, *nodes.values()])
    route = json.loads(run(*namespace(nodes[ROUTED_MEMBER], "ip", "-j", "route", "get", "192.0.2.1")))
    require(route[0].get("gateway") == ROUTER_LAN_ADDRESS
            and route[0].get("prefsrc") == ROUTED_ADDRESS,
            "enrolled device does not reach the receiver through the separate router")
    interfaces = json.loads(run(*namespace(router, "ip", "-j", "link", "show")))
    require(all(link["ifname"] != "nebula0" for link in interfaces),
            "the separate router terminates Nebula")
    # The upstream relays may listen on all local addresses. Constrain
    # incoming app traffic to the receiver's Nebula interface and loopback.
    subprocess.run(namespace(nodes[1], "nft", "-f", "-"), input=f"""
table inet prudent_lab {{
    chain app_ingress {{
        type filter hook input priority 0; policy accept;
        iifname != {{ "lo", "nebula0" }} tcp dport {{ {SMP_PORT}, {XFTP_PORT} }} reject
    }}
}}
""", text=True, check=True, timeout=8)
    overlay = "10.252.0.1"
    smp = simplex_lab.relay(stack, nodes[1], smp_binary, application, "smp", overlay, SMP_PORT)
    xftp = simplex_lab.relay(stack, nodes[1], xftp_binary, application, "xftp", overlay, XFTP_PORT)
    for index in (2, 4):
        route = json.loads(run(*namespace(nodes[index], "ip", "-j", "route", "get", overlay)))
        require(route[0]["dev"] == "nebula0", "SimpleX relay is not routed through Nebula")
        for port in (SMP_PORT, XFTP_PORT):
            direct = subprocess.run(
                namespace(nodes[index], sys.executable, "-c",
                          "import socket, sys; socket.create_connection(('192.0.2.1', int(sys.argv[1])), 1).close()",
                          str(port)), capture_output=True, timeout=3, check=False,
            )
            require(direct.returncode == 1 and b"ConnectionRefusedError" in direct.stderr,
                    "SimpleX relay TCP port reachable through the underlay")
    # Exercise the relay's ingress filter before the client guard can
    # intercept those probes. The guard starts before any app client.
    egress_baseline = install_routed_egress_guard(nodes)
    alice_stack = stack.enter_context(ExitStack())
    alice = simplex_lab.open_chat(alice_stack, nodes[1], application, chat, "Alice", smp, xftp)
    bob_stack = stack.enter_context(ExitStack())
    bob = simplex_lab.open_chat(bob_stack, nodes[2], application, chat, "Bob", smp, xftp)
    carol = simplex_lab.open_chat(stack, nodes[4], application, chat, "Carol", smp, xftp)
    for client in (alice, bob, carol):
        client.ready()
    simplex_lab.connect_contacts(alice, bob, "Alice", "Bob")
    simplex_lab.connect_contacts(alice, carol, "Alice", "Carol")
    simplex_lab.reject_other_contact_code(alice, "Bob", "Carol")
    simplex_lab.verify_contact(alice, bob, "Alice", "Bob")
    alpha = "synthetic-before-withdrawal-alpha"
    beta = "synthetic-before-withdrawal-beta"
    retained = "synthetic-retained-before-withdrawal"
    simplex_lab.exchange(alice, bob, "Bob", alpha)
    simplex_lab.exchange(bob, alice, "Alice", beta)
    direct_ratchet = simplex_lab.verify_direct_pq_ratchet(alice, bob, "Alice", "Bob")
    simplex_lab.exchange(carol, alice, "Alice", retained)
    transferred, relay_files = simplex_lab.verify_transfer(
        application, alice, bob, "Bob", relay_messages=(alpha, beta, retained),
    )
    relay_integrity = simplex_lab.verify_remote_relay_integrity(application, bob, carol, "Bob", "Carol")
    check_routed_member_outage(router, alice, bob, carol)
    separate_group = simplex_lab.verify_group_separation(alice, bob, carol, relay_directory=application)

    def restart_bob():
        nonlocal bob
        bob = simplex_lab.restart_chat(bob_stack, nodes[2], application, chat, "Bob", smp, xftp)
        return bob

    profile = application / "same-name-group-sender"
    profile.mkdir(mode=0o700)
    with ExitStack() as namesake_stack:
        namesake = simplex_lab.open_chat(
            namesake_stack, nodes[4], profile, chat, "Bob", smp, xftp,
            api_port=simplex_lab.CHAT_API_PORT + 1,
        )
        namesake.ready()
        alias = simplex_lab.verify_namesake_contact(alice, namesake)
        prior, before = simplex_lab.active_contact_sample(alice, bob, namesake, alias, "before-restart")
        alice = simplex_lab.restart_chat(alice_stack, nodes[1], application, chat, "Alice", smp, xftp)
        restart_bob()
        namesake = simplex_lab.restart_chat(
            namesake_stack, nodes[4], profile, chat, "Bob", smp, xftp,
            api_port=simplex_lab.CHAT_API_PORT + 1,
        )
        reopened, after = simplex_lab.active_contact_sample(alice, bob, namesake, alias, "after-restart")
        require(prior == reopened, "an active contact changed during client restart")
        group_online = simplex_lab.verify_group_removal(
            alice, bob, namesake, directory=application, namesake_alias=alias,
        )
        group_during_outage = simplex_lab.verify_group_removal(
            alice, bob, namesake, directory=application, name="PartitionGroup",
            member_outage=routed_link_outage(router), restart_removed_client=restart_bob, namesake_alias=alias,
        )
    alice, changed = simplex_lab.verify_changed_app_key(
        alice, bob, nodes[2], application, chat, smp, xftp,
        lambda: simplex_lab.restart_chat(alice_stack, nodes[1], application, chat, "Alice", smp, xftp),
    )
    # Both original clients have now restarted, each from its own database.
    simplex_lab.exchange(alice, bob, "Bob", "synthetic-original-restarted")
    simplex_lab.exchange(bob, alice, "Alice", "synthetic-original-restarted-reply")
    resumed = simplex_lab.verify_direct_pq_ratchet(alice, bob, "Alice", "Bob")
    return SimplexTrial(alice, bob, carol, alice_stack, smp, xftp, egress_baseline, {
        "active_contacts": {"before-restart": before, "after-restart": after},
        "changed_app_key": changed,
        "direct_reported_pq_ratchet": direct_ratchet,
        "direct_ratchets": {"before-restart": direct_ratchet, "after-restart": resumed},
        "separate_group": separate_group,
        "group_sender_attribution": group_online["sender_attribution"],
        "group_removal_online": group_online,
        "group_removal_during_routed_outage": group_during_outage,
        "routed_member_verified_end_to_end": True,
        "remote_relay_integrity": relay_integrity,
        "routed_member_pending_delivery_observed_during_cut": False,
        "routed_member_pending_delivered_after_heal": True,
        "routed_member_cut_observation_seconds": ROUTED_OUTAGE_OBSERVATION_SECONDS,
        "pre_withdrawal_xftp_bytes_verified": transferred,
        "relay_files_without_fixture_plaintext": relay_files,
    })


@contextmanager
def routed_link_outage(router):
    run(*namespace(router, "ip", "link", "set", "downstream", "down"))
    try:
        yield
    finally:
        run(*namespace(router, "ip", "link", "set", "downstream", "up"))


def check_routed_member_outage(router, alice, bob, carol):
    code = bob.command("/code Alice")["connectionCode"]
    pending = "synthetic-routed-member-during-cut"
    with routed_link_outage(router):
        sent = bob.command(f"@Alice {pending}")
        require(sent["type"] == "newChatItems" and simplex_lab.has_message(sent, pending),
                "routed member's outgoing item was not queued locally")
        simplex_lab.exchange(carol, alice, "Alice", "synthetic-retained-through-routed-cut")
        simplex_lab.exchange(alice, carol, "Carol", "synthetic-retained-reply-through-routed-cut")
        early = alice.observe("newChatItems", lambda event: simplex_lab.has_message(event, pending),
                              seconds=ROUTED_OUTAGE_OBSERVATION_SECONDS)
        require(early is None, "routed member's message crossed the disconnected link")
    alice.event("newChatItems", lambda event: simplex_lab.has_message(event, pending))
    simplex_lab.exchange(alice, bob, "Bob", "synthetic-routed-member-reply-after-heal")
    require(bob.command("/code Alice")["connectionCode"] == code
            and alice.command("/code Bob")["connectionCode"] == code,
            "the routed member's correspondent key changed after heal")


def prepare_withdrawal_attachments(simplex, directory):
    queued = directory / "queued-files"
    offers = {}
    for phase in ("after-withdrawal", "after-restart"):
        before = set(queued.rglob("*"))
        source = directory / f"synthetic-pending-{phase}.bin"
        payload = shake_256(phase.encode("ascii")).digest(131072)
        source.write_bytes(payload)
        offers[phase] = simplex_lab.offer_transfer(simplex.alice, simplex.bob, "Bob", source)

        def uploaded():
            return sum(path.stat().st_size for path in queued.rglob("*")
                       if path not in before and path.is_file()) >= len(payload)

        eventually(uploaded, "new XFTP attachment was not stored before withdrawal")
    require(len(set(offers.values())) == len(offers), "pending file IDs were reused")
    return offers


def check_simplex_withdrawal(simplex, phase, directory, pending_file):
    alice, bob, carol = simplex.alice, simplex.bob, simplex.carol
    message = f"synthetic-withdrawn-device-{phase}"
    result = bob.command(f"@Alice {message}")
    require(result["type"] == "newChatItems" and simplex_lab.has_message(result, message),
            "withdrawn client's application did not accept the test message locally")
    simplex_lab.exchange(carol, alice, "Alice", f"synthetic-admitted-device-{phase}")
    simplex_lab.exchange(alice, carol, "Carol", f"synthetic-admitted-reply-{phase}")
    delivered = alice.observe(
        "newChatItems", lambda event: simplex_lab.has_message(event, message), seconds=8,
    )
    require(delivered is None, f"withdrawn member's SimpleX message arrived {phase}")

    downloads = directory / phase
    downloads.mkdir(mode=0o700)
    destination = downloads / "withdrawn-device-download.bin"
    accepted = bob.command(f"/fr {pending_file} {destination}")
    require(accepted["type"] == "rcvFileAccepted", "withdrawn client did not attempt the queued XFTP download")
    control_bytes, _ = simplex_lab.verify_transfer(downloads, alice, carol, "Carol")
    require(bob.observe("rcvFileComplete", lambda _: True, seconds=8) is None,
            f"withdrawn member completed a queued XFTP download {phase}")
    if destination.exists():
        require(destination.stat().st_size == 0, f"withdrawn member received attachment bytes {phase}")
    return {
        "queued_download_requested": True,
        "withdrawn_device_file_delivery": "not_observed_for_8_seconds",
        "retained_device_file_bytes_verified": control_bytes,
    }


def stage_command(applier, signing_fixture, snapshot, expected_digest, *, operation="stage-signed"):
    prudent_meshd, _, publisher = signing_fixture
    return (*applier, operation, "--snapshot", snapshot,
            "--expected-sha256", expected_digest, "--deployment", DEPLOYMENT,
            "--publisher", publisher, "--prudent-meshd", prudent_meshd)


def verify_cold_receiver(stack, directory, nebula, nodes, daemons,
                         signing_fixture, previous, approved):
    receiver = PARTITIONED_RECEIVER
    node = nodes[receiver]
    stop(daemons[receiver])
    config = directory / "cold-receiver"
    continuity = directory / "cold-continuity"
    for path in (config, continuity):
        path.mkdir(mode=0o700)
    operator = json.loads((config_path(directory, receiver) / "10-operator.yaml").read_bytes())
    operator["local_api"]["control"]["socket"] = str(config / "ctl.sock")
    (config / "10-operator.yaml").write_text(json.dumps(operator), encoding="utf-8")
    applier = (sys.executable, RECEIVER_APPLY_SCRIPT, "--config-dir", config,
               "--continuity-dir", continuity)
    run(*applier, "init-continuity")
    digest = sha256(approved.read_bytes()).hexdigest()
    require_rejected("withdrawal snapshot differs from the independently approved digest",
                     *stage_command(applier, signing_fixture, previous, digest))
    require_rejected("stage an approved signed withdrawal snapshot before starting Nebula",
                     *applier, "prepare-start")
    staged = stage_command(applier, signing_fixture, approved, digest)
    for _ in range(2):
        state = json.loads(run(*staged))
        require(state["target_generation"] == 3 and state["last_acknowledged_generation"] is None
                and state["reload_pending"], "offline staging invented a live acknowledgement")
    def start_receiver(log_path):
        run(*applier, "prepare-start")
        log = stack.enter_context(log_path.open("w"))
        process = start(stack, *namespace(node, nebula, "-config", config),
                        stdout=log, stderr=subprocess.STDOUT)
        eventually(lambda: process.poll() is None and echo_once(nodes[4], receiver),
                   "retained peer did not reach the provisioned receiver")
        require(not echo_once(nodes[3], receiver),
                "a withdrawn certificate reached the provisioned receiver")
        eventually(lambda: "verify cert: certificate is in the block list" in log_path.read_text(),
                   "provisioned receiver did not report withdrawal enforcement")
        state = json.loads(run(*applier, "status"))
        require(state["target_generation"] == 3 and state["last_acknowledged_generation"] is None
                and state["reload_pending"], "startup preparation claimed a live reload acknowledgement")
        return process

    process = start_receiver(directory / "cold-receiver.log")
    stop(process)
    state_path = continuity / ".prudent-withdrawals.json"
    state_path.unlink()
    fragment_path = config / "90-prudent-withdrawals.yaml"
    fragment = fragment_path.read_bytes()
    require_rejected("independent Nebula withdrawal state is missing", *applier, "prepare-start")

    recovery = stage_command(applier, signing_fixture, approved, digest, operation="recover-signed")
    require_rejected("independent Nebula withdrawal state is missing", *recovery)
    stale_recovery = stage_command(applier, signing_fixture, previous,
                                   sha256(previous.read_bytes()).hexdigest(), operation="recover-signed")
    require_rejected("managed Nebula fragment conflicts with the approved recovery snapshot",
                     *stale_recovery, "--state-lost")
    require(not state_path.exists() and fragment_path.read_bytes() == fragment,
            "rejected lost-state recovery changed the surviving fragment or recreated the state")

    publisher_route = ("unreachable", f"{publisher_address(receiver)}/32")
    run(*namespace(node, "ip", "route", "add", *publisher_route))
    try:
        staged_recovery = json.loads(run(*recovery, "--state-lost"))
        require(staged_recovery["target_generation"] == 3
                and staged_recovery["last_acknowledged_generation"] is None
                and staged_recovery["reload_pending"], "lost-state recovery invented an acknowledgement")
        require(fragment_path.read_bytes() == fragment,
                "offline staging changed the managed fragment before startup")
        require_rejected("independent Nebula withdrawal state already exists", *recovery, "--state-lost")
        start_receiver(directory / "lost-continuity-receiver.log")
        check_fresh_withdrawal(directory, nodes, receiver)
        prudent_meshd, _, publisher = signing_fixture
        ack = json.loads(run(*namespace(
            node, *applier, "apply-signed", "--nebula", nebula, "--snapshot", approved,
            "--prudent-meshd", prudent_meshd, "--publisher", publisher, "--deployment", DEPLOYMENT,
        )))
        require(ack["last_acknowledged_generation"] == 3 and not ack["reload_pending"],
                "recovered receiver did not acknowledge its target after live reload")
    finally:
        run(*namespace(node, "ip", "route", "del", *publisher_route))

    return {
        "stale_snapshot": "rejected",
        "generation_staged_before_start": 3,
        "withdrawn_client_at_first_start": "denied",
        "retained_client_at_first_start": "allowed",
        "live_reload_acknowledged": False,
        "lost_state_recovery": {
            "surviving_fragment_preserved": True,
            "fresh_access_after_recovery": "withdrawn_denied_retained_allowed",
            "live_reload_acknowledged": True,
        },
    }


def collect_fleet_receipts(applier_for, directory, receivers, collection_id):
    receipts = {}
    for receiver in receivers:
        label = f"receiver-{receiver}"
        receipt = directory / f"{label}-{collection_id}.json"
        receipt.write_text(run(*applier_for(receiver), "status", "--receipt", label,
                               "--collection-id", collection_id), encoding="utf-8")
        receipts[label] = receipt
    return receipts


def check_fleet(applier_for, directory, signing_fixture, snapshot, expected, collected, *, saved_receipts=None):
    prudent_meshd, _, publisher = signing_fixture
    collection_id = token_hex(32)
    command = (sys.executable, CHECK_ACKNOWLEDGEMENTS, "--snapshot", snapshot,
               "--prudent-meshd", prudent_meshd, "--publisher", publisher,
               "--deployment", DEPLOYMENT, "--collection-id", collection_id)
    for receiver in expected:
        command += ("--expect-receiver", f"receiver-{receiver}")
    current_receipts = collect_fleet_receipts(applier_for, directory, collected, collection_id)
    receipts = (saved_receipts or {}) | current_receipts
    for label, receipt in receipts.items():
        command += ("--receipt", f"{label}={receipt}")
    process = subprocess.run(command, capture_output=True, text=True, timeout=12)
    result = json.loads(process.stdout)
    require(process.returncode == (0 if result["complete"] else 1),
            "fleet acknowledgement command did not report incomplete coverage via its exit code")
    return result


def lower_copied_signer_floor(path):
    with sqlite3.connect(path) as database:
        database.execute("UPDATE inventory SET signer_time_floor_ms = signer_time_floor_ms - 1 WHERE id = 1")


def inventory_at(path):
    return (sys.executable, INVENTORY_SCRIPT, "--inventory", path, "--deployment", DEPLOYMENT)


def check_regressed_signer(directory, inventory, issue, manifest, marker_dir, subject):
    database_path = directory / "clock-regression.sqlite"
    run(*inventory, "backup", "--out", database_path)
    candidate = inventory_at(database_path)
    with sqlite3.connect(database_path) as database:
        database.execute("UPDATE inventory SET signer_time_floor_ms = ? WHERE id = 1",
                         (time.time_ns() // 1_000_000 + 60_000,))
    require_rejected("signer clock is below the retained issuance time floor or invalid",
                     *candidate, *issue[len(inventory):], "--ca", directory / "trust.crt",
                     "--manifest", manifest, "--withdrawal-dir", marker_dir, empty_stdout=True)
    require(json.loads(run(*candidate, "snapshot"))["generation"] == 0,
            "a regressed signer advanced the issued-certificate inventory")
    marker = directory / f"{subject}.revoked.yaml"
    marker.write_text(json.dumps({"name": subject, "deployment": DEPLOYMENT, "revoked_at_ms": 0}), encoding="utf-8")
    run(*candidate, "withdraw", "--marker", marker)
    snapshot = json.loads(run(*candidate, "snapshot"))
    require(snapshot["generation"] == 1 and snapshot["withdrawn_subjects_without_records"] == 1,
            "the signer clock floor blocked local withdrawal recording")
    marker.unlink()


def check_signer_release_boundary(directory, inventory, issue, manifest, claims):
    # Run the real signer and SQLite commit. Change one fixture input after
    # that commit, before the signer returns its certificate to the caller.
    signer_with_commit_hook = """
import json
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import time

case = json.loads(sys.argv[1])
sys.argv = sys.argv[2:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
release_ns = None
clock = time.time_ns
connect = sqlite3.connect
inventory = (sys.executable, "-B", sys.argv[0], "--inventory", case["inventory"],
             "--deployment", case["deployment"])

class CommitHook(sqlite3.Connection):
    def commit(self):
        global release_ns
        super().commit()
        action = case["action"]
        if action == "clock":
            release_ns = case["time_ms"] * 1_000_000
        elif action == "pending":
            Path(case["spool_marker"]).write_text(json.dumps(case["marker"]))
        elif action == "withdraw":
            subprocess.run((*inventory, "withdraw", "--marker", case["record_marker"]),
                           capture_output=True, check=True, timeout=5)
        elif action == "retire":
            fingerprint, = self.execute("SELECT fingerprint FROM issued").fetchone()
            subprocess.run((*inventory, "retire-host-key", "--fingerprint", fingerprint),
                           capture_output=True, check=True, timeout=5)

sqlite3.connect = lambda *args, **kwargs: connect(*args, factory=CommitHook, **kwargs)
time.time_ns = lambda: clock() if release_ns is None else release_ns
runpy.run_path(sys.argv[0], run_name="__main__")
"""
    for label, action, time_ms, reason in (
        ("expired", "clock", claims["not_after_ms"], "certificate expired before release"),
        ("regressed", "clock", 1, "signer clock is below the retained issuance time floor or invalid"),
        ("pending-withdrawal", "pending", 0, "subject already withdrawn"),
        ("recorded-withdrawal", "withdraw", 0, "subject already withdrawn"),
        ("retired", "retire", 0, "host key already retired"),
    ):
        trial = directory / f"release-{label}"
        trial.mkdir(mode=0o700)
        spool = trial / "spool"
        spool.mkdir(mode=0o700)
        path = trial / "inventory.sqlite"
        run(*inventory, "backup", "--out", path)
        candidate = inventory_at(path)
        subject = claims["name"]
        marker = {"name": subject, "deployment": DEPLOYMENT, "revoked_at_ms": 0}
        record_marker = trial / "record.yaml"
        record_marker.write_text(json.dumps(marker))
        case = {"action": action, "time_ms": time_ms, "inventory": str(path), "deployment": DEPLOYMENT,
                "marker": marker, "record_marker": str(record_marker),
                "spool_marker": str(spool / f"{subject}.revoked.yaml")}
        result = subprocess.run(
            (sys.executable, "-B", "-c", signer_with_commit_hook, json.dumps(case), *candidate[1:],
             *issue[len(inventory):], "--ca", directory / "trust.crt", "--manifest", manifest,
             "--withdrawal-dir", spool),
            capture_output=True, timeout=20, check=False,
        )
        require(result.returncode != 0 and result.stderr.strip() == reason.encode() and not result.stdout,
                f"issuer did not suppress output for {label} after commit (exit {result.returncode}, "
                f"certificate bytes present: {bool(result.stdout)})")
        if action == "pending":
            run(*candidate, "withdraw-spool", "--directory", spool)
        snapshot = json.loads(run(*candidate, "snapshot"))
        expected_denies = 0 if action == "clock" else 1
        require(snapshot["generation"] == 1 + expected_denies and
                len(snapshot["pki"]["blocklist"]) == expected_denies and
                snapshot["withdrawn_subjects_without_records"] == 0,
                "release check lost the committed certificate record or deny")


def probe(nebula, certificate, directory, signing_fixture, authority_fixture, simplex_assets, caddy):
    os.environ["NEBULA_WITHDRAWAL_DEPLOYMENT"] = DEPLOYMENT
    for ca in ("original", "renewal"):
        run(certificate, "ca", "-name", ca, "-out-crt", directory / f"{ca}.crt",
            "-out-key", directory / f"{ca}.key", "-duration", "1h")
    (directory / "trust.crt").write_bytes((directory / "original.crt").read_bytes()
                                          + (directory / "renewal.crt").read_bytes())
    projected_keys = {}
    if authority_fixture is None:
        removed_subject, retained_subject = REMOVED_SUBJECT, "retained"
        marker_dir = directory / "markers"
        marker_dir.mkdir(mode=0o700)
        removed_public = directory / "removed.pub"
        removed_private = directory / "removed.key"
        run(certificate, "keygen", "-out-pub", removed_public, "-out-key", removed_private)
        projected_keys[removed_subject] = (removed_public, removed_private, None, None)
    else:
        subjects, projected_keys, withdraw = authority_keys(authority_fixture, directory)
        removed_subject, retained_subject = subjects["removed"], subjects["retained"]
        marker_dir = Path(subjects["marker_dir"])

    inventory = inventory_at(directory / "issuance.sqlite")
    run(*inventory, "init")
    fingerprints = []
    recorded_commands = []
    reissue_command = None
    hosts = [(1, "receiver-one", "original"), (2, removed_subject, "original"),
             (3, removed_subject, "renewal"), (4, retained_subject, "renewal")]
    receiver_indices = (1,)
    if signing_fixture is not None:
        hosts.append((5, "receiver-two", "renewal"))
        receiver_indices = (1, 5)
    node_indices = tuple(index for index, _, _ in hosts)
    for index, name, ca in hosts:
        output = directory / f"node-{index}.crt"
        key_path = output.with_suffix(".key")
        if name in projected_keys:
            public, private, manifest, claims = projected_keys[name]
            key_path.symlink_to(private)
            signing_key_args = ("-in-pub", public)
        else:
            signing_key_args = ("-out-key", key_path)
        approved_networks = lab_networks(index)
        network_flags = tuple(value for network in approved_networks for value in ("--network", network))
        if authority_fixture is not None and name == removed_subject:
            issue = (*inventory, "issue", "--nebula-cert", certificate,
                     "--signing-ca", directory / f"{ca}.crt", "--signing-key", directory / f"{ca}.key",
                     *network_flags, "--max-duration-seconds", "900")
            if index == 2:
                check_regressed_signer(directory, inventory, issue, manifest, marker_dir, name)
                check_signer_release_boundary(directory, inventory, issue, manifest, claims)
                stale_manifest = directory / "expired-manifest.yaml"
                stale_manifest.write_text(json.dumps(claims | {"not_after_ms": 1}))
                require_rejected("no permitted certificate lifetime remains", *issue,
                                 "--ca", directory / "trust.crt", "--manifest", stale_manifest,
                                 "--withdrawal-dir", marker_dir, empty_stdout=True)
                require_rejected("nebula-cert rejected the input", *issue,
                                 "--ca", directory / "renewal.crt", "--manifest", manifest,
                                 "--withdrawal-dir", marker_dir, empty_stdout=True)
                require(json.loads(run(*inventory, "snapshot"))["generation"] == 0,
                        "rejected issuance advanced the inventory")
                saved_manifest = directory / "pre-withdrawal-manifest.yaml"
                saved_manifest.write_bytes(manifest.read_bytes())
                reissue_command = (*issue, "--ca", directory / "trust.crt", "--manifest", saved_manifest)
            output.write_bytes(subprocess.check_output(
                (*issue, "--ca", directory / "trust.crt", "--manifest", manifest,
                 "--withdrawal-dir", marker_dir), timeout=12,
            ))
            require(json.loads(run(*inventory, "snapshot"))["generation"] == index - 1,
                    "certificate was released without its inventory generation")
        else:
            run(certificate, "sign", "-ca-crt", directory / f"{ca}.crt", "-ca-key", directory / f"{ca}.key",
                "-name", name, "-duration", "30m", "-networks", ",".join(approved_networks),
                "-groups", "peers", "-out-crt", output, *signing_key_args)
        if name == removed_subject:
            printed = json.loads(run(certificate, "print", "-json", "-path", output))
            require(len(printed) == 1, "expected one issued certificate")
            cert, = printed
            fingerprints.append(cert["fingerprint"])
            expiry = datetime.fromisoformat(cert["details"]["notAfter"])
            if authority_fixture is not None:
                start_at = datetime.fromisoformat(cert["details"]["notBefore"])
                require(0 < (expiry - start_at).total_seconds() <= 900
                        and int(expiry.timestamp() * 1000) <= claims["not_after_ms"],
                        "issued certificate exceeded the approved lifetime")
            if manifest is None:
                manifest = directory / f"prudent-manifest-{index}.yaml"
                claims = {
                    "name": removed_subject,
                    "deployment": DEPLOYMENT,
                    "host_pubkey_x25519_hex": cert["publicKey"],
                    "groups": ["peers"],
                    "vc_id": f"{index:032x}",
                    "duration_secs": 1800,
                    "not_after_ms": round(expiry.timestamp() * 1000),
                }
                manifest.write_text(json.dumps(claims))
            record = ("record", "--certificate", output,
                      "--nebula-cert", certificate, *network_flags)
            record_manif = (*record, "--manifest", manifest)
            if index == 2:
                require_rejected("nebula-cert rejected the input", *inventory, *record_manif,
                                 "--ca", directory / "renewal.crt")
                invalid_manifest = directory / "invalid-manifest.yaml"
                for invalid_claim in ({"not_after_ms": round(expiry.timestamp() * 1000) - 1},
                                      {"host_pubkey_x25519_hex": "11" * 32}):
                    invalid_manifest.write_text(json.dumps(claims | invalid_claim))
                    require_rejected("verified certificate does not match the Prudent manifest and endpoint networks",
                                     *inventory, *record, "--manifest", invalid_manifest,
                                     "--ca", directory / "trust.crt")
            record_manif += ("--ca", directory / "trust.crt")
            run(*inventory, *record_manif)
            recorded_commands.append(record_manif)
        write_config(directory, index, node_indices, simplex_assets is not None, dual_stack=True)
    require(len(set(fingerprints)) == 2, "expected distinct original and renewal fingerprints")
    run(*inventory, *recorded_commands[0])
    require(json.loads(run(*inventory, "snapshot"))["generation"] == 2,
            "re-recording the same certificate changed the inventory generation")

    publication_dir = directory / "publications"
    publication_dir.mkdir(mode=0o700)
    publications = {}
    if signing_fixture is not None:
        prudent_meshd, keys_dir, publisher = signing_fixture
        current = publication_dir / "withdrawals.cose"
        archived = directory / "old-issuance.sqlite"
        archived_snapshot = json.loads(run(*inventory, "backup", "--out", archived))
        require(archived_snapshot["generation"] == 2,
                "pre-withdrawal backup lost the recorded certificate generation")
        credentials = (*inventory_at(archived), "pilot-credentials", "--subject", removed_subject)
        cutoff = round(time.time() * 1000)
        reference_digest = archived_snapshot["sha256"]
        require(json.loads(run(*credentials, "--reference-sha256", reference_digest,
                               "--earliest-baseline-ms", str(cutoff))) == {
                    "version": 1, "deployment": DEPLOYMENT, "subject": removed_subject,
                    "earliest_baseline_ms": cutoff, "inventory_sha256": reference_digest,
                    "generation": 2, "fingerprints": sorted(fingerprints),
                }, "pilot roster did not include both recorded certificates")
        require(json.loads(run(*credentials, "--reference-sha256", reference_digest,
                               "--earliest-baseline-ms", str(2**63 - 1)))["fingerprints"] == [],
                "pilot roster included an expired certificate")
        require_rejected("reference inventory differs from the independently approved digest",
                         *credentials, "--reference-sha256", "00" * 32, "--earliest-baseline-ms", str(cutoff),
                         empty_stdout=True)
        previous = json.loads(run(*inventory, "snapshot"))
        publish = (sys.executable, "-B", PUBLISH_SCRIPT, "--prudent-meshd", prudent_meshd,
                   "--publisher", publisher, "--keys-dir", keys_dir, "--out", current,
                   "--deployment", DEPLOYMENT)
        normal_publish = (*publish, "--inventory", directory / "issuance.sqlite",
                          "--withdrawal-dir", marker_dir)
        require(json.loads(run(*normal_publish, "--initialize"))["published_generation"] == 2,
                "could not publish the initial withdrawal generation")
        initial_artifact = publication_dir / "published-2.cose"
        shutil.copyfile(current, initial_artifact)
        publications[json.dumps(previous, sort_keys=True)] = initial_artifact

    continuity = {}
    if signing_fixture is not None:
        for receiver in receiver_indices:
            retained = directory / f"continuity-{receiver}"
            retained.mkdir(mode=0o700)
            continuity[receiver] = retained

    def applier_for(receiver):
        command = (sys.executable, RECEIVER_APPLY_SCRIPT, "--config-dir", config_path(directory, receiver))
        if receiver in continuity:
            command += ("--continuity-dir", continuity[receiver])
        return command

    for receiver in continuity:
        require_rejected("independent Nebula withdrawal state is missing",
                         *applier_for(receiver), "prepare-start")
        run(*applier_for(receiver), "init-continuity")
        require_rejected("independent Nebula withdrawal state already exists",
                         *applier_for(receiver), "init-continuity")
        require_rejected("stage an approved signed withdrawal snapshot before starting Nebula",
                         *applier_for(receiver), "prepare-start")
        run(*stage_command(applier_for(receiver), signing_fixture, initial_artifact,
                           sha256(initial_artifact.read_bytes()).hexdigest()))

    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "link", "set", "lab", "up")
    with ExitStack() as stack:
        router, nodes = attach_routed_member(stack, node_indices)
        def launch_daemon(index, log_name):
            if index in continuity:
                run(*applier_for(index), "prepare-start")
            log = stack.enter_context((directory / log_name).open("w"))
            node = nodes[index]
            process = start(stack, *namespace(node, nebula, "-config", config_path(directory, index)),
                            stdout=log, stderr=subprocess.STDOUT)
            eventually(lambda: process.poll() is None and "nebula0" in
                       run(*namespace(node, "ip", "-brief", "addr", "show")),
                       f"Nebula TUN did not start for node {index}")
            return process

        daemons = {index: launch_daemon(index, f"node-{index}.log") for index in nodes}
        sessions = {}
        ipv6_sessions = {}
        for receiver in receiver_indices:
            start_echo_services(stack, directory, nodes[receiver], receiver)
            for index in (2, 3, 4):
                eventually(lambda: echo_once(nodes[index], receiver) and udp_echo(directory, nodes[index], receiver),
                           f"initial application probe failed for node {index} at receiver {receiver}")
            session = open_client(stack, nodes[2], receiver)
            require(read_line(session) == "connected" and ping(session) == "echo",
                    f"initial session failed at receiver {receiver}")
            sessions[receiver] = session
            # Exercise actual application sockets with IPv6 literals over the
            # same certificates and IPv4 underlay as the existing control.
            for index in (2, 3, 4):
                eventually(lambda: echo_once(nodes[index], receiver, ipv6=True) and udp_echo(directory, nodes[index], receiver, ipv6=True),
                           "certificate did not carry initial IPv6 TCP and UDP traffic")
            ipv6_sessions[receiver] = open_client(stack, nodes[2], receiver, ipv6=True)
            require(read_line(ipv6_sessions[receiver]) == "connected" and ping(ipv6_sessions[receiver]) == "echo",
                    "initial IPv6 TCP session did not deliver")
        session = sessions[1]
        simplex = None
        if simplex_assets is not None:
            simplex = start_simplex(stack, directory, router, nodes, simplex_assets)

        marker = marker_dir / f"{removed_subject}.revoked.yaml"
        receiver_dir = config_path(directory, 1)
        socket_path = receiver_dir / "ctl.sock"
        eventually(socket_path.is_socket, "receiver did not open its local control socket")
        applier = applier_for(1)
        unsigned_apply = (*applier, "apply", "--nebula", nebula)
        fixture_number = count()
        if signing_fixture is not None:
            publisher_node = network_node(stack, 6)
            attach_publisher_link(nodes[PARTITIONED_RECEIVER], publisher_node)
            ca, server, client_credentials, rejected_ca, rejected_client, unlisted = publisher_credentials(directory)
            publisher_process = start(
                stack, *namespace(publisher_node, sys.executable, "-c", PUBLISHER,
                                  "0.0.0.0", str(PUBLISHER_PORT), publication_dir,
                                  server[0], server[1], ca),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

            def publisher_listening(receiver=1):
                command = (sys.executable, "-c",
                           "import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), .2).close()",
                           publisher_address(receiver), str(PUBLISHER_PORT))
                check = subprocess.run(namespace(nodes[receiver], *command), capture_output=True, timeout=3)
                return check.returncode == 0

            for receiver in receiver_indices:
                eventually(lambda: publisher_listening(receiver),
                           f"isolated publisher not reachable from receiver {receiver}")

        def apply(path, receiver=1, *, route=None, authority=None, credentials=None, pin=None, url=None):
            if signing_fixture is None:
                return (*unsigned_apply, "--snapshot", path)
            prudent_meshd, keys_dir, publisher = signing_fixture
            deployment = DEPLOYMENT
            content = json.dumps(json.loads(path.read_bytes()), sort_keys=True)
            if content not in publications:
                signed = publication_dir / f"inventory-{next(fixture_number)}.cose"
                run(prudent_meshd, "sign-nebula-withdrawals", "--snapshot", path,
                    "--deployment", deployment, "--publisher", publisher, "--keys-dir", keys_dir, "--out", signed)
                publications[content] = signed
            artifact = publications[content]
            route = route or artifact.name
            url = url or f"https://{publisher_address(receiver)}:{PUBLISHER_PORT}/{route}"
            cert, key = credentials or client_credentials[receiver]
            return namespace(nodes[receiver], *applier_for(receiver), "sync-signed", "--nebula", nebula,
                             "--prudent-meshd", prudent_meshd, "--url", url, "--deployment", deployment,
                             "--publisher", pin or publisher, "--transport-ca", authority or ca,
                             "--client-cert", cert, "--client-key", key)
        previous = directory / "previous-inventory.json"
        previous.write_text(run(*inventory, "snapshot"), encoding="utf-8")
        initial_fragments = {}
        initial_continuity = {}
        for receiver in receiver_indices:
            initial = json.loads(run(*apply(previous, receiver)))
            require(initial["last_acknowledged_generation"] == 2, "initial receiver acknowledgement missing")
            if receiver in continuity:
                initial_fragments[receiver] = (config_path(directory, receiver)
                                               / "90-prudent-withdrawals.yaml").read_bytes()
                initial_continuity[receiver] = (continuity[receiver] / ".prudent-withdrawals.json").read_bytes()
        if signing_fixture is not None:
            partitioned_node = nodes[PARTITIONED_RECEIVER]
            run(*namespace(partitioned_node, "ip", "link", "set", "publication", "down"))
            require(not publisher_listening(PARTITIONED_RECEIVER) and publisher_listening(),
                    "publisher partition did not isolate exactly the second receiver")
        pending_attachments = None
        if simplex is not None:
            pending_attachments = prepare_withdrawal_attachments(simplex, directory / "simplex")
        decision_at = time.monotonic()
        if authority_fixture is None:
            marker.write_text(json.dumps({"name": removed_subject, "deployment": DEPLOYMENT, "revoked_at_ms": round(time.time() * 1000)}))
        else:
            updated = json.loads(run(*withdraw, str(round(time.time() * 1000))))
            require(updated.pop("isolated_status_failure", False) is True,
                    "the authority did not isolate the unrelated bucket failure")
            require(updated == subjects and marker.is_file(), "authority did not project the withdrawal")
            require(not (marker_dir / f"{removed_subject}.yaml").exists(),
                    "authority retained the withdrawn member's manifest")
            require((marker_dir / f"{retained_subject}.yaml").is_file(),
                    "authority removed the retained member's manifest")
        decision_observed_at = time.monotonic()
        if reissue_command is not None:
            require_rejected("subject already withdrawn", *reissue_command,
                             "--withdrawal-dir", marker_dir, empty_stdout=True)
        if signing_fixture is not None:
            update = json.loads(run(*normal_publish))
            require(update["published_generation"] == 3 and update["changed"],
                    "publisher did not ingest the Prudent withdrawal marker")
            prior_bytes = current.read_bytes()
            prior_inode = current.stat().st_ino
            require(not json.loads(run(*normal_publish))["changed"] and current.stat().st_ino == prior_inode,
                    "replaying the same withdrawal replaced the publication")
            empty_spool = directory / "empty-spool"
            empty_spool.mkdir()
            require_rejected("inventory generation regressed", *publish, "--inventory", archived,
                             "--withdrawal-dir", empty_spool)
            require(current.read_bytes() == prior_bytes, "restored inventory replaced the published artifact")
            require_rejected("withdrawal publication already exists", *normal_publish, "--initialize")
            reference_inventory = directory / "reference-issuance.sqlite"
            reference_backup = json.loads(run(*inventory, "backup", "--out", reference_inventory))
            reference_digest = reference_backup["sha256"]
            require(reference_backup["generation"] == 3
                    and reference_digest == sha256(reference_inventory.read_bytes()).hexdigest(),
                    "reference backup omitted the recorded withdrawal or reported the wrong digest")
            require_rejected("inventory backup already exists", *inventory, "backup", "--out", reference_inventory)
            old_inventory = inventory_at(archived)
            require_rejected("recovered inventory generation regressed", *old_inventory,
                             "check-recovery", "--reference", reference_inventory)
            old_reference = directory / "old-reference.sqlite"
            old_digest = json.loads(run(*old_inventory, "backup", "--out", old_reference))["sha256"]
            alternate_marker = directory / f"{'c3' * 32}.revoked.yaml"
            alternate_marker.write_text(json.dumps({"name": "c3" * 32, "deployment": DEPLOYMENT, "revoked_at_ms": 0}))
            run(*old_inventory, "withdraw", "--marker", alternate_marker)
            require_rejected("recovered inventory lost a recorded withdrawal", *old_inventory,
                             "check-recovery", "--reference", reference_inventory)
            restored_inventory = directory / "restored-issuance.sqlite"
            run(*inventory, "backup", "--out", restored_inventory)
            restored = inventory_at(restored_inventory)
            recovery = json.loads(run(*restored, "check-recovery", "--reference", reference_inventory))
            require(recovery == {"generation": 3, "reference_generation": 3}
                    and json.loads(run(*restored, "snapshot")) == json.loads(run(*inventory, "snapshot")),
                    "restored issuance inventory did not retain both blocked certificates")
            regressed_floor = directory / "restored-old-clock.sqlite"
            run(*inventory, "backup", "--out", regressed_floor)
            lower_copied_signer_floor(regressed_floor)
            require_rejected("recovered inventory signer time floor regressed",
                             *inventory_at(regressed_floor),
                             "check-recovery", "--reference", reference_inventory)
            restored_publish = json.loads(run(*publish, "--inventory", restored_inventory,
                                              "--withdrawal-dir", marker_dir))
            require(restored_publish["published_generation"] == 3 and not restored_publish["changed"]
                    and current.read_bytes() == prior_bytes,
                    "restored issuance inventory changed the retained signed withdrawal publication")
            # The old clock floor has no representation in the signed inventory.
            regressed_inventory = inventory_at(regressed_floor)
            require(json.loads(run(*regressed_inventory, "snapshot")) == json.loads(run(*restored, "snapshot")),
                    "the regressed signer fixture changed the public withdrawal inventory")
            require_rejected("recovered inventory signer time floor regressed",
                             *regressed_inventory, "snapshot", "--reference", reference_inventory,
                             "--reference-sha256", reference_digest, empty_stdout=True)
            require_rejected("reference inventory differs from the independently approved digest",
                             *restored, "snapshot", "--reference", old_reference,
                             "--reference-sha256", reference_digest, empty_stdout=True)
            approved_publication = directory / "approved-publication.cose"
            approved_publication.write_bytes(prior_bytes)
            digest = sha256(prior_bytes).hexdigest()
            recovery_publication = ("--recover-from", approved_publication, "--expected-sha256", digest)
            recovery_options = (*recovery_publication, "--reference-inventory", reference_inventory,
                                "--reference-inventory-sha256", reference_digest)
            current.unlink()
            archived_publish = (*publish, "--inventory", archived, "--withdrawal-dir", empty_spool)
            require_rejected(
                "withdrawal publication is missing; initialize the deployment or supply its approved recovery publication",
                *archived_publish, empty_stdout=True,
            )
            require_rejected("withdrawal snapshot differs from the independently approved digest",
                             *archived_publish, "--recover-from", initial_artifact,
                             "--expected-sha256", digest, "--reference-inventory", old_reference,
                             "--reference-inventory-sha256", old_digest)
            require_rejected("inventory conflicts with the retained generation",
                             *archived_publish, "--recover-from", approved_publication,
                             "--expected-sha256", digest, "--reference-inventory", old_reference,
                             "--reference-inventory-sha256", old_digest)
            require_rejected("could not verify the restored issuance inventory",
                             *publish, "--inventory", restored_inventory, "--withdrawal-dir", empty_spool,
                             *recovery_publication, "--reference-inventory", old_reference,
                             "--reference-inventory-sha256", reference_digest, empty_stdout=True)
            require_rejected("could not verify the restored issuance inventory",
                             *publish, "--inventory", regressed_floor, "--withdrawal-dir", empty_spool,
                             *recovery_options, empty_stdout=True)
            require(not current.exists(), "rejected publisher recovery created an artifact")
            recovered_publication = json.loads(run(
                *publish, "--inventory", restored_inventory, "--withdrawal-dir", marker_dir, *recovery_options,
            ))
            require(recovered_publication["changed"] and recovered_publication["published_generation"] == 3
                    and current.read_bytes() == prior_bytes,
                    "publisher recovery did not recreate the approved signed publication")

        else:
            run(*inventory, "withdraw", "--marker", marker)
            run(*inventory, "withdraw", "--marker", marker)
        if reissue_command is not None:
            restored_spool = directory / "empty-restore-spool"
            restored_spool.mkdir(mode=0o700)
            require_rejected("subject already withdrawn", *reissue_command,
                             "--withdrawal-dir", restored_spool, empty_stdout=True)
        require_rejected("subject already withdrawn", *inventory, *recorded_commands[0])
        published = json.loads(run(*inventory, "snapshot"))
        if signing_fixture is not None:
            publications[json.dumps(published, sort_keys=True)] = current
        require(published["pki"]["blocklist"] == sorted(fingerprints),
                "inventory omitted or changed a recorded fingerprint")
        require(published["generation"] == 3 and published["withdrawn_subjects_without_records"] == 0,
                "inventory produced an incomplete withdrawal")
        target = directory / "target-inventory.json"
        target.write_text(json.dumps(published))
        if signing_fixture is not None:
            initial = json.loads(run(*applier, "status"))
            require_rejected("HTTPS withdrawal publisher transfer failed", *apply(target, authority=rejected_ca))
            require_rejected("HTTPS withdrawal publisher transfer failed", *apply(target, credentials=rejected_client))
            require_rejected("invalid withdrawal publisher response", *apply(target, route="redirect"))
            require_rejected("withdrawal publisher response exceeds size limit or is empty", *apply(target, route="oversized"))
            require_rejected("withdrawal publisher response was truncated", *apply(target, route="truncated"))
            require(json.loads(run(*applier, "status")) == initial and ping(session) == "echo",
                    "failed publisher fetch changed receiver state or application traffic")
        moved_socket = socket_path.with_suffix(".offline")
        socket_path.rename(moved_socket)
        try:
            if caddy is None:
                require_rejected("Nebula reload was not acknowledged", *apply(target))
            else:
                stage_from_caddy(caddy, publisher_node, nodes[1], publication_dir, ca, server,
                                 client_credentials, rejected_client, unlisted, lambda url: apply(target, url=url))
        finally:
            moved_socket.rename(socket_path)
        pending = json.loads(run(*applier, "status"))
        require(pending["target_generation"] == 3 and pending["last_acknowledged_generation"] == 2
                and pending["reload_pending"],
                "failed reload did not retain the pending target and prior acknowledgement")
        require_rejected("inventory generation regressed", *apply(previous))
        require(ping(session) == "echo" and ping(ipv6_sessions[1]) == "echo",
                "failed reload incorrectly changed live application access")
        conflict = directory / "conflicting-inventory.json"
        conflict.write_text(json.dumps({**published, "pki": {"blocklist": []}}))
        require_rejected("inventory conflicts with the retained generation", *apply(conflict))
        receiver_log = directory / "node-1.log"
        reload_requested_at = time.monotonic()
        continued_after_reload = False

        def session_denied():
            nonlocal continued_after_reload
            outcome = ping(session)
            if outcome == "echo":
                continued_after_reload = True
            return outcome == "denied"

        if signing_fixture is not None:
            publisher_route = ("ip", "route", "add", "unreachable", f"{publisher_address(1)}/32")
            run(*namespace(nodes[1], *publisher_route))
            try:
                require(not publisher_listening(), "receiver still reached the withdrawal publisher")
                wrong_pin = directory / "wrong-offline-publisher.cbor"
                wrong_pin.write_bytes(signing_fixture[2].read_bytes() + b"\x00")
                result = subprocess.run(apply(target, pin=wrong_pin), capture_output=True, timeout=12)
                require(result.returncode != 0 and json.loads(run(*applier, "status")) == pending
                        and ping(session) == "echo", "offline reload accepted a different publisher binding")
                reload_requested_at = time.monotonic()
                require_rejected("HTTPS withdrawal publisher transfer failed", *apply(target))
                applied = json.loads(run(*applier, "status"))
                require(applied["last_acknowledged_generation"] == 3 and not applied["reload_pending"],
                        "the receiver did not acknowledge the retained target without its publisher")
                acknowledged_at = time.monotonic()
                eventually(session_denied, "the retained withdrawal did not end the live session offline", seconds=18)
                denied_at = time.monotonic()
                require(not echo_once(nodes[3]) and echo_once(nodes[4]),
                        "offline reload failed to deny fresh withdrawn access or preserve the control")
            finally:
                run(*namespace(nodes[1], "ip", "route", "del", "unreachable", f"{publisher_address(1)}/32"))
            require_rejected("withdrawal source differs from the retained publisher and deployment",
                             *unsigned_apply, "--snapshot", target)
        else:
            applied = json.loads(run(*apply(target)))
            require(applied["last_acknowledged_generation"] == 3 and not applied["reload_pending"],
                    "target receiver acknowledgement missing")
            acknowledged_at = time.monotonic()
            eventually(session_denied, "established TCP session still delivered after withdrawal", seconds=18)
            denied_at = time.monotonic()
        first_ack_ms = round((acknowledged_at - decision_at) * 1000)
        observed_denial_ms = round((denied_at - reload_requested_at) * 1000)
        first_denial_ms = round((denied_at - decision_at) * 1000)
        first_ipv6_denial, first_fresh_denial = observe_receiver_denial(directory, nodes, 1, ipv6_sessions[1])
        receiver_outcomes = {1: {
            "acknowledged_generation": 3,
            "decision_to_ack_ms": first_ack_ms,
            "decision_to_established_denial_ms": first_denial_ms,
            "decision_to_ipv6_established_denial_ms": round((first_ipv6_denial - decision_at) * 1000),
            "decision_to_fresh_denial_ms": round((first_fresh_denial - decision_at) * 1000),
        }}
        if signing_fixture is not None:
            receiver = PARTITIONED_RECEIVER
            partial = check_fleet(
                applier_for, directory, signing_fixture, current, receiver_indices, receiver_indices,
            )
            require(not partial["complete"] and partial["receivers"] ==
                    {"receiver-1": "acknowledged", f"receiver-{receiver}": "different_inventory"},
                    "fleet gate accepted a receiver whose publisher link was still down")
            missing = check_fleet(
                applier_for, directory, signing_fixture, current, receiver_indices, (1,),
            )
            require(not missing["complete"] and missing["receivers"][f"receiver-{receiver}"] == "missing",
                    "fleet gate accepted a missing receiver receipt")
            isolated_state = json.loads(run(*applier_for(receiver), "status"))
            require_rejected("HTTPS withdrawal publisher transfer failed", *apply(target, receiver))
            require(json.loads(run(*applier_for(receiver), "status")) == isolated_state
                    and isolated_state["target_generation"] == 2
                    and isolated_state["last_acknowledged_generation"] == 2
                    and not isolated_state["reload_pending"],
                    "an isolated receiver changed its acknowledged or pending generation")
            require(ping(sessions[receiver]) == "echo" and echo_once(nodes[3], receiver)
                    and udp_echo(directory, nodes[3], receiver),
                    "isolated receiver lost previously admitted application access")
            require(ping(ipv6_sessions[receiver]) == "echo" and udp_echo(directory, nodes[3], receiver, ipv6=True),
                    "isolated receiver lost previously admitted IPv6 access")
            healed_at = time.monotonic()
            run(*namespace(partitioned_node, "ip", "link", "set", "publication", "up"))
            eventually(lambda: publisher_listening(receiver), "receiver did not regain its publisher link")
            delayed = json.loads(run(*apply(target, receiver)))
            require(delayed["last_acknowledged_generation"] == 3 and not delayed["reload_pending"],
                    "receiver did not acknowledge the new generation after link recovery")
            acknowledged_at = time.monotonic()
            eventually(lambda: ping(sessions[receiver]) == "denied",
                       "receiver kept established traffic after publisher link recovery", seconds=18)
            denied_at = time.monotonic()
            ipv6_denied_at, fresh_denied_at = observe_receiver_denial(directory, nodes, receiver, ipv6_sessions[receiver])
            receiver_outcomes[receiver] = {
                "acknowledged_generation": 3,
                "decision_to_ack_ms": round((acknowledged_at - decision_at) * 1000),
                "decision_to_established_denial_ms": round((denied_at - decision_at) * 1000),
                "decision_to_ipv6_established_denial_ms": round((ipv6_denied_at - decision_at) * 1000),
                "decision_to_fresh_denial_ms": round((fresh_denied_at - decision_at) * 1000),
                "publisher_fetch_during_partition": "failed",
                "last_acknowledged_during_partition": 2,
                "established_and_new_access_during_partition": "allowed",
                "reconnect_to_ack_ms": round((acknowledged_at - healed_at) * 1000),
                "reconnect_to_established_denial_ms": round((denied_at - healed_at) * 1000),
                "reconnect_to_fresh_denial_ms": round((fresh_denied_at - healed_at) * 1000),
                "new_access_after_reconnect": "denied",
            }
        for index in (2, 3):
            require(not echo_once(nodes[index]), f"node {index} retained application access")
        require(echo_once(nodes[4]), "retained member lost application access")
        if simplex is not None:
            withdrawn_file = check_simplex_withdrawal(
                simplex, "after-withdrawal", directory / "simplex", pending_attachments["after-withdrawal"],
            )
        require(all(process.poll() is None for process in daemons.values()), "a Nebula process exited during the probe")

        events = [json.loads(line) for line in receiver_log.read_text().splitlines()]
        reload_at = max(datetime.fromisoformat(event["time"]) for event in events
                        if event["msg"] == "Config reload complete")
        require(any(event["msg"] == "Blocklisted certificates" and event["fingerprintCount"] == 3
                    for event in events), "Nebula did not keep the operator's deny entry")
        blocked = {event["fingerprint"]: datetime.fromisoformat(event["time"])
                   for event in events if event["msg"] == "Remote certificate is blocked, tearing down the tunnel"}
        require(blocked.keys() == set(fingerprints), "receiver did not tear down both blocked tunnels")
        conflict.write_text(json.dumps({**published, "generation": 4, "pki": {"blocklist": []}}))
        require_rejected("inventory would remove a retained fingerprint", *apply(conflict))
        (receiver_dir / "90-prudent-withdrawals.yaml").unlink()
        repaired = json.loads(run(*apply(target)))
        require(repaired == applied, "retry did not reconstruct the missing managed fragment")
        if signing_fixture is not None:
            saved_receipts = collect_fleet_receipts(applier_for, directory, (1,), token_hex(32))
            saved = json.loads(saved_receipts["receiver-1"].read_text())
            require(saved["last_acknowledged_generation"] == 3 and not saved["reload_pending"],
                    "pre-restart receipt did not independently acknowledge the current generation")
        # Discard tunnel state on both sides while retaining the exact certificates
        # and the applied receiver configuration. The next TCP probes require new
        # handshakes rather than depending on the old tunnel's teardown.
        full_restore = PARTITIONED_RECEIVER if signing_fixture is not None else None
        for index, daemon in daemons.items():
            stop(daemon)
            if index in continuity:
                # Both receivers get an older configuration. One also restores
                # the older independent state and reconciles before startup.
                fragment_path = config_path(directory, index) / "90-prudent-withdrawals.yaml"
                fragment_path.write_bytes(initial_fragments[index])
                restored = json.loads(run(*applier_for(index), "status"))
                if index == full_restore:
                    state_path = continuity[index] / ".prudent-withdrawals.json"
                    state_path.write_bytes(initial_continuity[index])
                    publisher_route = ("unreachable", f"{publisher_address(index)}/32")
                    run(*namespace(nodes[index], "ip", "route", "add", *publisher_route))
                    require(not publisher_listening(index), "restore receiver could still reach the publisher")
                    approved_digest = sha256(current.read_bytes()).hexdigest()
                    stale = stage_command(applier_for(index), signing_fixture, initial_artifact,
                                          approved_digest, operation="recover-signed")
                    require_rejected("withdrawal snapshot differs from the independently approved digest", *stale)
                    require(state_path.read_bytes() == initial_continuity[index]
                            and fragment_path.read_bytes() == initial_fragments[index],
                            "rejected recovery changed the receiver or its configuration")
                    recover = stage_command(applier_for(index), signing_fixture, current,
                                             approved_digest, operation="recover-signed")
                    for _ in range(2):
                        restored = json.loads(run(*recover))
                        require(restored["target_generation"] == 3
                                and restored["last_acknowledged_generation"] is None
                                and restored["reload_pending"],
                                "offline recovery did not stage generation 3 without a live acknowledgement")
                    old = stage_command(applier_for(index), signing_fixture, initial_artifact,
                                        sha256(initial_artifact.read_bytes()).hexdigest(), operation="recover-signed")
                    require_rejected("inventory generation regressed", *old)
                else:
                    require(restored["target_generation"] == 3 and restored["reload_pending"],
                            "status missed the older restored withdrawal fragment")
            daemons[index] = launch_daemon(index, f"node-{index}-restart.log")
        if signing_fixture is not None:
            pending_fleet = check_fleet(
                applier_for, directory, signing_fixture, current, receiver_indices, (PARTITIONED_RECEIVER,),
                saved_receipts=saved_receipts,
            )
            require(not pending_fleet["complete"] and pending_fleet["receivers"] ==
                    {"receiver-1": "wrong_collection", f"receiver-{PARTITIONED_RECEIVER}": "reload_unconfirmed"},
                    "fleet gate accepted reused or pending receipts after restart")
        require(set(receiver_outcomes) == set(receiver_indices), "receiver coverage incomplete")
        for receiver in receiver_indices:
            if receiver in continuity:
                restart_status = json.loads(run(*applier_for(receiver), "status"))
                historical_ack = None if receiver == full_restore else 3
                require(restart_status["target_generation"] == 3
                        and restart_status["last_acknowledged_generation"] == historical_ack
                        and restart_status["reload_pending"],
                        f"receiver {receiver} reported completion before its new process acknowledged the reload")
            eventually(lambda: echo_once(nodes[4], receiver), "retained member failed to reconnect after restart")
            check_fresh_withdrawal(directory, nodes, receiver)
            for family in ("ipv4", "ipv6"):
                receiver_outcomes[receiver][family] = {
                    "tcp_and_udp_before_withdrawal": "delivered",
                    "established_tcp_after_withdrawal": "denied",
                    "fresh_tcp_and_udp_after_withdrawal": "denied",
                    "fresh_tcp_and_udp_after_restart": "denied",
                    "retained_tcp_and_udp": "delivered",
                }
            events = [json.loads(line) for line in
                      (directory / f"node-{receiver}-restart.log").read_text().splitlines()]
            rejected_addresses = {event["from"]["direct"] for event in events
                                  if event.get("error") == "verify cert: certificate is in the block list"}
            require({f"{underlay_address(index)}:4242" for index in (2, 3)} <= rejected_addresses,
                    f"receiver {receiver} did not report both blocked handshakes")
            if receiver in continuity:
                publisher_route = ("unreachable", f"{publisher_address(receiver)}/32")
                if receiver != full_restore:
                    run(*namespace(nodes[receiver], "ip", "route", "add", *publisher_route))
                try:
                    require(not publisher_listening(receiver),
                            f"receiver {receiver} still reached its publisher after restart")
                    require_rejected("HTTPS withdrawal publisher transfer failed", *apply(target, receiver))
                finally:
                    run(*namespace(nodes[receiver], "ip", "route", "del", *publisher_route))
                receiver_outcomes[receiver]["older_receiver_config_restore"] = "denies_preserved"
                if receiver == full_restore:
                    receiver_outcomes[receiver]["older_continuity_restore_offline"] = "approved_denies_restored_before_start"
            retained = json.loads(run(*applier_for(receiver), "status"))
            require(retained["last_acknowledged_generation"] == 3 and not retained["reload_pending"],
                    f"receiver {receiver} did not acknowledge generation 3 after restart")
            receiver_outcomes[receiver].update(new_access_after_restart="denied", retained_control="allowed")
        require(all(process.poll() is None for process in daemons.values()), "a Nebula process exited after restart")
        if signing_fixture is not None:
            fleet = check_fleet(
                applier_for, directory, signing_fixture, current, receiver_indices, receiver_indices,
            )
            require(fleet["complete"] and fleet["generation"] == 3
                    and all(result == "acknowledged" for result in fleet["receivers"].values()),
                    "fleet gate did not confirm the current withdrawal on both receivers")
        simplex_outcome = None
        if simplex is not None:
            restarted_file = check_simplex_withdrawal(
                simplex, "after-restart", directory / "simplex", pending_attachments["after-restart"],
            )
            routed_egress = finish_routed_egress_guard(nodes[ROUTED_MEMBER], simplex.egress_baseline)
            simplex_lab.check_disconnected(nodes.values())
            simplex_outcome = {
                "previously_verified_contact": True,
                "pre_withdrawal_direct_text": "delivered",
                **simplex.evidence,
                "other_contact_code": "rejected_before_withdrawal",
                "withdrawn_sends": "accepted_locally_delivery_not_observed",
                "retained_messages_after_withdrawal": "delivered_both_directions",
                "retained_messages_after_restart": "delivered_both_directions",
                "queued_xftp_after_withdrawal": withdrawn_file,
                "queued_xftp_after_restart": restarted_file,
                "observation_seconds_per_phase": 8,
                "underlay_app_ports": "denied",
                "routed_egress": routed_egress,
            }
        incomplete = directory / "incomplete-inventory.json"
        incomplete.write_text(json.dumps({**published, "generation": 4, "withdrawn_subjects_without_records": 1}))
        result = subprocess.run(apply(incomplete),
                                capture_output=True, text=True, timeout=12)
        require(result.returncode == 1 and json.loads(result.stdout) ==
                {"target_generation": 4, "last_acknowledged_generation": 4,
                 "reload_pending": False, "withdrawn_subjects_without_records": 1},
                "receiver did not distinguish applied denies from incomplete issuance coverage")

        report = {
            "consumer": f"Nebula {VERSION}",
            "withdrawal": "inventory_receiver_blocklist",
            "established_session": "denied",
            "continued_after_reload": continued_after_reload,
            "last_acknowledged_generation": applied["last_acknowledged_generation"],
            "signed_authority": authority_fixture is not None,
            "signed_authority_federation": authority_fixture is not None,
            "signed_authority_status_failure_isolated": authority_fixture is not None,
            "signed_delivery": signing_fixture is not None,
            "mutual_tls_delivery": signing_fixture is not None,
            "approved_origin_staged_withdrawal": caddy is not None,
            "pending_reload_recovered_without_publisher": signing_fixture is not None,
            "atomic_publication": signing_fixture is not None,
            "inventory_recovery_checked": signing_fixture is not None,
            "missing_publication_recovery_checked": signing_fixture is not None,
            "missing_publication_signer_floor_checked": signing_fixture is not None,
            "approved_reference_inventory_checked": signing_fixture is not None,
            "clock_regression_blocked_issuance": authority_fixture is not None,
            "clock_regression_permitted_withdrawal": authority_fixture is not None,
            "expired_certificate_suppressed_at_release": authority_fixture is not None,
            "regressed_clock_suppressed_certificate_at_release": authority_fixture is not None,
            "withdrawal_suppressed_certificate_at_release": authority_fixture is not None,
            "retirement_suppressed_certificate_at_release": authority_fixture is not None,
            "recovery_checked_signer_floor": signing_fixture is not None,
            "issuer_decision_observation_window_ms": round((decision_observed_at - decision_at) * 1000),
            "receiver_outcomes": receiver_outcomes,
            "retained_certificates": 2,
            "new_access_after_restart": "denied",
            "retained_control": "allowed",
            "reload_request_to_observed_denial_ms": observed_denial_ms,
            "reload_to_last_tunnel_teardown_ms": round(
                max((timestamp - reload_at).total_seconds() for timestamp in blocked.values()) * 1000
            ),
        }
        if simplex_outcome is not None:
            report["simplex"] = simplex_outcome
        if signing_fixture is not None:
            report["fleet_acknowledgements"] = {
                "partitioned_receiver": partial["receivers"][f"receiver-{PARTITIONED_RECEIVER}"],
                "missing_receiver": missing["receivers"][f"receiver-{PARTITIONED_RECEIVER}"],
                "pending_after_restart": pending_fleet["receivers"],
                "after_restart": fleet,
            }
        if signing_fixture is not None:
            expiring_index = 7
            nodes[expiring_index] = network_node(stack, expiring_index)
            write_config(directory, expiring_index, node_indices, False)
            expiry_cert = directory / f"node-{expiring_index}.crt"
            if authority_fixture is not None:
                import yaml

                expiry_authority = directory / "expiry-authority"
                expiry_authority.mkdir(mode=0o700)
                limits = json.loads(run(authority_fixture, "status-expiry", expiry_authority,
                                        str(time.time_ns() // 1_000_000)))
                expiry_manifest = expiry_authority / "markers" / f"{limits['subject']}.yaml"
                projected = yaml.safe_load(expiry_manifest.read_text())
                require(projected["not_after_ms"] == limits["status_deadline_ms"]
                        < limits["credential_deadline_ms"],
                        "the manifest is not limited by the signed status deadline")
                expiry_cert.with_suffix(".key").symlink_to(expiry_authority / "expiry.key")
                expiry_inventory = (sys.executable, INVENTORY_SCRIPT, "--inventory",
                                    expiry_authority / "issuance.sqlite")
                run(*expiry_inventory, "init")
                issue_expiring = (
                    *expiry_inventory, "issue", "--nebula-cert", certificate,
                    "--manifest", expiry_manifest, "--withdrawal-dir", expiry_manifest.parent,
                    "--ca", directory / "trust.crt", "--signing-ca", directory / "renewal.crt",
                    "--signing-key", directory / "renewal.key",
                    "--network", f"10.252.0.{expiring_index}/24", "--max-duration-seconds", "900",
                )
                expiry_cert.write_bytes(subprocess.check_output(issue_expiring, timeout=12))
            else:
                run(certificate, "sign", "-ca-crt", directory / "renewal.crt",
                    "-ca-key", directory / "renewal.key", "-name", "expiry-control",
                    "-duration", "20s", "-networks", f"10.252.0.{expiring_index}/24",
                    "-groups", "peers", "-out-crt", expiry_cert,
                    "-out-key", expiry_cert.with_suffix(".key"))
            issued, = json.loads(run(certificate, "print", "-json", "-path", expiry_cert))
            expires_at = datetime.fromisoformat(issued["details"]["notAfter"]).timestamp()
            if authority_fixture is not None:
                lead_ms = limits["status_deadline_ms"] - round(expires_at * 1000)
                require(0 <= lead_ms < 2000,
                        "Nebula certificate expiry did not follow the verified status deadline")
            require(issued["fingerprint"] not in published["pki"]["blocklist"],
                    "expiry control was already withdrawn")
            expiring_daemon = launch_daemon(expiring_index, "expiry-control.log")
            expiry_sessions = {}
            for receiver in receiver_indices:
                node = nodes[expiring_index]
                eventually(lambda: echo_once(node, receiver), "short-lived client could not connect")
                connection = open_client(stack, node, receiver)
                require(read_line(connection) == "connected" and ping(connection) == "echo",
                        f"short-lived client had no established traffic at receiver {receiver}")
                expiry_sessions[receiver] = connection
            stop(publisher_process)
            require(all(not publisher_listening(receiver) for receiver in receiver_indices),
                    "publisher remained reachable during expiry check")
            for receiver, connection in expiry_sessions.items():
                require(ping(connection) == "echo",
                        f"publisher loss interrupted valid traffic at receiver {receiver}")
            remaining = expires_at - time.time()
            require(remaining > 0, "short-lived client expired before measurements started")
            time.sleep(remaining + 0.1)
            expiry_outcomes = {}
            for receiver, connection in expiry_sessions.items():
                eventually(lambda: ping(connection) == "denied",
                           f"expired certificate kept established traffic at receiver {receiver}",
                           seconds=12)
                require(expiring_daemon.poll() is None, "expiring client exited during the expiry test")
                stop(daemons[receiver])
                daemons[receiver] = launch_daemon(receiver, f"node-{receiver}-expiry-restart.log")
                require(not echo_once(nodes[expiring_index], receiver),
                        f"expired certificate reopened traffic at receiver {receiver}")
                eventually(lambda: echo_once(nodes[4], receiver),
                           f"unexpired client lost access at receiver {receiver}")
                expiry_outcomes[receiver] = {
                    "established_after_expiry": "denied",
                    "new_access_after_restart": "denied",
                    "unexpired_control": "allowed",
                }
            report["expiry_with_publisher_offline"] = expiry_outcomes
            if authority_fixture is not None:
                eventually(lambda: time.time_ns() // 1_000_000 >= limits["status_deadline_ms"],
                           "signed status deadline was not reached", seconds=4)
                require_rejected("no permitted certificate lifetime remains", *issue_expiring, empty_stdout=True)
                require(json.loads(run(*expiry_inventory, "snapshot"))["generation"] == 1,
                        "rejected stale issuance advanced the inventory")
                report["expiry_projected_from_signed_status"] = {
                    "certificate_cutoff_lead_ms": lead_ms,
                    "same_manifest_after_cutoff": "issuance_denied",
                }
            report["ca_retirement"] = check_ca_retirement(
                stack, nebula, certificate, directory, nodes, receiver_indices, launch_daemon,
            )
            if simplex is not None:
                alice, carol = simplex.alice, simplex.carol
                simplex_lab.exchange(carol, alice, "Alice", "synthetic-after-ca-retirement")
                simplex_lab.exchange(alice, carol, "Carol", "synthetic-reply-after-ca-retirement")
                report["simplex"]["retained_messages_after_ca_retirement"] = "delivered_both_directions"
                replacement_index = 9
                issue_replacement_device(directory, authority_fixture, certificate, inventory,
                                         removed_subject, marker_dir, replacement_index)
                replacement_node = network_node(stack, replacement_index)
                nodes[replacement_index] = replacement_node
                write_config(directory, replacement_index, receiver_indices, False)
                launch_daemon(replacement_index, "replacement-device.log")
                simplex_lab.check_disconnected([replacement_node])
                for receiver in receiver_indices:
                    eventually(lambda: echo_once(replacement_node, receiver),
                               f"newly enrolled device could not reach receiver {receiver}")
                    require(not echo_once(nodes[3], receiver),
                            f"replacement enrollment reopened the old device at receiver {receiver}")
                profile = directory / "simplex" / "replacement"
                profile.mkdir(mode=0o700)
                with ExitStack() as replacement_stack:
                    chat = simplex_assets[0]
                    replacement = simplex_lab.open_chat(
                        replacement_stack, replacement_node, profile, chat, "Bob", simplex.smp, simplex.xftp,
                    )
                    replacement.ready()

                    def restart_correspondents():
                        retained = simplex_lab.restart_chat(
                            simplex.alice_stack, nodes[1], profile.parent, chat, "Alice", simplex.smp, simplex.xftp,
                        )
                        replacement = simplex_lab.restart_chat(
                            replacement_stack, replacement_node, profile, chat, "Bob", simplex.smp, simplex.xftp,
                        )
                        return retained, replacement

                    verified = simplex_lab.verify_replacement_contact(alice, replacement, restart_correspondents)
                report["simplex"]["replacement_after_withdrawal"] = {
                    **verified,
                    "fresh_admission_at_both_receivers": True,
                    "withdrawn_device_still_denied_at_both_receivers": True,
                }
            report["cold_receiver_provisioning"] = verify_cold_receiver(
                stack, directory, nebula, nodes, daemons, signing_fixture, initial_artifact, current,
            )
    print(json.dumps(report))


@contextmanager
def time_observations(directory):
    """Provide synthetic authenticated observations over the private local interface."""
    available = threading.Event()

    class Observation(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/authority-time" or not available.is_set():
                self.send_error(503)
                return
            boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
            wall = time.time_ns() // 1_000_000
            body = json.dumps({
                "time_namespace": Path("/proc/self/ns/time").stat().st_ino,
                "earliest_ms": wall - 250, "latest_ms": wall + 250,
                "received_at_ms": boot, "oldest_at_ms": boot, "max_elapsed_ms": 6500,
                "max_width_ms": 1000, "max_drift_ppm": 50,
            }).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    address = directory / "time.sock"
    with socketserver.UnixStreamServer(str(address), Observation) as server:
        address.chmod(0o600)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield address, available
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def guard_notifications(path):
    ready = threading.Event()
    done = threading.Event()
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as listener:
        listener.bind(str(path))
        listener.settimeout(0.1)

        def receive():
            while not done.is_set():
                try:
                    notification = listener.recv(64)
                except TimeoutError:
                    continue
                if notification == b"READY=1":
                    ready.set()

        thread = threading.Thread(target=receive, daemon=True)
        thread.start()
        try:
            yield ready
        finally:
            done.set()
            thread.join()


def probe_receiver_time(directory, guard_binary, nodes, receiver, sibling, control,
                        withdrawn, old_daemon, launch_receiver):
    stop(old_daemon)

    def control_reachable():
        return (echo_once(nodes[control], receiver) and echo_once(nodes[control], receiver, ipv6=True)
                and all(udp_echo(directory, nodes[control], receiver, ipv6=ipv6) for ipv6 in (False, True)))

    with ExitStack() as stack:
        clock, available = stack.enter_context(time_observations(directory))

        def startup(round_name):
            notify = directory / f"notify-{round_name}.sock"
            ready = stack.enter_context(guard_notifications(notify))
            process = start(stack, *namespace(nodes[receiver], guard_binary, "guard-receiver-time",
                                               "--socket", clock), env=os.environ | {"NOTIFY_SOCKET": str(notify)})
            require(not ready.wait(0.35) and process.poll() is None,
                    "receiver guard did not wait for usable time")
            require(not echo_once(nodes[control], receiver), "receiver accepted traffic before time readiness")
            available.set()
            require(ready.wait(6), "receiver guard did not report usable time")
            daemon = launch_receiver(stack, receiver, f"node-{receiver}-time-{round_name}.log")
            eventually(control_reachable, "receiver did not resume healthy IPv4 and IPv6 traffic")
            require(all(not echo_once(nodes[index], receiver) and not udp_echo(directory, nodes[index], receiver)
                        for index in withdrawn),
                    "receiver startup restored a withdrawn certificate")
            return process, daemon

        guard, daemon = startup("initial")
        sessions = [open_client(stack, nodes[control], receiver, ipv6=ipv6) for ipv6 in (False, True)]
        require(all(read_line(session) == "connected" and ping(session) == "echo" for session in sessions),
                "retained control did not establish IPv4 and IPv6 traffic")
        available.clear()
        require(all(ping(session) == "echo" for session in sessions) and control_reachable(),
                "time-source loss interrupted IPv4 or IPv6 traffic during usable holdover")
        # The lab observes the real guard process and applies the service stop.
        # The deployment drop-in delegates that coupling to systemd.
        require(guard.wait(timeout=6) != 0, "guard accepted time beyond the shutdown margin")
        stop(daemon)
        require(all(ping(session) == "denied" for session in sessions)
                and not any(echo_once(nodes[control], receiver, ipv6=ipv6) for ipv6 in (False, True))
                and not any(udp_echo(directory, nodes[control], receiver, ipv6=ipv6) for ipv6 in (False, True)),
                "IPv4 or IPv6 traffic stayed reachable after the stopped receiver lost time")
        require(echo_once(nodes[control], sibling), "time outage affected the other receiver")
        startup("recovery")


def probe_production_issuance(nebula, nebula_cert, directory, fixture, prudent_meshd, guard_binary):
    receivers = (1, 5)
    control = 4
    enrolled = (9, 10)
    indices = (*receivers, control, *enrolled)
    ca = fixture / "nebula-ca.crt"
    shutil.copyfile(fixture / "nebula-trust.crt", directory / "trust.crt")
    for index in enrolled:
        for extension in ("crt", "key"):
            name = f"node-{index}.{extension}"
            shutil.copy(fixture / name, directory / name)
    for index in (*receivers, control):
        run(nebula_cert, "sign", "-ca-crt", ca, "-ca-key", fixture / "nebula-ca.key",
            "-name", f"synthetic-node-{index}", "-duration", "30m",
            "-networks", ",".join(lab_networks(index)), "-groups", "peers",
            "-out-crt", directory / f"node-{index}.crt",
            "-out-key", directory / f"node-{index}.key")
    for index in indices:
        write_config(directory, index, indices, False, dual_stack=True)

    initial = fixture / "publications/initial.cose"
    rotation = fixture / "publications/rotation.cose"
    withdrawn = fixture / "publications/withdrawals.cose"
    digest = sha256(initial.read_bytes()).hexdigest()
    authority = ("--deployment", DEPLOYMENT, "--publisher", fixture / "publisher.cbor",
                 "--prudent-meshd", prudent_meshd)
    appliers = {}
    for receiver in receivers:
        continuity = directory / f"continuity-{receiver}"
        continuity.mkdir(mode=0o700)
        applier = (sys.executable, "-B", RECEIVER_APPLY_SCRIPT,
                   "--config-dir", config_path(directory, receiver), "--continuity-dir", continuity)
        appliers[receiver] = applier
        run(*applier, "init-continuity")
        run(*applier, "stage-signed", "--snapshot", initial, "--expected-sha256", digest, *authority)

    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "link", "set", "lab", "up")
    with ExitStack() as stack:
        nodes = {index: network_node(stack, index) for index in indices}
        simplex_lab.check_disconnected(nodes.values())

        def launch_receiver(process_stack, index, log_name):
            if index in appliers:
                run(*appliers[index], "prepare-start")
            log = process_stack.enter_context((directory / log_name).open("w"))
            process = start(process_stack, *namespace(nodes[index], nebula, "-config",
                                             config_path(directory, index)),
                            stdout=log, stderr=subprocess.STDOUT)
            eventually(lambda: process.poll() is None and "nebula0" in
                       run(*namespace(nodes[index], "ip", "-brief", "addr", "show")),
                       f"Nebula TUN did not start for node {index}")
            return process

        daemons = {index: launch_receiver(stack, index, f"node-{index}.log") for index in indices}

        def apply(receiver, snapshot, generation):
            receipt = json.loads(run(*namespace(nodes[receiver], *appliers[receiver],
                                               "apply-signed", "--snapshot", snapshot,
                                               "--nebula", nebula, *authority)))
            require(receipt["target_generation"] == generation
                    and receipt["last_acknowledged_generation"] == generation
                    and not receipt["reload_pending"],
                    f"receiver {receiver} did not acknowledge generation {generation}")

        sessions = {}
        for receiver in receivers:
            socket = config_path(directory, receiver) / "ctl.sock"
            eventually(socket.is_socket, f"receiver {receiver} did not open its control socket")
            apply(receiver, initial, 2)
            start_echo_services(stack, directory, nodes[receiver], receiver)
            eventually(lambda: echo_once(nodes[control], receiver),
                       f"control could not reach receiver {receiver}")
            for index in enrolled:
                eventually(lambda: echo_once(nodes[index], receiver) and udp_echo(directory, nodes[index], receiver),
                           f"enrolled endpoint {index} could not reach receiver {receiver}")
                session = open_client(stack, nodes[index], receiver)
                require(read_line(session) == "connected" and ping(session) == "echo",
                        f"enrolled endpoint {index} could not establish a session at receiver {receiver}")
                sessions[receiver, index] = session

        def require_denied(receiver, index):
            eventually(lambda: ping(sessions[receiver, index]) == "denied",
                       f"receiver {receiver} continued a withdrawn session for {index}", seconds=18)
            with ExitStack() as fresh:
                client = open_client(fresh, nodes[index], receiver)
                require(read_line(client) == "denied",
                        f"receiver {receiver} accepted a new withdrawn connection for {index}")
            require(not udp_echo(directory, nodes[index], receiver),
                    f"receiver {receiver} accepted withdrawn UDP from {index}")

        retired, retained = enrolled
        for receiver in receivers:
            apply(receiver, rotation, 3)
            require_denied(receiver, retired)
            require(ping(sessions[receiver, retained]) == "echo" and echo_once(nodes[retained], receiver)
                    and udp_echo(directory, nodes[retained], receiver),
                    f"receiver {receiver} denied the replacement key during rotation")
            require(echo_once(nodes[control], receiver) and udp_echo(directory, nodes[control], receiver),
                    f"receiver {receiver} lost the unaffected control during rotation")

        for receiver in receivers:
            apply(receiver, withdrawn, 4)
            require_denied(receiver, retained)
            with ExitStack() as fresh:
                client = open_client(fresh, nodes[retired], receiver)
                require(read_line(client) == "denied",
                        f"receiver {receiver} restored a previously retired key")
            require(not udp_echo(directory, nodes[retired], receiver), "previously retired key regained UDP access")
            require(echo_once(nodes[control], receiver) and udp_echo(directory, nodes[control], receiver),
                    f"receiver {receiver} lost access for the unaffected control")
        if guard_binary is not None:
            first, second = receivers
            probe_receiver_time(directory, guard_binary, nodes, second, first, control,
                                enrolled, daemons[second], launch_receiver)
    result = {"receivers_confirmed": len(receivers), "certificates_withdrawn_per_receiver": len(enrolled),
              "enrolled_ipv4_paths": ["tcp", "udp"]}
    if guard_binary is not None:
        result["receiver_time_guard_confirmed"] = True
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--signing-fixture", nargs=3, type=Path,
                        metavar=("PRUDENT_MESHD", "KEYS_DIR", "PUBLISHER"))
    parser.add_argument("--production-issuance-fixture", nargs=2, type=Path,
                        metavar=("ARTIFACTS_DIR", "PRUDENT_MESHD"))
    parser.add_argument("--authority-fixture", type=Path)
    parser.add_argument("--receiver-time-guard", type=Path)
    parser.add_argument("--simplex-bin-dir", type=Path)
    parser.add_argument("--caddy", type=Path)
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.simplex_bin_dir is not None and (args.signing_fixture is None or args.authority_fixture is None):
        parser.error("--simplex-bin-dir requires both signed lab fixtures")
    if args.caddy is not None and (args.signing_fixture is None or args.production_issuance_fixture is not None):
        parser.error("--caddy requires the signed withdrawal drill")
    if args.receiver_time_guard is not None and args.production_issuance_fixture is None:
        parser.error("--receiver-time-guard requires the production issuance fixture")
    nebula, certificate = (args.bin_dir.resolve() / binary for binary in ("nebula", "nebula-cert"))
    if args.parent_netns_fd is None:
        expected = f"Version: {VERSION}"
        for binary in (nebula, certificate):
            require(run(binary, "-version") == expected, f"{binary} must be Nebula {VERSION}")
        required_tools = ("ip", "unshare", "nsenter", "sysctl")
        if args.simplex_bin_dir is not None:
            required_tools += ("nft",)
        if args.caddy is not None:
            required_tools += ("curl", "mount")
        for name in required_tools:
            require(shutil.which(name), f"missing prerequisite: {name}")
        parent = os.open("/proc/self/ns/net", os.O_RDONLY)
        os.set_inheritable(parent, True)
        command = ("unshare", "--user", "--map-root-user", "--net", "--", sys.executable, "-B",
                   str(Path(__file__).resolve()), "--bin-dir", str(args.bin_dir.resolve()),
                   "--parent-netns-fd", str(parent))
        if args.signing_fixture is not None:
            command += ("--signing-fixture", *(str(path.resolve(strict=True)) for path in args.signing_fixture))
        if args.authority_fixture is not None:
            command += ("--authority-fixture", str(args.authority_fixture.resolve(strict=True)))
        if args.simplex_bin_dir is not None:
            command += ("--simplex-bin-dir", str(args.simplex_bin_dir.resolve(strict=True)))
        if args.caddy is not None:
            command += ("--caddy", str(args.caddy.resolve(strict=True)))
        if args.production_issuance_fixture is not None:
            command += ("--production-issuance-fixture",
                        *(str(path.resolve(strict=True)) for path in args.production_issuance_fixture))
        if args.receiver_time_guard is not None:
            command += ("--receiver-time-guard", str(args.receiver_time_guard.resolve(strict=True)))
        os.execvp("unshare", command)
    parent_path = f"/proc/self/fd/{args.parent_netns_fd}"
    require(os.readlink(parent_path).startswith("net:[")
            and os.readlink(parent_path) != os.readlink("/proc/self/ns/net"),
            "refusing to run outside a new network namespace")
    os.close(args.parent_netns_fd)
    simplex_assets = None if args.simplex_bin_dir is None else simplex_lab.checked_assets(args.simplex_bin_dir)
    with tempfile.TemporaryDirectory(prefix="prudent-nebula-receiver-") as temporary:
        directory = Path(temporary)
        try:
            if args.production_issuance_fixture is not None:
                probe_production_issuance(nebula, certificate, directory, *args.production_issuance_fixture,
                                          args.receiver_time_guard)
            else:
                probe(nebula, certificate, directory, args.signing_fixture, args.authority_fixture,
                      simplex_assets, args.caddy)
        except Exception:
            for log in sorted(directory.glob("node-*.log")):
                print(f"{log.name}:\n{log.read_text()[-5000:]}", file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
