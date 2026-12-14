"""Verify that the isolated inter-Site link applies its configured impairments."""

from contextlib import ExitStack, contextmanager
import json
import select
import subprocess
import sys

from lab_network import namespace, run, start
from simplex_lab import require

PROBE_COUNT = 320
PROBE_PORT = 24611
LINKS = ("site-link-a", "site-link-b")

RECEIVE_PROBES = """
import json
import socket
import sys
import time

port, count = map(int, sys.argv[1:])
arrivals = []
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
    receiver.bind(("0.0.0.0", port))
    receiver.settimeout(2)
    print("ready", flush=True)
    for _ in range(count):
        try:
            packet = receiver.recv(128)
        except TimeoutError:
            break
        received_ns = time.monotonic_ns()
        sequence, sent_ns = map(int, packet.split())
        arrivals.append((sequence, (received_ns - sent_ns) // 1_000_000))
print(json.dumps(arrivals))
"""

SEND_PROBES = """
import socket
import sys
import time

target, port, count = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    for sequence in range(int(count)):
        sender.sendto(f"{sequence} {time.monotonic_ns()}".encode(), (target, int(port)))
"""


def prime_relay_path(source, target):
    # Resolve neighbours against the live synthetic relay before the queue
    # starts dropping packets. Otherwise a cold ARP exchange can lose a burst.
    run(*namespace(source, sys.executable, "-B", "-c",
                   "import socket, sys; socket.create_connection((sys.argv[1], 5223), timeout=3).close()",
                   target))


def observe_impaired_link(source, receiver, destination):
    with ExitStack() as stack:
        capture = start(
            stack, *namespace(receiver, sys.executable, "-B", "-c", RECEIVE_PROBES,
                              str(PROBE_PORT), str(PROBE_COUNT)),
            stdout=subprocess.PIPE,
        )
        require(select.select([capture.stdout], [], [], 5)[0] and capture.stdout.readline() == b"ready\n",
                "the impairment control receiver did not open its socket")
        run(*namespace(source, sys.executable, "-B", "-c", SEND_PROBES,
                       destination, str(PROBE_PORT), str(PROBE_COUNT)))
        output, _ = capture.communicate(timeout=5)
        require(capture.returncode == 0, "the impairment control receiver failed")
    arrivals = json.loads(output)
    sequences = [sequence for sequence, _ in arrivals]
    require(sequences, "the impairment control received no packets")
    require(len(sequences) == len(set(sequences)) < PROBE_COUNT,
            "the impairment control did not observe packet loss without duplicates")
    require(any(later < earlier for earlier, later in zip(sequences, sequences[1:])),
            "the impairment control did not observe packet reordering")
    require(any(delay_ms >= 60 for _, delay_ms in arrivals),
            "the impairment control did not observe the configured delay")
    return {"probes_sent": PROBE_COUNT, "probes_received": len(sequences),
            "delay_observed": True, "reordering_observed": True}


@contextmanager
def impaired_link():
    with ExitStack() as stack:
        for link in LINKS:
            run("tc", "qdisc", "add", "dev", link, "root", "netem",
                "delay", "90ms", "loss", "5%", "reorder", "100%", "gap", "6")
            stack.callback(run, "tc", "qdisc", "del", "dev", link, "root")
        yield


def link_counters():
    counts = []
    for link in LINKS:
        qdisc, = json.loads(run("tc", "-s", "-j", "qdisc", "show", "dev", link))
        require(qdisc["kind"] == "netem", "the inter-Site impairment queue is missing")
        counts.append((qdisc["packets"], qdisc["drops"]))
    return counts
