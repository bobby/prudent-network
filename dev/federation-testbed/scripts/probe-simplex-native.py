#!/usr/bin/env python3
"""Exercise signed admission and SimpleX over stock Prudent kernel TUNs."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from https_status_lab import CHECKPOINT_PATH, CHECKPOINT_PREFIX, TILE_PATH, StatusSource
from lab_network import eventually, isolated_node, namespace, network_node, run, start, stop
import simplex_lab as simplex

NETWORK_GID = "a52b57f20a"
RELAY_NAME = "simplex.prudent.invalid"
PORT = 16384
SMP_PORT, XFTP_PORT = 5223, 5443
OBSERVATION_SECONDS = 8
LAN_PREFIXES = {index: f"fd29:a508:aa0{index}::" for index in (1, 2, 3)}
CONNECT = """
import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1).close()
except OSError:
    print("denied")
else:
    print("connected")
"""


def provision(directory, daemon, authority, start_ms, gateways, https, scheduled_refresh, expiry_check):
    mode = "gateways" if gateways else "initial"
    status_flag = ("--https",) if https else ()
    if expiry_check:
        status_flag = ("--expiring", "--https")
    pin = json.loads(run(authority, mode, directory, str(start_ms), *status_flag))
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
        prefixes = [LAN_PREFIXES[index] + "/64"] if gateways else []
        refresh = f'refresh_url = "{CHECKPOINT_PREFIX}"\nrefresh_interval_seconds = 60\n' if scheduled_refresh else ""
        config.write_text(f"""
listen = "192.0.2.{index}:{PORT}"
federated_prefixes = {json.dumps(prefixes)}
status_source = {json.dumps("https" if https else "snapshot")}
keys_dir = {json.dumps(str(slot / "keys"))}
site_root_pubkey_path = {json.dumps(str(directory / "site.cbor"))}
bootstrap_list_path = {json.dumps(str(bootstrap))}
member_vc_paths = [{json.dumps(str(slot / "member.cbor"))}]
stats_socket = {json.dumps(str(slot / "stats.sock"))}
credential_recipients = {json.dumps([identities[peer]["thumbprint"] for peer in others])}
admission_snapshot_path = {json.dumps(str(directory / "snapshot.cbor"))}
native_admission_audience = {json.dumps(pin["audience"])}
[status_history]
path = {json.dumps(str(status))}
id = "{history_id}"
[checkpoint_history]
path = {json.dumps(str(slot / "checkpoint.sqlite"))}
origin = {json.dumps(pin["origin"])}
verifier_key = {json.dumps(pin["verifier_key"])}
{refresh}""")
        run(daemon, "check-config", config)
        run(daemon, "init-checkpoint-history", "--config", config,
            "--note", directory / "checkpoint.note", "--observed-at-seconds", str(start_ms // 1000))
    return slots, identities, pin["status_valid_until_ms"]


def start_daemon(stack, node, daemon, slot, suffix, source, scheduled_refresh):
    log = stack.enter_context((slot / f"daemon-{suffix}.log").open("wb"))
    env = os.environ.copy()
    if scheduled_refresh:
        env["RUST_LOG"] = "info,prudent_mesh::daemon::authority_refresh=debug"
    if source is not None:
        # Scope the private lab CA to this daemon process.
        env["SSL_CERT_FILE"] = str(source.ca)
    process = start(stack, *namespace(node, daemon, "run", "--config", slot / "mesh.toml"),
                    stdout=log, stderr=log, env=env)
    eventually(lambda: process.poll() is None and
               "prdt0" in run(*namespace(node, "ip", "-brief", "addr", "show")),
               "stock daemon did not start its kernel TUN", seconds=15)
    return process


def tcp_probe(node, host, port):
    return run(*namespace(node, sys.executable, "-c", CONNECT, host, str(port)))


def check_admission_audience(stack, nodes, endpoints, daemon, slots, daemons,
                             source, scheduled_refresh, gateways):
    slot = slots[2]
    config = slot / "mesh.toml"
    original = config.read_text()
    audience_line = r'^native_admission_audience = "[0-9a-f]{64}"$'
    foreign = re.sub(audience_line, "native_admission_audience = " + json.dumps("54" * 32),
                     original, flags=re.MULTILINE)
    simplex.require(foreign != original, "lab did not change the configured admission audience")
    stop(daemons[2])
    config.write_text(re.sub(audience_line, "", original, flags=re.MULTILINE))
    missing = subprocess.run(namespace(nodes[2], daemon, "run", "--config", config),
                             capture_output=True, text=True, timeout=8)
    simplex.require(missing.returncode != 0 and "native admission requires" in missing.stderr,
                    "stock native daemon did not require an audience")
    config.write_text(foreign)
    foreign_daemon = start_daemon(stack, nodes[2], daemon, slot, "foreign-audience",
                                  source, scheduled_refresh)
    eventually(lambda: int(run(daemon, "stats", "--socket", slot / "stats.sock",
                               "get production_vc_negotiation_peer_vc_invalid_total")) > 0,
               "native peer did not reject the foreign-audience credential", seconds=25)
    simplex.require(tcp_probe(endpoints[2], RELAY_NAME, SMP_PORT) == "denied",
                    "foreign audience reached the relay")
    simplex.require(tcp_probe(endpoints[3], RELAY_NAME, SMP_PORT) == "connected",
                    "in-scope control lost access during the audience check")
    stop(foreign_daemon)
    config.write_text(original)
    daemons[2] = start_daemon(stack, nodes[2], daemon, slot, "restored-audience",
                              source, scheduled_refresh)
    if gateways:
        add_gateway_routes(nodes)
    # Both peers may need the next bootstrap sweep, which runs every 60 ± 10 seconds.
    eventually(lambda: tcp_probe(endpoints[2], RELAY_NAME, SMP_PORT) == "connected",
               "native admission did not recover with the approved audience", seconds=85)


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


def attach_lan(stack, gateway, index):
    client = isolated_node(stack)
    prefix = LAN_PREFIXES[index]
    run(*namespace(gateway, "ip", "link", "add", "client-lan", "type", "veth",
                   "peer", "name", "gateway-lan", "netns", str(client.pid)))
    run(*namespace(gateway, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"))
    for node, device, address in ((gateway, "client-lan", prefix + "1"),
                                  (client, "gateway-lan", prefix + "2")):
        run(*namespace(node, "ip", "link", "set", device, "up"))
        run(*namespace(node, "ip", "-6", "addr", "add", f"{address}/64", "dev", device, "nodad"))
    for other, remote_prefix in LAN_PREFIXES.items():
        if other != index:
            run(*namespace(client, "ip", "-6", "route", "add", f"{remote_prefix}/64",
                           "via", prefix + "1", "dev", "gateway-lan"))
    return client


def add_gateway_routes(gateways):
    for index, gateway in gateways.items():
        for other, prefix in LAN_PREFIXES.items():
            if other != index:
                run(*namespace(gateway, "ip", "-6", "route", "replace", f"{prefix}/64", "dev", "prdt0"))


def check_partition(nodes, endpoints, clients, daemons):
    alice, bob, carol = clients
    pending = "synthetic-native-queued-during-partition"
    run(*namespace(nodes[2], "ip", "link", "set", "upstream", "down"))
    try:
        run(*namespace(endpoints[2], "ping", "-6", "-c", "1", "-W", "2", LAN_PREFIXES[2] + "1"))
        simplex.require(tcp_probe(endpoints[2], RELAY_NAME, SMP_PORT) == "denied",
                        "isolated client still reached the remote relay")
        accepted = bob.command(f"@Alice {pending}")
        simplex.require(accepted["type"] == "newChatItems" and simplex.has_message(accepted, pending),
                        "isolated client did not accept the synthetic send locally")
        simplex.exchange(carol, alice, "Alice", "synthetic-native-connected-side")
        simplex.exchange(alice, carol, "Carol", "synthetic-native-connected-reply")
        premature = alice.observe("newChatItems", lambda event: simplex.has_message(event, pending),
                                  seconds=OBSERVATION_SECONDS)
        simplex.require(premature is None, "queued message arrived during the partition")
    finally:
        run(*namespace(nodes[2], "ip", "link", "set", "upstream", "up"))

    eventually(lambda: tcp_probe(endpoints[2], RELAY_NAME, SMP_PORT) == "connected",
               "isolated client did not regain relay access after link restoration", seconds=25)
    alice.event("newChatItems", lambda event: simplex.has_message(event, pending))
    simplex.exchange(alice, bob, "Bob", "synthetic-native-restored-reply")
    simplex.require(all(daemon.poll() is None for daemon in daemons.values()),
                    "a native daemon exited during the partition drill")
    return {
        "isolated_lan_gateway": "reachable",
        "isolated_lan_remote_relay": "unreachable",
        "connected_side_messages": "delivered_both_directions",
        "isolated_send": "accepted_locally_delivery_not_observed_for_8_seconds",
        "queued_send_after_link_restoration": "delivered",
        "fresh_reply_after_link_restoration": "delivered",
    }


def check_status_expiry(stack, directory, daemon, authority, source, start_ms, cutoff_ms,
                        slots, daemons, nodes, endpoints, clients, gateways):
    alice, bob, _ = clients
    catalogue = (directory / "snapshot.cbor").read_bytes()
    failures = source.count_responses(503, node=2)
    source.unavailable()
    eventually(lambda: source.count_responses(503, node=2) > failures,
               "publisher outage was not observed before expiry", seconds=22)
    simplex.exchange(bob, alice, "Alice", "synthetic-current-during-outage")
    remaining = cutoff_ms / 1000 - time.time()
    simplex.require(remaining > 0, "status expired before the warm outage measurement")
    time.sleep(remaining + 0.1)
    for index in (2, 3):
        for port in (SMP_PORT, XFTP_PORT):
            simplex.require(tcp_probe(endpoints[index], RELAY_NAME, port) == "denied",
                            "expired status still allowed fresh relay access")
    pending = "synthetic-native-expired-status"
    accepted = bob.command(f"@Alice {pending}")
    simplex.require(accepted["type"] == "newChatItems" and simplex.has_message(accepted, pending),
                    "sender did not queue the synthetic text")

    def matches(event):
        return simplex.has_message(event, pending)

    simplex.require(alice.observe("newChatItems", matches, seconds=OBSERVATION_SECONDS) is None,
                    "an established conversation delivered text after expiry")
    simplex.require(all(process.poll() is None for process in daemons.values()),
                    "a daemon exited instead of enforcing expiry")

    # Reopen the same history and offer the unchanged, now expired signed bytes.
    stop(daemons[2])
    successes = source.count_responses(200, node=2)
    source.available()
    daemons[2] = start_daemon(stack, nodes[2], daemon, slots[2], "expired", source, False)
    if gateways:
        add_gateway_routes(nodes)
    eventually(lambda: source.count_responses(200, node=2) > successes,
               "expired status was not served again", seconds=22)
    for port in (SMP_PORT, XFTP_PORT):
        simplex.require(tcp_probe(endpoints[2], RELAY_NAME, port) == "denied",
                        "refetching expired status after restart restored access")
    simplex.require(alice.observe("newChatItems", matches, seconds=OBSERVATION_SECONDS) is None,
                    "queued text arrived before fresh signed status")
    run(authority, "recover", directory, str(start_ms), str(round(time.time() * 1000)), "--https")
    simplex.require((directory / "snapshot.cbor").read_bytes() == catalogue,
                    "recovery changed the configured catalogue")
    for index in (2, 3):
        for port in (SMP_PORT, XFTP_PORT):
            eventually(lambda: tcp_probe(endpoints[index], RELAY_NAME, port) == "connected",
                       "fresh signed status did not restore relay access", seconds=100)
    simplex.require(alice.observe("newChatItems", matches, seconds=90) is not None,
                    "queued text did not arrive after status recovery")
    simplex.exchange(alice, bob, "Bob", "synthetic-recovered-status-reply")
    return {
        "current_status_during_outage": "delivered",
        "expired_fresh_smp_and_xftp": "denied",
        "expired_refetch_after_restart": "denied",
        "pending_delivery_before_recovery": "not_observed",
        "queued_text_and_reply_after_recovery": "delivered",
    }


def check_checkpoint_growth(source, daemon, nodes, slots, start_ms):
    env = os.environ | {"SSL_CERT_FILE": str(source.ca)}

    def refresh(index):
        return subprocess.run(
            namespace(nodes[index], daemon, "refresh-checkpoint-history", "--config",
                      slots[index] / "mesh.toml", "--log-url", CHECKPOINT_PREFIX),
            env=env, check=False, capture_output=True, text=True, timeout=20,
        )

    def accepted(index):
        result = refresh(index)
        simplex.require(result.returncode == 0, f"checkpoint refresh failed: {result.stderr.strip()}")
        return result.stdout.strip()

    original = f"checkpoint tree size 3 first observed at {start_ms // 1000}"
    for index in slots:
        simplex.require(accepted(index) == original, "reading the same head changed its observation")
    source.set_tile_available(False)
    source.serve_grown_checkpoint(True)
    previous = source.count_responses(503, TILE_PATH)
    rejected = refresh(1)
    simplex.require(rejected.returncode != 0 and source.count_responses(503, TILE_PATH) == previous + 1,
                    "the stock refresh accepted growth without the required tile")
    source.serve_grown_checkpoint(False)
    simplex.require(accepted(1) == original, "unavailable tile advanced the retained checkpoint")

    source.set_tile_available(True)
    source.serve_grown_checkpoint(True)
    for index in slots:
        grown = accepted(index)
        simplex.require(grown.startswith("checkpoint tree size 4 first observed at "),
                        "the consistent grown checkpoint was not retained")
        simplex.require(accepted(index) == grown, "an unchanged HTTPS checkpoint renewed its authority")
    return {
        "missing_tile": "growth_rejected_with_original_floor_retained",
        "consistent_growth": "accepted_at_all_receivers",
        "unchanged_head": "original_observation_preserved",
        "initial_tree_size": 3,
        "retained_tree_size": 4,
    }


def check_scheduled_growth(source, slots):
    logs = [slot / "daemon-initial.log" for slot in slots.values()]

    def observations(log):
        pattern = r"checkpoint refresh completed tree_size=4 observed_at=(\d+)"
        return re.findall(pattern, log.read_text())

    eventually(lambda: source.count_responses(503, TILE_PATH) >= len(slots),
               "checkpoint workers did not request the unavailable tile", seconds=70)
    simplex.require(all(not observations(log) for log in logs),
                    "a checkpoint worker committed growth without a consistency tile")
    source.set_tile_available(True)
    eventually(lambda: all(observations(log) for log in logs),
               "scheduled checkpoint recovery did not commit consistent growth", seconds=70)
    first = [observations(log)[0] for log in logs]
    eventually(lambda: all(len(observations(log)) >= 2 for log in logs),
               "checkpoint workers did not revisit the unchanged head", seconds=70)
    for log, observed_at in zip(logs, first, strict=True):
        simplex.require(set(observations(log)) == {observed_at},
                        "the background refresh renewed an unchanged checkpoint")
    return {
        "background_growth": "committed_at_all_receivers",
        "first_attempt_with_missing_tile": "failed",
        "unchanged_head_observation": "preserved",
        "configured_interval_seconds": 60,
    }


def conduct(directory, daemon, authority, assets, gateways, group_check, partition_check,
            https, checkpoint_check, scheduled_refresh, expiry_check):
    chat, smp_binary, xftp_binary = assets
    start_ms = round(time.time() * 1000)
    slots, identities, cutoff_ms = provision(
        directory, daemon, authority, start_ms, gateways, https, scheduled_refresh, expiry_check,
    )
    relay_ip = LAN_PREFIXES[1] + "2" if gateways else identities[1]["address"]
    hosts = directory / "hosts"
    hosts.write_text(f"127.0.0.1 localhost\n::1 localhost\n{relay_ip} {RELAY_NAME}\n")
    run("mount", "--bind", hosts, "/etc/hosts")
    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "link", "set", "lab", "up")
    with ExitStack() as stack:
        nodes = {i: network_node(stack, i) for i in slots}
        source = StatusSource(stack, directory) if https else None
        if scheduled_refresh:
            source.set_tile_available(False)
            source.serve_grown_checkpoint(True)
        endpoints = {i: attach_lan(stack, nodes[i], i) for i in slots} if gateways else nodes
        tested_nodes = [*nodes.values(), *endpoints.values()] if gateways else nodes.values()
        if source is not None:
            tested_nodes = [*tested_nodes, source.node]
        simplex.check_disconnected(tested_nodes)
        daemons = {
            i: start_daemon(stack, nodes[i], daemon, slots[i], "initial", source, scheduled_refresh)
            for i in slots
        }
        if gateways:
            add_gateway_routes(nodes)
        for index in (2, 3):
            routing = json.loads(run(*namespace(nodes[index], "ip", "-6", "-j", "route", "get", relay_ip)))
            simplex.require(routing[0]["dev"] == "prdt0", "relay is not routed through the native TUN")
        allowed_interface = "gateway-lan" if gateways else "prdt0"
        subprocess.run(namespace(endpoints[1], "nft", "-f", "-"), input=f"""
table inet prudent_lab {{
    chain app_ingress {{
        type filter hook input priority 0; policy accept;
        iifname != {{ "lo", "{allowed_interface}" }} tcp dport {{ {SMP_PORT}, {XFTP_PORT} }} reject
    }}
}}
""", text=True, check=True, timeout=8)
        smp = simplex.relay(stack, endpoints[1], smp_binary, directory, "smp", RELAY_NAME, SMP_PORT)
        xftp = simplex.relay(stack, endpoints[1], xftp_binary, directory, "xftp", RELAY_NAME, XFTP_PORT)
        if source is not None:
            eventually(lambda: source.count_responses(503) >= 3,
                       "not all cold daemons attempted an HTTPS status refresh", seconds=10)
            if scheduled_refresh:
                simplex.require(source.count_responses(200, CHECKPOINT_PATH) == 0,
                                "checkpoint scheduler ran before its first interval")
            for index in (2, 3):
                simplex.require(tcp_probe(endpoints[index], RELAY_NAME, SMP_PORT) == "denied",
                                "cold daemon admitted a peer without an HTTPS observation")
            source.available()
            eventually(lambda: source.count_responses(200) >= 3,
                       "the configured source did not recover", seconds=22)
        for index in (2, 3):
            for port in (SMP_PORT, XFTP_PORT):
                eventually(lambda: tcp_probe(endpoints[index], RELAY_NAME, port) == "connected",
                           "admitted device did not reach the relay over the native TUN",
                           seconds=85 if source is not None else 20)
                simplex.require(tcp_probe(endpoints[index], "192.0.2.1", port) == "denied",
                                "lab underlay exposed the application")
        alice, bob, carol = clients = tuple(
            simplex.open_chat(stack, endpoints[index], directory, chat, name, smp, xftp)
            for index, name in enumerate(("Alice", "Bob", "Carol"), start=1)
        )
        for client in clients:
            client.ready()
        simplex.connect_contacts(alice, bob, "Alice", "Bob")
        simplex.connect_contacts(alice, carol, "Alice", "Carol")
        simplex.exchange(alice, bob, "Bob", "synthetic-native-before-alpha")
        simplex.exchange(bob, alice, "Alice", "synthetic-native-before-beta")
        simplex.exchange(carol, alice, "Alice", "synthetic-native-retained-before")
        size, _ = simplex.verify_transfer(directory, alice, bob, "Bob")
        expiry = None
        if expiry_check:
            expiry = check_status_expiry(stack, directory, daemon, authority, source, start_ms, cutoff_ms,
                                         slots, daemons, nodes, endpoints, clients, gateways)
        relay_integrity = (
            simplex.verify_remote_relay_integrity(directory, bob, carol, "Bob", "Carol") if gateways else None
        )
        group = simplex.verify_group_removal(alice, bob, carol, directory=directory) if group_check else None
        partition = check_partition(nodes, endpoints, clients, daemons) if partition_check else None
        checkpoint = check_checkpoint_growth(source, daemon, nodes, slots, start_ms) if checkpoint_check else None
        scheduled = check_scheduled_growth(source, slots) if scheduled_refresh else None
        check_admission_audience(stack, nodes, endpoints, daemon, slots, daemons,
                                 source, scheduled_refresh, gateways)
        simplex.exchange(bob, alice, "Alice", "synthetic-native-audience-restored")

        if source is not None:
            already_failed = source.count_responses(503)
            source.unavailable()
            eventually(lambda: source.count_responses(503) > already_failed,
                       "warmed daemon did not observe the source outage", seconds=22)
            simplex.exchange(bob, alice, "Alice", "synthetic-native-retained-status-during-outage")
            simplex.exchange(alice, bob, "Bob", "synthetic-native-retained-status-reply")
        catalogue = (directory / "snapshot.cbor").read_bytes()
        status_flag = ("--https",) if source is not None else ()
        run(authority, "withdraw", directory, str(start_ms), str(round(time.time() * 1000)), *status_flag)
        if source is not None:
            simplex.require((directory / "snapshot.cbor").read_bytes() == catalogue,
                            "HTTPS status update overwrote the configured catalogue")
            prior_successes = source.count_responses(200)
            source.available()
            eventually(lambda: source.count_responses(200) >= prior_successes + 3,
                       "the daemons did not fetch the signed withdrawal", seconds=22)
        # Native withdrawal runs on the separate 30-second session poll.
        eventually(lambda: tcp_probe(endpoints[2], RELAY_NAME, SMP_PORT) == "denied",
                   "native runtime did not withdraw access after the signed publication",
                   seconds=35 if source is not None else 20)
        check_withdrawal(endpoints, clients, "after-withdrawal")
        if source is not None:
            already_failed = source.count_responses(503)
            source.unavailable()
        for index, process in daemons.items():
            stop(process)
            daemons[index] = start_daemon(stack, nodes[index], daemon, slots[index], "restart", source, scheduled_refresh)
        if gateways:
            add_gateway_routes(nodes)
        # Allow a bootstrap retry (60 ± 10 seconds) after a rolling restart.
        # Check withdrawn access throughout that wait, including the first attempt.
        def retained_ready():
            simplex.require(tcp_probe(endpoints[2], RELAY_NAME, SMP_PORT) == "denied",
                            "withdrawn device regained access during restart recovery")
            return tcp_probe(endpoints[3], RELAY_NAME, SMP_PORT) == "connected"

        eventually(retained_ready, "retained device could not reach the relay after the restart", seconds=85)
        check_withdrawal(endpoints, clients, "after-restart")
        if source is not None:
            simplex.require(source.count_responses(503) > already_failed,
                            "restarted daemon did not encounter the continued outage")
        simplex.require(all(process.poll() is None for process in daemons.values()),
                        "a stock native daemon exited")
        simplex.check_disconnected(tested_nodes)
    report = {
        "application_path": "SMP_and_XFTP_over_Prudent_kernel_TUN",
        "bootstrap": "operator_provisioned",
        "application_endpoints": "behind_gateways" if gateways else "direct_mesh_members",
        "member_checks": "signed_credentials_and_status_with_signed_model_checkpoint",
        "admission_audience": "foreign_denied_and_approved_restored",
        "internet_route": "absent_ipv4_and_ipv6",
        "direct_chat_code": "matched_and_verified",
        "pre_withdrawal_xftp_bytes_verified": size,
        "withdrawn_sends": "accepted_locally_delivery_not_observed",
        "observation_seconds_per_phase": OBSERVATION_SECONDS,
        "withdrawn_new_tcp_after_restart": "denied",
        "retained_messages_after_withdrawal_and_restart": "delivered_both_directions",
        "underlay_app_ports": "denied",
    }
    if expiry is not None:
        report["status_expiry"] = expiry
    if relay_integrity is not None:
        report["remote_relay_integrity"] = relay_integrity
    if group is not None:
        report["group"] = group
    if partition is not None:
        report["partition"] = partition
    if checkpoint is not None:
        checkpoint["older_member_receipts_after_restart"] = "retained_member_admitted"
        report["checkpoint"] = checkpoint
    if scheduled is not None:
        report["scheduled_checkpoint"] = scheduled
    if https:
        report["status_source"] = {
            "cold_start_with_unavailable_source": "denied",
            "admission_after_https_recovery": "allowed",
            "existing_access_during_warm_outage": "allowed_with_current_signed_status",
            "signed_withdrawal_after_https_recovery": "enforced",
            "known_withdrawal_across_restart_and_outage": "enforced",
            "retained_member_across_restart_and_outage": "allowed",
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--authority", type=Path, required=True)
    parser.add_argument("--behind-gateways", action="store_true")
    parser.add_argument("--group-check", action="store_true")
    parser.add_argument("--partition-check", action="store_true")
    parser.add_argument("--https-status", action="store_true")
    checkpoint_modes = parser.add_mutually_exclusive_group()
    checkpoint_modes.add_argument("--status-expiry-check", action="store_true")
    checkpoint_modes.add_argument("--checkpoint-check", action="store_true")
    checkpoint_modes.add_argument("--scheduled-checkpoint-check", action="store_true")
    parser.add_argument("--parent-namespaces", nargs=2, type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.checkpoint_check or args.scheduled_checkpoint_check or args.status_expiry_check:
        args.https_status = True
    if args.partition_check and not args.behind_gateways:
        parser.error("--partition-check requires --behind-gateways")
    if args.parent_namespaces is None:
        parents = [os.open(f"/proc/self/ns/{name}", os.O_RDONLY) for name in ("net", "mnt")]
        for parent in parents:
            os.set_inheritable(parent, True)
        command = ("unshare", "--user", "--map-root-user", "--net", "--mount",
                             "--propagation", "private", "--", sys.executable, "-B",
                             str(Path(__file__).resolve()), "--bin-dir", str(args.bin_dir.resolve()),
                             "--daemon", str(args.daemon.resolve()), "--authority", str(args.authority.resolve()),
                             "--parent-namespaces", *(str(parent) for parent in parents))
        if args.behind_gateways:
            command += ("--behind-gateways",)
        if args.group_check:
            command += ("--group-check",)
        if args.partition_check:
            command += ("--partition-check",)
        if args.https_status:
            command += ("--https-status",)
        if args.status_expiry_check:
            command += ("--status-expiry-check",)
        if args.checkpoint_check:
            command += ("--checkpoint-check",)
        if args.scheduled_checkpoint_check:
            command += ("--scheduled-checkpoint-check",)
        os.execvp("unshare", command)
    for name, fd in zip(("net", "mnt"), args.parent_namespaces, strict=True):
        parent = os.readlink(f"/proc/self/fd/{fd}")
        simplex.require(parent.startswith(f"{name}:[") and parent != os.readlink(f"/proc/self/ns/{name}"),
                        f"refusing to run outside a new {name} namespace")
        os.close(fd)

    with tempfile.TemporaryDirectory(prefix="prudent-simplex-native-") as temporary:
        directory = Path(temporary)
        try:
            result = conduct(directory, args.daemon, args.authority,
                             simplex.checked_assets(args.bin_dir), args.behind_gateways, args.group_check,
                             args.partition_check, args.https_status, args.checkpoint_check,
                             args.scheduled_checkpoint_check, args.status_expiry_check)
        except Exception:
            for log in sorted(directory.glob("node-*/daemon-*.log")):
                print(f"{log.relative_to(directory)}:\n{log.read_text()[-3000:]}", file=sys.stderr)
            raise
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
