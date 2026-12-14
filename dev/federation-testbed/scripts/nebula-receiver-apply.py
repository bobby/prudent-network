#!/usr/bin/env python3
"""Install a locally trusted Nebula inventory snapshot and acknowledge the reload."""

import argparse
from contextlib import ExitStack, closing
import http.client
import json
from pathlib import Path
import re
import signal
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from nebula_withdrawal_io import (
    ApplyError, FINGERPRINT, MAX_SIGNED_SNAPSHOT_BYTES, RECEIVER_LABEL,
    atomic_write, exclusive, fields, fingerprints, inventory, inventory_digest, load, publisher_identity,
    validate_collection_id, validate_transition, verified_snapshot,
)

VERSION = "1.12.0"
FRAGMENT_NAME = "90-prudent-withdrawals.yaml"
STATE_NAME = ".prudent-withdrawals.json"
FETCH_TIMEOUT_SECONDS = 15
EMPTY_STATE = {"target": None, "last_acknowledged_generation": None,
               "reload_pending": False, "source": None}


def read_state(path, *, required=False):
    try:
        value = load(path)
    except FileNotFoundError:
        if required:
            raise ApplyError("independent Nebula withdrawal state is missing") from None
        return None, None, False, None
    if value == EMPTY_STATE and value["reload_pending"] is False:
        return None, None, False, None
    if isinstance(value, dict) and set(value) == {"target", "last_acknowledged_generation", "reload_pending"}:
        value["source"] = "local"
    state = fields(value, {"target", "last_acknowledged_generation", "reload_pending", "source"})
    target = inventory(state["target"])
    acknowledged = state["last_acknowledged_generation"]
    if acknowledged is not None and (type(acknowledged) is not int
                                    or not 0 <= acknowledged <= target["generation"]):
        raise ApplyError("invalid receiver acknowledgement")
    pending = state["reload_pending"]
    if type(pending) is not bool or (not pending and acknowledged != target["generation"]):
        raise ApplyError("invalid receiver reload state")
    source = state["source"]
    if source != "local" and (not isinstance(source, str) or not FINGERPRINT.fullmatch(source)):
        raise ApplyError("invalid retained receiver source")
    return target, acknowledged, pending, source


def verify_snapshot(args):
    if args.operation == "apply":
        return inventory(load(args.snapshot)), "local"
    return verified_snapshot(
        args.prudent_meshd, args.snapshot, args.deployment, args.publisher,
        expected_sha256=getattr(args, "expected_sha256", None),
    )


def fetch_snapshot(args, destination):
    if any(ord(character) <= 32 or ord(character) >= 127 for character in args.url):
        raise ApplyError("invalid HTTPS withdrawal publisher URL")
    url = urlsplit(args.url)
    if url.scheme != "https" or not url.hostname or url.username is not None or "#" in args.url:
        raise ApplyError("invalid HTTPS withdrawal publisher URL")
    path = url.path or "/"
    if url.query:
        path += "?" + url.query

    def timed_out(_signal, _frame):
        raise TimeoutError("withdrawal fetch exceeded its deadline")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    context.load_verify_locations(cafile=args.transport_ca)
    context.load_cert_chain(certfile=args.client_cert, keyfile=args.client_key)
    previous_handler = signal.signal(signal.SIGALRM, timed_out)
    signal.setitimer(signal.ITIMER_REAL, FETCH_TIMEOUT_SECONDS)
    try:
        with closing(http.client.HTTPSConnection(url.hostname, port=url.port, context=context,
                                                timeout=FETCH_TIMEOUT_SECONDS)) as connection:
            connection.request("GET", path, headers={"Accept": "application/octet-stream", "Accept-Encoding": "identity"})
            with connection.getresponse() as response:
                lengths = [value for name, value in response.getheaders() if name.lower() == "content-length"]
                if (response.status != 200 or response.getheader("Transfer-Encoding") is not None
                        or response.getheader("Content-Encoding") not in (None, "identity")
                        or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,8}", lengths[0])):
                    raise ApplyError("invalid withdrawal publisher response")
                size = int(lengths[0])
                if not 0 < size <= MAX_SIGNED_SNAPSHOT_BYTES:
                    raise ApplyError("withdrawal publisher response exceeds size limit or is empty")
                artifact = response.read(size)
                if len(artifact) != size:
                    raise ApplyError("withdrawal publisher response was truncated")
        destination.write_bytes(artifact)
    except (OSError, http.client.HTTPException) as error:
        raise ApplyError("HTTPS withdrawal publisher transfer failed") from error
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)


def retained_fragment(path):
    try:
        fragment = load(path)
    except FileNotFoundError:
        return None
    pki = fields(fields(fragment, {"pki"})["pki"], {"blocklist", "disconnect_invalid"})
    if pki["disconnect_invalid"] is not True:
        raise ApplyError("invalid managed Nebula fragment")
    return fingerprints(pki["blocklist"])


def require_absent_state(state_path):
    try:
        state_path.lstat()
    except FileNotFoundError:
        pass
    else:
        raise ApplyError("independent Nebula withdrawal state already exists")


def initialize_continuity(config_dir, state_path):
    require_absent_state(state_path)
    target, acknowledged, pending, source = read_state(config_dir / STATE_NAME)
    fragment = retained_fragment(config_dir / FRAGMENT_NAME)
    if target is None:
        if fragment is not None:
            raise ApplyError("cannot initialize from a managed fragment without receiver state")
        atomic_write(state_path, EMPTY_STATE)
        return
    if fragment != target["pki"]["blocklist"] or pending:
        raise ApplyError("acknowledge the local withdrawal state before moving it")
    atomic_write(state_path, {"target": target, "last_acknowledged_generation": acknowledged,
                              "reload_pending": pending, "source": source})


def stage_snapshot(state_path, target, source):
    previous, acknowledged, pending, previous_source = read_state(state_path, required=True)
    if previous is not None:
        if previous != target or source != previous_source or acknowledged is not None or not pending:
            raise ApplyError("receiver already has independent withdrawal state")
        return
    atomic_write(state_path, {"target": target, "last_acknowledged_generation": None,
                              "reload_pending": True, "source": source})


def stage_recovery(config_dir, state_path, target, source, *, state_lost):
    if state_lost:
        require_absent_state(state_path)
        if target["withdrawn_subjects_without_records"]:
            raise ApplyError("missing receiver state requires a complete approved withdrawal snapshot")
        previous, _, _, previous_source = read_state(config_dir / STATE_NAME)
    else:
        previous, _, _, previous_source = read_state(state_path, required=True)
        if previous is None:
            raise ApplyError("stage an initial signed withdrawal snapshot before recovering receiver state")
    if previous is not None and previous_source != source:
        raise ApplyError("withdrawal source differs from the retained publisher and deployment")
    validate_transition(previous, target)
    fragment = retained_fragment(config_dir / FRAGMENT_NAME)
    if fragment is not None and not set(fragment).issubset(target["pki"]["blocklist"]):
        raise ApplyError("managed Nebula fragment conflicts with the approved recovery snapshot")
    atomic_write(state_path, {"target": target, "last_acknowledged_generation": None,
                              "reload_pending": True, "source": source})


def prepare_start(config_dir, state_path):
    target, acknowledged, pending, source = read_state(state_path, required=True)
    if target is None:
        raise ApplyError("stage an approved signed withdrawal snapshot before starting Nebula")
    fragment_path = config_dir / FRAGMENT_NAME
    current = retained_fragment(fragment_path)
    blocklist = target["pki"]["blocklist"]
    if current is not None and not set(current).issubset(blocklist):
        raise ApplyError("managed Nebula fragment conflicts with independent receiver state")
    if not pending:
        # The next process must acknowledge the retained target even if the fragment matches.
        atomic_write(state_path, {"target": target, "last_acknowledged_generation": acknowledged,
                                  "reload_pending": True, "source": source})
    if current != blocklist:
        atomic_write(fragment_path, {"pki": {"blocklist": blocklist, "disconnect_invalid": True}})


def reload_receiver(executable, config_dir):
    command = (executable, "ctl", "-config", config_dir, "reload", "-json")
    reply = subprocess.run(command, capture_output=True, timeout=8)
    if reply.returncode != 0:
        raise ApplyError("Nebula reload was not acknowledged")
    result = json.loads(reply.stdout)
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise ApplyError("Nebula reload was not acknowledged")


def apply_snapshot(args, state_path, target, source):
    version = subprocess.check_output((args.nebula, "-version"), timeout=8).strip()
    if version != f"Version: {VERSION}".encode():
        raise ApplyError(f"expected Nebula {VERSION}")
    previous, acknowledged, _, previous_source = read_state(
        state_path, required=args.continuity_dir is not None,
    )
    if args.continuity_dir is not None and previous is None:
        raise ApplyError("stage an approved signed withdrawal snapshot before applying updates")
    if previous_source not in (None, "local", source):
        raise ApplyError("withdrawal source differs from the retained publisher and deployment")
    validate_transition(previous, target)
    blocklist = target["pki"]["blocklist"]
    fragment_path = args.config_dir / FRAGMENT_NAME
    fragment = retained_fragment(fragment_path)
    if fragment is not None and (previous is None or not set(fragment).issubset(blocklist)):
        raise ApplyError("managed Nebula fragment conflicts with the receiver state")

    state = {"target": target, "last_acknowledged_generation": acknowledged,
             "reload_pending": True, "source": source}
    atomic_write(state_path, state)
    atomic_write(fragment_path, {"pki": {"blocklist": blocklist, "disconnect_invalid": True}})
    reload_receiver(args.nebula, args.config_dir)
    state["last_acknowledged_generation"] = target["generation"]
    state["reload_pending"] = False
    atomic_write(state_path, state)
    return target, target["generation"], False


def retry_retained_reload(args, state_path):
    target, _, pending, source = read_state(state_path, required=True)
    if not pending:
        return
    _, expected_source = publisher_identity(args.deployment, args.publisher)
    if source != expected_source:
        raise ApplyError("withdrawal source differs from the retained publisher and deployment")
    apply_snapshot(args, state_path, target, source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, required=True)
    parser.add_argument("--continuity-dir", type=Path)
    commands = parser.add_subparsers(dest="operation", required=True)
    apply = commands.add_parser("apply")
    apply.add_argument("--nebula", type=Path, required=True)
    apply.add_argument("--snapshot", type=Path, required=True)
    signed = commands.add_parser("apply-signed")
    stage = commands.add_parser("stage-signed")
    recover = commands.add_parser("recover-signed", help="stage approved state before restarting a restored receiver")
    recover.add_argument("--state-lost", action="store_true", help="recover only when the independent state file is absent")
    for operation in (stage, recover):
        operation.add_argument("--expected-sha256", required=True)
    for operation in (signed, stage, recover):
        operation.add_argument("--snapshot", type=Path, required=True)
    sync = commands.add_parser("sync-signed")
    sync.add_argument("--url", required=True)
    for name in ("transport-ca", "client-cert", "client-key"):
        sync.add_argument(f"--{name}", type=Path, required=True)
    for operation in (signed, sync):
        operation.add_argument("--nebula", type=Path, required=True)
    for operation in (signed, sync, stage, recover):
        for name in ("prudent-meshd", "publisher"):
            operation.add_argument(f"--{name}", type=Path, required=True)
        operation.add_argument("--deployment", required=True)
    status = commands.add_parser("status")
    status.add_argument("--receipt", metavar="RECEIVER_LABEL")
    status.add_argument("--collection-id")
    commands.add_parser("init-continuity")
    commands.add_parser("prepare-start")
    args = parser.parse_args()
    if args.operation in ("init-continuity", "prepare-start", "stage-signed", "recover-signed") and args.continuity_dir is None:
        parser.error(f"{args.operation} requires --continuity-dir")
    if args.operation == "status":
        if args.receipt is not None:
            if args.continuity_dir is None:
                raise ApplyError("receiver receipts require independent withdrawal state")
            if not RECEIVER_LABEL.fullmatch(args.receipt):
                raise ApplyError("invalid receiver label")
            validate_collection_id(args.collection_id)
        elif args.collection_id is not None:
            parser.error("--collection-id requires --receipt")
    state_dir = args.config_dir
    if args.continuity_dir is not None:
        state_dir = args.continuity_dir
        if state_dir.resolve().is_relative_to(args.config_dir.resolve()):
            raise ApplyError("independent withdrawal state must be outside the Nebula config directory")
    transfer_failure = None
    if args.operation == "sync-signed":
        with tempfile.TemporaryDirectory() as directory:
            args.snapshot = Path(directory) / "withdrawals.cose"
            try:
                fetch_snapshot(args, args.snapshot)
            except ApplyError as error:
                transfer_failure = error
            else:
                target, source = verify_snapshot(args)
    elif args.operation in ("apply", "apply-signed", "stage-signed", "recover-signed"):
        target, source = verify_snapshot(args)
    with ExitStack() as locks:
        for path in sorted({state_dir, args.config_dir}, key=lambda path: path.resolve()):
            locks.enter_context(exclusive(path))
        state_path = state_dir / STATE_NAME
        if transfer_failure is not None:
            if args.continuity_dir is not None:
                retry_retained_reload(args, state_path)
            raise transfer_failure
        if args.operation == "init-continuity":
            initialize_continuity(args.config_dir, state_path)
            return 0
        if args.operation == "prepare-start":
            prepare_start(args.config_dir, state_path)
            return 0
        if args.operation == "status":
            target, acknowledged, pending, source = read_state(
                state_path, required=args.continuity_dir is not None,
            )
            if target is not None and args.continuity_dir is not None:
                fragment = retained_fragment(args.config_dir / FRAGMENT_NAME)
                pending = pending or fragment != target["pki"]["blocklist"]
        elif args.operation in ("stage-signed", "recover-signed"):
            if args.operation == "stage-signed":
                stage_snapshot(state_path, target, source)
            else:
                stage_recovery(args.config_dir, state_path, target, source, state_lost=args.state_lost)
            acknowledged, pending = None, True
        else:
            target, acknowledged, pending = apply_snapshot(args, state_path, target, source)
        missing = target["withdrawn_subjects_without_records"] if target else 0
        report = {
            "target_generation": target["generation"] if target else None,
            "last_acknowledged_generation": acknowledged,
            "reload_pending": pending,
            "withdrawn_subjects_without_records": missing,
        }
        if args.operation == "status" and args.receipt is not None:
            report["receiver"] = args.receipt
            report["collection_id"] = args.collection_id
            report["inventory_sha256"] = inventory_digest(target) if target is not None else None
            report["publisher_deployment_sha256"] = source if source != "local" else None
        print(json.dumps(report))
        return int(args.operation != "status" and missing > 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ApplyError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError, http.client.HTTPException, ValueError, RecursionError):
        sys.exit("could not validate, persist or reload the Nebula receiver configuration")
