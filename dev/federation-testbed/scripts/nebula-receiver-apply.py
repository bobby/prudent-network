#!/usr/bin/env python3
"""Install a locally trusted Nebula inventory snapshot and acknowledge the reload."""

import argparse
from contextlib import closing, contextmanager
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

VERSION = "1.12.0"
MAX_FINGERPRINTS = 65536
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_SIGNED_SNAPSHOT_BYTES = MAX_FINGERPRINTS * 32 + 128 + 4096
FETCH_TIMEOUT_SECONDS = 15
FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
FRAGMENT_NAME = "90-prudent-withdrawals.yaml"
STATE_NAME = ".prudent-withdrawals.json"
LOCK_NAME = ".prudent-withdrawals.lock"


class ApplyError(ValueError):
    pass


def strict_map(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ApplyError("duplicate field in withdrawal data")
    return result


def load(path):
    with path.open("rb") as source:
        data = source.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ApplyError("withdrawal data exceeds size limit")
    return json.loads(data, object_pairs_hook=strict_map)


def fields(value, expected):
    if not isinstance(value, dict) or set(value) != expected:
        raise ApplyError("unexpected fields in withdrawal data")
    return value


def fingerprints(values):
    if not isinstance(values, list) or len(values) > MAX_FINGERPRINTS:
        raise ApplyError("invalid or oversized fingerprint list")
    if any(not isinstance(entry, str) or not FINGERPRINT.fullmatch(entry) for entry in values):
        raise ApplyError("invalid fingerprint")
    if values != sorted(set(values)):
        raise ApplyError("fingerprints must be sorted and unique")
    return values


def inventory(value):
    value = fields(value, {"generation", "pki", "withdrawn_subjects_without_records"})
    generation, missing = value["generation"], value["withdrawn_subjects_without_records"]
    if type(generation) is not int or not 0 <= generation < 2**63:
        raise ApplyError("invalid inventory generation")
    if type(missing) is not int or not 0 <= missing <= MAX_FINGERPRINTS:
        raise ApplyError("invalid missing issuance count")
    fingerprints(fields(value["pki"], {"blocklist"})["blocklist"])
    return value


def atomic_write(path, value):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(value, file, separators=(",", ":"))
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        temporary = None
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


@contextmanager
def exclusive(directory):
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise ApplyError("config directory must be private and owned by the operator")
    descriptor = os.open(directory / LOCK_NAME, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        lock = os.fstat(descriptor)
        if (not stat.S_ISREG(lock.st_mode) or lock.st_uid != os.geteuid()
                or lock.st_mode & 0o077 or lock.st_nlink != 1):
            raise ApplyError("invalid receiver lock file")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def read_state(path):
    try:
        value = load(path)
    except FileNotFoundError:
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
    if not FINGERPRINT.fullmatch(args.deployment):
        raise ApplyError("invalid configured deployment ID")
    with args.publisher.open("rb") as source:
        pin = source.read(16 * 1024 + 1)
    if not pin or len(pin) > 16 * 1024:
        raise ApplyError("invalid configured publisher pin size")
    source_hash = hashlib.sha256(bytes.fromhex(args.deployment) + pin).hexdigest()
    with tempfile.TemporaryDirectory() as directory:
        pin_path = Path(directory) / "publisher.cbor"
        pin_path.write_bytes(pin)
        result = subprocess.run((args.prudent_meshd, "verify-nebula-withdrawals", "--snapshot",
                                 args.snapshot, "--deployment", args.deployment, "--publisher", pin_path),
                                capture_output=True, timeout=12)
    if result.returncode != 0 or len(result.stdout) > MAX_FILE_BYTES:
        raise ApplyError("Nebula withdrawal signature or publisher binding failed")
    return inventory(json.loads(result.stdout, object_pairs_hook=strict_map)), source_hash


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


def validate_transition(previous, target):
    if previous is None:
        return
    if target["generation"] < previous["generation"]:
        raise ApplyError("inventory generation regressed")
    if (target["generation"] == previous["generation"] and target != previous):
        raise ApplyError("inventory conflicts with the retained generation")
    if not set(previous["pki"]["blocklist"]).issubset(target["pki"]["blocklist"]):
        raise ApplyError("inventory would remove a retained fingerprint")


def retained_fragment(path):
    try:
        fragment = load(path)
    except FileNotFoundError:
        return None
    pki = fields(fields(fragment, {"pki"})["pki"], {"blocklist", "disconnect_invalid"})
    if pki["disconnect_invalid"] is not True:
        raise ApplyError("invalid managed Nebula fragment")
    return fingerprints(pki["blocklist"])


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
    previous, acknowledged, _, previous_source = read_state(state_path)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, required=True)
    commands = parser.add_subparsers(dest="operation", required=True)
    apply = commands.add_parser("apply")
    apply.add_argument("--nebula", type=Path, required=True)
    apply.add_argument("--snapshot", type=Path, required=True)
    signed = commands.add_parser("apply-signed")
    signed.add_argument("--snapshot", type=Path, required=True)
    sync = commands.add_parser("sync-signed")
    sync.add_argument("--url", required=True)
    for name in ("transport-ca", "client-cert", "client-key"):
        sync.add_argument(f"--{name}", type=Path, required=True)
    for operation in (signed, sync):
        for name in ("nebula", "prudent-meshd", "publisher"):
            operation.add_argument(f"--{name}", type=Path, required=True)
        operation.add_argument("--deployment", required=True)
    commands.add_parser("status")
    args = parser.parse_args()
    if args.operation == "sync-signed":
        with tempfile.TemporaryDirectory() as directory:
            args.snapshot = Path(directory) / "withdrawals.cose"
            fetch_snapshot(args, args.snapshot)
            target, source = verify_snapshot(args)
    elif args.operation != "status":
        target, source = verify_snapshot(args)
    with exclusive(args.config_dir):
        state_path = args.config_dir / STATE_NAME
        if args.operation == "status":
            target, acknowledged, pending, _ = read_state(state_path)
        else:
            target, acknowledged, pending = apply_snapshot(args, state_path, target, source)
        missing = target["withdrawn_subjects_without_records"] if target else 0
        print(json.dumps({"target_generation": target["generation"] if target else None,
                          "last_acknowledged_generation": acknowledged,
                          "reload_pending": pending,
                          "withdrawn_subjects_without_records": missing}))
        return int(args.operation != "status" and missing > 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ApplyError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError, http.client.HTTPException, ValueError, RecursionError):
        sys.exit("could not validate, persist or reload the Nebula receiver configuration")
