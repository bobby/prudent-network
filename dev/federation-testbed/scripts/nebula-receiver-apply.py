#!/usr/bin/env python3
"""Install a locally trusted Nebula inventory snapshot and acknowledge the reload."""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

VERSION = "1.12.0"
MAX_FINGERPRINTS = 65536
MAX_FILE_BYTES = 5 * 1024 * 1024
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


def apply_snapshot(args, state_path):
    version = subprocess.check_output((args.nebula, "-version"), timeout=8).strip()
    if version != f"Version: {VERSION}".encode():
        raise ApplyError(f"expected Nebula {VERSION}")
    previous, acknowledged, _, previous_source = read_state(state_path)
    target, source = verify_snapshot(args)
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
    for name in ("nebula", "snapshot", "prudent-meshd", "publisher"):
        signed.add_argument(f"--{name}", type=Path, required=True)
    signed.add_argument("--deployment", required=True)
    commands.add_parser("status")
    args = parser.parse_args()
    with exclusive(args.config_dir):
        state_path = args.config_dir / STATE_NAME
        if args.operation == "status":
            target, acknowledged, pending, _ = read_state(state_path)
        else:
            target, acknowledged, pending = apply_snapshot(args, state_path)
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
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        sys.exit("could not validate, persist or reload the Nebula receiver configuration")
