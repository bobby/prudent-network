"""Local artifact validation, persistence and locking for Nebula withdrawal tools."""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

MAX_FINGERPRINTS = 65536
MAX_RECONCILIATION_CREDENTIALS = 4096
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_SIGNED_SNAPSHOT_BYTES = MAX_FINGERPRINTS * 32 + 128 + 4096
FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
RECEIVER_LABEL = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
LOCK_NAME = ".prudent-withdrawals.lock"


class ApplyError(ValueError):
    pass


def validate_collection_id(value):
    if not re.fullmatch(r"[0-9a-f]{64}", value or ""):
        raise ApplyError("receipt collection ID must be 64 lowercase hex digits")


def strict_map(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ApplyError("duplicate field in withdrawal data")
    return result


def load(path, limit=MAX_FILE_BYTES):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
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


def inventory_digest(target):
    canonical = json.dumps(target, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def publisher_identity(deployment, publisher):
    if not FINGERPRINT.fullmatch(deployment):
        raise ApplyError("invalid configured deployment ID")
    with publisher.open("rb") as source:
        pin = source.read(16 * 1024 + 1)
    if not pin or len(pin) > 16 * 1024:
        raise ApplyError("invalid configured publisher pin size")
    return pin, hashlib.sha256(bytes.fromhex(deployment) + pin).hexdigest()


def verified_snapshot(executable, snapshot, deployment, publisher, *, expected_sha256=None):
    pin, source_hash = publisher_identity(deployment, publisher)
    with tempfile.TemporaryDirectory() as directory:
        pin_path = Path(directory) / "publisher.cbor"
        pin_path.write_bytes(pin)
        if expected_sha256 is not None:
            if not FINGERPRINT.fullmatch(expected_sha256):
                raise ApplyError("invalid expected withdrawal snapshot digest")
            with snapshot.open("rb") as artifact:
                data = artifact.read(MAX_SIGNED_SNAPSHOT_BYTES + 1)
            if not 0 < len(data) <= MAX_SIGNED_SNAPSHOT_BYTES:
                raise ApplyError("withdrawal snapshot exceeds size limit or is empty")
            if hashlib.sha256(data).hexdigest() != expected_sha256:
                raise ApplyError("withdrawal snapshot differs from the independently approved digest")
            snapshot = Path(directory) / "withdrawals.cose"
            snapshot.write_bytes(data)
        result = subprocess.run((executable, "verify-nebula-withdrawals", "--snapshot",
                                 snapshot, "--deployment", deployment, "--publisher", pin_path),
                                capture_output=True, timeout=12)
    if result.returncode != 0 or len(result.stdout) > MAX_FILE_BYTES:
        raise ApplyError("Nebula withdrawal signature or publisher binding failed")
    return inventory(json.loads(result.stdout, object_pairs_hook=strict_map)), source_hash


def atomic_write_bytes(path, data, mode=0o600):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            file.write(data)
            os.fchmod(file.fileno(), mode)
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


def atomic_write(path, value):
    data = (json.dumps(value, separators=(",", ":")) + "\n").encode()
    atomic_write_bytes(path, data)


@contextmanager
def exclusive(directory, *, allow_group_read=False):
    info = directory.lstat()
    forbidden = 0o027 if allow_group_read else 0o077
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & forbidden):
        raise ApplyError("withdrawal directory has unsafe ownership or permissions")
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


def validate_transition(previous, target):
    if previous is None:
        return
    if target["generation"] < previous["generation"]:
        raise ApplyError("inventory generation regressed")
    if (target["generation"] == previous["generation"] and target != previous):
        raise ApplyError("inventory conflicts with the retained generation")
    if not set(previous["pki"]["blocklist"]).issubset(target["pki"]["blocklist"]):
        raise ApplyError("inventory would remove a retained fingerprint")
