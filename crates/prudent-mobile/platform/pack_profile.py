"""Copy the approved mobile wallet profile into the APK asset staging directory."""

import json
from pathlib import Path
import re
import sys

PROFILE_ENTRIES = {
    "issuer_did", "issuer_url", "required_capability", "status_history_id",
    "log_origin", "log_verifier_key", "log_tiles_url", "status_max_age_ms",
}
KEY_SIZES = {
    "site-ed25519.pub": 32,
    "site-mldsa.pub": 1312,
    "site-x25519.pub": 32,
    "site-mlkem.pub": 1184,
}
SIZE_BOUNDS = {
    "site.json": 8192,
    "issuer-tls-root.der": 16 * 1024,
    "status-tls-root.der": 16 * 1024,
    "log-tls-root.der": 16 * 1024,
    "status-catalogue.cbor": 8 * 1024 * 1024,
    "status-history.sqlite": 64 * 1024 * 1024,
    "checkpoint.sqlite": 64 * 1024 * 1024,
}


def unique_entries(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("wallet profile contains duplicate JSON entries")
        values[key] = value
    return values


def copy_profile(deployment, source, output):
    if not re.fullmatch(r"[0-9a-f]{64}", deployment):
        raise ValueError("deployment ID must be 64 lowercase hexadecimal characters")
    for name in ("status-history.sqlite", "checkpoint.sqlite"):
        if (source / f"{name}-wal").exists() or (source / f"{name}-shm").exists():
            raise ValueError(f"close {name} before packaging its database")
    wallet = output / "wallet"
    wallet.mkdir()
    for name, limit in (KEY_SIZES | SIZE_BOUNDS).items():
        with (source / name).open("rb") as stream:
            data = stream.read(limit + 1)
        if not data or len(data) > limit or (name in KEY_SIZES and len(data) != limit):
            raise ValueError(f"invalid size for {name}")
        if name == "site.json":
            metadata = json.loads(data.decode(), object_pairs_hook=unique_entries)
            if not isinstance(metadata, dict) or set(metadata) != PROFILE_ENTRIES:
                raise ValueError("wallet profile has unexpected or missing JSON fields")
            age = metadata.pop("status_max_age_ms")
            if type(age) is not int or not 1 <= age <= 86_400_000:
                raise ValueError("status_max_age_ms must be an integer from 1 to 86400000")
            if any(not isinstance(value, str) or not value for value in metadata.values()):
                raise ValueError("wallet profile fields must be nonempty strings")
            if not re.fullmatch(r"[0-9a-f]{64}", metadata["status_history_id"]):
                raise ValueError("invalid status history ID")
        (wallet / name).write_bytes(data)
    (output / "deployment-id").write_bytes(bytes.fromhex(deployment))


if __name__ == "__main__":
    try:
        copy_profile(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Could not package the approved wallet profile: {exc}") from None
