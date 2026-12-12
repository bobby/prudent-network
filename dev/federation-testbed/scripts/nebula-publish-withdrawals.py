#!/usr/bin/env python3
"""Publish a signed Nebula inventory after consuming local Prudent withdrawal markers."""

import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from nebula_withdrawal_io import (
    ApplyError, MAX_FILE_BYTES, MAX_SIGNED_SNAPSHOT_BYTES,
    atomic_write_bytes, exclusive, inventory, strict_map, validate_transition,
)

INVENTORY = Path(__file__).with_name("nebula-issuance-inventory.py")


def call(command, error_message):
    result = subprocess.run(command, capture_output=True, timeout=20)
    if result.returncode != 0 or len(result.stdout) > MAX_FILE_BYTES:
        raise ApplyError(error_message)
    return result.stdout


def take_inventory(args):
    inventory_command = (sys.executable, "-B", INVENTORY, "--inventory", args.inventory)
    call((*inventory_command, "withdraw-spool", "--directory", args.withdrawal_dir),
         "could not retain the Prudent withdrawal marker spool")
    raw = call((*inventory_command, "snapshot"), "could not read the withdrawal inventory")
    return inventory(json.loads(raw, object_pairs_hook=strict_map)), raw


def publish(args):
    if args.keys_dir.resolve().is_relative_to(args.out.parent.resolve()):
        raise ApplyError("publisher keys belong outside the published directory")
    with exclusive(args.out.parent, allow_group_read=True):
        target, raw = take_inventory(args)
        try:
            metadata = args.out.lstat()
        except FileNotFoundError:
            previous = None
        else:
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o027:
                raise ApplyError("unsafe existing withdrawal publication")
            previous_bytes = call((args.prudent_meshd, "verify-nebula-withdrawals", "--snapshot", args.out,
                                   "--deployment", args.deployment, "--publisher", args.publisher),
                                  "previous publication could not be verified")
            previous = inventory(json.loads(previous_bytes, object_pairs_hook=strict_map))
        validate_transition(previous, target)
        changed = previous != target
        if changed:
            with tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / "inventory.json"
                source.write_bytes(raw)
                signed = Path(directory) / "inventory.cose"
                call((args.prudent_meshd, "sign-nebula-withdrawals", "--snapshot", source,
                      "--deployment", args.deployment, "--publisher", args.publisher,
                      "--keys-dir", args.keys_dir, "--out", signed),
                     "could not sign the withdrawal publication")
                with signed.open("rb") as artifact:
                    payload = artifact.read(MAX_SIGNED_SNAPSHOT_BYTES + 1)
                if not 0 < len(payload) <= MAX_SIGNED_SNAPSHOT_BYTES:
                    raise ApplyError("signed publication exceeds size limit or is empty")
                atomic_write_bytes(args.out, payload, mode=0o640)
        missing = target["withdrawn_subjects_without_records"]
        print(json.dumps({"published_generation": target["generation"], "changed": changed,
                          "withdrawn_subjects_without_records": missing}))
        return int(missing > 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "withdrawal-dir", "prudent-meshd", "publisher", "keys-dir", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--deployment", required=True)
    return publish(parser.parse_args())


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ApplyError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        sys.exit("could not validate or publish the Nebula withdrawal snapshot")
