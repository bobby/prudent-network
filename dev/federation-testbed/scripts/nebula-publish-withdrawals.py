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
    atomic_write_bytes, exclusive, fields, inventory, strict_map, validate_transition,
)

INVENTORY = Path(__file__).with_name("nebula-issuance-inventory.py")


def call(command, error_message, *, timeout=20, expected=(0,)):
    result = subprocess.run(command, capture_output=True, timeout=timeout)
    if result.returncode not in expected or len(result.stdout) > MAX_FILE_BYTES:
        raise ApplyError(error_message)
    return result.stdout


def reconcile(args):
    if args.enrollment_config is None:
        return None, False
    try:
        raw = call((args.prudent_meshd, "reconcile-nebula-withdrawal",
                    "--config", args.enrollment_config, "--deployment", args.deployment,
                    "--records-dir", args.enrollment_records_dir, "--spool", args.withdrawal_dir),
                   "could not reconcile the enrollment records", timeout=45)
        failures = {"invalid_records", "unavailable_buckets", "invalid_references",
                    "unavailable_refreshes", "invalid_catalogue_entries"}
        counters = failures | {"records_checked", "withdrawn_subjects"}
        flags = {"withdrawal_confirmed", "https_catalogue_unavailable"}
        report = fields(json.loads(raw, object_pairs_hook=strict_map), counters | flags)
        if any(type(report[key]) is not bool for key in flags) or any(
            type(report[key]) is not int or not 0 <= report[key] < 2**32 for key in counters
        ):
            raise ApplyError("invalid reconciliation result")
        return report, report["https_catalogue_unavailable"] or any(report[key] > 0 for key in failures)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        # A source failure does not invalidate markers already confirmed.
        return {"error": "reconciliation_failed"}, True


def inventory_command(args):
    return (sys.executable, "-B", INVENTORY, "--inventory", args.inventory,
            "--deployment", args.deployment)


def take_inventory(command, withdrawal_dir):
    spool_raw = call((*command, "withdraw-spool", "--directory", withdrawal_dir),
                     "could not retain the Prudent withdrawal marker spool", expected=(0, 2))
    spool = fields(json.loads(spool_raw, object_pairs_hook=strict_map),
                   {"valid_markers", "invalid_markers"})
    if any(type(value) is not int or not 0 <= value < 2**32 for value in spool.values()):
        raise ApplyError("invalid withdrawal marker scan result")
    raw = call((*command, "snapshot"), "could not read the withdrawal inventory")
    return inventory(json.loads(raw, object_pairs_hook=strict_map)), raw, spool


def publish(args):
    if args.keys_dir.resolve().is_relative_to(args.out.parent.resolve()):
        raise ApplyError("publisher keys belong outside the published directory")
    with exclusive(args.out.parent, allow_group_read=True):
        command = inventory_command(args)
        call((*command, "check-deployment"), "inventory deployment could not be verified")
        reconciliation, incomplete = reconcile(args)
        target, raw, spool = take_inventory(command, args.withdrawal_dir)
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
        report = {"published_generation": target["generation"], "changed": changed,
                  "withdrawn_subjects_without_records": missing, "marker_spool": spool}
        if reconciliation is not None:
            report["reconciliation"] = reconciliation
        print(json.dumps(report))
        return int(incomplete or missing > 0 or spool["invalid_markers"] > 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "withdrawal-dir", "prudent-meshd", "publisher", "keys-dir", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--deployment", required=True)
    parser.add_argument("--enrollment-config", type=Path)
    parser.add_argument("--enrollment-records-dir", type=Path)
    args = parser.parse_args()
    if (args.enrollment_config is None) != (args.enrollment_records_dir is None):
        parser.error("enrollment configuration and records directory must be supplied together")
    return publish(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ApplyError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        sys.exit("could not validate or publish the Nebula withdrawal snapshot")
