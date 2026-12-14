#!/usr/bin/env python3
"""Publish a signed Nebula inventory after consuming local Prudent withdrawal markers."""

import argparse
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from nebula_withdrawal_io import (
    ApplyError, FINGERPRINT, MAX_FILE_BYTES, MAX_RECONCILIATION_CREDENTIALS, MAX_SIGNED_SNAPSHOT_BYTES,
    atomic_write_bytes, exclusive, fields, inventory, strict_map, validate_transition, verified_snapshot,
)

INVENTORY = Path(__file__).with_name("nebula-issuance-inventory.py")


CREDENTIAL_ID = re.compile(r"[0-9a-f]{32}\Z")


def call(command, error_message, *, timeout=20, expected=(0,), input_bytes=None):
    result = subprocess.run(command, input=input_bytes, capture_output=True, timeout=timeout)
    if result.returncode not in expected or len(result.stdout) > MAX_FILE_BYTES:
        raise ApplyError(error_message)
    return result.stdout


def reconcile(args, expected):
    if args.enrollment_config is None:
        return None, False
    command = (args.prudent_meshd, "reconcile-nebula-withdrawal",
               "--config", args.enrollment_config, "--deployment", args.deployment,
               "--records-dir", args.enrollment_records_dir, "--spool", args.withdrawal_dir)
    if args.authority_time_socket is not None:
        command += ("--authority-time-socket", args.authority_time_socket)
    input_bytes = None
    if expected is not None:
        command += ("--check-inventory-roster",)
        input_bytes = json.dumps(sorted(expected), separators=(",", ":")).encode("ascii")
    try:
        raw = call(command, "could not reconcile the enrollment records", timeout=45,
                   input_bytes=input_bytes)
        failures = {"invalid_records", "unavailable_buckets", "invalid_references",
                    "unavailable_refreshes", "invalid_catalogue_entries"}
        if expected is not None:
            failures.add("missing_credentials")
        counters = failures | {"records_checked", "withdrawn_subjects"}
        flags = {"withdrawal_confirmed", "https_catalogue_unavailable", "authority_time_unavailable"}
        report = fields(json.loads(raw, object_pairs_hook=strict_map), counters | flags)
        if any(type(report[key]) is not bool for key in flags) or any(
            type(report[key]) is not int or not 0 <= report[key] < 2**32 for key in counters
        ):
            raise ApplyError("invalid reconciliation result")
        incomplete = (report["https_catalogue_unavailable"] or report["authority_time_unavailable"]
                      or any(report[key] > 0 for key in failures))
        return report, incomplete
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        # A source failure does not invalidate markers already confirmed.
        return {"error": "reconciliation_failed"}, True


def inventory_command(args):
    command = (sys.executable, "-B", INVENTORY, "--inventory", args.inventory,
               "--deployment", args.deployment)
    if args.authority_time_socket is not None:
        command += ("--authority-time-socket", args.authority_time_socket)
    return command


def inventory_roster(command):
    try:
        raw = call((*command, "reconciliation-roster"), "could not read the issuance roster")
        rows = json.loads(raw)
        if not isinstance(rows, list) or len(rows) > MAX_RECONCILIATION_CREDENTIALS:
            raise ApplyError("invalid reconciliation roster")
        roster = set()
        for row in rows:
            if (not isinstance(row, list) or len(row) != 2
                    or any(not isinstance(item, str) for item in row)
                    or not FINGERPRINT.fullmatch(row[0]) or not CREDENTIAL_ID.fullmatch(row[1])):
                raise ApplyError("invalid reconciliation credential")
            roster.add(tuple(row))
        if len(roster) != len(rows):
            raise ApplyError("duplicate reconciliation credential")
        return roster
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        # A roster failure makes coverage unknown. Existing denies can still publish.
        return None


def take_inventory(command, withdrawal_dir, reference_inventory, reference_sha256):
    spool_raw = call((*command, "withdraw-spool", "--directory", withdrawal_dir),
                     "could not retain the Prudent withdrawal marker spool", expected=(0, 2))
    spool = fields(json.loads(spool_raw, object_pairs_hook=strict_map),
                   {"valid_markers", "invalid_markers"})
    if any(type(value) is not int or not 0 <= value < 2**32 for value in spool.values()):
        raise ApplyError("invalid withdrawal marker scan result")
    snapshot = (*command, "snapshot")
    if reference_inventory is None:
        raw = call(snapshot, "could not read the withdrawal inventory")
    else:
        raw = call((*snapshot, "--reference", reference_inventory, "--reference-sha256", reference_sha256),
                   "could not verify the restored issuance inventory")
    return inventory(json.loads(raw, object_pairs_hook=strict_map)), raw, spool


def current_publication(args):
    try:
        metadata = args.out.lstat()
    except FileNotFoundError:
        if not args.initialize and args.recover_from is None:
            raise ApplyError(
                "withdrawal publication is missing; initialize the deployment or supply its approved recovery publication"
            )
        return None
    if args.initialize:
        raise ApplyError("withdrawal publication already exists")
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o027:
        raise ApplyError("unsafe existing withdrawal publication")
    raw = call((args.prudent_meshd, "verify-nebula-withdrawals", "--snapshot", args.out,
                "--deployment", args.deployment, "--publisher", args.publisher),
               "previous publication could not be verified")
    return inventory(json.loads(raw, object_pairs_hook=strict_map))


def publish(args):
    if args.keys_dir.resolve().is_relative_to(args.out.parent.resolve()):
        raise ApplyError("publisher keys belong outside the published directory")
    with exclusive(args.out.parent, allow_group_read=True):
        previous = current_publication(args)
        recovery = None
        if args.recover_from is not None:
            if args.reference_inventory.resolve().is_relative_to(args.out.parent.resolve()):
                raise ApplyError("reference inventory belongs outside the published directory")
            recovery, _ = verified_snapshot(
                args.prudent_meshd, args.recover_from, args.deployment, args.publisher,
                expected_sha256=args.expected_sha256,
            )
        command = inventory_command(args)
        call((*command, "check-deployment"), "inventory deployment could not be verified")
        expected = inventory_roster(command) if args.enrollment_config is not None else None
        reconciliation, incomplete = reconcile(args, expected)
        target, raw, spool = take_inventory(
            command, args.withdrawal_dir, args.reference_inventory, args.reference_inventory_sha256,
        )
        coverage = None
        if args.enrollment_config is not None:
            current = inventory_roster(command)
            unavailable = expected is None or current is None
            new_credentials = None if unavailable else len(current - expected)
            coverage = {"roster_unavailable": unavailable, "new_credentials": new_credentials}
            incomplete = incomplete or unavailable or new_credentials != 0
        validate_transition(previous, target)
        validate_transition(recovery, target)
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
            report["reconciliation_coverage"] = coverage
        print(json.dumps(report))
        return int(incomplete or missing > 0 or spool["invalid_markers"] > 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "withdrawal-dir", "prudent-meshd", "publisher", "keys-dir", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--initialize", action="store_true", help="create the first publication for a new deployment")
    mode.add_argument("--recover-from", type=Path, help="use the independently approved signed publication as a floor")
    parser.add_argument("--expected-sha256", help="approved digest of the recovery publication")
    parser.add_argument("--reference-inventory", type=Path, help="separately retained private issuance inventory")
    parser.add_argument("--reference-inventory-sha256", help="approved digest of the private reference backup")
    parser.add_argument("--deployment", required=True)
    parser.add_argument("--enrollment-config", type=Path)
    parser.add_argument("--enrollment-records-dir", type=Path)
    parser.add_argument("--authority-time-socket", type=Path,
                        default=os.environ.get("NEBULA_AUTHORITY_TIME_SOCKET"))
    args = parser.parse_args()
    recovery_inputs = (
        args.recover_from, args.expected_sha256, args.reference_inventory, args.reference_inventory_sha256,
    )
    if any(value is None for value in recovery_inputs) and any(value is not None for value in recovery_inputs):
        parser.error("supply both recovery references and their approved SHA-256 digests together")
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
