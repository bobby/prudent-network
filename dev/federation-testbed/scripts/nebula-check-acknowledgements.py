#!/usr/bin/env python3
"""Compare receiver receipts with one authenticated Nebula withdrawal publication."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from nebula_withdrawal_io import (
    ApplyError, RECEIVER_LABEL, fields, inventory_digest, load, validate_collection_id, verified_snapshot,
)

MAX_RECEIVERS = 256
MAX_RECEIPT_BYTES = 4096
RECEIPT_FIELDS = {
    "target_generation", "last_acknowledged_generation", "reload_pending",
    "withdrawn_subjects_without_records", "inventory_sha256",
    "publisher_deployment_sha256", "receiver", "collection_id",
}


def receiver_paths(expected, receipt_args):
    if len(expected) > MAX_RECEIVERS or any(not RECEIVER_LABEL.fullmatch(label) for label in expected):
        raise ApplyError("invalid or oversized explicit receiver roster")
    if len(set(expected)) != len(expected):
        raise ApplyError("duplicate expected receiver")
    if len(receipt_args) > len(expected):
        raise ApplyError("too many receiver receipts")
    assigned = {}
    for entry in receipt_args:
        label, delimiter, path = entry.partition("=")
        if not delimiter or not path or label not in expected:
            raise ApplyError("receipt must be assigned to an expected receiver")
        if label in assigned:
            raise ApplyError("duplicate receipt for a receiver")
        assigned[label] = Path(path)
    return assigned


def evaluate_receipt(label, path, target, digest, binding, collection_id):
    if path is None:
        return "missing"
    try:
        receipt = fields(load(path, MAX_RECEIPT_BYTES), RECEIPT_FIELDS)
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError, RecursionError):
        return "invalid"
    target_generation = receipt["target_generation"]
    acknowledged = receipt["last_acknowledged_generation"]
    if ((target_generation is not None and type(target_generation) is not int)
            or (acknowledged is not None and type(acknowledged) is not int)
            or type(receipt["reload_pending"]) is not bool
            or type(receipt["withdrawn_subjects_without_records"]) is not int):
        return "invalid"
    if receipt["receiver"] != label:
        return "wrong_receiver"
    if receipt["collection_id"] != collection_id:
        return "wrong_collection"
    if receipt["publisher_deployment_sha256"] != binding:
        return "wrong_publisher_or_deployment"
    if target_generation != target["generation"] or receipt["inventory_sha256"] != digest:
        return "different_inventory"
    if receipt["withdrawn_subjects_without_records"] != 0:
        return "incomplete_inventory"
    if acknowledged != target_generation or receipt["reload_pending"]:
        return "reload_unconfirmed"
    return "acknowledged"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("snapshot", "publisher", "prudent-meshd"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--deployment", required=True)
    parser.add_argument("--collection-id", required=True)
    parser.add_argument("--expect-receiver", action="append", required=True, metavar="LABEL")
    parser.add_argument("--receipt", action="append", default=[], metavar="LABEL=FILE")
    args = parser.parse_args()

    validate_collection_id(args.collection_id)
    expected = sorted(args.expect_receiver)
    paths = receiver_paths(expected, args.receipt)
    target, binding = verified_snapshot(args.prudent_meshd, args.snapshot, args.deployment, args.publisher)
    digest = inventory_digest(target)
    outcomes = {
        label: evaluate_receipt(label, paths.get(label), target, digest, binding, args.collection_id)
        for label in expected
    }
    missing_records = target["withdrawn_subjects_without_records"]
    complete = missing_records == 0 and all(result == "acknowledged" for result in outcomes.values())
    print(json.dumps({
        "generation": target["generation"],
        "withdrawn_subjects_without_records": missing_records,
        "receivers": outcomes,
        "complete": complete,
    }))
    return 0 if complete else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ApplyError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        sys.exit("could not verify the Nebula withdrawal publication and receiver receipts")
