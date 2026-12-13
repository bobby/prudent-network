#!/usr/bin/env python3
"""Bind both Sites' recorded approvals to one pilot candidate and its plans."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

from pilot_evidence import SHA256, InputError, read_bounded, text_pattern


def candidate_binding(args):
    if not text_pattern(args.run_id, SHA256) or args.run_id == "0" * 64:
        raise InputError("invalid pilot run identifier")
    binding = {"version": 1, "purpose": "two-site-pilot-candidate-approval", "run_id": args.run_id}
    for name, path in (
        ("candidate_record", args.candidate_record),
        ("delivery_plan", args.delivery_plan),
        ("withdrawal_plan", args.withdrawal_plan),
    ):
        raw = read_bounded(path)
        if not raw:
            raise InputError("candidate record and plans must be nonempty")
        binding[f"{name}_sha256"] = hashlib.sha256(raw).hexdigest()
    encoded = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("ascii")
    binding["approval_sha256"] = hashlib.sha256(encoded).hexdigest()
    return binding


def verify_site_digests(args, binding):
    approvals = (args.site_a_approved_sha256, args.site_b_approved_sha256)
    if not all(text_pattern(approval, SHA256) for approval in approvals):
        raise InputError("invalid recorded Site approval digest")
    if approvals[0] != approvals[1]:
        raise InputError("the two recorded Site approvals differ")
    if approvals[0] != binding["approval_sha256"]:
        raise InputError("run, candidate record or plan differs from the jointly approved version")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    files = argparse.ArgumentParser(add_help=False)
    files.add_argument("--run-id", required=True)
    files.add_argument("--candidate-record", type=Path, required=True)
    files.add_argument("--delivery-plan", type=Path, required=True)
    files.add_argument("--withdrawal-plan", type=Path, required=True)
    commands.add_parser("prepare", parents=[files], help="compute the digest to review at both Sites")
    verify = commands.add_parser("verify", parents=[files], help="check independently recorded approvals")
    verify.add_argument("--site-a-approved-sha256", required=True)
    verify.add_argument("--site-b-approved-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        binding = candidate_binding(args)
        if args.command == "verify":
            verify_site_digests(args, binding)
            binding["matching_site_digests"] = 2
    except InputError as error:
        print(f"invalid pilot candidate approval: {error}", file=sys.stderr)
        return 2
    print(json.dumps(binding, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
