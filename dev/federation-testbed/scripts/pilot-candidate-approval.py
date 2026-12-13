#!/usr/bin/env python3
"""Check both Sites' candidate approvals and review the field observations."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from pilot_evidence import SHA256, InputError, invalid_constant, read_bounded, text_pattern, unique_object

MAX_CHECK_REPORT_BYTES = 64 * 1024


def candidate_binding(args):
    if not text_pattern(args.run_id, SHA256) or args.run_id == "0" * 64:
        raise InputError("invalid pilot run identifier")
    candidate = read_bounded(args.candidate_record)
    if not candidate:
        raise InputError("candidate record must be nonempty")
    binding = {
        "version": 1,
        "purpose": "two-site-pilot-candidate-approval",
        "run_id": args.run_id,
        "candidate_record_sha256": hashlib.sha256(candidate).hexdigest(),
        "delivery_plan_sha256": validated_plan_digest("delivery", args.delivery_plan),
        "withdrawal_plan_sha256": validated_plan_digest(
            "withdrawal", args.withdrawal_plan, "--issuance-roster", args.issuance_roster,
        ),
    }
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


def check_report(kind, measurement, *arguments, description=None):
    script = Path(__file__).with_name(f"check-pilot-{kind}.py")
    try:
        result = subprocess.run(
            (sys.executable, "-B", script, *arguments), capture_output=True, timeout=30,
        )
        if result.returncode not in (0, 1) or len(result.stdout) > MAX_CHECK_REPORT_BYTES:
            raise InputError("invalid checker result")
        report = json.loads(result.stdout, object_pairs_hook=unique_object, parse_constant=invalid_constant)
        if not isinstance(report, dict) or report.get("measurement") != measurement:
            raise InputError("unexpected checker report")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        subject = description or f"{kind} evidence with the approved files"
        raise InputError(f"unable to check {subject}") from error
    return result.returncode == 0, report


def validated_plan_digest(kind, path, *arguments):
    valid, report = check_report(
        kind, f"pilot-{kind}-plan", "--plan", path, "--validate-plan", *arguments,
        description=f"{kind} plan",
    )
    digest = report.get("plan_sha256")
    if not valid or not text_pattern(digest, SHA256):
        raise InputError(f"invalid {kind} plan validation result")
    return digest


def review_evidence(args, binding):
    common = ("--approval-sha256", binding["approval_sha256"])
    delivery_pass, delivery = check_report(
        "delivery", "foreground-pilot-delivery",
        "--plan", args.delivery_plan, "--approved-plan-sha256", binding["delivery_plan_sha256"],
        "--results", args.delivery_results, *common,
    )
    withdrawal_pass, withdrawal = check_report(
        "withdrawal", "observed-pilot-withdrawal",
        "--plan", args.withdrawal_plan, "--approved-plan-sha256", binding["withdrawal_plan_sha256"],
        "--results", args.withdrawal_results, *common,
        "--issuance-roster", args.issuance_roster, "--snapshot", args.snapshot,
        "--publisher", args.publisher, "--prudent-meshd", args.prudent_meshd,
        "--receipt-directory", args.receipt_directory,
    )
    passed = delivery_pass and withdrawal_pass
    return (0 if passed else 1), {
        "version": 1,
        "measurement": "jointly-approved-pilot-evidence",
        "delivery_and_withdrawal_checks_pass": passed,
        "delivery": delivery,
        "withdrawal": withdrawal,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    files = argparse.ArgumentParser(add_help=False)
    files.add_argument("--run-id", required=True)
    files.add_argument("--candidate-record", type=Path, required=True)
    files.add_argument("--delivery-plan", type=Path, required=True)
    files.add_argument("--withdrawal-plan", type=Path, required=True)
    files.add_argument("--issuance-roster", type=Path, required=True)
    commands.add_parser("prepare", parents=[files], help="compute the digest to review at both Sites")
    approvals = argparse.ArgumentParser(add_help=False)
    approvals.add_argument("--site-a-approved-sha256", required=True)
    approvals.add_argument("--site-b-approved-sha256", required=True)
    commands.add_parser("verify", parents=[files, approvals], help="check independently recorded approvals")
    review = commands.add_parser("review", parents=[files, approvals],
                                 help="check delivery and withdrawal evidence for the approved run")
    for name in ("delivery-results", "withdrawal-results", "snapshot", "publisher",
                 "prudent-meshd", "receipt-directory"):
        review.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        binding = candidate_binding(args)
        if args.command == "prepare":
            status, report = 0, binding
        else:
            verify_site_digests(args, binding)
            if args.command == "verify":
                status, report = 0, binding | {"matching_site_digests": 2}
            else:
                status, report = review_evidence(args, binding)
    except InputError as error:
        print(f"invalid pilot candidate approval: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return status


if __name__ == "__main__":
    sys.exit(main())
