#!/usr/bin/env python3
"""Check observed traffic denial and receiver receipts against the approved withdrawal plan."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys

from nebula_withdrawal_io import fields, inventory_digest, load, verified_snapshot
from nebula_withdrawal_io import fingerprints as validated_fingerprints
from pilot_evidence import (
    EVIDENCE, SHA256, InputError, approved_inputs, approved_plan, bounded_list, duration,
    object_fields, observation_worksheet, read_json, text_pattern, version_one,
)

LIVE = ("ordinary", "delayed-apply", "failed-apply")
RECOVERY = ("restart", "older-restore")
CASES = LIVE + RECOVERY
PATHS = ("ipv4-tcp", "ipv4-udp", "ipv6-tcp", "ipv6-udp")
RECEIVER = re.compile(r"[ab]-r[0-9]{2}")
CREDENTIAL = re.compile(r"cred-[0-9]{2}")
MAX_RECEIVERS = 64
MAX_CREDENTIALS = 16
MAX_RECEIPT_BYTES = 4096
# At most 64 receivers × 16 credentials × 5 cases × 4 paths.
MAX_RESULTS_BYTES = 16 * 1024 * 1024
ROW_FIELDS = {"receiver", "credential", "case", "path", "outcome"}

RECEIPT_FIELDS = {
    "receiver", "collection_id", "target_generation", "last_acknowledged_generation",
    "reload_pending", "withdrawn_subjects_without_records", "inventory_sha256",
    "publisher_deployment_sha256",
}


def expected_checks(plan):
    object_fields(plan, {"version", "receivers", "credentials", "limits", "deployment",
                         "publisher_deployment_sha256", "receipt_collections", "issuance_baseline"},
                  "withdrawal plan")
    if not version_one(plan["version"]):
        raise InputError("unsupported withdrawal plan version")
    if (not all(text_pattern(plan[key], SHA256) for key in ("deployment", "publisher_deployment_sha256"))
            or plan["deployment"] == "00" * 32):
        raise InputError("invalid approved deployment or publisher binding")
    collections = plan["receipt_collections"]
    object_fields(collections, set(CASES), "receipt collections")
    if (not all(text_pattern(value, SHA256) for value in collections.values())
            or len(set(collections.values())) != len(CASES)):
        raise InputError("approve a distinct receipt collection ID for each case")
    credentials = {}
    for row in bounded_list(plan["credentials"], MAX_CREDENTIALS, "credential"):
        object_fields(row, {"id", "fingerprint"}, "credential")
        if (not text_pattern(row["id"], CREDENTIAL) or row["id"] in credentials
                or not text_pattern(row["fingerprint"], SHA256)):
            raise InputError("invalid credential label or fingerprint")
        credentials[row["id"]] = row["fingerprint"]
    fingerprints = set(credentials.values())
    if len(credentials) < 2 or len(fingerprints) != len(credentials):
        raise InputError("list each distinct issued credential, including original and renewal")
    limits = plan["limits"]
    object_fields(limits, set(CASES), "case limits")
    for limit in limits.values():
        object_fields(limit, {"deadline_ms", "watch_ms"}, "case limit")
        if not all(duration(value, minimum=1) for value in limit.values()):
            raise InputError("case limits must be positive milliseconds")
    receivers = {}
    for row in bounded_list(plan["receivers"], MAX_RECEIVERS, "receiver"):
        object_fields(row, {"id", "cases", "paths"}, "receiver")
        label = row["id"]
        cases = bounded_list(row["cases"], len(CASES), "receiver case")
        if (not text_pattern(label, RECEIVER) or label in receivers
                or any(not isinstance(case, str) or case not in CASES for case in cases)
                or len(set(cases)) != len(cases) or "ordinary" not in cases):
            raise InputError("invalid or duplicate receiver or receiver case")
        paths = bounded_list(row["paths"], len(PATHS), "receiver path")
        if (not paths or any(not isinstance(path, str) or path not in PATHS for path in paths)
                or len(set(paths)) != len(paths)):
            raise InputError("invalid or duplicate receiver path")
        receivers[label] = (set(cases), paths)
    if {label[0] for label in receivers} != {"a", "b"}:
        raise InputError("include the expected receivers at both Sites")
    if not any(set(LIVE + ("restart",)) <= cases for cases, _ in receivers.values()):
        raise InputError("plan delayed apply, failed apply and restart for one receiver")
    if not any("older-restore" in cases for cases, _ in receivers.values()):
        raise InputError("include restoration from older receiver state")
    checks = {
        (receiver, credential, case, path)
        for receiver, (cases, paths) in receivers.items()
        for credential in credentials
        for case in cases
        for path in paths
    }
    receipt_roster = {
        case: [receiver for receiver, (cases, _) in receivers.items() if case in cases]
        for case in CASES
    }
    return checks, fingerprints, receipt_roster


def verify_issuance_roster(path, plan, planned_fingerprints):
    baseline = plan["issuance_baseline"]
    object_fields(baseline, {"roster_sha256", "subject", "earliest_baseline_ms"}, "issuance baseline")
    cutoff = baseline["earliest_baseline_ms"]
    if (not all(text_pattern(baseline[key], SHA256) for key in ("roster_sha256", "subject"))
            or not duration(cutoff, minimum=1) or cutoff >= 2**63):
        raise InputError("invalid approved issuance baseline")
    raw, roster = read_json(path, max_bytes=MAX_RECEIPT_BYTES)
    if hashlib.sha256(raw).hexdigest() != baseline["roster_sha256"]:
        raise InputError("credential roster differs from the approved digest")
    object_fields(roster, {"version", "deployment", "subject", "earliest_baseline_ms",
                          "inventory_sha256", "generation", "fingerprints"}, "credential roster")
    if (not version_one(roster["version"])
            or roster["deployment"] != plan["deployment"] or roster["subject"] != baseline["subject"]
            or type(roster["earliest_baseline_ms"]) is not int or roster["earliest_baseline_ms"] != cutoff
            or not text_pattern(roster["inventory_sha256"], SHA256)
            or not duration(roster["generation"]) or roster["generation"] >= 2**63):
        raise InputError("credential roster differs from the approved issuance scope")
    try:
        values = bounded_list(roster["fingerprints"], MAX_CREDENTIALS, "roster credential")
        fingerprints = validated_fingerprints(values)
    except ValueError as error:
        raise InputError("invalid credential roster fingerprints") from error
    if set(fingerprints) != planned_fingerprints:
        raise InputError("planned credentials differ from the approved issuance roster")
    return roster["generation"]


def verify_publication(args, plan, results, baseline_generation):
    digest = results["withdrawal_snapshot_sha256"]
    generation = results["withdrawal_generation"]
    if not text_pattern(digest, SHA256) or not duration(generation, minimum=1):
        raise InputError("invalid withdrawal publication reference")
    try:
        target, binding = verified_snapshot(
            args.prudent_meshd, args.snapshot, plan["deployment"], args.publisher,
            expected_sha256=digest,
        )
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        raise InputError("unable to verify the retained signed withdrawal publication") from error
    if binding != plan["publisher_deployment_sha256"]:
        raise InputError("withdrawal publication differs from the approved publisher binding")
    if target["generation"] != generation:
        raise InputError("observations refer to a different withdrawal generation")
    if generation <= baseline_generation:
        raise InputError("withdrawal publication does not advance the approved issuance baseline")
    return target


def receipt_outcome(path, receiver, collection, expected):
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return "invalid"
        receipt = fields(load(path, MAX_RECEIPT_BYTES), RECEIPT_FIELDS)
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError, RecursionError):
        return "invalid"
    if (
        not text_pattern(receipt["receiver"], RECEIVER)
        or not text_pattern(receipt["collection_id"], SHA256)
        or type(receipt["reload_pending"]) is not bool
        or not duration(receipt["withdrawn_subjects_without_records"])
        or any(receipt[key] is not None and not duration(receipt[key])
               for key in ("target_generation", "last_acknowledged_generation"))
        or any(receipt[key] is not None and not text_pattern(receipt[key], SHA256)
               for key in ("inventory_sha256", "publisher_deployment_sha256"))
    ):
        return "invalid"
    if receipt["collection_id"] != collection:
        return "wrong-collection"
    if receipt["receiver"] != receiver or any(receipt[key] != value for key, value in expected.items()):
        return "mismatch"
    if receipt["reload_pending"] or receipt["last_acknowledged_generation"] != expected["target_generation"]:
        return "unconfirmed"
    return "acknowledged"


def observation(row, limit, generation):
    outcome = row["outcome"]
    fields = ROW_FIELDS | {"evidence"}
    if outcome in ("failed", "missing"):
        object_fields(row, fields, "incomplete observation")
        if outcome == "missing" and row["evidence"] is None:
            return outcome, None
        if not text_pattern(row["evidence"], EVIDENCE):
            raise InputError("invalid restricted evidence reference")
        return outcome, None
    if outcome != "observed":
        raise InputError("unsupported withdrawal outcome")
    denial_times = {"fresh_denial_ms"}
    if row["case"] in LIVE and row["path"].endswith("-tcp"):
        denial_times.add("established_denial_ms")
    times = denial_times | {"watch_started_ms", "sustained_ms", "apply_ms", "credential_valid_for_ms"}
    object_fields(row, fields | times | {"baseline_allowed", "control_delivered_ms", "applied_generation"},
                  "withdrawal observation")
    control = row["control_delivered_ms"]
    if (not text_pattern(row["evidence"], EVIDENCE)
            or type(row["baseline_allowed"]) is not bool
            or (control is not None and not duration(control))
            or not duration(row["applied_generation"], minimum=1)
            or not all(duration(row[key]) for key in times)):
        raise InputError("invalid timing, generation, control or restricted evidence reference")
    if row["applied_generation"] != generation:
        return "wrong-generation", None
    if not row["baseline_allowed"]:
        return "baseline-failed", None
    if control is None:
        return "control-failed", None
    if row["sustained_ms"] < limit["watch_ms"]:
        return "short-watch", None
    watch_start = row["watch_started_ms"]
    if watch_start < max(row[key] for key in denial_times):
        return "early-watch", None
    if watch_start < row["apply_ms"]:
        return "watch-before-apply", None
    watch_end = watch_start + row["sustained_ms"]
    if watch_end >= row["credential_valid_for_ms"]:
        return "credential-expiry", None
    if not watch_start <= control <= watch_end:
        return "control-outside-watch", None
    if control > limit["deadline_ms"]:
        return "late", None
    return "pass", (control, row["apply_ms"])


def summarize(args):
    plan, results = approved_inputs(
        args.plan, args.results, args.approved_plan_sha256, args.approval_sha256,
        {"withdrawal_generation", "withdrawal_snapshot_sha256"},
        max_results_bytes=MAX_RESULTS_BYTES,
    )
    expected, fingerprints, receipt_roster = expected_checks(plan)
    baseline_generation = verify_issuance_roster(args.issuance_roster, plan, fingerprints)
    target = verify_publication(args, plan, results, baseline_generation)
    generation = target["generation"]
    missing_records = target["withdrawn_subjects_without_records"]
    publication = {
        "missing_fingerprints": len(fingerprints.difference(target["pki"]["blocklist"])),
        "withdrawn_subjects_without_records": missing_records,
    }
    expected_receipt = {
        "target_generation": generation,
        "withdrawn_subjects_without_records": missing_records,
        "inventory_sha256": inventory_digest(target),
        "publisher_deployment_sha256": plan["publisher_deployment_sha256"],
    }
    outcomes = {}
    for row in bounded_list(results["observations"], len(expected), "withdrawal observation"):
        if not isinstance(row, dict) or not ROW_FIELDS <= row.keys():
            raise InputError("invalid withdrawal observation")
        key = row["receiver"], row["credential"], row["case"], row["path"]
        if not all(isinstance(item, str) for item in key) or key not in expected or key in outcomes:
            raise InputError("unplanned or duplicate observation")
        outcomes[key] = observation(row, plan["limits"][row["case"]], generation)

    cases = {}
    for case in CASES:
        findings = [(key[3], *outcomes.get(key, ("missing", None))) for key in expected if key[2] == case]
        counts = Counter(outcome for _, outcome, _ in findings)
        path_expected = Counter(path for path, _, _ in findings)
        path_passed = Counter(path for path, outcome, _ in findings if outcome == "pass")
        labels = receipt_roster[case]
        receipts = Counter(
            receipt_outcome(args.receipt_directory / f"{case}-{label}.json", label,
                            plan["receipt_collections"][case], expected_receipt)
            for label in labels
        )
        complete = counts["pass"] == len(findings) and receipts["acknowledged"] == len(labels)
        cases[case] = {
            "expected": len(findings),
            **{name: counts[name] for name in (
                "pass", "missing", "failed", "wrong-generation", "baseline-failed", "control-failed",
                "short-watch", "early-watch", "credential-expiry", "watch-before-apply",
                "control-outside-watch", "late",
            )},
            "paths": {
                path: {"expected": path_expected[path], "pass": path_passed[path]}
                for path in PATHS if path in path_expected
            },
            "receipts": {
                "expected": len(labels),
                **{name: receipts[name] for name in (
                    "acknowledged", "missing", "wrong-collection", "mismatch", "invalid", "unconfirmed",
                )},
            },
            "max_denial_ms": max(times[0] for _, _, times in findings) if complete else None,
            "max_apply_ms": max(times[1] for _, _, times in findings) if complete else None,
        }
    return {
        "version": 1,
        "measurement": "observed-pilot-withdrawal",
        **({"verified_rollout_reference": {"generation": generation,
                                          "inventory_sha256": expected_receipt["inventory_sha256"]}}
           if args.include_rollout_reference else {}),
        "publication": publication,
        "cases": cases,
        "withdrawal_checks_pass": (
            not any(publication.values())
            and all(
                case["pass"] == case["expected"]
                and case["receipts"]["acknowledged"] == case["receipts"]["expected"]
                for case in cases.values()
            )
        ),
    }


def worksheet(args):
    plan = approved_plan(args.plan, args.approved_plan_sha256, args.approval_sha256)
    checks, fingerprints, _ = expected_checks(plan)
    verify_issuance_roster(args.issuance_roster, plan, fingerprints)
    by_case = sorted((case, receiver, credential, path) for receiver, credential, case, path in checks)
    rows = ({"receiver": receiver, "credential": credential, "case": case, "path": path}
            for case, receiver, credential, path in by_case)
    return observation_worksheet(args.approved_plan_sha256, args.approval_sha256, rows) | {
        "withdrawal_generation": None, "withdrawal_snapshot_sha256": None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approved-plan-sha256")
    parser.add_argument("--approval-sha256")
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--results", type=Path)
    output.add_argument("--validate-plan", action="store_true", help="validate a plan before approval")
    output.add_argument("--worksheet", action="store_true", help="list planned observations as missing")
    parser.add_argument("--issuance-roster", type=Path, required=True)
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--publisher", type=Path)
    parser.add_argument("--prudent-meshd", type=Path)
    parser.add_argument("--receipt-directory", type=Path)
    parser.add_argument("--include-rollout-reference", action="store_true",
                        help="include the private verified publication reference for joint review")
    args = parser.parse_args()
    verification = (args.snapshot, args.publisher, args.prudent_meshd, args.receipt_directory)
    approvals = (args.approved_plan_sha256, args.approval_sha256)
    if args.include_rollout_reference and args.results is None:
        parser.error("--include-rollout-reference requires --results")
    if args.validate_plan:
        if any(option is not None for option in (*verification, *approvals)):
            parser.error("--validate-plan uses the plan and issuance roster")
    elif any(option is None for option in approvals):
        parser.error("--worksheet and --results require both approval digests")
    if args.worksheet and any(option is not None for option in verification):
        parser.error("--worksheet uses the approved plan and issuance roster")
    if args.results is not None and any(option is None for option in verification):
        parser.error("--results requires --snapshot, --publisher, --prudent-meshd and --receipt-directory")
    try:
        if args.validate_plan:
            raw, plan = read_json(args.plan)
            _, fingerprints, _ = expected_checks(plan)
            verify_issuance_roster(args.issuance_roster, plan, fingerprints)
            print(json.dumps({"measurement": "pilot-withdrawal-plan",
                              "plan_sha256": hashlib.sha256(raw).hexdigest()}))
            return 0
        if args.worksheet:
            print(json.dumps(worksheet(args), indent=2))
            return 0
        report = summarize(args)
    except InputError as error:
        print(f"invalid pilot withdrawal record: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["withdrawal_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
