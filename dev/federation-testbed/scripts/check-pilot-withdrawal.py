#!/usr/bin/env python3
"""Check observed traffic denial against the approved two-Site withdrawal plan."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

from nebula_withdrawal_io import verified_snapshot
from pilot_evidence import (
    EVIDENCE, SHA256, InputError, approved_inputs, bounded_list, duration, object_fields, text_pattern,
)

LIVE = ("ordinary", "delayed-apply", "failed-apply")
RECOVERY = ("restart", "older-restore")
CASES = LIVE + RECOVERY
RECEIVER = re.compile(r"[ab]-r[0-9]{2}")
CREDENTIAL = re.compile(r"cred-[0-9]{2}")
MAX_RECEIVERS = 64
MAX_CREDENTIALS = 16
ROW_FIELDS = {"receiver", "credential", "case", "outcome"}


def expected_checks(plan):
    object_fields(plan, {"version", "receivers", "credentials", "limits", "deployment",
                         "publisher_deployment_sha256"}, "withdrawal plan")
    if (not all(text_pattern(plan[key], SHA256) for key in ("deployment", "publisher_deployment_sha256"))
            or plan["deployment"] == "00" * 32):
        raise InputError("invalid approved deployment or publisher binding")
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
        object_fields(row, {"id", "cases"}, "receiver")
        label = row["id"]
        cases = bounded_list(row["cases"], len(CASES), "receiver case")
        if (not text_pattern(label, RECEIVER) or label in receivers
                or any(not isinstance(case, str) or case not in CASES for case in cases)
                or len(set(cases)) != len(cases) or "ordinary" not in cases):
            raise InputError("invalid or duplicate receiver or receiver case")
        receivers[label] = set(cases)
    if {label[0] for label in receivers} != {"a", "b"}:
        raise InputError("include the expected receivers at both Sites")
    if not any(set(LIVE + ("restart",)) <= cases for cases in receivers.values()):
        raise InputError("plan delayed apply, failed apply and restart for one receiver")
    if not any("older-restore" in cases for cases in receivers.values()):
        raise InputError("include restoration from older receiver state")
    checks = {
        (receiver, credential, case)
        for receiver, cases in receivers.items()
        for credential in credentials
        for case in cases
    }
    return checks, fingerprints


def verify_publication(args, plan, results, fingerprints):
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
    return {
        "missing_fingerprints": len(fingerprints.difference(target["pki"]["blocklist"])),
        "withdrawn_subjects_without_records": target["withdrawn_subjects_without_records"],
    }


def observation(row, case, limit, generation):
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
    if case in LIVE:
        denial_times.add("established_denial_ms")
    times = denial_times | {"watch_started_ms", "sustained_ms", "apply_ms", "credential_valid_for_ms"}
    checks = {"baseline_allowed", "control_delivered"}
    object_fields(row, fields | times | checks | {"applied_generation"}, "withdrawal observation")
    if (not text_pattern(row["evidence"], EVIDENCE)
            or not all(type(row[key]) is bool for key in checks)
            or not duration(row["applied_generation"], minimum=1)
            or not all(duration(row[key]) for key in times)):
        raise InputError("invalid timing, generation, control or restricted evidence reference")
    if row["applied_generation"] != generation:
        return "wrong-generation", None
    if not row["baseline_allowed"]:
        return "baseline-failed", None
    if not row["control_delivered"]:
        return "control-failed", None
    if row["sustained_ms"] < limit["watch_ms"]:
        return "short-watch", None
    latest = max(row[key] for key in denial_times)
    if row["watch_started_ms"] < latest:
        return "early-watch", None
    watch_end = row["watch_started_ms"] + row["sustained_ms"]
    if watch_end >= row["credential_valid_for_ms"]:
        return "credential-expiry", None
    if row["apply_ms"] > watch_end:
        return "apply-after-watch", None
    if latest > limit["deadline_ms"]:
        return "late", None
    return "pass", (latest, row["apply_ms"])


def summarize(args):
    plan, results = approved_inputs(
        args.plan, args.results, args.approved_plan_sha256,
        {"withdrawal_generation", "withdrawal_snapshot_sha256"},
    )
    expected, fingerprints = expected_checks(plan)
    publication = verify_publication(args, plan, results, fingerprints)
    generation = results["withdrawal_generation"]
    outcomes = {}
    for row in bounded_list(results["observations"], len(expected), "withdrawal observation"):
        if not isinstance(row, dict) or not ROW_FIELDS <= row.keys():
            raise InputError("invalid withdrawal observation")
        key = row["receiver"], row["credential"], row["case"]
        if not all(isinstance(item, str) for item in key) or key not in expected or key in outcomes:
            raise InputError("unplanned or duplicate observation")
        outcomes[key] = observation(row, key[2], plan["limits"][key[2]], generation)

    cases = {}
    for case in CASES:
        findings = [outcomes.get(key, ("missing", None)) for key in expected if key[2] == case]
        counts = Counter(outcome for outcome, _ in findings)
        complete = counts["pass"] == len(findings)
        cases[case] = {
            "expected": len(findings),
            **{name: counts[name] for name in (
                "pass", "missing", "failed", "wrong-generation", "baseline-failed", "control-failed",
                "short-watch", "early-watch", "credential-expiry", "apply-after-watch", "late",
            )},
            "max_denial_ms": max(times[0] for _, times in findings) if complete else None,
            "max_apply_ms": max(times[1] for _, times in findings) if complete else None,
        }
    return {
        "version": 1,
        "measurement": "observed-pilot-withdrawal",
        "publication": publication,
        "cases": cases,
        "withdrawal_checks_pass": (
            not any(publication.values())
            and all(case["pass"] == case["expected"] for case in cases.values())
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approved-plan-sha256", required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--publisher", type=Path, required=True)
    parser.add_argument("--prudent-meshd", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = summarize(args)
    except InputError as error:
        print(f"invalid pilot withdrawal record: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["withdrawal_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
