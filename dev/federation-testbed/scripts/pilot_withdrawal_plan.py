"""Shared validation for full receiver drills and individual phone withdrawals."""

import hashlib
import re

from nebula_withdrawal_io import fingerprints as validated_fingerprints
from pilot_evidence import SHA256, InputError, bounded_list, duration, object_fields, read_json, text_pattern, version_one

LIVE = ("ordinary", "delayed-apply", "failed-apply")
RECOVERY = ("restart", "older-restore")
CASES = LIVE + RECOVERY
PATHS = ("ipv4-tcp", "ipv4-udp", "ipv6-tcp", "ipv6-udp")
RECEIVER = re.compile(r"[ab]-r[0-9]{2}")
CREDENTIAL = re.compile(r"cred-[0-9]{2}")
MAX_RECEIVERS = 64
MAX_CREDENTIALS = 16
MAX_RECEIPT_BYTES = 4096


def expected_checks(plan, *, mobile=False):
    required = ("ordinary",) if mobile else CASES
    object_fields(plan, {"version", "receivers", "credentials", "limits", "deployment",
                         "publisher_deployment_sha256", "receipt_collections", "issuance_baseline"},
                  "withdrawal plan")
    if not version_one(plan["version"]):
        raise InputError("unsupported withdrawal plan version")
    if (not all(text_pattern(plan[key], SHA256) for key in ("deployment", "publisher_deployment_sha256"))
            or plan["deployment"] == "00" * 32):
        raise InputError("invalid approved deployment or publisher binding")
    collections = plan["receipt_collections"]
    object_fields(collections, set(required), "receipt collections")
    if (not all(text_pattern(value, SHA256) for value in collections.values())
            or len(set(collections.values())) != len(required)):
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
    object_fields(limits, set(required), "case limits")
    for limit in limits.values():
        object_fields(limit, {"deadline_ms", "watch_ms"}, "case limit")
        if not all(duration(value, minimum=1) for value in limit.values()):
            raise InputError("case limits must be positive milliseconds")
    receivers = {}
    for row in bounded_list(plan["receivers"], MAX_RECEIVERS, "receiver"):
        object_fields(row, {"id", "cases", "paths"}, "receiver")
        label = row["id"]
        cases = bounded_list(row["cases"], len(required), "receiver case")
        if (not text_pattern(label, RECEIVER) or label in receivers
                or any(not isinstance(case, str) or case not in required for case in cases)
                or len(set(cases)) != len(cases) or "ordinary" not in cases):
            raise InputError("invalid or duplicate receiver or receiver case")
        paths = bounded_list(row["paths"], len(PATHS), "receiver path")
        if (not paths or any(not isinstance(path, str) or path not in PATHS for path in paths)
                or len(set(paths)) != len(paths)):
            raise InputError("invalid or duplicate receiver path")
        receivers[label] = (set(cases), paths)
    if not receivers:
        raise InputError("empty receiver roster")
    if not mobile and {label[0] for label in receivers} != {"a", "b"}:
        raise InputError("include the expected receivers at both Sites")
    if not mobile and not any(set(LIVE + ("restart",)) <= cases for cases, _ in receivers.values()):
        raise InputError("plan delayed apply, failed apply and restart for one receiver")
    if not mobile and not any("older-restore" in cases for cases, _ in receivers.values()):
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
        for case in required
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
