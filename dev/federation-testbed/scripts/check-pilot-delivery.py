#!/usr/bin/env python3
"""Check roster coverage and delivery observations for the two-Site pilot."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

from measure import InputError, invalid_constant, unique_object

MAX_BYTES = 4 * 1024 * 1024
MAX_ENDPOINTS = 128
MAX_ROUTES = 4096
MAX_MS = 2**64 - 1
PLATFORMS = {"ios": 5, "android": 5, "linux": 2}
MODES = ("nebula-online", "plain-lan", "outage-restarted")
ENDPOINT = re.compile(r"([ab])-(ios|android|linux)-[0-9]{2}")
SHA256 = re.compile(r"[0-9a-f]{64}")
EVIDENCE = re.compile(r"ev-[0-9]{4,6}")


def read_json(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise InputError("file exceeds the byte limit")
        return raw, json.loads(
            raw, object_pairs_hook=unique_object, parse_constant=invalid_constant
        )
    except (OSError, ValueError, RecursionError) as error:
        # Keep input paths and document values out of routine diagnostics.
        raise InputError("unable to read bounded JSON input") from error


def object_fields(value, fields, description):
    if not isinstance(value, dict) or value.keys() != fields:
        raise InputError(f"invalid {description} fields")


def bounded_list(value, maximum, description):
    if not isinstance(value, list) or len(value) > maximum:
        raise InputError(f"invalid {description} count")
    return value


def text_pattern(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def duration(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX_MS


def version_one(value):
    return type(value) is int and value == 1


def roster_from(value):
    roster = {}
    platform_counts = Counter()
    routed_sites = set()
    for entry in bounded_list(value, MAX_ENDPOINTS, "endpoint"):
        object_fields(entry, {"id", "behind_router"}, "endpoint")
        label = entry["id"]
        if not text_pattern(label, ENDPOINT) or type(entry["behind_router"]) is not bool:
            raise InputError("invalid synthetic endpoint or client path")
        if label in roster:
            raise InputError("duplicate endpoint")
        site, platform = ENDPOINT.fullmatch(label).groups()
        roster[label] = site
        platform_counts[site, platform] += 1
        if entry["behind_router"]:
            routed_sites.add(site)
    for site in ("a", "b"):
        if site not in routed_sites or any(
            platform_counts[site, platform] < count for platform, count in PLATFORMS.items()
        ):
            raise InputError("each Site must cover the approved platform roster and client-behind-router path")
    return roster


def route_key(row, roster):
    mode, sender, receiver = row["mode"], row["sender"], row["receiver"]
    if not isinstance(mode, str) or mode not in MODES:
        raise InputError("invalid delivery mode")
    if not all(isinstance(label, str) and label in roster for label in (sender, receiver)):
        raise InputError("route uses an endpoint outside the approved roster")
    if sender == receiver:
        raise InputError("delivery requires two endpoints")
    if mode != "nebula-online" and roster[sender] != roster[receiver]:
        raise InputError("LAN and local-outage routes must stay within one Site")
    return mode, sender, receiver


def plan_from(plan):
    object_fields(plan, {"version", "endpoints", "deadlines_ms", "routes"}, "plan")
    if not version_one(plan["version"]):
        raise InputError("unsupported plan version")
    roster = roster_from(plan["endpoints"])
    deadlines = plan["deadlines_ms"]
    object_fields(deadlines, set(MODES), "deadline")
    for mode in MODES:
        object_fields(deadlines[mode], {"text", "file"}, "delivery deadline")
        if not all(duration(limit, minimum=1) for limit in deadlines[mode].values()):
            raise InputError("delivery deadlines must be positive milliseconds")
    routes = set()
    senders = {mode: set() for mode in MODES}
    receivers = {mode: set() for mode in MODES}
    cross_site = set()
    for route in bounded_list(plan["routes"], MAX_ROUTES, "approved route"):
        object_fields(route, {"mode", "sender", "receiver"}, "approved route")
        key = route_key(route, roster)
        if key in routes:
            raise InputError("duplicate approved route")
        routes.add(key)
        mode, sender, receiver = key
        senders[mode].add(sender)
        receivers[mode].add(receiver)
        if mode == "nebula-online" and roster[sender] != roster[receiver]:
            cross_site.add((roster[sender], roster[receiver]))
    for mode in MODES:
        if senders[mode] != set(roster) or receivers[mode] != set(roster):
            raise InputError("each approved mode must cover every sender and receiver")
    if cross_site != {("a", "b"), ("b", "a")}:
        raise InputError("approved online Nebula routes must cover both directions between Sites")
    return roster, deadlines, routes


def delivery_result(row, deadlines):
    outcome = row["outcome"]
    if outcome not in ("observed", "failed", "missing"):
        raise InputError("unsupported delivery outcome")
    if outcome != "observed":
        object_fields(row, {"mode", "sender", "receiver", "outcome", "evidence"}, "incomplete observation")
        if outcome == "missing" and row["evidence"] is None:
            return outcome, None
        if not text_pattern(row["evidence"], EVIDENCE):
            raise InputError("invalid restricted evidence reference")
        return outcome, None
    object_fields(row, {
        "mode", "sender", "receiver", "outcome", "evidence", "text_matches",
        "text_ms", "file_ms", "sent_sha256", "received_sha256",
    }, "delivery observation")
    if type(row["text_matches"]) is not bool or not text_pattern(row["evidence"], EVIDENCE):
        raise InputError("invalid text observation or restricted evidence reference")
    if not all(duration(row[field]) for field in ("text_ms", "file_ms")):
        raise InputError("invalid monotonic elapsed time")
    if not all(text_pattern(row[field], SHA256) for field in ("sent_sha256", "received_sha256")):
        raise InputError("invalid synthetic file hash")
    if not row["text_matches"] or row["sent_sha256"] != row["received_sha256"]:
        return "content-mismatch", None
    if row["text_ms"] > deadlines["text"] or row["file_ms"] > deadlines["file"]:
        return "late", None
    return "pass", (row["text_ms"], row["file_ms"])


def summarize(approved, observed, approved_digest):
    if not text_pattern(approved_digest, SHA256):
        raise InputError("invalid approved plan digest")
    raw, plan = read_json(approved)
    if hashlib.sha256(raw).hexdigest() != approved_digest:
        raise InputError("input does not match the approved plan")
    roster, deadlines, routes = plan_from(plan)
    _, results = read_json(observed)
    object_fields(results, {"version", "plan_sha256", "observations"}, "results")
    if not version_one(results["version"]) or results["plan_sha256"] != approved_digest:
        raise InputError("results do not refer to the approved plan")
    outcomes = {}
    for row in bounded_list(results["observations"], MAX_ROUTES, "observed route"):
        if not isinstance(row, dict) or not {"mode", "sender", "receiver", "outcome"} <= row.keys():
            raise InputError("invalid delivery observation")
        key = route_key(row, roster)
        if key not in routes or key in outcomes:
            raise InputError("unplanned or duplicate observation")
        outcomes[key] = delivery_result(row, deadlines[key[0]])

    summary = {}
    for mode in MODES:
        expected = [route for route in routes if route[0] == mode]
        results = [outcomes.get(route, ("missing", None)) for route in expected]
        counts = Counter(outcome for outcome, _ in results)
        complete = counts["pass"] == len(expected)
        summary[mode] = {
            "expected": len(expected),
            **{name: counts[name] for name in ("pass", "missing", "failed", "late", "content-mismatch")},
            "max_text_ms": max(times[0] for _, times in results) if complete else None,
            "max_file_ms": max(times[1] for _, times in results) if complete else None,
        }
    return {
        "version": 1,
        "measurement": "foreground-pilot-delivery",
        "endpoint_count": len(roster),
        "modes": summary,
        "delivery_checks_pass": all(mode["pass"] == mode["expected"] for mode in summary.values()),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approved-plan-sha256", required=True)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = summarize(args.plan, args.results, args.approved_plan_sha256)
    except InputError as error:
        print(f"invalid pilot delivery record: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["delivery_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
