#!/usr/bin/env python3
"""Draft delivery routes and check observations for the two-Site pilot."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

from pilot_evidence import (
    EVIDENCE, SHA256, InputError, approved_inputs, approved_plan, bounded_list, duration,
    object_fields, observation_worksheet, read_json, text_pattern, version_one,
)

MAX_ENDPOINTS = 128
MAX_ROUTES = 4096
PLATFORMS = {"ios": 5, "android": 5, "linux": 2}
MODES = ("nebula-online", "plain-lan", "outage-restarted")
ISOLATION = "outage-isolated"
ALL_MODES = (*MODES, ISOLATION)
ENDPOINT = re.compile(r"([ab])-(ios|android|linux)-[0-9]{2}")


def roster_from(value):
    roster = {}
    platform_counts = Counter()
    routed_endpoints = set()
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
            routed_endpoints.add(label)
    routed_sites = {roster[label] for label in routed_endpoints}
    for site in ("a", "b"):
        if site not in routed_sites or any(
            platform_counts[site, platform] < count for platform, count in PLATFORMS.items()
        ):
            raise InputError("each Site must cover the approved platform roster and client-behind-router path")
    return roster, routed_endpoints


def route_key(row, roster):
    mode, sender, receiver = row["mode"], row["sender"], row["receiver"]
    if not isinstance(mode, str) or mode not in ALL_MODES:
        raise InputError("invalid delivery mode")
    if not all(isinstance(label, str) and label in roster for label in (sender, receiver)):
        raise InputError("route uses an endpoint outside the approved roster")
    if sender == receiver:
        raise InputError("delivery requires two endpoints")
    same_site = roster[sender] == roster[receiver]
    if mode in ("plain-lan", "outage-restarted") and not same_site:
        raise InputError("LAN and local-outage routes must stay within one Site")
    if mode == ISOLATION and same_site:
        raise InputError("isolation routes must cross Sites")
    return mode, sender, receiver


def plan_from(plan):
    object_fields(plan, {"version", "endpoints", "deadlines_ms", "routes"}, "plan")
    if not version_one(plan["version"]):
        raise InputError("unsupported delivery plan version")
    roster, routed_endpoints = roster_from(plan["endpoints"])
    deadlines = plan["deadlines_ms"]
    object_fields(deadlines, set(ALL_MODES), "deadline")
    for mode in MODES:
        object_fields(deadlines[mode], {"text", "file"}, "delivery deadline")
        if not all(duration(limit, minimum=1) for limit in deadlines[mode].values()):
            raise InputError("delivery deadlines must be positive milliseconds")
    object_fields(deadlines[ISOLATION], {"observation"}, "isolation window")
    if not duration(deadlines[ISOLATION]["observation"], minimum=1):
        raise InputError("isolation window must be positive milliseconds")
    routes = set()
    isolated_sender_sites = set()
    senders = {mode: set() for mode in MODES}
    receivers = {mode: set() for mode in MODES}
    cross_site_senders = set()
    cross_site_receivers = set()
    for route in bounded_list(plan["routes"], MAX_ROUTES, "approved route"):
        object_fields(route, {"mode", "sender", "receiver"}, "approved route")
        key = route_key(route, roster)
        if key in routes:
            raise InputError("duplicate approved route")
        routes.add(key)
        mode, sender, receiver = key
        if mode == ISOLATION:
            isolated_sender_sites.add(roster[sender])
            continue
        senders[mode].add(sender)
        receivers[mode].add(receiver)
        if mode == "nebula-online" and roster[sender] != roster[receiver]:
            cross_site_senders.add(sender)
            cross_site_receivers.add(receiver)
    for mode in MODES:
        if senders[mode] != set(roster) or receivers[mode] != set(roster):
            raise InputError("each approved mode must cover every sender and receiver")
    if not (routed_endpoints <= cross_site_senders and routed_endpoints <= cross_site_receivers):
        raise InputError(
            "approved online Nebula routes must cover both cross-Site directions "
            "for each client-behind-router endpoint"
        )
    if isolated_sender_sites != {"a", "b"}:
        raise InputError("the approved isolation plan must cover both cross-Site directions")
    return roster, deadlines, routes


def draft_plan(path):
    _, inputs = read_json(path)
    object_fields(inputs, {"version", "endpoints", "deadlines_ms"}, "draft input")
    if not version_one(inputs["version"]):
        raise InputError("unsupported draft input version")
    roster, routed = roster_from(inputs["endpoints"])
    site_a, site_b = (
        sorted(label for label, site in roster.items() if site == expected_site)
        for expected_site in ("a", "b")
    )
    routes = []
    for index in range(max(len(site_a), len(site_b))):
        a = site_a[index % len(site_a)]
        b = site_b[index % len(site_b)]
        routes.extend((("nebula-online", a, b), ("nebula-online", b, a)))
    for site in (site_a, site_b):
        for sender, receiver in zip(site, site[1:] + site[:1], strict=True):
            routes.extend((("plain-lan", sender, receiver), ("outage-restarted", sender, receiver)))
    routed_a = next(label for label in site_a if label in routed)
    routed_b = next(label for label in site_b if label in routed)
    routes.extend(((ISOLATION, routed_a, routed_b), (ISOLATION, routed_b, routed_a)))
    plan = {
        **inputs,
        "endpoints": sorted(inputs["endpoints"], key=lambda endpoint: endpoint["id"]),
        "routes": [{"mode": mode, "sender": sender, "receiver": receiver} for mode, sender, receiver in routes],
    }
    plan_from(plan)
    return plan


def isolation_result(row, required_window, maximum_window):
    object_fields(row, {
        "mode", "sender", "receiver", "outcome", "evidence", "observation_ms",
        "text_received", "file_received", "text_sender_state", "file_sender_state",
    }, "isolation observation")
    if not text_pattern(row["evidence"], EVIDENCE) or not duration(row["observation_ms"]):
        raise InputError("invalid isolation observation window or evidence reference")
    if any(type(row[field]) is not bool for field in ("text_received", "file_received")):
        raise InputError("invalid isolation receiver result")
    sender_states = (row["text_sender_state"], row["file_sender_state"])
    if any(state not in ("pending", "failed", "delivered") for state in sender_states):
        raise InputError("invalid isolation sender state")
    if row["text_received"] or row["file_received"] or "delivered" in sender_states:
        return "unexpected-delivery"
    if row["observation_ms"] < required_window:
        return "incomplete-window"
    if maximum_window is not None and row["observation_ms"] > maximum_window:
        return "outside-outage-window"
    return "pass"


def delivery_result(row, deadlines, maximum_isolation_ms):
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
    if row["mode"] == ISOLATION:
        return isolation_result(row, deadlines["observation"], maximum_isolation_ms), None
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


def summarize(approved, observed, approved_digest, approval_digest, maximum_isolation_ms):
    plan, results = approved_inputs(approved, observed, approved_digest, approval_digest)
    roster, deadlines, routes = plan_from(plan)
    outcomes = {}
    for row in bounded_list(results["observations"], MAX_ROUTES, "observed route"):
        if not isinstance(row, dict) or not {"mode", "sender", "receiver", "outcome"} <= row.keys():
            raise InputError("invalid delivery observation")
        key = route_key(row, roster)
        if key not in routes or key in outcomes:
            raise InputError("unplanned or duplicate observation")
        outcomes[key] = delivery_result(row, deadlines[key[0]], maximum_isolation_ms)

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
    isolation_routes = [route for route in routes if route[0] == ISOLATION]
    isolation_counts = Counter(outcomes.get(route, ("missing", None))[0] for route in isolation_routes)
    isolation = {
        "expected": len(isolation_routes),
        **{name: isolation_counts[name] for name in (
            "pass", "missing", "failed", "unexpected-delivery", "incomplete-window", "outside-outage-window",
        )},
    }
    return {
        "version": 1,
        "measurement": "foreground-pilot-delivery",
        "endpoint_count": len(roster),
        "modes": summary,
        "cross_site_isolation": isolation,
        "isolation_checks_pass": isolation["pass"] == isolation["expected"],
        "delivery_checks_pass": all(mode["pass"] == mode["expected"] for mode in summary.values()),
    }


def worksheet(args):
    plan = approved_plan(args.plan, args.approved_plan_sha256, args.approval_sha256)
    _, _, routes = plan_from(plan)
    rows = ({"mode": mode, "sender": sender, "receiver": receiver}
            for mode, sender, receiver in sorted(routes))
    return observation_worksheet(args.approved_plan_sha256, args.approval_sha256, rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--draft-plan-from", type=Path, metavar="FILE",
                      help="write a draft from a roster and delivery limits")
    mode.add_argument("--plan", type=Path, help="check observations against this approved plan")
    parser.add_argument("--approved-plan-sha256")
    parser.add_argument("--approval-sha256")
    parser.add_argument("--maximum-isolation-ms", type=int, help="measured overlap of both Site outages")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--results", type=Path)
    output.add_argument("--validate-plan", action="store_true", help="validate a plan before approval")
    output.add_argument("--worksheet", action="store_true", help="list planned observations as missing")
    args = parser.parse_args(argv)
    if args.maximum_isolation_ms is not None and (args.results is None or not duration(args.maximum_isolation_ms)):
        parser.error("--maximum-isolation-ms requires results and a bounded duration")
    approvals = (args.approved_plan_sha256, args.approval_sha256)
    if args.draft_plan_from is not None:
        if args.validate_plan or args.worksheet or args.results is not None or any(approval is not None for approval in approvals):
            parser.error("--draft-plan-from uses only the draft input")
    elif args.validate_plan:
        if any(option is not None for option in approvals):
            parser.error("--validate-plan uses the plan alone")
    elif any(option is None for option in approvals) or (not args.worksheet and args.results is None):
        parser.error("--plan needs both approval digests and either --worksheet or --results")
    try:
        if args.draft_plan_from is not None:
            print(json.dumps(draft_plan(args.draft_plan_from), indent=2, sort_keys=True))
            return 0
        if args.validate_plan:
            raw, plan = read_json(args.plan)
            plan_from(plan)
            print(json.dumps({"measurement": "pilot-delivery-plan",
                              "plan_sha256": hashlib.sha256(raw).hexdigest()}))
            return 0
        if args.worksheet:
            print(json.dumps(worksheet(args), indent=2))
            return 0
        report = summarize(args.plan, args.results, args.approved_plan_sha256, args.approval_sha256,
                           args.maximum_isolation_ms)
    except InputError as error:
        print(f"invalid pilot delivery record: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["delivery_checks_pass"] and report["isolation_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
