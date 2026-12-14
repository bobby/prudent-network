#!/usr/bin/env python3
"""Prepare and review the separate synthetic ATAK/HaLow comparison."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import re
import sys

from pilot_evidence import (
    EVIDENCE, SHA256, InputError, bounded_list, duration, object_fields,
    read_json, text_pattern, version_one,
)

MODES = ("batman-adv", "prudent-l2", "unicast-fan-out")
PHASES = ("baseline", "interruption", "recovered")
KINDS = ("marker", "chat")
NODE = re.compile(r"node-[0-9]{2}")
CLIENT = re.compile(r"android-[0-9]{2}")
RUN_CHECKS = ("no_uplink", "no_cellular", "path_verified", "comparable")
ROW_FIELDS = ("mode", "phase", "kind", "sender", "recipient", "trial")
EVENT_EVIDENCE = ("outcome", "sent_ms", "watch_until_ms", "elapsed_ms", "duplicates", "evidence")
RUN_EVIDENCE = (*RUN_CHECKS, "bench_sha256", "interruption_started_ms", "interruption_ms", "evidence")
MAX_ROWS = 4096


def load_plan(path):
    raw, plan = read_json(path)
    object_fields(plan, {"version", "run_id", "bench_sha256", "nodes", "clients", "routes",
                         "trials", "limits"}, "HaLow plan")
    if not version_one(plan["version"]) or not all(
        text_pattern(plan[key], SHA256) and plan[key] != "0" * 64 for key in ("run_id", "bench_sha256")
    ):
        raise InputError("invalid HaLow plan version, run identifier or bench digest")
    nodes = bounded_list(plan["nodes"], 16, "HaLow node")
    if (len(nodes) < 3 or not all(text_pattern(node, NODE) for node in nodes)
            or len(set(nodes)) != len(nodes)):
        raise InputError("require at least three distinct synthetic HaLow nodes")

    clients = plan["clients"]
    if not isinstance(clients, dict) or not 2 <= len(clients) <= 16 or any(
        not text_pattern(client, CLIENT) or node not in nodes for client, node in clients.items()
    ):
        raise InputError("invalid Android client roster")
    if len(set(clients.values())) < 2:
        raise InputError("Android clients must use separate HaLow nodes")

    routes = set()
    for row in bounded_list(plan["routes"], 240, "HaLow route"):
        object_fields(row, {"sender", "recipient"}, "HaLow route")
        sender, recipient = row["sender"], row["recipient"]
        if not all(isinstance(label, str) and label in clients for label in (sender, recipient)):
            raise InputError("HaLow route uses an unapproved client")
        if clients[sender] == clients[recipient] or (sender, recipient) in routes:
            raise InputError("HaLow routes must be distinct and cross node boundaries")
        routes.add((sender, recipient))
    if {a for a, _ in routes} != clients.keys() or {b for _, b in routes} != clients.keys():
        raise InputError("each client needs a send and receive route")

    trials = plan["trials"]
    if type(trials) is not int or not 1 <= trials <= 10:
        raise InputError("invalid HaLow trial count")
    limits = plan["limits"]
    times = ("baseline_ms", "recovered_ms", "interruption_ms", "queued_watch_ms", "first_fresh_after_restore_ms")
    object_fields(limits, {*times, "interruption_tolerance_ms", "duplicates"}, "HaLow limits")
    if any(not duration(limits[key], minimum=1) for key in times):
        raise InputError("HaLow time limits must be positive milliseconds")
    if not all(duration(limits[key]) for key in ("duplicates", "interruption_tolerance_ms")):
        raise InputError("invalid HaLow duplicate limit or interruption tolerance")

    if len(MODES) * len(PHASES) * len(KINDS) * len(routes) * trials > MAX_ROWS:
        raise InputError("HaLow plan exceeds the observation limit")
    # Trial numbers index distinct synthetic events in each kind/phase/route.
    rows = [(mode, phase, kind, sender, recipient, trial)
            for mode, phase, kind, (sender, recipient), trial in
            product(MODES, PHASES, KINDS, sorted(routes), range(1, trials + 1))]
    return hashlib.sha256(raw).hexdigest(), plan, rows


def worksheet(digest, rows):
    return {
        "version": 1,
        "plan_sha256": digest,
        "runs": {mode: dict.fromkeys(RUN_EVIDENCE) for mode in MODES},
        "observations": [
            dict(zip(ROW_FIELDS, row, strict=True)) |
            dict.fromkeys(EVENT_EVIDENCE)
            for row in rows
        ],
    }


def run_window(row, plan):
    object_fields(row, set(RUN_EVIDENCE), "HaLow run")
    if all(value is None for value in row.values()):
        return False, None
    started = row["interruption_started_ms"]
    cut = row["interruption_ms"]
    if (any(type(row[field]) is not bool for field in RUN_CHECKS)
            or not text_pattern(row["bench_sha256"], SHA256)
            or not text_pattern(row["evidence"], EVIDENCE)
            or not duration(started, minimum=1)
            or not duration(cut, minimum=1)
            or not duration(started + cut)):
        raise InputError("invalid HaLow run observation")
    limits = plan["limits"]
    comparable = (row["bench_sha256"] == plan["bench_sha256"]
                  and abs(cut - limits["interruption_ms"]) <= limits["interruption_tolerance_ms"]
                  and all(row[field] for field in RUN_CHECKS))
    return comparable, (started, started + cut)


def observe(row, phase, limits, window):
    if all(row[key] is None for key in EVENT_EVIDENCE):
        return "missing", None
    outcome = row["outcome"]
    sent, watched, elapsed = (row[key] for key in ("sent_ms", "watch_until_ms", "elapsed_ms"))
    if (outcome not in ("delivered", "queued-and-delivered", "not-delivered")
            or not text_pattern(row["evidence"], EVIDENCE)
            or not all(duration(value) for value in (sent, watched, row["duplicates"]))
            or (outcome == "queued-and-delivered" and phase != "interruption")):
        raise InputError("invalid HaLow delivery observation")
    if outcome == "not-delivered":
        if elapsed is not None or row["duplicates"]:
            raise InputError("undelivered event cannot have timing or duplicates")
        arrival = None
    else:
        if not duration(elapsed) or not duration(sent + elapsed):
            raise InputError("delivered event requires elapsed milliseconds")
        arrival = sent + elapsed
    if window is None or (arrival is not None and arrival > watched):
        return "timing-unproven", None

    cut, restored = window
    if phase == "baseline":
        deadline = sent + limits["baseline_ms"]
        proven = sent < cut and deadline <= watched <= cut and (arrival is None or arrival < cut)
    elif phase == "interruption":
        deadline = restored + limits["queued_watch_ms"]
        proven = cut <= sent < restored and watched >= deadline
        if arrival is not None:
            proven = proven and (arrival >= restored) == (outcome == "queued-and-delivered")
    else:
        deadline = sent + limits["recovered_ms"]
        proven = sent >= restored and watched >= deadline
    if not proven:
        return "timing-unproven", None
    if arrival is not None and arrival > deadline:
        return "late", arrival
    return outcome, arrival

def summarize(path, digest, plan, rows):
    _, results = read_json(path)
    object_fields(results, {"version", "plan_sha256", "runs", "observations"}, "HaLow results")
    if not version_one(results["version"]) or results["plan_sha256"] != digest:
        raise InputError("HaLow results differ from the approved comparison")
    runs = results["runs"]
    object_fields(runs, set(MODES), "HaLow run roster")
    windows = {mode: run_window(runs[mode], plan) for mode in MODES}
    expected = set(rows)
    observed = {}
    totals = {(mode, phase): Counter() for mode, phase in product(MODES, PHASES)}
    for row in bounded_list(results["observations"], MAX_ROWS, "HaLow observation"):
        object_fields(row, {*ROW_FIELDS, *EVENT_EVIDENCE}, "HaLow observation")
        key = tuple(row[field] for field in ROW_FIELDS)
        if (not all(isinstance(part, str) for part in key[:-1]) or type(key[-1]) is not int
                or key not in expected or key in observed):
            raise InputError("HaLow observation is duplicate or outside the approved workload")
        observed[key] = row

    first_arrivals = dict.fromkeys(MODES)
    for mode, phase, *event in rows:
        counts = totals[mode, phase]
        counts["expected"] += 1
        row = observed.get((mode, phase, *event))
        if row is None:
            counts["missing"] += 1
            continue
        _, window = windows[mode]
        outcome, arrival = observe(row, phase, plan["limits"], window)
        counts[outcome] += 1
        if arrival is not None:
            counts["duplicates"] += row["duplicates"]
            counts["maximum_elapsed_ms"] = max(counts["maximum_elapsed_ms"], row["elapsed_ms"])
            counts["over_duplicate_limit"] += row["duplicates"] > plan["limits"]["duplicates"]
            if phase == "recovered":
                offset = arrival - window[1]
                previous = first_arrivals[mode]
                first_arrivals[mode] = offset if previous is None else min(previous, offset)

    modes = {}
    for mode in MODES:
        phases = {phase: dict(totals[mode, phase]) for phase in PHASES}
        comparable, _ = windows[mode]
        first_fresh = first_arrivals[mode]
        complete = comparable and all(
            not (totals[mode, phase]["missing"] or totals[mode, phase]["timing-unproven"])
            for phase in PHASES
        )
        timely_recovery = first_fresh is not None and first_fresh <= plan["limits"]["first_fresh_after_restore_ms"]
        required_delivery = all(totals[mode, phase]["delivered"] == totals[mode, phase]["expected"]
                                for phase in ("baseline", "recovered"))
        duplicates_within_limit = all(not totals[mode, phase]["over_duplicate_limit"] for phase in PHASES)
        modes[mode] = {"complete": complete, "met_limits": (
            complete and timely_recovery and required_delivery and duplicates_within_limit
        ), "run_matched_plan": comparable, "first_fresh_after_restore_ms": first_fresh, "phases": phases}
    complete = all(mode["complete"] for mode in modes.values())
    return {"comparison_complete": complete, "modes": modes,
            "inter_node_unicast_demonstrated": complete and modes["unicast-fan-out"]["met_limits"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approved-plan-sha256")
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--validate-plan", action="store_true")
    operation.add_argument("--worksheet", action="store_true")
    operation.add_argument("--results", type=Path)
    args = parser.parse_args()
    try:
        digest, plan, rows = load_plan(args.plan)
        if args.validate_plan:
            report = {"plan_sha256": digest}
        else:
            if digest != args.approved_plan_sha256:
                raise InputError("HaLow plan differs from the independently approved digest")
            report = worksheet(digest, rows) if args.worksheet else summarize(args.results, digest, plan, rows)
    except InputError as error:
        print(f"invalid HaLow comparison: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("comparison_complete", True) else 1


if __name__ == "__main__":
    sys.exit(main())
