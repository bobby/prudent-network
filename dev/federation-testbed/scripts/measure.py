#!/usr/bin/env python3
"""Measure synthetic poller observations, never downstream enforcement (ADR-0104)."""

import argparse
import bisect
import json
import os
from pathlib import Path
import re
import sys
import tempfile

MAX_SITES = 64
MAX_EVENTS = 20_000
MAX_LINES = 50_000
MAX_LINE_BYTES = 64 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_OBSERVATIONS = 1_000_000
MAX_PAIRS = 128_000
MAX_MS = 2**64 - 1
DEFAULT_SITES = [f"did:web:site{i}.testbed" for i in range(5)]
SITE_PATTERN = re.compile(r"did:web:[A-Za-z0-9._:%-]{1,248}\Z")
THUMB_PATTERN = re.compile(r"[0-9a-f]{64}\Z")


class InputError(ValueError):
    pass


def integer(value, name, minimum=0, maximum=MAX_MS):
    if type(value) is not int or not minimum <= value <= maximum:
        raise InputError(f"{name} is not an integer in [{minimum}, {maximum}]")
    return value


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate JSON object key")
        result[key] = value
    return result


def invalid_constant(_value):
    raise InputError("non-finite JSON number")


def rows(path, limit):
    """Bound allocation and work before decoding each complete JSONL record."""
    total = 0
    with path.open("rb") as stream:
        for number in range(1, limit + 2):
            line = stream.readline(MAX_LINE_BYTES + 1)
            if not line:
                return
            if number > limit:
                raise InputError("line-count limit exceeded")
            total += len(line)
            if len(line) > MAX_LINE_BYTES or total > MAX_FILE_BYTES:
                raise InputError("line/file byte limit exceeded")
            if not line.endswith(b"\n"):
                raise InputError(f"incomplete JSON line {number}")
            if not line.strip():
                continue
            try:
                value = json.loads(line, object_pairs_hook=unique_object, parse_constant=invalid_constant)
            except (ValueError, UnicodeError, RecursionError) as error:
                raise InputError(f"invalid JSON line {number}") from error
            if not isinstance(value, dict):
                raise InputError(f"line {number} is not a JSON object")
            yield value


def site_roster(raw):
    if raw is not None and len(raw) > MAX_SITES * 257:
        raise InputError("expected Site roster byte limit exceeded")
    sites = raw.split(",") if raw is not None else DEFAULT_SITES.copy()
    if not 1 <= len(sites) <= MAX_SITES:
        raise InputError("expected Site count outside [1, 64]")
    if any(len(site) > 256 or not SITE_PATTERN.fullmatch(site) for site in sites):
        raise InputError("invalid expected Site DID")
    filenames = [site.replace(":", "_") + ".log" for site in sites]
    if len(set(sites)) != len(sites) or len(set(filenames)) != len(filenames):
        raise InputError("duplicate Site DID or colliding log filename")
    return sites


def events_from(path):
    events, active = [], {}
    noops = restores = 0
    last_time = 0
    last_kind = None
    for row in rows(path, MAX_EVENTS):
        now = integer(row.get("chaos_at_ms"), "chaos_at_ms")
        kind = row.get("kind")
        if now < last_time:
            raise InputError("chaos clock regressed")
        if now == last_time and last_kind is not None and "restore" in (kind, last_kind):
            raise InputError("ambiguous same-time restore boundary")
        last_time, last_kind = now, kind
        if kind == "restore":
            if type(row.get("bucket_index")) is not int or row["bucket_index"] != -1:
                raise InputError("restore must carry bucket_index -1")
            for event in active.values():
                event["before_ms"] = now
            active.clear()
            restores += 1
        elif kind == "revoke":
            index = integer(row.get("bucket_index"), "bucket_index", maximum=255)
            if index in active:
                noops += 1
                continue
            event = {"chaos_at_ms": now, "bucket_index": index, "before_ms": None}
            events.append(event)
            active[index] = event
        else:
            raise InputError("unknown chaos event kind")
    return events, noops, restores


def observations_from(path, site, wanted):
    observations = {thumb: [] for thumb in wanted}
    last_time = 0
    count = agent_errors = 0
    for row in rows(path, MAX_LINES):
        if row.get("site_did") != site:
            raise InputError("log line has wrong Site DID")
        now = integer(row.get("now_ms"), "now_ms")
        if now < last_time:
            raise InputError("Site clock regressed")
        last_time = now
        revoked = row.get("revoked_this_tick")
        # The production example omits this field when the list is empty.
        errors = row.get("errors", [])
        if not isinstance(revoked, list) or len(revoked) > 256:
            raise InputError("invalid revoked_this_tick array")
        if any(not isinstance(t, str) or not THUMB_PATTERN.fullmatch(t) for t in revoked):
            raise InputError("invalid revoked thumbprint")
        if len(set(revoked)) != len(revoked):
            raise InputError("duplicate revoked thumbprint")
        if not isinstance(errors, list) or len(errors) > 4:
            raise InputError("invalid agent errors array")
        if any(not isinstance(error, dict) or error.get("agent") not in
               ("nebula", "yggdrasil", "meshcore", "tor") or
               not isinstance(error.get("message"), str) for error in errors):
            raise InputError("invalid agent error entry")
        agent_errors += len(errors)
        for thumb in revoked:
            if thumb in wanted:
                count += 1
                if count > MAX_OBSERVATIONS:
                    raise InputError("observation count limit exceeded")
                observations[thumb].append(now)
    return observations, agent_errors


def measure(chaos, logs, sites, target):
    summary = {
        "v": 1,
        "measurement": "poller_observation",
        "enforcement": "not_measured",
        "expected_sites": sites,
        "event_count": 0,
        "noop_count": 0,
        "restore_count": 0,
        "expected_count": 0,
        "sample_count": 0,
        "missing_count": 0,
        "missing_sites": [],
        "input_errors": [],
        "agent_error_count": 0,
        "p95_ms": None,
        "target_ms": target,
        "observation_gate_pass": False,
    }
    try:
        events, noops, restores = events_from(chaos)
        if len(events) * len(sites) > MAX_PAIRS:
            raise InputError("event/Site pair limit exceeded")
        summary.update(event_count=len(events), noop_count=noops, restore_count=restores)
    except (OSError, InputError) as error:
        summary["input_errors"].append(f"chaos: {str(error)[:900]}")
        events = []
    summary["expected_count"] = len(events) * len(sites)
    wanted = {f'{event["bucket_index"]:02x}' * 32 for event in events}
    records, latencies = [], []
    for site in sites:
        filename = site.replace(":", "_") + ".log"
        observations = {}
        path = logs / filename
        try:
            observations, errors = observations_from(path, site, wanted)
            summary["agent_error_count"] += errors
        except FileNotFoundError:
            summary["missing_sites"].append(site)
        except (OSError, InputError) as error:
            summary["input_errors"].append(f"{site}: {str(error)[:700]}")
        for event in events:
            times = observations.get(f'{event["bucket_index"]:02x}' * 32, [])
            pos = bisect.bisect_left(times, event["chaos_at_ms"])
            observed = times[pos] if pos < len(times) else None
            if observed is not None and event["before_ms"] is not None and observed >= event["before_ms"]:
                observed = None
            latency = None if observed is None else observed - event["chaos_at_ms"]
            if latency is not None:
                latencies.append(latency)
            records.append({
                "site": site, **event, "observed_at_ms": observed,
                "latency_ms": latency, "outcome": "missing" if observed is None else "observed",
            })
    summary["sample_count"] = len(latencies)
    summary["missing_count"] = summary["expected_count"] - len(latencies)
    if latencies and not summary["missing_count"] and not summary["missing_sites"] and not summary["input_errors"]:
        latencies.sort()
        # Nearest rank ceil(0.95*n), expressed with integer arithmetic.
        summary["p95_ms"] = latencies[(95 * len(latencies) + 99) // 100 - 1]
    summary["observation_gate_pass"] = bool(
        events and not summary["missing_sites"] and not summary["input_errors"]
        and summary["missing_count"] == 0 and summary["p95_ms"] < target
    )
    return summary, records


def replace_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chaos-log", required=True, type=Path)
    parser.add_argument("--site-logs", required=True, type=Path)
    parser.add_argument("--records", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--expected-sites", default=os.environ.get("EXPECTED_SITES"))
    parser.add_argument("--target-ms", default="60000")
    args = parser.parse_args()
    # Never truncate input logs when rejecting an invalid report destination.
    outputs = {args.records.resolve(), args.summary.resolve()}
    if len(outputs) != 2 or args.chaos_log.resolve() in outputs or any(
        path.is_relative_to(args.site_logs.resolve()) for path in outputs
    ):
        print("report output paths collide with each other or input logs", file=sys.stderr)
        return 2
    # Invalidate a previous success before configuration validation or reading.
    # An interrupted/failed invocation must not leave a stale passing summary.
    replace_text(args.summary, json.dumps({
        "v": 1, "measurement": "poller_observation", "enforcement": "not_measured",
        "observation_gate_pass": False, "error": "collection incomplete",
    }) + "\n")
    try:
        sites = site_roster(args.expected_sites)
        target = integer(int(args.target_ms), "target_ms", 1, 86_400_000)
        summary, records = measure(args.chaos_log, args.site_logs, sites, target)
        replace_text(args.records, "".join(json.dumps(row, sort_keys=True) + "\n" for row in records))
        replace_text(args.summary, json.dumps(summary, sort_keys=True) + "\n")
        print(json.dumps(summary, sort_keys=True))
        return 0 if summary["observation_gate_pass"] else 1
    except (OSError, ValueError) as error:
        failed = {
            "v": 1, "measurement": "poller_observation", "enforcement": "not_measured",
            "observation_gate_pass": False, "error": str(error)[:1024],
        }
        replace_text(args.summary, json.dumps(failed) + "\n")
        print(json.dumps(failed), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
