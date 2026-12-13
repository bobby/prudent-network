"""Bounded, redacted JSON input for the pilot evidence checkers."""

import hashlib
import json
import re

from measure import InputError, invalid_constant, unique_object

MAX_BYTES = 4 * 1024 * 1024
MAX_MS = 2**64 - 1
SHA256 = re.compile(r"[0-9a-f]{64}")
EVIDENCE = re.compile(r"ev-[0-9]{4,6}")


def read_bounded(path, *, max_bytes=MAX_BYTES):
    try:
        with path.open("rb") as stream:
            raw = stream.read(max_bytes + 1)
    except (OSError, ValueError) as error:
        raise InputError("unable to read bounded input") from error
    if len(raw) > max_bytes:
        raise InputError("file exceeds the byte limit")
    return raw


def read_json(path, *, max_bytes=MAX_BYTES):
    try:
        raw = read_bounded(path, max_bytes=max_bytes)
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


def approved_plan(approved, approved_digest, approval_digest):
    if not text_pattern(approved_digest, SHA256):
        raise InputError("invalid approved plan digest")
    if not text_pattern(approval_digest, SHA256):
        raise InputError("invalid pilot approval digest")
    raw, plan = read_json(approved)
    if hashlib.sha256(raw).hexdigest() != approved_digest:
        raise InputError("input does not match the approved plan")
    if not isinstance(plan, dict) or not version_one(plan.get("version")):
        raise InputError("unsupported plan version")
    return plan


def observation_worksheet(approved_digest, approval_digest, rows):
    return {
        "version": 1,
        "plan_sha256": approved_digest,
        "approval_sha256": approval_digest,
        "observations": [row | {"outcome": "missing", "evidence": None} for row in rows],
    }


def approved_inputs(approved, observed, approved_digest, approval_digest, extra_result_fields=(),
                    *, max_results_bytes=MAX_BYTES):
    plan = approved_plan(approved, approved_digest, approval_digest)
    _, results = read_json(observed, max_bytes=max_results_bytes)
    object_fields(results, {"version", "plan_sha256", "approval_sha256", "observations",
                            *extra_result_fields}, "results")
    if not version_one(results["version"]) or results["plan_sha256"] != approved_digest:
        raise InputError("results do not refer to the approved plan")
    if results["approval_sha256"] != approval_digest:
        raise InputError("results do not refer to the jointly approved pilot run")
    return plan, results
