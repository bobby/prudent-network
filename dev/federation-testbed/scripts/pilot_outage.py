"""Cross-check the measured two-Site outage with the approved operating limits."""

import hashlib
from pathlib import Path
import re

import pilot_time
from pilot_evidence import (
    EVIDENCE, SHA256, InputError, duration, object_fields, read_bounded, read_json, text_pattern, version_one,
)

SITES = ("a", "b")
SOURCE_PHASES = ("initial", "restored")
SOURCE_FILES = {
    "issuer-config", "issuer-log-tls-root", "projection-config",
    "projection-catalogue", "projection-site-root", "federation-policy",
}
ISSUER_STATUS_FILES = {"issuer-status-tls-root", "issuer-status-snapshot"}
STATUS_PIN = re.compile(r"status-pin-(?:0[1-9]|[1-5][0-9]|6[0-4])")
MAX_SOURCE_FILE_BYTES = 8 * 1024 * 1024
# Match the stock enrollment service's limit for its TOML configuration.
MAX_ISSUER_CONFIG_BYTES = 16 * 1024
# The signed Prudent status format caps the interval at 24 hours.
MAX_SIGNED_STATUS_AGE_MS = 86_400_000
STATUS_AGE_TRIAL_FIELDS = {
    "status_max_age_ms", "issued_at_ms", "valid_until_ms",
    "accepted", "refused", "refused_without_output",
}
STATUS_AGE_SAMPLE_FIELDS = {"earliest_ms", "latest_ms", "status_sha256"}
AUTHORITY_HISTORIES = ("issuer-status", "issuer-slots", "projection-status", "projection-checkpoint")
RECOVERY_DIGESTS = ("retained_sha256", "older_sha256", "restored_sha256")
RECOVERY_CHECKS = ("older_refused", "restored_accepted")
AUTHORITY_CASES = {
    "single-root": ("authorized_access_at_both_sites",),
    "bilateral": ("authorized_access_at_both_sites", "outside_grant_rejected", "unapproved_root_rejected"),
    "issuer-rotation": ("successor_authorized", "predecessor_rejected"),
    "operator-restore": ("second_operator_restored_authority", "second_operator_restored_relay",
                         "retained_access", "withdrawn_access_denied", "correspondent_reverified"),
}
PUBLISHER_CHECKS = {
    "reported_time_unavailable": True,
    "retained_withdrawal_published": True,
    "fresh_withdrawal_published": False,
    "fresh_withdrawal_published_after_recovery": True,
}
PUBLISHER_DIGESTS = ("observed_policy_sha256", "history_before_sha256", "history_after_sha256")
NETWORK_CHECKS = ("uplinks_disconnected", "cellular_disconnected", "local_service_reachable")
# Includes six time cases for up to 64 receivers with four paths each.
MAX_RESULTS_BYTES = 256 * 1024


def worksheet(approval_sha256):
    return {
        "version": 1,
        "approval_sha256": approval_sha256,
        "window_ms": None,
        "window_evidence": None,
        "sites": {site: {"outcome": "missing", "evidence": None} for site in SITES},
        "time": pilot_time.worksheet(),
        "publisher_time": {
            site: dict.fromkeys((*PUBLISHER_DIGESTS, *PUBLISHER_CHECKS, "status_requests", "evidence"))
            for site in SITES
        },
        "authority_restore": {
            site: {
                history: dict.fromkeys((*RECOVERY_DIGESTS, *RECOVERY_CHECKS, "evidence"))
                for history in AUTHORITY_HISTORIES
            }
            for site in SITES
        },
        "authority_sources": {
            site: {
                phase: dict.fromkeys(("file_sha256", "deployment", "status_age", "issuer_status_age", "evidence"))
                for phase in SOURCE_PHASES
            }
            for site in SITES
        },
        "authority_exercise": {
            case: {"observed_policy_sha256": None, "observed_roots": None,
                   "checks": dict.fromkeys(checks), "evidence": None}
            for case, checks in AUTHORITY_CASES.items()
        },
    }


def validate_source_files(files):
    if not isinstance(files, dict) or not SOURCE_FILES <= files.keys():
        raise InputError("missing required authority source digests")
    if len(files.keys() & ISSUER_STATUS_FILES) != 1:
        raise InputError("approve exactly one issuer status source file")
    extras = files.keys() - SOURCE_FILES - ISSUER_STATUS_FILES
    if len(extras) > 64 or not all(text_pattern(label, STATUS_PIN) for label in extras):
        raise InputError("invalid authority source file labels")
    if not all(text_pattern(value, SHA256) and value != "0" * 64 for value in files.values()):
        raise InputError("invalid authority source file digest")


def validate_source_policy(policy):
    object_fields(policy, set(SITES), "Site authority source policy")
    for phases in policy.values():
        object_fields(phases, set(SOURCE_PHASES), "authority source phases")
        for files in phases.values():
            validate_source_files(files)


def check_issuer_config(raw, age, deployment):
    try:
        from tomllib import TOMLDecodeError, loads
    except ImportError as error:
        raise InputError("issuer configuration verification requires Python 3.11 or newer") from error
    try:
        configured = loads(raw.decode("utf-8"))
    except (TOMLDecodeError, UnicodeDecodeError, RecursionError) as error:
        raise InputError("invalid issuer configuration TOML") from error
    configured_age = configured.get("status_max_age_ms")
    if type(configured_age) is not int or configured_age != age:
        raise InputError("issuer status age differs from the approved retained authority bound")
    audience = configured.get("admission_audience")
    if not isinstance(audience, str) or audience.lower() != deployment:
        raise InputError("issuer admission audience differs from the approved deployment")


def verify_source_files(arguments, approved, age, deployment):
    if len(arguments) != len(approved):
        raise InputError("provide each approved authority source file once")
    paths = {}
    for entry in arguments:
        label, separator, path = entry.partition("=")
        if not separator or not path or label not in approved or label in paths:
            raise InputError("invalid or duplicate authority source argument")
        paths[label] = Path(path)

    observed = {}
    for label, path in paths.items():
        if not path.is_file():
            raise InputError("authority source must be a readable regular file")
        maximum = MAX_ISSUER_CONFIG_BYTES if label == "issuer-config" else MAX_SOURCE_FILE_BYTES
        raw = read_bounded(path, max_bytes=maximum)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != approved[label]:
            raise InputError("authority source file differs from the approved digest")
        if label == "issuer-config":
            check_issuer_config(raw, age, deployment)
        observed[label] = digest
    return observed


def check_status_age(trial, limits, *, issuer=False):
    if trial is None:
        return "missing-age-trial"
    outcome_field = "slot_reused_after_fresh_status" if issuer else "not_after_ms"
    object_fields(trial, STATUS_AGE_TRIAL_FIELDS | {outcome_field}, "authority status age trial")
    for key in ("status_max_age_ms", "issued_at_ms", "valid_until_ms"):
        if not duration(trial[key], minimum=1):
            raise InputError("invalid authority status age trial time")
    accepted, refused = trial["accepted"], trial["refused"]
    for sample in (accepted, refused):
        object_fields(sample, STATUS_AGE_SAMPLE_FIELDS, "authority status age sample")
        if (not duration(sample["earliest_ms"]) or not duration(sample["latest_ms"])
                or sample["earliest_ms"] > sample["latest_ms"]
                or not text_pattern(sample["status_sha256"], SHA256)
                or sample["status_sha256"] == "0" * 64):
            raise InputError("invalid authority status age sample")
    if type(trial["refused_without_output"]) is not bool:
        raise InputError("invalid authority status age refusal")
    if issuer:
        if type(trial[outcome_field]) is not bool:
            raise InputError("invalid issuer slot reuse observation")
    elif not duration(trial[outcome_field], minimum=1):
        raise InputError("invalid projected certificate expiry")
    age = limits["retained_authority_max_age_ms"]
    if trial["status_max_age_ms"] != age:
        return "age-policy-mismatch"
    issued, expires = trial["issued_at_ms"], trial["valid_until_ms"]
    if not 0 < expires - issued <= limits["signed_status_max_age_ms"]:
        return "age-boundary-unproven"
    deadline = min(issued + age, expires)
    if (accepted["status_sha256"] != refused["status_sha256"]
            or any(sample["latest_ms"] - sample["earliest_ms"] > limits["max_clock_uncertainty_ms"]
                   for sample in (accepted, refused))
            or not issued <= accepted["earliest_ms"] <= accepted["latest_ms"] < deadline
            or refused["earliest_ms"] < deadline
            or (deadline < expires and refused["latest_ms"] >= expires)):
        return "age-boundary-unproven"
    if not trial["refused_without_output"]:
        return "unexpected-age-outcome"
    if issuer:
        return "pass" if trial[outcome_field] else "unexpected-age-outcome"
    # The manifest and stock certificate each round down to whole seconds.
    rounding_and_uncertainty = 2 * 999 + limits["max_clock_uncertainty_ms"]
    if (not accepted["latest_ms"] < trial["not_after_ms"] <= deadline
            or deadline - trial["not_after_ms"] > rounding_and_uncertainty):
        return "unexpected-age-outcome"
    return "pass"


def check_authority_sources(sites, approved, limits, deployment):
    object_fields(sites, set(SITES), "authority source Site observations")
    age_failures = ("missing-age-trial", "age-policy-mismatch", "age-boundary-unproven", "unexpected-age-outcome")
    totals = dict.fromkeys(("pass", "missing", "digest-mismatch", "missing-deployment", "deployment-mismatch", *age_failures,
                            *(f"issuer-{failure}" for failure in age_failures)), 0)
    for site, phases in sites.items():
        object_fields(phases, set(SOURCE_PHASES), "authority source observation phases")
        for phase, row in phases.items():
            object_fields(row, {"file_sha256", "deployment", "status_age", "issuer_status_age", "evidence"},
                          "authority source observation")
            if all(value is None for value in row.values()):
                totals["missing"] += 1
                continue
            if not text_pattern(row["evidence"], EVIDENCE):
                raise InputError("invalid authority source evidence reference")
            validate_source_files(row["file_sha256"])
            observed = row["deployment"]
            if observed is not None:
                object_fields(observed, {"issuer", "projection"}, "observed authority deployments")
                if not all(text_pattern(value, SHA256) and value != "0" * 64 for value in observed.values()):
                    raise InputError("invalid observed authority deployment")
            projection = check_status_age(row["status_age"], limits)
            issuer = check_status_age(row["issuer_status_age"], limits, issuer=True)
            if row["file_sha256"] != approved[site][phase]:
                totals["digest-mismatch"] += 1
            elif observed is None:
                totals["missing-deployment"] += 1
            elif any(value != deployment for value in observed.values()):
                totals["deployment-mismatch"] += 1
            elif projection != "pass":
                totals[projection] += 1
            elif issuer != "pass":
                totals[f"issuer-{issuer}"] += 1
            else:
                totals["pass"] += 1
    expected = len(SITES) * len(SOURCE_PHASES)
    return {"expected": expected, **totals, "authority_source_checks_pass": totals["pass"] == expected}


def validate_authority_policy(policy):
    object_fields(policy, {"policy_sha256", "site_roots", "single_root_site", "unapproved_root",
                           "rotation_site", "successor_root"}, "approved authority exercise")
    object_fields(policy["site_roots"], set(SITES), "approved Site roots")
    roots = (*policy["site_roots"].values(), policy["unapproved_root"], policy["successor_root"])
    if (not all(text_pattern(value, SHA256) and value != "0" * 64 for value in (*roots, policy["policy_sha256"]))
            or len(set(roots)) != len(roots)
            or any(policy[key] not in SITES for key in ("single_root_site", "rotation_site"))):
        raise InputError("invalid authority exercise policy or root roster")


def check_authority_exercise(observations, policy):
    object_fields(observations, set(AUTHORITY_CASES), "authority exercise cases")
    roots = policy["site_roots"]
    successor = roots | {policy["rotation_site"]: policy["successor_root"]}
    expected_roots = {
        "single-root": dict.fromkeys(SITES, roots[policy["single_root_site"]]),
        "bilateral": roots | {"unapproved": policy["unapproved_root"]},
        "issuer-rotation": successor,
        "operator-restore": successor,
    }
    totals = dict.fromkeys(("pass", "missing", "policy-drift", "unexpected-outcome"), 0)
    for case, fields in AUTHORITY_CASES.items():
        row = observations[case]
        object_fields(row, {"observed_policy_sha256", "observed_roots", "checks", "evidence"},
                      "authority exercise observation")
        checks = row["checks"]
        object_fields(checks, set(fields), "authority exercise checks")
        if all(row[key] is None for key in ("observed_policy_sha256", "observed_roots", "evidence")) and all(
            value is None for value in checks.values()
        ):
            totals["missing"] += 1
            continue
        observed_roots = row["observed_roots"]
        object_fields(observed_roots, set(expected_roots[case]), "observed authority roots")
        if (not all(text_pattern(value, SHA256) and value != "0" * 64
                    for value in (*observed_roots.values(), row["observed_policy_sha256"]))
                or not text_pattern(row["evidence"], EVIDENCE)
                or any(type(value) is not bool for value in checks.values())):
            raise InputError("invalid authority exercise observation")
        if row["observed_policy_sha256"] != policy["policy_sha256"] or observed_roots != expected_roots[case]:
            totals["policy-drift"] += 1
        else:
            totals["pass" if all(checks.values()) else "unexpected-outcome"] += 1
    expected = len(AUTHORITY_CASES)
    return {"expected": expected, **totals, "authority_exercise_pass": totals["pass"] == expected}


def check_site(row, allowed_uncertainty):
    if isinstance(row, dict) and row.get("outcome") == "missing":
        object_fields(row, {"outcome", "evidence"}, "missing Site outage observation")
        if row["evidence"] is not None and not text_pattern(row["evidence"], EVIDENCE):
            raise InputError("invalid missing Site outage evidence reference")
        return "missing"
    object_fields(row, {"outcome", "evidence", "clock_uncertainty_ms", *NETWORK_CHECKS},
                  "Site outage observation")
    if (row["outcome"] != "observed" or not text_pattern(row["evidence"], EVIDENCE)
            or not duration(row["clock_uncertainty_ms"])
            or any(type(row[field]) is not bool for field in NETWORK_CHECKS)):
        raise InputError("invalid Site outage observation")
    if not all(row[field] for field in NETWORK_CHECKS):
        return "network-mismatch"
    if row["clock_uncertainty_ms"] > allowed_uncertainty:
        return "clock-over-limit"
    return "pass"


def check_authority_restore(sites):
    object_fields(sites, set(SITES), "authority restore Site roster")
    totals = dict.fromkeys(("pass", "missing", "digest-mismatch", "unexpected-startup-result"), 0)
    for site in sites.values():
        object_fields(site, set(AUTHORITY_HISTORIES), "authority restore history roster")
        for row in site.values():
            object_fields(row, {*RECOVERY_DIGESTS, *RECOVERY_CHECKS, "evidence"}, "authority restore observation")
            if all(value is None for value in row.values()):
                totals["missing"] += 1
                continue
            if (not all(text_pattern(row[key], SHA256) and row[key] != "0" * 64 for key in RECOVERY_DIGESTS)
                    or any(type(row[key]) is not bool for key in RECOVERY_CHECKS)
                    or not text_pattern(row["evidence"], EVIDENCE)):
                raise InputError("invalid authority restore observation")
            if row["restored_sha256"] != row["retained_sha256"] or row["older_sha256"] == row["retained_sha256"]:
                totals["digest-mismatch"] += 1
            elif not all(row[key] for key in RECOVERY_CHECKS):
                totals["unexpected-startup-result"] += 1
            else:
                totals["pass"] += 1
        issuer_states = [site[case]["retained_sha256"] for case in ("issuer-status", "issuer-slots")]
        if all(issuer_states) and issuer_states[0] != issuer_states[1]:
            raise InputError("issuer restore trials must use the same independently retained state")
    expected = len(SITES) * len(AUTHORITY_HISTORIES)
    return {"expected": expected, **totals, "authority_restore_checks_pass": totals["pass"] == expected}


def check_publisher_time(sites, time_policies):
    object_fields(sites, set(SITES), "publisher time Site roster")
    totals = dict.fromkeys(("pass", "missing", "policy-drift", "refresh-during-clock-loss",
                            "unexpected-publication"), 0)
    for site, row in sites.items():
        object_fields(row, {*PUBLISHER_DIGESTS, *PUBLISHER_CHECKS, "status_requests", "evidence"},
                      "publisher time observation")
        if all(value is None for value in row.values()):
            totals["missing"] += 1
            continue
        if (not all(text_pattern(row[key], SHA256) and row[key] != "0" * 64 for key in PUBLISHER_DIGESTS)
                or any(type(row[key]) is not bool for key in PUBLISHER_CHECKS)
                or not duration(row["status_requests"]) or not text_pattern(row["evidence"], EVIDENCE)):
            raise InputError("invalid publisher time observation")
        if row["observed_policy_sha256"] != time_policies[site]["policy_sha256"]:
            totals["policy-drift"] += 1
        elif row["status_requests"] or row["history_before_sha256"] != row["history_after_sha256"]:
            totals["refresh-during-clock-loss"] += 1
        elif any(row[key] != expected for key, expected in PUBLISHER_CHECKS.items()):
            totals["unexpected-publication"] += 1
        else:
            totals["pass"] += 1
    return {"expected": len(SITES), **totals, "publisher_time_checks_pass": totals["pass"] == len(SITES)}


def summarize(path, approval_sha256, limits, time_policies, receivers, authority_policy, source_policy, deployment):
    _, results = read_json(path, max_bytes=MAX_RESULTS_BYTES)
    object_fields(results, {"version", "approval_sha256", "window_ms", "window_evidence",
                            "sites", "time", "publisher_time", "authority_restore", "authority_exercise", "authority_sources"},
                  "outage results")
    if not version_one(results["version"]) or results["approval_sha256"] != approval_sha256:
        raise InputError("outage results do not refer to the jointly approved pilot run")
    window = results["window_ms"]
    window_evidence = results["window_evidence"]
    if window is None and window_evidence is None:
        window_result = "missing"
    elif not duration(window) or not text_pattern(window_evidence, EVIDENCE):
        raise InputError("invalid outage window or evidence reference")
    elif window < limits["minimum_isolation_ms"]:
        window_result = "short-window"
    elif window > limits["planned_outage_ms"]:
        window_result = "outside-planned-window"
    else:
        window_result = "pass"
    object_fields(results["sites"], set(SITES), "Site outage observations")
    outcomes = [check_site(results["sites"][site], limits["max_clock_uncertainty_ms"])
                for site in SITES]
    time = pilot_time.summarize(results["time"], time_policies, limits["max_clock_uncertainty_ms"], receivers)
    restore = check_authority_restore(results["authority_restore"])
    publish = check_publisher_time(results["publisher_time"], time_policies)
    sources = check_authority_sources(results["authority_sources"], source_policy, limits, deployment)
    exercise = check_authority_exercise(results["authority_exercise"], authority_policy)
    return {
        "window_ms": window,
        "window_result": window_result,
        "sites": {
            "expected": len(SITES),
            **{key: outcomes.count(key) for key in ("pass", "missing", "network-mismatch", "clock-over-limit")},
        },
        "time": time,
        "authority_restore": restore,
        "authority_sources": sources,
        "publisher_time": publish,
        "authority_exercise": exercise,
        "outage_checks_pass": (window_result == "pass" and all(outcome == "pass" for outcome in outcomes)
                               and time["time_checks_pass"] and restore["authority_restore_checks_pass"]
                               and publish["publisher_time_checks_pass"] and exercise["authority_exercise_pass"]
                               and sources["authority_source_checks_pass"]),
    }
