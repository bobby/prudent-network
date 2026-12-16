"""Check observed deployment artifacts against the jointly approved roster."""

import hashlib
import os
import re
import stat

import pilot_outage
import pilot_time
from pilot_evidence import EVIDENCE, SHA256, InputError, duration, object_fields, read_json, text_pattern, version_one

VERSION = re.compile(r"[!-~](?:[ -~]{0,94}[!-~])?")
STATES = ("pass", "missing", "mismatch")
MOBILE_PLATFORMS = ("ios", "android")
SITES = ("a", "b")
ROLLOUT_PHASES = ("candidate-installed", "fallback-installed", "candidate-restored")
ROLLOUT_PATH_CHECKS = ("retired_denied", "control_delivered")
# The receiver changes binaries while the approved trust configuration stays
# fixed. The generated withdrawal fragment has its own signed publication.
RECEIVER_FILES = frozenset({
    "nebula-base", "nebula-ca", "publisher", "transport-ca", "receiver-env",
    "receiver-time", "time-source-unit", "time-guard-unit", "time-drop-in",
    "withdrawal-drop-in", "sync-unit", "sync-timer", "nebula-unit",
})
EXTRA_FILES = frozenset(f"extra-{index:02}" for index in range(1, 33))
MAX_RECEIVER_FILE_BYTES = 8 * 1024**2
MOBILE_CHECKS = (
    "same_device_host_key_verified", "different_host_key_rejected", "different_deployment_rejected",
    "certificate_imported", "renewal_certificate_matched_after_restart", "retired_certificate_otherwise_valid",
    "original_membership_current", "aged_status_refused_after_restart", "fresh_status_restored",
    "revoked_membership_refused",
    "replacement_membership_current",
    "replacement_correspondent_reverified",
)


def validate_release(release):
    object_fields(release, {"release", "runtime_version", "sha256"}, "deployed artifact")
    if (not text_pattern(release["sha256"], SHA256) or release["sha256"] == "0" * 64
            or not all(text_pattern(release[field], VERSION) for field in ("release", "runtime_version"))):
        raise InputError("invalid deployed artifact version or digest")


def validate_roster(artifacts, delivery, withdrawal):
    # The two plans have already passed their respective roster validators.
    targets = {
        entry["id"]: {"simplex", "nebula"} if "-linux-" in entry["id"] else {"simplex", "nebula", "witness"}
        for entry in delivery["endpoints"]
    }
    targets.update({entry["id"]: {"nebula", "time-guard"} for entry in withdrawal["receivers"]})
    for site in ("a", "b"):
        targets[f"{site}-issuer"] = {"enrollment"}
        targets[f"{site}-projection"] = {"prudent-meshd"}
        targets[f"{site}-smp"] = {"smp"}
        targets[f"{site}-xftp"] = {"xftp"}
    object_fields(artifacts, set(targets), "artifact target roster")
    for target, components in targets.items():
        object_fields(artifacts[target], components, "artifact component roster")
        for release in artifacts[target].values():
            validate_release(release)


def validate_mobile_roster(mobile, delivery, withdrawal):
    object_fields(mobile, set(MOBILE_PLATFORMS), "mobile enrollment platforms")
    endpoints = {entry["id"] for entry in delivery["endpoints"]}
    available = {entry["id"] for entry in withdrawal["receivers"]}
    for platform, trial in mobile.items():
        object_fields(trial, {"original", "replacement", "receivers"}, "mobile enrollment trial")
        original, replacement = trial["original"], trial["replacement"]
        if (not all(isinstance(label, str) and label in endpoints and f"-{platform}-" in label
                    for label in (original, replacement)) or original == replacement):
            raise InputError("mobile trial requires distinct approved endpoints on its platform")
        receivers = trial["receivers"]
        if (not isinstance(receivers, list) or not 1 <= len(receivers) <= len(available)
                or not all(isinstance(label, str) and label in available for label in receivers)
                or len(set(receivers)) != len(receivers)):
            raise InputError("mobile trial requires a distinct list of approved receivers")


def validate_receiver_files(files):
    if (not isinstance(files, dict) or not RECEIVER_FILES <= files.keys() <= RECEIVER_FILES | EXTRA_FILES
            or not all(text_pattern(value, SHA256) and value != "0" * 64 for value in files.values())):
        raise InputError("invalid receiver configuration file roster or digest")


def validate_receiver_rollout(rollout, artifacts, receivers):
    object_fields(rollout, set(SITES), "approved receiver rollout Sites")
    for site, plan in rollout.items():
        object_fields(plan, {"receiver", "runbook_sha256", "fallback", "configuration_sha256"},
                      "approved receiver rollout")
        validate_receiver_files(plan["configuration_sha256"])
        label = plan["receiver"]
        if not isinstance(label, str) or label not in receivers[site]:
            raise InputError("rollout requires an approved receiver at each Site")
        digest = plan["runbook_sha256"]
        if not text_pattern(digest, SHA256) or digest == "0" * 64:
            raise InputError("invalid approved receiver rollout runbook digest")
        candidate = artifacts[label]
        fallback = plan["fallback"]
        object_fields(fallback, set(candidate), "approved recovery component roster")
        for release in fallback.values():
            validate_release(release)
        if all(fallback[name]["sha256"] == release["sha256"] for name, release in candidate.items()):
            raise InputError("receiver rollout requires a distinct approved fallback artifact")


# Stage packages on a local filesystem. Bound both total I/O and memory per file.
MAX_PACKAGE_BYTES = 2 * 1024**3
MAX_RUNBOOK_BYTES = 8 * 1024**2


def file_digest(path, limit):
    digest = hashlib.sha256()
    try:
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK)) as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
                raise InputError("expected a nonempty regular file within the size limit")
            remaining = before.st_size
            while remaining:
                block = source.read(min(remaining, 1024**2))
                if not block:
                    raise InputError("artifact file truncated during verification")
                digest.update(block)
                remaining -= len(block)
            after = os.fstat(source.fileno())
            if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
                    before.st_size, before.st_mtime_ns, before.st_ctime_ns):
                raise InputError("artifact file changed during verification")
    except InputError:
        raise
    except (OSError, ValueError) as error:
        raise InputError("unable to read deployment file") from error
    return digest.hexdigest()


def file_paths(entries, expected):
    if len(entries) != len(expected):
        raise InputError("expected the complete approved file roster")
    paths = {}
    for entry in entries:
        name, _, path = entry.partition("=")
        if not path or name not in expected or name in paths:
            raise InputError("expected each approved file exactly once")
        paths[name] = path
    return paths


def verify_files(candidate, target, components, phase, runbook, receiver_files):
    releases = candidate["artifacts"].get(target)
    if releases is None:
        raise InputError("target outside approved artifact roster")
    plan = None
    if phase is not None:
        site = next((site for site, item in candidate["receiver_rollout"].items()
                     if item["receiver"] == target), None)
        if site is None or runbook is None:
            raise InputError("rollout requires an approved trial receiver and runbook")
        plan = candidate["receiver_rollout"][site]
        if phase == "fallback-installed":
            releases = plan["fallback"]
    elif runbook is not None or receiver_files:
        raise InputError("receiver files and runbook require a rollout phase")

    paths = file_paths(components, releases)
    configuration = {}
    if plan:
        approved = plan["configuration_sha256"]
        files = file_paths(receiver_files, approved)
        raw, _ = pilot_outage.read_source_file(files.pop("receiver-time"), "receiver-time")
        configuration = {name: file_digest(path, MAX_RECEIVER_FILE_BYTES) for name, path in files.items()}
        configuration["receiver-time"] = hashlib.sha256(raw).hexdigest()
        if configuration != approved:
            raise InputError("receiver configuration differs from the approved deployment")
        pilot_time.check_config(
            pilot_outage.parse_source_config(raw, "receiver-time"),
            candidate["site_time_sources"][site]["max_holdover_ms"],
            candidate["operating_limits"]["max_clock_uncertainty_ms"],
        )
        if file_digest(runbook, MAX_RUNBOOK_BYTES) != plan["runbook_sha256"]:
            raise InputError("runbook differs from the approved procedure")
    measured = {name: file_digest(path, MAX_PACKAGE_BYTES) for name, path in paths.items()}
    if any(measured[name] != release["sha256"] for name, release in releases.items()):
        raise InputError("artifact differs from the approved deployment")
    return measured, configuration


def mobile_traffic(trial, receivers):
    paths = receivers["a"] | receivers["b"]
    checks = ("renewal_delivered", "retired_fresh_denied", "retained_delivered",
              "replacement_delivered_before_restart", "replacement_delivered_after_restart",
              "retired_fresh_denied_after_restart", "retained_delivered_after_restart")
    return {
        label: {
            path: checks + ("retired_existing_denied",) if path.endswith("-tcp") else checks
            for path in paths[label]
        } for label in trial["receivers"]
    }


def rollout_worksheet(rollout, receivers):
    return {
        site: {
            "receiver": plan["receiver"],
            "runbook_sha256": None,
            "independent_operator_confirmed": None,
            "phases": {
                phase: {
                    "observed": None,
                    "configuration_sha256": None,
                    "generation": None,
                    "inventory_sha256": None,
                    "retired_certificate_otherwise_valid": None,
                    "traffic": {path: dict.fromkeys(ROLLOUT_PATH_CHECKS)
                                for path in receivers[site][plan["receiver"]]},
                    "evidence": None,
                }
                for phase in ROLLOUT_PHASES
            },
        }
        for site, plan in rollout.items()
    }


def observation_fields(component):
    if component == "witness":
        return ("observed", "evidence", "status_max_age_ms")
    return ("observed", "evidence")


def worksheet(approval, artifacts, mobile, receivers, rollout):
    return {
        "version": 1,
        "approval_sha256": approval,
        "targets": {
            target: {component: dict.fromkeys(observation_fields(component)) for component in components}
            for target, components in artifacts.items()
        },
        "receiver_rollout": rollout_worksheet(rollout, receivers),
        "mobile_enrollment": {
            platform: {
                "trial": trial, "observed": dict.fromkeys(MOBILE_CHECKS), "evidence": None,
                "traffic": {label: {path: dict.fromkeys(fields) for path, fields in paths.items()}
                            for label, paths in mobile_traffic(trial, receivers).items()},
            }
            for platform, trial in mobile.items()
        },
    }


def check_mobile(observations, mobile, receivers):
    object_fields(observations, set(MOBILE_PLATFORMS), "observed mobile enrollment platforms")
    totals = dict.fromkeys(("pass", "missing", "unexpected-outcome"), 0)
    for platform, row in observations.items():
        object_fields(row, {"trial", "observed", "evidence", "traffic"}, "mobile enrollment observation")
        if row["trial"] != mobile[platform]:
            raise InputError("observed mobile trial differs from the approved roster")
        checks = row["observed"]
        object_fields(checks, set(MOBILE_CHECKS), "mobile enrollment checks")
        values = list(checks.values())
        expected = mobile_traffic(mobile[platform], receivers)
        object_fields(row["traffic"], set(expected), "mobile withdrawal receivers")
        for label, paths in expected.items():
            observed_paths = row["traffic"][label]
            object_fields(observed_paths, set(paths), "mobile withdrawal paths")
            for path, fields in paths.items():
                object_fields(observed_paths[path], set(fields), "mobile withdrawal traffic")
                values.extend(observed_paths[path].values())
        if row["evidence"] is None and all(value is None for value in values):
            totals["missing"] += 1
            continue
        if not text_pattern(row["evidence"], EVIDENCE) or any(type(value) is not bool for value in values):
            raise InputError("invalid mobile enrollment observation")
        totals["pass" if all(values) else "unexpected-outcome"] += 1
    return {"expected": len(MOBILE_PLATFORMS), **totals,
            "mobile_checks_pass": totals["pass"] == len(MOBILE_PLATFORMS)}


def rollout_phase(row, releases, configuration, paths, publication):
    object_fields(row, {"observed", "configuration_sha256", "generation", "inventory_sha256",
                        "retired_certificate_otherwise_valid", "traffic", "evidence"}, "receiver rollout phase")
    object_fields(row["traffic"], set(paths), "receiver rollout paths")
    traffic = []
    for checks in row["traffic"].values():
        object_fields(checks, set(ROLLOUT_PATH_CHECKS), "receiver rollout traffic checks")
        traffic.extend(checks.values())
    scalars = [value for key, value in row.items() if key != "traffic"]
    if all(value is None for value in scalars + traffic):
        return "missing"
    if (not text_pattern(row["evidence"], EVIDENCE) or not duration(row["generation"], minimum=1)
            or not text_pattern(row["inventory_sha256"], SHA256)
            or type(row["retired_certificate_otherwise_valid"]) is not bool
            or any(type(value) is not bool for value in traffic)):
        raise InputError("invalid receiver rollout observation")
    object_fields(row["observed"], set(releases), "observed rollout component roster")
    for release in row["observed"].values():
        validate_release(release)
    validate_receiver_files(row["configuration_sha256"])
    if row["configuration_sha256"] != configuration:
        return "configuration-mismatch"
    if row["observed"] != releases:
        return "artifact-mismatch"
    if (row["generation"], row["inventory_sha256"]) != (publication["generation"], publication["inventory_sha256"]):
        return "withdrawal-mismatch"
    if not row["retired_certificate_otherwise_valid"] or not all(traffic):
        return "traffic-failed"
    return "pass"


def check_receiver_rollout(observed, rollout, artifacts, receivers, publication):
    object_fields(observed, set(SITES), "observed receiver rollout Sites")
    counts = dict.fromkeys(("pass", "missing", "artifact-mismatch", "configuration-mismatch",
                            "withdrawal-mismatch", "traffic-failed"), 0)
    operator_pass = 0
    for site, plan in rollout.items():
        trial = observed[site]
        label = plan["receiver"]
        object_fields(trial, {"receiver", "runbook_sha256", "independent_operator_confirmed", "phases"},
                      "observed receiver rollout")
        if trial["receiver"] != label:
            raise InputError("observed rollout receiver differs from the approved roster")
        digest, operator = trial["runbook_sha256"], trial["independent_operator_confirmed"]
        if ((digest is not None and not text_pattern(digest, SHA256))
                or (operator is not None and type(operator) is not bool)):
            raise InputError("invalid receiver rollout operator evidence")
        operator_pass += digest == plan["runbook_sha256"] and operator is True
        phases = trial["phases"]
        object_fields(phases, set(ROLLOUT_PHASES), "receiver rollout phases")
        for phase, row in phases.items():
            releases = plan["fallback"] if phase == "fallback-installed" else artifacts[label]
            outcome = rollout_phase(row, releases, plan["configuration_sha256"], receivers[site][label], publication)
            counts[outcome] += 1
    expected = len(SITES) * len(ROLLOUT_PHASES)
    return counts | {"expected": expected, "operator_pass": operator_pass,
                     "receiver_rollout_checks_pass": operator_pass == len(SITES) and counts["pass"] == expected}


def summarize(path, approval, artifacts, mobile, receivers, rollout, publication, authority_age):
    _, results = read_json(path)
    object_fields(results, {"version", "approval_sha256", "targets", "mobile_enrollment", "receiver_rollout"}, "artifact results")
    if not version_one(results["version"]) or results["approval_sha256"] != approval:
        raise InputError("artifact results do not refer to the jointly approved pilot run")
    targets = results["targets"]
    object_fields(targets, set(artifacts), "observed artifact target roster")
    totals = dict.fromkeys(STATES, 0)
    for target, components in artifacts.items():
        observations = targets[target]
        object_fields(observations, set(components), "observed artifact component roster")
        for component, approved in components.items():
            row = observations[component]
            object_fields(row, set(observation_fields(component)), "artifact observation")
            if all(value is None for value in row.values()):
                totals["missing"] += 1
                continue
            validate_release(row["observed"])
            if not text_pattern(row["evidence"], EVIDENCE):
                raise InputError("invalid artifact observation evidence reference")
            matches = row["observed"] == approved
            if component == "witness":
                age = row["status_max_age_ms"]
                if age is None:
                    totals["missing"] += 1
                    continue
                if type(age) is not int or not 1 <= age <= 86_400_000:
                    raise InputError("invalid observed witness status age")
                matches = matches and age == authority_age
            totals["pass" if matches else "mismatch"] += 1
    return {"expected": sum(totals.values()), **totals, "artifact_checks_pass": not (totals["missing"] or totals["mismatch"]),
            "mobile_enrollment": check_mobile(results["mobile_enrollment"], mobile, receivers),
            "receiver_rollout": check_receiver_rollout(
                results["receiver_rollout"], rollout, artifacts, receivers, publication)}
