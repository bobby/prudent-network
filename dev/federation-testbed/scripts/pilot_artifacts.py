"""Check observed deployment artifacts against the jointly approved roster."""

import re

from pilot_evidence import EVIDENCE, SHA256, InputError, object_fields, read_json, text_pattern, version_one

VERSION = re.compile(r"[!-~](?:[ -~]{0,94}[!-~])?")
STATES = ("pass", "missing", "mismatch")
MOBILE_PLATFORMS = ("ios", "android")
MOBILE_CHECKS = (
    "same_device_host_key_verified", "different_host_key_rejected", "different_deployment_rejected",
    "certificate_imported", "renewal_delivered", "retired_certificate_otherwise_valid",
    "replacement_delivered_after_restart", "replacement_correspondent_reverified",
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


def mobile_traffic(trial, receivers):
    paths = receivers["a"] | receivers["b"]
    return {
        label: {
            path: ("retired_fresh_denied", "retained_delivered", "retired_existing_denied")
            if path.endswith("-tcp") else ("retired_fresh_denied", "retained_delivered")
            for path in paths[label]
        } for label in trial["receivers"]
    }


def worksheet(approval, artifacts, mobile, receivers):
    return {
        "version": 1,
        "approval_sha256": approval,
        "targets": {
            target: {component: {"observed": None, "evidence": None} for component in components}
            for target, components in artifacts.items()
        },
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


def summarize(path, approval, artifacts, mobile, receivers):
    _, results = read_json(path)
    object_fields(results, {"version", "approval_sha256", "targets", "mobile_enrollment"}, "artifact results")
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
            object_fields(row, {"observed", "evidence"}, "artifact observation")
            if row["observed"] is None and row["evidence"] is None:
                totals["missing"] += 1
                continue
            validate_release(row["observed"])
            if not text_pattern(row["evidence"], EVIDENCE):
                raise InputError("invalid artifact observation evidence reference")
            totals["pass" if row["observed"] == approved else "mismatch"] += 1
    return {"expected": sum(totals.values()), **totals, "artifact_checks_pass": not (totals["missing"] or totals["mismatch"]),
            "mobile_enrollment": check_mobile(results["mobile_enrollment"], mobile, receivers)}
