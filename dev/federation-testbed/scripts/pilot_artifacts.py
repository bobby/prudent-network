"""Check observed deployment artifacts against the jointly approved roster."""

import re

from pilot_evidence import EVIDENCE, SHA256, InputError, object_fields, read_json, text_pattern, version_one

VERSION = re.compile(r"[!-~](?:[ -~]{0,94}[!-~])?")
STATES = ("pass", "missing", "mismatch")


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


def worksheet(approval, artifacts):
    return {
        "version": 1,
        "approval_sha256": approval,
        "targets": {
            target: {component: {"observed": None, "evidence": None} for component in components}
            for target, components in artifacts.items()
        },
    }


def summarize(path, approval, artifacts):
    _, results = read_json(path)
    object_fields(results, {"version", "approval_sha256", "targets"}, "artifact results")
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
    return {"expected": sum(totals.values()), **totals, "artifact_checks_pass": not (totals["missing"] or totals["mismatch"])}
