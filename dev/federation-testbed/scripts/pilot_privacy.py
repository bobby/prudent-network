"""Review private evidence against the approved two-Site privacy settings."""

from collections import Counter
import re

from pilot_evidence import (
    EVIDENCE, SHA256, InputError, duration, object_fields, read_json, text_pattern, version_one,
)

CHECKS = ("relay-content", "correspondent", "group-access", "egress", "restricted-access")
MAX_STORES = 32
MAX_RESULTS_BYTES = 64 * 1024
STORE = re.compile(r"store-[0-9]{2}")


def validate_site_policies(policies):
    object_fields(policies, {"a", "b"}, "Site privacy policies")
    for policy in policies.values():
        object_fields(policy, {"policy_sha256", "retention_ms"}, "Site privacy policy")
        if not text_pattern(policy["policy_sha256"], SHA256) or policy["policy_sha256"] == "0" * 64:
            raise InputError("invalid Site privacy policy digest")
        stores = policy["retention_ms"]
        if (not isinstance(stores, dict) or not 1 <= len(stores) <= MAX_STORES
                or any(not text_pattern(store, STORE) or not duration(limit, minimum=1)
                       for store, limit in stores.items())):
            raise InputError("invalid approved store retention limits")


def worksheet(approval_sha256, policies):
    def pending():
        return {"outcome": "missing", "evidence": None}

    return {
        "version": 1,
        "approval_sha256": approval_sha256,
        "sites": {
            site: {
                "observed_policy_sha256": None,
                "checks": {check: {"control": pending(), "boundary": pending()} for check in CHECKS},
                "retention": {store: pending() for store in policy["retention_ms"]},
            }
            for site, policy in policies.items()
        },
    }


def observation(row):
    object_fields(row, {"outcome", "evidence"}, "privacy observation")
    outcome = row["outcome"]
    if outcome == "missing" and row["evidence"] is None:
        return outcome
    if outcome not in ("pass", "failed", "missing") or not text_pattern(row["evidence"], EVIDENCE):
        raise InputError("invalid privacy outcome or restricted evidence reference")
    return outcome


def retention_result(row, maximum_age):
    if isinstance(row, dict) and row.get("outcome") == "missing":
        return observation(row)
    object_fields(row, {"outcome", "presence_evidence", "inspection_evidence", "age_ms",
                        "deleted"}, "retention observation")
    if (row["outcome"] != "observed" or type(row["deleted"]) is not bool
            or not duration(row["age_ms"])
            or not all(text_pattern(row[field], EVIDENCE)
                       for field in ("presence_evidence", "inspection_evidence"))):
        raise InputError("invalid retention observation")
    if not row["deleted"]:
        return "still-present"
    if row["age_ms"] > maximum_age:
        return "past-limit"
    return "pass"


def summarize(path, approval_sha256, policies):
    _, results = read_json(path, max_bytes=MAX_RESULTS_BYTES)
    object_fields(results, {"version", "approval_sha256", "sites"}, "privacy results")
    if not version_one(results["version"]) or results["approval_sha256"] != approval_sha256:
        raise InputError("privacy results do not refer to the jointly approved pilot run")
    object_fields(results["sites"], policies.keys(), "Site privacy observations")

    policies_seen = Counter()
    checks = Counter()
    retention = Counter()
    for site, approved in policies.items():
        observed = results["sites"][site]
        object_fields(observed, {"observed_policy_sha256", "checks", "retention"}, "Site privacy evidence")
        digest = observed["observed_policy_sha256"]
        if digest is None:
            policies_seen["missing"] += 1
        elif not text_pattern(digest, SHA256):
            raise InputError("invalid observed privacy policy digest")
        else:
            policies_seen["pass" if digest == approved["policy_sha256"] else "changed"] += 1
        object_fields(observed["checks"], set(CHECKS), "privacy checks")
        for row in observed["checks"].values():
            object_fields(row, {"control", "boundary"}, "privacy check")
            control = observation(row["control"])
            boundary = observation(row["boundary"])
            if "failed" in (control, boundary):
                checks["failed"] += 1
            elif "missing" in (control, boundary):
                checks["missing"] += 1
            else:
                checks["pass"] += 1
        stores = approved["retention_ms"]
        object_fields(observed["retention"], stores.keys(), "store retention observations")
        for store, limit in stores.items():
            retention[retention_result(observed["retention"][store], limit)] += 1

    return {
        "policies": totals(policies_seen, "pass", "missing", "changed"),
        "checks": totals(checks, "pass", "missing", "failed"),
        "retention": totals(retention, "pass", "missing", "still-present", "past-limit"),
        "privacy_checks_pass": all(counts["pass"] == counts.total()
                                   for counts in (policies_seen, checks, retention)),
    }


def totals(counts, *outcomes):
    return {"expected": counts.total(), **{key: counts[key] for key in outcomes}}
