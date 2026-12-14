"""Review bounded time and fail-closed observations for both pilot Sites."""

from pilot_evidence import EVIDENCE, SHA256, InputError, duration, object_fields, text_pattern

SITES = ("a", "b")

DENIAL = {"new_access": False, "existing_traffic": False, "issuance": False, "local_withdrawal": True}
CASES = {
    "holdover": {"new_access": True, "existing_traffic": True},
    "holdover-expired": DENIAL,
    "uncertainty-exceeded": DENIAL,
    "clock-discontinuity": DENIAL,
    "restart-without-time": {"new_access": False, "issuance": False, "local_withdrawal": True},
    "fresh-time-recovery": {"new_access": True, "withdrawn_access": False},
}
BOUNDED = ("holdover", "holdover-expired", "uncertainty-exceeded", "fresh-time-recovery")


def validate_site_policies(policies):
    object_fields(policies, set(SITES), "Site time policies")
    for policy in policies.values():
        object_fields(policy, {"policy_sha256", "max_holdover_ms"}, "Site time policy")
        if (not text_pattern(policy["policy_sha256"], SHA256) or policy["policy_sha256"] == "0" * 64
                or not duration(policy["max_holdover_ms"], minimum=1)):
            raise InputError("invalid Site time policy digest or holdover limit")


def worksheet():
    return {
        site: {case: {"outcome": "missing", "evidence": None} for case in CASES}
        for site in SITES
    }


def bounds_match(case, row, holdover, uncertainty):
    age = row["observation_age_upper_ms"]
    width = row["clock_uncertainty_ms"]
    if case not in BOUNDED:
        if age is not None or width is not None:
            raise InputError("unusable Site time observation must leave both measurements null")
        return not row["new_observation"]
    if not duration(age) or not duration(width):
        raise InputError("invalid Site time observation age or uncertainty")
    if row["new_observation"] != (case == "fresh-time-recovery"):
        return False
    return ((age > holdover) == (case == "holdover-expired")
            and (width > uncertainty) == (case == "uncertainty-exceeded"))


def check_case(case, row, policy, uncertainty):
    expected = CASES[case]
    if not isinstance(row, dict):
        raise InputError("invalid Site time observation")
    if row.get("outcome") in ("missing", "failed"):
        object_fields(row, {"outcome", "evidence"}, "incomplete Site time observation")
        if row["outcome"] == "missing" and row["evidence"] is None:
            return "missing"
        if not text_pattern(row["evidence"], EVIDENCE):
            raise InputError("invalid Site time observation evidence reference")
        return row["outcome"]
    object_fields(row, {"outcome", "evidence", "observed_policy_sha256", "observation_age_upper_ms",
                        "clock_uncertainty_ms", "new_observation", "probes"}, "Site time observation")
    object_fields(row["probes"], set(expected), "Site time probes")
    if (row["outcome"] != "observed" or not text_pattern(row["evidence"], EVIDENCE)
            or not text_pattern(row["observed_policy_sha256"], SHA256)
            or type(row["new_observation"]) is not bool
            or any(type(result) is not bool for result in row["probes"].values())):
        raise InputError("invalid Site time observation")
    if row["observed_policy_sha256"] != policy["policy_sha256"]:
        return "policy-drift"
    if not bounds_match(case, row, policy["max_holdover_ms"], uncertainty):
        return "time-boundary-unproven"
    return "pass" if row["probes"] == expected else "unexpected-access"


def summarize(rows, policies, uncertainty):
    object_fields(rows, set(SITES), "Site time observations")
    counts = {status: 0 for status in (
        "pass", "missing", "failed", "policy-drift", "time-boundary-unproven", "unexpected-access",
    )}
    for site in SITES:
        cases = rows[site]
        object_fields(cases, set(CASES), "Site time cases")
        for case, observation in cases.items():
            outcome = check_case(case, observation, policies[site], uncertainty)
            counts[outcome] += 1
    expected = len(SITES) * len(CASES)
    return {"expected": expected, **counts, "time_checks_pass": counts["pass"] == expected}
