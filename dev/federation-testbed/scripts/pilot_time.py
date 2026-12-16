"""Review bounded time and fail-closed observations for both pilot Sites."""

from pilot_evidence import EVIDENCE, SHA256, InputError, duration, object_fields, text_pattern

SITES = ("a", "b")

DENIAL = {"issuance": False, "local_withdrawal": True}
TRAFFIC_DENIAL = {"new_access": False, "existing_traffic": False}
CASES = {
    "holdover": ({}, {"new_access": True, "existing_traffic": True}),
    "holdover-expired": (DENIAL, TRAFFIC_DENIAL),
    "uncertainty-exceeded": (DENIAL, TRAFFIC_DENIAL),
    "clock-discontinuity": (DENIAL, TRAFFIC_DENIAL),
    "restart-without-time": (DENIAL, {"new_access": False}),
    "fresh-time-recovery": ({}, {"new_access": True, "withdrawn_access": False}),
}
BOUNDED = ("holdover", "holdover-expired", "uncertainty-exceeded", "fresh-time-recovery")
MEASUREMENTS = {"observation_age_upper_ms", "clock_uncertainty_ms", "new_observation"}


def check_config(config, holdover, uncertainty):
    clock = config.get("authenticated_time")
    if not isinstance(clock, dict):
        raise InputError("missing authenticated time configuration")
    for key, limit in (("max_holdover_ms", holdover), ("max_uncertainty_ms", uncertainty)):
        value = clock.get(key)
        if not duration(value, minimum=1) or value > limit:
            raise InputError(f"authenticated time {key} outside approved bounds")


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
    if type(row["new_observation"]) is not bool:
        raise InputError("invalid time observation renewal result")
    if case not in BOUNDED:
        if age is not None or width is not None:
            raise InputError("unusable time observation must leave both measurements null")
        return not row["new_observation"]
    if not duration(age) or not duration(width):
        raise InputError("invalid time observation age or uncertainty")
    if row["new_observation"] != (case == "fresh-time-recovery"):
        return False
    return ((age > holdover) == (case == "holdover-expired")
            and (width > uncertainty) == (case == "uncertainty-exceeded"))


def check_probes(probes, expected):
    object_fields(probes, set(expected), "Site time probes")
    if any(type(result) is not bool for result in probes.values()):
        raise InputError("invalid Site time probe result")
    return probes == expected


def check_receiver_probes(probes, receivers, expected):
    object_fields(probes, set(receivers), "Site time receiver roster")
    matches = True
    for receiver, paths in receivers.items():
        observations = probes[receiver]
        object_fields(observations, set(paths), "Site time receiver paths")
        for path in paths:
            if not check_probes(observations[path], expected):
                matches = False
    return matches


def check_receiver_time(rows, receivers, case, holdover, uncertainty):
    object_fields(rows, set(receivers), "receiver time observation roster")
    matches = True
    for row in rows.values():
        if row is None:
            matches = False
            continue
        object_fields(row, MEASUREMENTS | {"evidence"}, "receiver time observation")
        if not text_pattern(row["evidence"], EVIDENCE):
            raise InputError("invalid receiver time evidence reference")
        if not bounds_match(case, row, holdover, uncertainty):
            matches = False
    return matches


def check_case(case, row, policy, uncertainty, receivers):
    authority, traffic = CASES[case]
    if not isinstance(row, dict):
        raise InputError("invalid Site time observation")
    if row.get("outcome") in ("missing", "failed"):
        object_fields(row, {"outcome", "evidence"}, "incomplete Site time observation")
        if row["outcome"] == "missing" and row["evidence"] is None:
            return "missing"
        if not text_pattern(row["evidence"], EVIDENCE):
            raise InputError("invalid Site time observation evidence reference")
        return row["outcome"]
    object_fields(row, MEASUREMENTS | {"outcome", "evidence", "observed_policy_sha256",
                                      "probes", "receiver_time", "receiver_probes"},
                  "Site time observation")
    if (row["outcome"] != "observed" or not text_pattern(row["evidence"], EVIDENCE)
            or not text_pattern(row["observed_policy_sha256"], SHA256)):
        raise InputError("invalid Site time observation")
    authority_matches = check_probes(row["probes"], authority)
    traffic_matches = check_receiver_probes(row["receiver_probes"], receivers, traffic)
    holdover = policy["max_holdover_ms"]
    time_matches = check_receiver_time(row["receiver_time"], receivers, case, holdover, uncertainty)
    if row["observed_policy_sha256"] != policy["policy_sha256"]:
        return "policy-drift"
    if not bounds_match(case, row, holdover, uncertainty):
        return "time-boundary-unproven"
    if not time_matches:
        return "receiver-time-boundary-unproven"
    return "pass" if authority_matches and traffic_matches else "unexpected-access"


def summarize(rows, policies, uncertainty, receiver_roster):
    object_fields(rows, set(SITES), "Site time observations")
    counts = {status: 0 for status in (
        "pass", "missing", "failed", "policy-drift", "time-boundary-unproven",
        "receiver-time-boundary-unproven", "unexpected-access",
    )}
    for site in SITES:
        cases = rows[site]
        object_fields(cases, set(CASES), "Site time cases")
        for case, observation in cases.items():
            outcome = check_case(case, observation, policies[site], uncertainty, receiver_roster[site])
            counts[outcome] += 1
    expected = len(SITES) * len(CASES)
    return {"expected": expected, **counts, "time_checks_pass": counts["pass"] == expected}
