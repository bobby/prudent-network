"""Check witnessed correspondent verification and endpoint-reported ratchet state."""

from pilot_evidence import EVIDENCE, InputError, object_fields, read_json, text_pattern, version_one

SITES = ("a", "b")
SURFACES = ("direct", "private-group")
PHASES = ("before-restart", "after-restart")
PEERS = ("first", "second")
PAIR_ROLES = ("verifier", "original", "replacement")
VERIFICATION = ("witnessed_device", "independent_comparison", "verifier_confirmed", "peer_confirmed")
VERIFICATION_CASES = {
    "original": VERIFICATION,
    "changed-app-key": (*VERIFICATION, "prior_verification_inapplicable"),
    "replacement": (*VERIFICATION, "prior_verification_inapplicable"),
    "replacement-after-restart": ("current_contact_still_verified", "retired_contact_separate"),
}


def validate_profiles(profiles):
    object_fields(profiles, set(SITES), "Site SimpleX profile")
    for profile in profiles.values():
        object_fields(profile, set(SURFACES), "SimpleX surface profile")
        if any(policy not in ("require-pq", "observe") for policy in profile.values()):
            raise InputError("invalid approved SimpleX ratchet policy")


def validate_correspondents(pairs, delivery):
    object_fields(pairs, set(SITES), "SimpleX correspondent Sites")
    endpoints = {entry["id"]: entry["behind_router"] for entry in delivery["endpoints"]}
    for site, pair in pairs.items():
        object_fields(pair, set(PAIR_ROLES), "Site SimpleX correspondent roster")
        if not all(isinstance(label, str) and label.startswith(site + "-") and label in endpoints
                   for label in pair.values()) or len(set(pair.values())) != len(PAIR_ROLES):
            raise InputError("SimpleX verification requires distinct approved endpoints at each Site")
        if not endpoints[pair["original"]]:
            raise InputError("SimpleX verification requires an approved correspondent behind a router")


def worksheet(approval, pairs):
    return {
        "version": 1,
        "approval_sha256": approval,
        "correspondents": {
            site: {"endpoints": pair,
                   "cases": {case: dict.fromkeys((*checks, "evidence"))
                             for case, checks in VERIFICATION_CASES.items()}}
            for site, pair in pairs.items()
        },
        "sites": {
            site: {
                surface: {phase: {"endpoint_states": None, "evidence": None} for phase in PHASES}
                for surface in SURFACES
            } for site in SITES
        },
    }


def ratchet_state(row):
    object_fields(row, {"endpoint_states", "evidence"}, "SimpleX ratchet observation")
    states = row["endpoint_states"]
    if states is None and row["evidence"] is None:
        return "missing"
    if not text_pattern(row["evidence"], EVIDENCE):
        raise InputError("invalid SimpleX observation evidence reference")
    object_fields(states, set(PEERS), "SimpleX endpoint states")
    directions = []
    for endpoint in states.values():
        object_fields(endpoint, {"send", "receive"}, "SimpleX ratchet directions")
        for direction in endpoint.values():
            if direction not in ("on", "off", "unreported"):
                raise InputError("invalid SimpleX ratchet state")
            directions.append(direction)
    if "unreported" in directions:
        return "unreported"
    if "off" not in directions:
        return "active"
    return "mixed" if "on" in directions else "classical"


def check_correspondents(observed, approved):
    object_fields(observed, set(SITES), "observed SimpleX correspondent Sites")
    counts = dict.fromkeys(("pass", "missing", "verification-failed"), 0)
    for site, observation in observed.items():
        object_fields(observation, {"endpoints", "cases"}, "SimpleX correspondent observation")
        if observation["endpoints"] != approved[site]:
            raise InputError("observed SimpleX correspondents differ from the approved roster")
        cases = observation["cases"]
        object_fields(cases, set(VERIFICATION_CASES), "SimpleX verification cases")
        for case, checks in VERIFICATION_CASES.items():
            row = cases[case]
            object_fields(row, {*checks, "evidence"}, "SimpleX verification observation")
            if all(value is None for value in row.values()):
                counts["missing"] += 1
                continue
            if not text_pattern(row["evidence"], EVIDENCE) or any(type(row[key]) is not bool for key in checks):
                raise InputError("invalid SimpleX verification observation")
            counts["pass" if all(row[key] for key in checks) else "verification-failed"] += 1
    return counts | {"correspondent_checks_pass": not (counts["missing"] or counts["verification-failed"])}


def summarize(path, approval, profiles, pairs):
    _, results = read_json(path, max_bytes=32 * 1024)
    object_fields(results, {"version", "approval_sha256", "sites", "correspondents"}, "SimpleX results")
    if not version_one(results["version"]) or results["approval_sha256"] != approval:
        raise InputError("SimpleX results do not refer to the jointly approved pilot run")
    sites = results["sites"]
    object_fields(sites, set(SITES), "observed SimpleX Sites")
    totals = {surface: dict.fromkeys(("active", "mixed", "classical", "unreported", "missing", "pq-gap"), 0)
              for surface in SURFACES}
    for site, surfaces in sites.items():
        object_fields(surfaces, set(SURFACES), "observed SimpleX surfaces")
        for surface, phases in surfaces.items():
            object_fields(phases, set(PHASES), "SimpleX observation phases")
            counts = totals[surface]
            for row in phases.values():
                state = ratchet_state(row)
                counts[state] += 1
                if profiles[site][surface] == "require-pq" and state != "active":
                    counts["pq-gap"] += 1
    return {
        "surfaces": totals,
        "correspondents": check_correspondents(results["correspondents"], pairs),
        "simplex_profile_checks_pass": all(not (counts["missing"] or counts["pq-gap"])
                                           for counts in totals.values()),
    }
