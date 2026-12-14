"""Check endpoint-reported SimpleX ratchet state against the approved pilot profile."""

from pilot_evidence import EVIDENCE, InputError, object_fields, read_json, text_pattern, version_one

SITES = ("a", "b")
SURFACES = ("direct", "private-group")
PHASES = ("before-restart", "after-restart")
PEERS = ("first", "second")


def validate_profiles(profiles):
    object_fields(profiles, set(SITES), "Site SimpleX profile")
    for profile in profiles.values():
        object_fields(profile, set(SURFACES), "SimpleX surface profile")
        if any(policy not in ("require-pq", "observe") for policy in profile.values()):
            raise InputError("invalid approved SimpleX ratchet policy")


def worksheet(approval):
    return {
        "version": 1,
        "approval_sha256": approval,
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


def summarize(path, approval, profiles):
    _, results = read_json(path, max_bytes=32 * 1024)
    object_fields(results, {"version", "approval_sha256", "sites"}, "SimpleX results")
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
    return {"surfaces": totals, "simplex_profile_checks_pass": all(
        not (counts["missing"] or counts["pq-gap"]) for counts in totals.values()
    )}
