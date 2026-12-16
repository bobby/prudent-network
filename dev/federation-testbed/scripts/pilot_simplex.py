"""Check witnessed correspondents, private-group access and endpoint ratchets."""

from pilot_evidence import EVIDENCE, SHA256, InputError, duration, object_fields, read_json, text_pattern, version_one

SITES = ("a", "b")
SURFACES = ("direct", "private-group")
PHASES = ("before-restart", "after-restart")
DIRECT_CONTACTS = {
    "original": "original", "changed-app-key": "original", "device-addition": "additional", "replacement": "replacement",
}
PEERS = ("first", "second")
RATCHET_FIELDS = ("endpoints", "endpoint_states", "verified_connection", "evidence")
PAIR_ROLES = ("verifier", "original", "additional", "replacement")
VERIFICATION = ("witnessed_device", "independent_comparison", "verifier_confirmed", "peer_confirmed")
VERIFICATION_CASES = {
    "original": VERIFICATION,
    "changed-app-key": (*VERIFICATION, "prior_verification_inapplicable"),
    "device-addition": (*VERIFICATION, "prior_verification_inapplicable", "original_approval_verified",
                        "independent_device_keys", "separate_status_slot", "both_devices_current",
                        "original_contact_still_verified"),
    "replacement": (*VERIFICATION, "prior_verification_inapplicable"),
    "replacement-after-restart": ("current_contact_still_verified", "retired_contact_separate"),
}

GROUP_ROLES = ("owner", "retained", "excluded")
GROUP_EXPECTED = {
    "excluded_send_rejected": True,
    "excluded_received_text": False,
    "excluded_received_attachment_offer": False,
    "retained_group_delivery": True,
    "excluded_direct_delivery": True,
}
# Check both senders before removal, while both are still members.
ATTRIBUTION_EXPECTED = {
    "same_display_name": True,
    "separately_verified_contacts": True,
    "identical_messages": True,
    "retained_sender_matched": True,
    "excluded_sender_matched": True,
}
GROUP_CASES = ("uninvited", "removed-online", "after-reconnect", "after-restart")
DIRECTIONS = ("a-to-b", "b-to-a")
IMPAIRMENT_COUNTS = ("delayed_packets", "dropped_packets", "reordered_packets")
IMPAIRMENT_FLAGS = ("active_through_delivery", "approved_route_only", "verified_connection", "text_matches")
IMPAIRMENT_FIELDS = (*IMPAIRMENT_COUNTS, *IMPAIRMENT_FLAGS, "endpoint_states", "text_ms",
                     "file_ms", "sent_sha256", "received_sha256", "network_evidence", "delivery_evidence")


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


def validate_groups(groups, delivery):
    object_fields(groups, set(SITES), "SimpleX private-group Sites")
    endpoints = {entry["id"]: entry["behind_router"] for entry in delivery["endpoints"]}
    for site, group in groups.items():
        object_fields(group, {"endpoints", "minimum_observation_ms"}, "approved SimpleX private group")
        roles = group["endpoints"]
        object_fields(roles, set(GROUP_ROLES), "SimpleX private-group roster")
        if not all(isinstance(label, str) and label.startswith(site + "-") and label in endpoints
                   for label in roles.values()) or len(set(roles.values())) != len(GROUP_ROLES):
            raise InputError("private-group checks require distinct approved endpoints at each Site")
        if not endpoints[roles["excluded"]] or not duration(group["minimum_observation_ms"], minimum=1):
            raise InputError("private-group checks require a routed device and a finite observation window")


def validate_impairment(policy, delivery):
    object_fields(policy, {"policy_sha256", "endpoints", "deadlines_ms"}, "approved SimpleX impairment")
    if not text_pattern(policy["policy_sha256"], SHA256) or policy["policy_sha256"] == "0" * 64:
        raise InputError("invalid approved SimpleX impairment policy digest")
    endpoints = policy["endpoints"]
    object_fields(endpoints, set(SITES), "SimpleX impairment endpoints")
    roster = {entry["id"] for entry in delivery["endpoints"]}
    if any(not isinstance(label, str) or not label.startswith(site + "-") or label not in roster
           for site, label in endpoints.items()):
        raise InputError("SimpleX impairment requires an approved endpoint at each Site")
    online = {(row["sender"], row["receiver"]) for row in delivery["routes"] if row["mode"] == "nebula-online"}
    a, b = endpoints["a"], endpoints["b"]
    if not {(a, b), (b, a)} <= online:
        raise InputError("SimpleX impairment requires approved Nebula routes in both directions")
    deadlines = policy["deadlines_ms"]
    object_fields(deadlines, {"text", "file"}, "SimpleX impairment deadlines")
    if any(not duration(value, minimum=1) for value in deadlines.values()):
        raise InputError("invalid approved SimpleX impairment deadline")


def group_checks(case):
    if case == "uninvited":
        return GROUP_EXPECTED | {"uninvited_join_rejected": True}
    if case == "removed-online":
        return GROUP_EXPECTED | ATTRIBUTION_EXPECTED
    if case == "after-reconnect":
        return GROUP_EXPECTED | ATTRIBUTION_EXPECTED | {"removal_during_link_outage": True}
    return GROUP_EXPECTED


def worksheet(approval, pairs, groups, impairment):
    def phases():
        return {phase: dict.fromkeys(RATCHET_FIELDS) for phase in PHASES}

    return {
        "version": 1,
        "approval_sha256": approval,
        "correspondents": {
            site: {"endpoints": pair,
                   "cases": {case: dict.fromkeys((*checks, "evidence"))
                             for case, checks in VERIFICATION_CASES.items()}}
            for site, pair in pairs.items()
        },
        "private_groups": {
            site: {"endpoints": group["endpoints"],
                   "cases": {case: dict.fromkeys((*group_checks(case), "observation_ms", "evidence"))
                             for case in GROUP_CASES}}
            for site, group in groups.items()
        },
        "impairment": {
            "endpoints": impairment["endpoints"],
            "observed_policy_sha256": None,
            "directions": {direction: dict.fromkeys(IMPAIRMENT_FIELDS) for direction in DIRECTIONS},
        },
        "sites": {
            site: {
                "direct": {case: phases() for case in DIRECT_CONTACTS},
                "private-group": phases(),
            } for site in SITES
        },
    }


def ratchet_state(row, expected):
    object_fields(row, set(RATCHET_FIELDS), "SimpleX ratchet observation")
    if all(value is None for value in row.values()):
        return "missing"
    if row["endpoints"] != expected:
        raise InputError("SimpleX ratchet endpoints differ from the approved roster")
    if type(row["verified_connection"]) is not bool:
        raise InputError("invalid SimpleX verified connection observation")
    if not text_pattern(row["evidence"], EVIDENCE):
        raise InputError("invalid SimpleX observation evidence reference")
    return paired_state(row["endpoint_states"])


def paired_state(states):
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


def check_group_access(observed, approved):
    object_fields(observed, set(SITES), "observed SimpleX private-group Sites")
    counts = dict.fromkeys(("pass", "missing", "short-observation", "unexpected-outcome"), 0)
    for site, observation in observed.items():
        object_fields(observation, {"endpoints", "cases"}, "SimpleX private-group observation")
        group = approved[site]
        if observation["endpoints"] != group["endpoints"]:
            raise InputError("observed SimpleX private group differs from the approved roster")
        cases = observation["cases"]
        object_fields(cases, set(GROUP_CASES), "SimpleX private-group cases")
        for case, row in cases.items():
            checks = group_checks(case)
            object_fields(row, {*checks, "observation_ms", "evidence"}, "SimpleX group access observation")
            if all(value is None for value in row.values()):
                counts["missing"] += 1
                continue
            if (not text_pattern(row["evidence"], EVIDENCE) or not duration(row["observation_ms"], minimum=1)
                    or any(type(row[key]) is not bool for key in checks)):
                raise InputError("invalid SimpleX group access observation")
            if any(row[key] != expected for key, expected in checks.items()):
                counts["unexpected-outcome"] += 1
            elif row["observation_ms"] < group["minimum_observation_ms"]:
                counts["short-observation"] += 1
            else:
                counts["pass"] += 1
    expected = len(SITES) * len(GROUP_CASES)
    return {"expected": expected, **counts, "group_access_checks_pass": counts["pass"] == expected}


def check_impairment(observed, approved, profiles):
    object_fields(observed, {"endpoints", "observed_policy_sha256", "directions"}, "SimpleX impairment observation")
    if observed["endpoints"] != approved["endpoints"]:
        raise InputError("observed SimpleX impairment endpoints differ from the approved roster")
    digest = observed["observed_policy_sha256"]
    if digest is not None and not text_pattern(digest, SHA256):
        raise InputError("invalid observed SimpleX impairment policy digest")
    policy_matches = digest == approved["policy_sha256"]

    directions = observed["directions"]
    object_fields(directions, set(DIRECTIONS), "SimpleX impairment directions")
    require_pq = any(profile["direct"] == "require-pq" for profile in profiles.values())
    ratchets = dict.fromkeys(("active", "mixed", "classical", "unreported"), 0)
    counts = dict.fromkeys(("pass", "missing", "connection-failed", "pq-gap", "route-failed",
                            "impairment-unobserved", "delivery-failed", "late"), 0)
    deadlines = approved["deadlines_ms"]
    for row in directions.values():
        object_fields(row, set(IMPAIRMENT_FIELDS), "SimpleX impairment direction")
        if all(value is None for value in row.values()):
            counts["missing"] += 1
            continue
        if (any(type(row[key]) is not int or not 0 <= row[key] < 2**32 for key in IMPAIRMENT_COUNTS)
                or any(type(row[key]) is not bool for key in IMPAIRMENT_FLAGS)
                or any(not duration(row[key]) for key in ("text_ms", "file_ms"))
                or any(not text_pattern(row[key], SHA256) for key in ("sent_sha256", "received_sha256"))
                or any(not text_pattern(row[key], EVIDENCE) for key in ("network_evidence", "delivery_evidence"))):
            raise InputError("invalid SimpleX impairment or delivery measurement")
        state = paired_state(row["endpoint_states"])
        ratchets[state] += 1
        if not row["verified_connection"]:
            counts["connection-failed"] += 1
        elif require_pq and state != "active":
            counts["pq-gap"] += 1
        elif not row["approved_route_only"]:
            counts["route-failed"] += 1
        elif not row["active_through_delivery"] or not all(row[key] for key in IMPAIRMENT_COUNTS):
            counts["impairment-unobserved"] += 1
        elif not row["text_matches"] or row["sent_sha256"] != row["received_sha256"]:
            counts["delivery-failed"] += 1
        elif row["text_ms"] > deadlines["text"] or row["file_ms"] > deadlines["file"]:
            counts["late"] += 1
        else:
            counts["pass"] += 1
    return counts | {"policy_matches": policy_matches, "ratchets": ratchets,
                     "impairment_checks_pass": policy_matches and counts["pass"] == len(DIRECTIONS)}


def count_ratchets(phases, expected, policy, counts):
    object_fields(phases, set(PHASES), "SimpleX observation phases")
    for row in phases.values():
        state = ratchet_state(row, expected)
        counts[state] += 1
        if state != "missing" and not row["verified_connection"]:
            counts["connection-failed"] += 1
        if policy == "require-pq" and state != "active":
            counts["pq-gap"] += 1


def summarize(path, approval, profiles, pairs, groups, impairment):
    _, results = read_json(path, max_bytes=32 * 1024)
    object_fields(results, {"version", "approval_sha256", "sites", "correspondents", "private_groups",
                            "impairment"}, "SimpleX results")
    if not version_one(results["version"]) or results["approval_sha256"] != approval:
        raise InputError("SimpleX results do not refer to the jointly approved pilot run")
    sites = results["sites"]
    object_fields(sites, set(SITES), "observed SimpleX Sites")
    outcomes = ("active", "mixed", "classical", "unreported", "missing", "pq-gap", "connection-failed")
    totals = {surface: dict.fromkeys(outcomes, 0) for surface in SURFACES}
    for site, surfaces in sites.items():
        object_fields(surfaces, set(SURFACES), "observed SimpleX surfaces")
        direct = surfaces["direct"]
        object_fields(direct, set(DIRECT_CONTACTS), "SimpleX direct contact cases")
        pair = pairs[site]
        for case, role in DIRECT_CONTACTS.items():
            expected = {"first": pair["verifier"], "second": pair[role]}
            count_ratchets(direct[case], expected, profiles[site]["direct"], totals["direct"])
        group = groups[site]["endpoints"]
        expected = {"first": group["owner"], "second": group["retained"]}
        count_ratchets(surfaces["private-group"], expected, profiles[site]["private-group"], totals["private-group"])
    link = check_impairment(results["impairment"], impairment, profiles)
    return {
        "surfaces": totals,
        "correspondents": check_correspondents(results["correspondents"], pairs),
        "private_groups": check_group_access(results["private_groups"], groups),
        "impairment": link,
        "simplex_profile_checks_pass": all(not (counts["missing"] or counts["pq-gap"] or counts["connection-failed"])
                                           for counts in (*totals.values(), link)),
    }
