#!/usr/bin/env python3
"""Check both Sites' candidate approvals and review the field observations."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import pilot_artifacts
import pilot_outage
import pilot_privacy
import pilot_simplex
import pilot_time
import pilot_withdrawal_plan
from pilot_evidence import (
    SHA256, InputError, duration, invalid_constant, object_fields, read_json,
    text_pattern, unique_object, version_one,
)

MAX_CHECK_REPORT_BYTES = 64 * 1024
MAX_PRIVATE_RECORD_CHARS = 64 * 1024
GIT_TREE = re.compile(r"[0-9a-f]{40}")


def candidate_from(path):
    raw, candidate = read_json(path)
    object_fields(candidate, {"version", "candidate_tree", "deployment", "operating_limits",
                              "site_time_sources", "site_privacy", "simplex_profiles",
                              "simplex_correspondents", "simplex_groups", "simplex_impairment",
                              "artifacts", "mobile_enrollment", "receiver_rollout",
                              "authority_exercise", "site_authority_sources", "private_record"}, "candidate record")
    if not version_one(candidate["version"]) or not text_pattern(candidate["candidate_tree"], GIT_TREE):
        raise InputError("invalid candidate record version or Git tree")
    if not text_pattern(candidate["deployment"], SHA256) or candidate["deployment"] == "0" * 64:
        raise InputError("invalid candidate deployment")
    private_record = candidate["private_record"]
    if (not isinstance(private_record, str) or len(private_record) > MAX_PRIVATE_RECORD_CHARS
            or not private_record.strip()):
        raise InputError("missing or overlong private candidate record")
    pilot_time.validate_site_policies(candidate["site_time_sources"])
    pilot_outage.validate_authority_policy(candidate["authority_exercise"])
    pilot_outage.validate_source_policy(candidate["site_authority_sources"])
    limits = candidate["operating_limits"]
    object_fields(limits, {"planned_outage_ms", "signed_status_max_age_ms",
                           "retained_authority_max_age_ms", "max_clock_uncertainty_ms"}, "operating limits")
    if any(not duration(value, minimum=1) for key, value in limits.items()
           if key != "max_clock_uncertainty_ms") or not duration(limits["max_clock_uncertainty_ms"]):
        raise InputError("invalid candidate operating limit")
    if limits["retained_authority_max_age_ms"] > limits["signed_status_max_age_ms"]:
        raise InputError("retained authority bound exceeds the signed status age bound")
    if limits["signed_status_max_age_ms"] > pilot_outage.MAX_SIGNED_STATUS_AGE_MS:
        raise InputError("signed status age exceeds the supported 24-hour status lifetime")
    pilot_privacy.validate_site_policies(candidate["site_privacy"])
    pilot_simplex.validate_profiles(candidate["simplex_profiles"])
    return raw, candidate


def candidate_binding(args):
    if not text_pattern(args.run_id, SHA256) or args.run_id == "0" * 64:
        raise InputError("invalid pilot run identifier")
    candidate_bytes, candidate = candidate_from(args.candidate_record)
    delivery_digest, delivery = validated_plan("delivery", args.delivery_plan)
    withdrawal_digest, withdrawal = validated_plan(
        "withdrawal", args.withdrawal_plan, "--issuance-roster", args.issuance_roster,
    )
    if withdrawal["deployment"] != candidate["deployment"]:
        raise InputError("candidate deployment does not match the withdrawal plan")
    pilot_artifacts.validate_roster(candidate["artifacts"], delivery, withdrawal)
    pilot_artifacts.validate_mobile_roster(candidate["mobile_enrollment"], delivery, withdrawal)
    pilot_simplex.validate_correspondents(candidate["simplex_correspondents"], delivery)
    pilot_simplex.validate_groups(candidate["simplex_groups"], delivery)
    pilot_simplex.validate_impairment(candidate["simplex_impairment"], delivery)
    deadlines = delivery["deadlines_ms"]
    if max(deadlines["outage-isolated"]["observation"],
           *deadlines["outage-restarted"].values()) > candidate["operating_limits"]["planned_outage_ms"]:
        raise InputError("delivery observation or restart deadline exceeds the planned outage")
    binding = {
        "version": 1,
        "purpose": "two-site-pilot-candidate-approval",
        "run_id": args.run_id,
        "candidate_record_sha256": hashlib.sha256(candidate_bytes).hexdigest(),
        "delivery_plan_sha256": delivery_digest,
        "withdrawal_plan_sha256": withdrawal_digest,
        "mobile_withdrawal_plan_sha256": mobile_plans(
            args.mobile_withdrawals, candidate["mobile_enrollment"], withdrawal,
        ),
    }
    encoded = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("ascii")
    binding["approval_sha256"] = hashlib.sha256(encoded).hexdigest()
    limits = candidate["operating_limits"] | {
        "minimum_isolation_ms": deadlines["outage-isolated"]["observation"],
    }
    receivers = {"a": {}, "b": {}}
    for receiver in withdrawal["receivers"]:
        label = receiver["id"]
        receivers[label[0]][label] = receiver["paths"]
    pilot_artifacts.validate_receiver_rollout(candidate["receiver_rollout"], candidate["artifacts"], receivers)
    return binding, limits, candidate, receivers


def verify_site_digests(args, binding):
    approvals = (args.site_a_approved_sha256, args.site_b_approved_sha256)
    if not all(text_pattern(approval, SHA256) for approval in approvals):
        raise InputError("invalid recorded Site approval digest")
    if approvals[0] != approvals[1]:
        raise InputError("the two recorded Site approvals differ")
    if approvals[0] != binding["approval_sha256"]:
        raise InputError("run, candidate record or plan differs from the jointly approved version")


def check_report(kind, measurement, *arguments, description=None):
    script = Path(__file__).with_name(f"check-pilot-{kind}.py")
    try:
        result = subprocess.run(
            (sys.executable, "-B", script, *arguments), capture_output=True, timeout=30,
        )
        if result.returncode not in (0, 1) or len(result.stdout) > MAX_CHECK_REPORT_BYTES:
            raise InputError("invalid checker result")
        report = json.loads(result.stdout, object_pairs_hook=unique_object, parse_constant=invalid_constant)
        if not isinstance(report, dict) or report.get("measurement") != measurement:
            raise InputError("unexpected checker report")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        subject = description or f"{kind} evidence with the approved files"
        raise InputError(f"unable to check {subject}") from error
    return result.returncode == 0, report


def validated_plan(kind, path, *arguments):
    raw, plan = read_json(path)
    valid, report = check_report(
        kind, f"pilot-{kind}-plan", "--plan", path, "--validate-plan", *arguments,
        description=f"{kind} plan",
    )
    digest = report.get("plan_sha256")
    if not valid or digest != hashlib.sha256(raw).hexdigest():
        raise InputError(f"invalid or changed {kind} plan")
    return digest, plan


def mobile_plans(directory, trials, withdrawal):
    digests = {}
    collections = set(withdrawal["receipt_collections"].values())
    subjects = set()
    fingerprints = set()
    paths = {row["id"]: set(row["paths"]) for row in withdrawal["receivers"]}
    for platform in pilot_artifacts.MOBILE_PLATFORMS:
        folder = directory / platform
        raw, plan = read_json(folder / "plan.json")
        _, issued, _ = pilot_withdrawal_plan.expected_checks(plan, mobile=True)
        pilot_withdrawal_plan.verify_issuance_roster(folder / "roster.json", plan, issued)
        digests[platform] = hashlib.sha256(raw).hexdigest()
        expected = {label: paths[label] for label in trials[platform]["receivers"]}
        actual = {row["id"]: set(row["paths"]) for row in plan["receivers"]}
        if actual != expected or plan["deployment"] != withdrawal["deployment"]:
            raise InputError("mobile withdrawal differs from approved ingress or deployment")
        limit = plan["limits"]["ordinary"]
        approved = withdrawal["limits"]["ordinary"]
        if limit["deadline_ms"] > approved["deadline_ms"] or limit["watch_ms"] < approved["watch_ms"]:
            raise InputError("mobile withdrawal weakens the approved timing limits")
        subject = plan["issuance_baseline"]["subject"]
        collection = plan["receipt_collections"]["ordinary"]
        if subject in subjects or fingerprints.intersection(issued) or collection in collections:
            raise InputError("each phone requires distinct credentials, subject and receipt collection")
        collections.add(collection)
        subjects.add(subject)
        fingerprints.update(issued)
    return digests


def review_mobile_withdrawals(args, binding):
    passed = 0
    for platform, digest in binding["mobile_withdrawal_plan_sha256"].items():
        folder = args.mobile_withdrawals / platform
        valid, _ = check_report(
            "withdrawal", "observed-mobile-withdrawal", "--mobile-only",
            "--plan", folder / "plan.json", "--approved-plan-sha256", digest,
            "--approval-sha256", binding["approval_sha256"], "--results", folder / "results.json",
            "--issuance-roster", folder / "roster.json", "--snapshot", folder / "snapshot.cose",
            "--publisher", folder / "publisher.cbor", "--prudent-meshd", args.prudent_meshd,
            "--receipt-directory", folder / "receipts", description="mobile withdrawal evidence",
        )
        passed += valid
    return {"expected": len(pilot_artifacts.MOBILE_PLATFORMS), "pass": passed,
            "withdrawal_checks_pass": passed == len(pilot_artifacts.MOBILE_PLATFORMS)}


def review_evidence(args, binding, limits, candidate, receivers):
    approval = binding["approval_sha256"]
    outage = pilot_outage.summarize(
        args.outage_results, approval, limits, candidate["site_time_sources"], receivers,
        candidate["authority_exercise"], candidate["site_authority_sources"], candidate["deployment"],
    )
    privacy = pilot_privacy.summarize(args.privacy_results, approval, candidate["site_privacy"])
    simplex = pilot_simplex.summarize(
        args.simplex_results, approval, candidate["simplex_profiles"], candidate["simplex_correspondents"],
        candidate["simplex_groups"], candidate["simplex_impairment"],
    )
    maximum_isolation = min(outage["window_ms"] or 0, limits["planned_outage_ms"])
    common = ("--approval-sha256", approval)
    delivery_pass, delivery = check_report(
        "delivery", "foreground-pilot-delivery",
        "--plan", args.delivery_plan, "--approved-plan-sha256", binding["delivery_plan_sha256"],
        "--results", args.delivery_results, "--maximum-isolation-ms", str(maximum_isolation), *common,
    )
    withdrawal_pass, withdrawal = check_report(
        "withdrawal", "observed-pilot-withdrawal",
        "--plan", args.withdrawal_plan, "--approved-plan-sha256", binding["withdrawal_plan_sha256"],
        "--results", args.withdrawal_results, *common,
        "--issuance-roster", args.issuance_roster, "--snapshot", args.snapshot,
        "--publisher", args.publisher, "--prudent-meshd", args.prudent_meshd,
        "--receipt-directory", args.receipt_directory, "--include-rollout-reference",
    )
    publication = withdrawal.pop("verified_rollout_reference", None)
    object_fields(publication, {"generation", "inventory_sha256"}, "verified rollout publication")
    artifacts = pilot_artifacts.summarize(
        args.artifact_results, approval, candidate["artifacts"], candidate["mobile_enrollment"], receivers,
        candidate["receiver_rollout"], publication, candidate["operating_limits"]["retained_authority_max_age_ms"],
    )
    mobile = review_mobile_withdrawals(args, binding)
    passed = (delivery_pass and withdrawal_pass and mobile["withdrawal_checks_pass"] and outage["outage_checks_pass"]
              and privacy["privacy_checks_pass"] and artifacts["artifact_checks_pass"]
              and artifacts["mobile_enrollment"]["mobile_checks_pass"]
              and artifacts["receiver_rollout"]["receiver_rollout_checks_pass"]
              and simplex["simplex_profile_checks_pass"]
              and simplex["correspondents"]["correspondent_checks_pass"]
              and simplex["private_groups"]["group_access_checks_pass"]
              and simplex["impairment"]["impairment_checks_pass"])
    return (0 if passed else 1), {
        "version": 1,
        "measurement": "jointly-approved-pilot-evidence",
        "review_checks_pass": passed,
        "outage": outage,
        "privacy": privacy,
        "artifacts": artifacts,
        "simplex": simplex,
        "delivery": delivery,
        "withdrawal": withdrawal,
        "mobile_withdrawals": mobile,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    federation_options = argparse.ArgumentParser(add_help=False)
    federation_options.add_argument("--federation-publication-site", metavar="DID", action="append", default=[],
                                    help="Site configured for witnessed projection, repeat for each Site")
    commands.add_parser("federation-policy", parents=[federation_options],
                        help="write the private canonical list of federation publication Sites")
    files = argparse.ArgumentParser(add_help=False)
    files.add_argument("--run-id", required=True)
    files.add_argument("--candidate-record", type=Path, required=True)
    files.add_argument("--delivery-plan", type=Path, required=True)
    files.add_argument("--withdrawal-plan", type=Path, required=True)
    files.add_argument("--mobile-withdrawals", type=Path, required=True,
                       help="private directory with ios and android withdrawal records")
    files.add_argument("--issuance-roster", type=Path, required=True)
    commands.add_parser("prepare", parents=[files], help="compute the digest to review at both Sites")
    approvals = argparse.ArgumentParser(add_help=False)
    approvals.add_argument("--site-a-approved-sha256", required=True)
    approvals.add_argument("--site-b-approved-sha256", required=True)
    commands.add_parser("verify", parents=[files, approvals], help="check independently recorded approvals")
    commands.add_parser("participant-notice", parents=[files, approvals],
                        help="print the approved pilot limits and privacy notice for participants")
    sources = commands.add_parser("verify-authority-sources", parents=[files, approvals, federation_options],
                                  help="compare actual authority files with one Site's approved inputs")
    sources.add_argument("--site", choices=pilot_outage.SITES, required=True)
    sources.add_argument("--phase", choices=pilot_outage.SOURCE_PHASES, required=True)
    sources.add_argument("--source", metavar="LABEL=FILE", action="append", required=True)
    sources.add_argument("--status-max-age-ms", metavar="MS", type=int, required=True,
                         help="actual status age configured for witnessed projection")
    sources.add_argument("--projection-deployment", required=True,
                         help="actual deployment ID supplied to witnessed projection")
    commands.add_parser("outage-worksheet", parents=[files, approvals],
                        help="list required outage observations for the approved run")
    commands.add_parser("privacy-worksheet", parents=[files, approvals],
                        help="list required privacy observations for the approved run")
    packages = commands.add_parser("verify-artifacts", parents=[files, approvals],
                                   help="check staged files for one approved target or receiver rollout phase")
    packages.add_argument("--target", required=True)
    packages.add_argument("--component", metavar="NAME=FILE", action="append", required=True)
    packages.add_argument("--rollout-phase", choices=pilot_artifacts.ROLLOUT_PHASES)
    packages.add_argument("--runbook", type=Path)
    packages.add_argument("--receiver-file", metavar="NAME=FILE", action="append", default=[])
    commands.add_parser("artifact-worksheet", parents=[files, approvals],
                        help="list required artifact and mobile enrollment observations")
    commands.add_parser("simplex-worksheet", parents=[files, approvals],
                        help="list required SimpleX correspondent, group, ratchet and impaired-link observations")
    review = commands.add_parser("review", parents=[files, approvals],
                                 help="check deployment, privacy, SimpleX, outage, delivery and withdrawal")
    for name in ("artifact-results", "simplex-results", "privacy-results", "outage-results", "delivery-results", "withdrawal-results",
                 "snapshot", "publisher",
                 "prudent-meshd", "receipt-directory"):
        review.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "federation-policy":
            sys.stdout.buffer.write(pilot_outage.federation_policy(args.federation_publication_site))
            return 0
        binding, limits, candidate, receivers = candidate_binding(args)
        if args.command == "prepare":
            status, report = 0, binding
        else:
            verify_site_digests(args, binding)
            if args.command == "participant-notice":
                print(pilot_privacy.participant_notice(limits, candidate["site_time_sources"], candidate["site_privacy"]))
                return 0
            if args.command == "verify":
                status, report = 0, binding | {"matching_site_digests": 2}
            elif args.command == "verify-authority-sources":
                if args.status_max_age_ms != limits["retained_authority_max_age_ms"]:
                    raise InputError("configured status age differs from the approved retained authority bound")
                deployment = candidate["deployment"]
                if args.projection_deployment.lower() != deployment:
                    raise InputError("projection deployment differs from the approved deployment")
                approved = candidate["site_authority_sources"][args.site][args.phase]
                federation_policy = pilot_outage.federation_policy(args.federation_publication_site)
                federation_digest = hashlib.sha256(federation_policy).hexdigest()
                observed = pilot_outage.verify_source_files(
                    args.source, approved, args.status_max_age_ms, deployment, federation_digest,
                    candidate["site_time_sources"][args.site]["max_holdover_ms"], limits["max_clock_uncertainty_ms"],
                )
                status, report = 0, {
                    "version": 1,
                    "approval_sha256": binding["approval_sha256"],
                    "site": args.site,
                    "phase": args.phase,
                    "status_max_age_ms": args.status_max_age_ms,
                    "issuer_status_max_age_ms": args.status_max_age_ms,
                    "deployment": {"issuer": deployment, "projection": deployment},
                    "projection_federation_sha256": federation_digest,
                    "file_sha256": observed,
                }
            elif args.command == "outage-worksheet":
                status, report = 0, pilot_outage.worksheet(binding["approval_sha256"])
            elif args.command == "privacy-worksheet":
                status, report = 0, pilot_privacy.worksheet(binding["approval_sha256"], candidate["site_privacy"])
            elif args.command == "verify-artifacts":
                measured, configuration = pilot_artifacts.verify_files(
                    candidate, args.target, args.component, args.rollout_phase, args.runbook, args.receiver_file,
                )
                status, report = 0, {
                    "version": 1, "approval_sha256": binding["approval_sha256"],
                    "target": args.target, "rollout_phase": args.rollout_phase,
                    "file_sha256": measured,
                }
                if configuration:
                    report["configuration_sha256"] = configuration
            elif args.command == "artifact-worksheet":
                status, report = 0, pilot_artifacts.worksheet(
                    binding["approval_sha256"], candidate["artifacts"], candidate["mobile_enrollment"], receivers,
                    candidate["receiver_rollout"],
                )
            elif args.command == "simplex-worksheet":
                status, report = 0, pilot_simplex.worksheet(
                    binding["approval_sha256"], candidate["simplex_correspondents"], candidate["simplex_groups"],
                    candidate["simplex_impairment"],
                )
            else:
                status, report = review_evidence(args, binding, limits, candidate, receivers)
    except InputError as error:
        print(f"invalid pilot candidate approval: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return status


if __name__ == "__main__":
    sys.exit(main())
