"""Exercise candidate approval and artifact substitution through the operator CLI."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import test_pilot_delivery as delivery_fixture
import test_pilot_withdrawal as withdrawal_fixture

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/pilot-candidate-approval.py"


class PilotCandidateApprovalTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="private-candidate-approval-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.run_id = "52" * 32
        self.delivery = delivery_fixture.PilotDeliveryTests()
        self.withdrawal = withdrawal_fixture.PilotWithdrawalTests()
        for fixture in (self.delivery, self.withdrawal):
            self.addCleanup(fixture.doCleanups)
            fixture.setUp()
        self.files = {
            "candidate-record": self.directory / "candidate-private.json",
            "delivery-plan": self.delivery.plan_file,
            "withdrawal-plan": self.withdrawal.plan_file,
        }
        self.candidate = {
            "version": 1,
            "candidate_tree": "41" * 20,
            "deployment": self.withdrawal.plan["deployment"],
            "operating_limits": {
                "planned_outage_ms": delivery_fixture.OBSERVATION_MS,
                "signed_status_max_age_ms": 60_000,
                "retained_authority_max_age_ms": 30_000,
                "max_clock_uncertainty_ms": 100,
            },
            "site_time_sources": {"a": "synthetic-local-a", "b": "synthetic-local-b"},
            "private_record": "synthetic-private-topology",
        }
        self.write_candidate()
        self.files["delivery-plan"].write_text(json.dumps(self.delivery.plan))
        self.files["withdrawal-plan"].write_text(json.dumps(self.withdrawal.plan))

    def write_candidate(self):
        self.files["candidate-record"].write_text(json.dumps(self.candidate))

    def invoke(self, command, *options):
        files = [argument for name, path in self.files.items() for argument in (f"--{name}", str(path))]
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), command, "--run-id", self.run_id, *files,
             "--issuance-roster", str(self.withdrawal.roster_file), *options],
            check=False, capture_output=True, text=True, timeout=10,
        )

    def prepare(self):
        result = self.invoke("prepare")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def verify(self, a, b):
        return self.invoke("verify", "--site-a-approved-sha256", a, "--site-b-approved-sha256", b)

    def test_matching_approvals_release_exact_private_plan_digests(self):
        prepared = self.prepare()
        expected = {"purpose": "two-site-pilot-candidate-approval", "version": 1, "run_id": self.run_id}
        for role, path in self.files.items():
            expected[f"{role.replace('-', '_')}_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        canonical = json.dumps(expected, separators=(",", ":"), sort_keys=True).encode("ascii")
        approval = hashlib.sha256(canonical).hexdigest()
        self.assertEqual(prepared, expected | {"approval_sha256": approval})
        result = self.verify(approval, approval)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), prepared | {"matching_site_digests": 2})
        for private in ("synthetic-private-topology", "synthetic-local-a", "synthetic-local-b",
                        self.candidate["deployment"], str(self.directory), "candidate-private.json"):
            self.assertNotIn(private, result.stdout + result.stderr)

    def test_any_substituted_file_invalidates_both_old_approvals(self):
        approval = self.prepare()["approval_sha256"]
        for role, path in self.files.items():
            with self.subTest(role=role):
                content = path.read_bytes()
                path.write_bytes(content + b"\n")
                result = self.verify(approval, approval)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("differs from the jointly approved version", result.stderr)
                self.assertEqual(result.stdout, "")
                path.write_bytes(content)

    def test_approvals_from_different_candidates_cannot_be_pooled(self):
        a = self.prepare()["approval_sha256"]
        self.candidate["private_record"] = "different candidate or limits"
        self.write_candidate()
        b = self.prepare()["approval_sha256"]
        result = self.verify(a, b)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("the two recorded Site approvals differ", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_verify_requires_two_well_formed_approvals(self):
        approval = self.prepare()["approval_sha256"]
        self.assertEqual(self.invoke("verify", "--site-a-approved-sha256", approval).returncode, 2)
        result = self.verify(approval, approval.upper())
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    def test_unchanged_files_need_a_new_approval_for_a_new_run(self):
        first = self.prepare()
        self.run_id = "53" * 32
        second = self.prepare()
        self.assertEqual(first["delivery_plan_sha256"], second["delivery_plan_sha256"])
        self.assertEqual(first["withdrawal_plan_sha256"], second["withdrawal_plan_sha256"])
        self.assertNotEqual(first["approval_sha256"], second["approval_sha256"])
        old = self.verify(first["approval_sha256"], first["approval_sha256"])
        self.assertEqual(old.returncode, 2, old.stderr)
        self.assertEqual(old.stdout, "")
        new = self.verify(second["approval_sha256"], second["approval_sha256"])
        self.assertEqual(new.returncode, 0, new.stderr)

    def test_zero_run_id_is_invalid(self):
        self.run_id = "00" * 32
        result = self.invoke("prepare")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_empty_and_oversized_artifacts_fail_without_output(self):
        for payload in (b"", b"x" * (4 * 1024 * 1024 + 1)):
            self.files["candidate-record"].write_bytes(payload)
            result = self.invoke("prepare")
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn(str(self.directory), result.stderr)

    def test_prepare_rejects_missing_clock_source_and_invalid_bounds(self):
        self.candidate["site_time_sources"]["b"] = " "
        self.write_candidate()
        rejected = self.invoke("prepare")
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("both Sites need", rejected.stderr)
        self.assertEqual(rejected.stdout, "")

        self.candidate["site_time_sources"]["b"] = "synthetic-local-b"
        limits = self.candidate["operating_limits"]
        for field, value, reason in (
            ("retained_authority_max_age_ms", limits["signed_status_max_age_ms"] + 1, "retained authority bound"),
            ("planned_outage_ms", delivery_fixture.OBSERVATION_MS - 1, "exceeds the planned outage"),
            ("max_clock_uncertainty_ms", True, "invalid candidate operating limit"),
        ):
            with self.subTest(field=field):
                original = limits[field]
                limits[field] = value
                self.write_candidate()
                rejected = self.invoke("prepare")
                self.assertEqual(rejected.returncode, 2)
                self.assertIn(reason, rejected.stderr)
                self.assertEqual(rejected.stdout, "")
                limits[field] = original

    def test_restart_delivery_deadline_must_fit_the_planned_outage(self):
        self.delivery.plan["deadlines_ms"]["outage-restarted"]["file"] = delivery_fixture.OBSERVATION_MS + 1
        self.files["delivery-plan"].write_text(json.dumps(self.delivery.plan))
        rejected = self.invoke("prepare")
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("restart deadline exceeds the planned outage", rejected.stderr)
        self.assertEqual(rejected.stdout, "")

    def test_candidate_and_withdrawal_plan_must_name_the_same_deployment(self):
        approval = self.prepare()["approval_sha256"]
        unrelated = "99" * 32
        self.candidate["deployment"] = unrelated
        self.write_candidate()
        for result in (self.invoke("prepare"), self.verify(approval, approval)):
            self.assertEqual(result.returncode, 2)
            self.assertIn("candidate deployment does not match", result.stderr)
            self.assertNotIn(unrelated, result.stderr)
            self.assertEqual(result.stdout, "")

    def test_prepare_rejects_invalid_plan_coverage_before_issuing_a_digest(self):
        for kind, field in (("delivery", "routes"), ("withdrawal", "receivers")):
            with self.subTest(kind=kind):
                path = self.files[f"{kind}-plan"]
                original = path.read_bytes()
                plan = json.loads(original)
                plan[field].pop()
                path.write_text(json.dumps(plan))
                result = self.invoke("prepare")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(f"unable to check {kind} plan", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertNotIn(str(path), result.stderr)
                path.write_bytes(original)

    def test_prepare_and_verify_reject_a_changed_issuance_roster(self):
        approval = self.prepare()["approval_sha256"]
        roster = self.withdrawal.roster_file
        roster.write_bytes(roster.read_bytes() + b"\n")
        for result in (self.invoke("prepare"), self.verify(approval, approval)):
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("unable to check withdrawal plan", result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertNotIn(str(roster), result.stderr)

    def prepare_review(self):
        delivery, withdrawal = self.delivery, self.withdrawal
        for evidence in (delivery, withdrawal):
            result, _ = evidence.invoke()
            self.assertEqual(result.returncode, 0, result.stderr)
        approval = self.prepare()["approval_sha256"]
        for evidence in (delivery, withdrawal):
            result = json.loads(evidence.results_file.read_bytes())
            evidence.results_file.write_text(json.dumps(result | {"approval_sha256": approval}))
        approved = ("--site-a-approved-sha256", approval, "--site-b-approved-sha256", approval)
        worksheet = self.invoke("outage-worksheet", *approved)
        self.assertEqual(worksheet.returncode, 0, worksheet.stderr)
        self.outage = json.loads(worksheet.stdout)
        self.assertEqual(self.outage["approval_sha256"], approval)
        self.assertIsNone(self.outage["window_ms"])
        self.assertEqual(self.outage["sites"], {
            site: {"outcome": "missing", "evidence": None} for site in ("a", "b")
        })
        self.outage_file = self.directory / "outage-observations.json"
        self.outage.update(window_ms=delivery_fixture.OBSERVATION_MS, window_evidence="ev-9800")
        for site in ("a", "b"):
            self.outage["sites"][site] = {
                "outcome": "observed", "evidence": "ev-9801",
                "uplinks_disconnected": True, "cellular_disconnected": True,
                "local_service_reachable": True, "clock_uncertainty_ms": 100,
            }
        self.write_outage()
        options = (
            *approved, "--outage-results", self.outage_file,
            "--delivery-results", delivery.results_file, "--withdrawal-results", withdrawal.results_file,
            "--snapshot", withdrawal.snapshot,
            "--publisher", withdrawal.publisher, "--prudent-meshd", withdrawal.verifier,
            "--receipt-directory", withdrawal.receipt_dir,
        )
        return options, delivery, withdrawal

    def write_outage(self):
        self.outage_file.write_text(json.dumps(self.outage))

    def test_review_checks_all_evidence_and_preserves_redaction(self):
        options, delivery, withdrawal = self.prepare_review()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["review_checks_pass"])
        self.assertTrue(summary["outage"]["outage_checks_pass"])
        self.assertEqual(summary["outage"]["sites"]["pass"], 2)
        self.assertTrue(summary["delivery"]["delivery_checks_pass"])
        self.assertTrue(summary["delivery"]["isolation_checks_pass"])
        self.assertTrue(summary["withdrawal"]["withdrawal_checks_pass"])
        approval = self.prepare()["approval_sha256"]
        for private in (approval, self.run_id, str(delivery.plan_file), str(withdrawal.roster_file),
                        "ev-9800", "ev-9801", str(self.outage_file),
                        withdrawal.roster["subject"], *withdrawal.fingerprints, "a-ios-01"):
            self.assertNotIn(private, result.stdout + result.stderr)

    def test_review_reports_both_checks_for_incomplete_observations(self):
        options, delivery, withdrawal = self.prepare_review()
        results = json.loads(delivery.results_file.read_bytes())
        missing = results["observations"].pop()
        delivery.results_file.write_text(json.dumps(results))
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertFalse(summary["review_checks_pass"])
        self.assertFalse(summary["delivery"]["isolation_checks_pass"])
        self.assertTrue(summary["withdrawal"]["withdrawal_checks_pass"])

        results["observations"].append(missing)
        delivery.results_file.write_text(json.dumps(results))
        (withdrawal.receipt_dir / "ordinary-a-r01.json").unlink()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertFalse(summary["review_checks_pass"])
        self.assertTrue(summary["delivery"]["isolation_checks_pass"])
        self.assertFalse(summary["withdrawal"]["withdrawal_checks_pass"])

    def test_review_rejects_outage_window_outside_approved_bounds(self):
        options, _, _ = self.prepare_review()
        for window, outcome in ((delivery_fixture.OBSERVATION_MS - 1, "short-window"),
                                (delivery_fixture.OBSERVATION_MS + 1, "outside-planned-window")):
            with self.subTest(window=window):
                self.outage["window_ms"] = window
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                summary = json.loads(result.stdout)
                self.assertFalse(summary["review_checks_pass"])
                self.assertEqual(summary["outage"]["window_result"], outcome)

    def test_review_requires_outage_coverage_and_clock_bound_at_both_sites(self):
        options, _, _ = self.prepare_review()
        for update, failure in (
            ({"outcome": "missing", "evidence": None}, "missing"),
            (self.outage["sites"]["b"] | {"cellular_disconnected": False}, "network-mismatch"),
            (self.outage["sites"]["b"] | {"clock_uncertainty_ms": 101}, "clock-over-limit"),
        ):
            with self.subTest(failure=failure):
                self.outage["sites"]["b"] = update
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                summary = json.loads(result.stdout)
                self.assertFalse(summary["review_checks_pass"])
                self.assertEqual(summary["outage"]["sites"][failure], 1)
                self.assertTrue(summary["withdrawal"]["withdrawal_checks_pass"])

    def test_review_rejects_route_observation_longer_than_measured_overlap(self):
        options, delivery, _ = self.prepare_review()
        observations = json.loads(delivery.results_file.read_bytes())
        observations["observations"][-1]["observation_ms"] += 1
        delivery.results_file.write_text(json.dumps(observations))
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertFalse(summary["review_checks_pass"])
        self.assertTrue(summary["outage"]["outage_checks_pass"])
        self.assertEqual(summary["delivery"]["cross_site_isolation"]["outside-outage-window"], 1)

    def test_review_rejects_mixed_outage_run_and_outage_worksheet_approval(self):
        options, _, _ = self.prepare_review()
        self.outage["approval_sha256"] = "99" * 32
        self.write_outage()
        rejected = self.invoke("review", *options)
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertIn("outage results do not refer to the jointly approved pilot run", rejected.stderr)
        self.assertEqual(rejected.stdout, "")
        rejected = self.invoke("outage-worksheet", "--site-a-approved-sha256", "99" * 32,
                               "--site-b-approved-sha256", "98" * 32)
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertEqual(rejected.stdout, "")

    def test_review_rejects_mixed_approvals_and_mixed_run_observations(self):
        options, _, withdrawal = self.prepare_review()
        result = self.invoke("review", *options, "--site-b-approved-sha256", "55" * 32)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("the two recorded Site approvals differ", result.stderr)
        old = json.loads(withdrawal.results_file.read_bytes())
        withdrawal.results_file.write_text(json.dumps(old | {"approval_sha256": "54" * 32}))
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("unable to check withdrawal evidence", result.stderr)
