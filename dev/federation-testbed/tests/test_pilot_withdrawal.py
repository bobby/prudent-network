"""Exercise field withdrawal coverage and redaction through the CLI."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-pilot-withdrawal.py"
LIVE = ("ordinary", "delayed-apply", "failed-apply")
CASES = LIVE + ("restart", "older-restore")


class PilotWithdrawalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="pilot-withdrawal-")
        self.addCleanup(directory.cleanup)
        self.plan_file = Path(directory.name) / "approved.json"
        self.results_file = Path(directory.name) / "private.json"
        self.plan = {
            "version": 1,
            "receivers": [
                {"id": "a-r01", "cases": list(CASES)},
                {"id": "b-r01", "cases": ["ordinary"]},
            ],
            "credentials": ["cred-01", "cred-02"],
            "limits": {case: {"deadline_ms": 1500, "watch_ms": 8000} for case in CASES},
        }
        self.observations = []
        for row in self.plan["receivers"]:
            for credential in self.plan["credentials"]:
                for case in row["cases"]:
                    observed = {
                        "receiver": row["id"], "credential": credential, "case": case, "outcome": "observed",
                        "evidence": "ev-0608", "baseline_allowed": True, "control_delivered": True,
                        "apply_ms": 700, "fresh_denial_ms": 800, "sustained_ms": 8000, "applied_generation": 3,
                        "credential_valid_for_ms": 16000,
                        "watch_started_ms": 1600 if case in LIVE else 900,
                    }
                    if case in LIVE:
                        observed["established_denial_ms"] = 1500
                    self.observations.append(observed)

    def invoke(self, *, plan_digest=None):
        raw = json.dumps(self.plan).encode()
        self.plan_file.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        self.results_file.write_text(json.dumps({
            "version": 1, "plan_sha256": digest, "withdrawal_generation": 3,
            "observations": self.observations,
        }))
        process = subprocess.run([
            sys.executable, "-B", str(SCRIPT), "--plan", str(self.plan_file),
            "--approved-plan-sha256", plan_digest or digest, "--results", str(self.results_file),
        ], text=True, capture_output=True, timeout=10)
        return process, json.loads(process.stdout) if process.stdout else None

    def test_complete_evidence_is_aggregated_without_identifiers(self):
        process, report = self.invoke()
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertTrue(report["withdrawal_checks_pass"])
        self.assertEqual(report["cases"]["ordinary"]["pass"], 4)
        self.assertEqual(report["cases"]["ordinary"]["max_denial_ms"], 1500)
        self.assertEqual(report["cases"]["restart"]["max_denial_ms"], 800)
        self.assertEqual(report["cases"]["ordinary"]["max_apply_ms"], 700)
        for private in ("a-r01", "b-r01", "cred-02", "ev-0608", str(self.plan_file)):
            self.assertNotIn(private, process.stdout + process.stderr)

    def test_missing_recovery_row_and_failed_control_prevent_acceptance(self):
        self.observations = [
            row for row in self.observations
            if not (row["case"] == "older-restore" and row["credential"] == "cred-02")
        ]
        self.observations[0]["control_delivered"] = False
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1)
        self.assertFalse(report["withdrawal_checks_pass"])
        self.assertEqual(report["cases"]["older-restore"]["missing"], 1)
        self.assertEqual(report["cases"]["ordinary"]["control-failed"], 1)
        self.assertIsNone(report["cases"]["ordinary"]["max_apply_ms"])

    def test_wrong_generation_short_watch_late_and_no_baseline_are_failures(self):
        failures = {
            "ordinary": ("applied_generation", 2, "wrong-generation"),
            "delayed-apply": ("sustained_ms", 7999, "short-watch"),
            "failed-apply": ("established_denial_ms", 1501, "late"),
            "restart": ("baseline_allowed", False, "baseline-failed"),
        }
        for row in self.observations[:4]:
            field, value, _ = failures[row["case"]]
            row[field] = value
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1)
        for case, (_, _, reason) in failures.items():
            self.assertEqual(report["cases"][case][reason], 1)

    def test_credential_must_outlast_the_measured_watch(self):
        ordinary = self.observations[0]
        restart = next(row for row in self.observations if row["case"] == "restart")
        ordinary["credential_valid_for_ms"] = 9501
        restart["credential_valid_for_ms"] = 8900

        process, report = self.invoke()

        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["cases"]["ordinary"]["credential-expiry"], 1)
        self.assertEqual(report["cases"]["restart"]["credential-expiry"], 1)

        ordinary["credential_valid_for_ms"] = 9601
        restart["credential_valid_for_ms"] = 8901
        process, report = self.invoke()
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertTrue(report["withdrawal_checks_pass"])

    def test_watch_cannot_start_before_established_denial(self):
        self.observations[0]["watch_started_ms"] = 1499
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["cases"]["ordinary"]["early-watch"], 1)

    def test_duplicate_and_acknowledgement_only_records_are_invalid(self):
        duplicate = self.observations[0].copy()
        self.observations[-1] = duplicate
        self.assertEqual(self.invoke()[0].returncode, 2)
        self.observations.pop()
        del self.observations[0]["established_denial_ms"]
        self.assertEqual(self.invoke()[0].returncode, 2)

    def test_unapproved_plan_or_single_site_is_invalid(self):
        self.assertEqual(self.invoke(plan_digest="0" * 64)[0].returncode, 2)
        self.plan["receivers"].pop()
        self.assertEqual(self.invoke()[0].returncode, 2)


if __name__ == "__main__":
    unittest.main()
