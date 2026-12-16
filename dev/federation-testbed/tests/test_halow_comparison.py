"""Exercise comparison coverage and privacy through the field CLI."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-halow-comparison.py"
MODES = ("batman-adv", "prudent-l2", "unicast-fan-out")
BENCH = "76" * 32


class HaLowComparisonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.plan_file = Path(tmp.name) / "approved.json"
        self.results_file = Path(tmp.name) / "observations.json"
        self.plan = {
            "version": 1,
            "run_id": "22" * 32,
            "bench_sha256": BENCH,
            "nodes": ["node-01", "node-02", "node-03"],
            "clients": {"android-01": "node-01", "android-02": "node-03"},
            "routes": [
                {"sender": "android-01", "recipient": "android-02"},
                {"sender": "android-02", "recipient": "android-01"},
            ],
            "trials": 2,
            "limits": {"baseline_ms": 100, "recovered_ms": 100, "interruption_ms": 2000,
                       "interruption_tolerance_ms": 10, "queued_watch_ms": 1000,
                       "first_fresh_after_restore_ms": 150, "duplicates": 0},
        }
        raw = json.dumps(self.plan).encode()
        self.plan_file.write_bytes(raw)
        self.digest = hashlib.sha256(raw).hexdigest()
        validated = self.invoke("--validate-plan")
        self.assertEqual(validated.returncode, 0, validated.stderr)
        self.assertEqual(json.loads(validated.stdout), {"plan_sha256": self.digest})
        draft = self.invoke("--worksheet", "--approved-plan-sha256", self.digest)
        self.assertEqual(draft.returncode, 0, draft.stderr)
        self.results = json.loads(draft.stdout)
        self.assertEqual(len(self.results["observations"]), 72)
        for mode in MODES:
            self.results["runs"][mode] = {
                "bench_sha256": BENCH, "no_uplink": True, "no_cellular": True, "path_verified": True,
                "comparable": True, "interruption_started_ms": 3000, "interruption_ms": 2005,
                "evidence": "ev-8110",
            }
        timing = {
            "baseline": {"sent_ms": 1000, "watch_until_ms": 3000, "elapsed_ms": 95},
            "interruption": {"sent_ms": 4500, "watch_until_ms": 6500, "elapsed_ms": 900},
            "recovered": {"sent_ms": 5050, "watch_until_ms": 5300, "elapsed_ms": 95},
        }
        for row in self.results["observations"]:
            outcome = "queued-and-delivered" if row["phase"] == "interruption" else "delivered"
            row.update(outcome=outcome, duplicates=0, evidence="ev-8111", **timing[row["phase"]])

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--plan", str(self.plan_file), *args],
            capture_output=True, text=True, timeout=10,
        )

    def review(self):
        self.results_file.write_text(json.dumps(self.results))
        return self.invoke("--results", str(self.results_file), "--approved-plan-sha256", self.digest)

    def test_comparable_runs_count_every_phase_and_keep_evidence_private(self):
        interruptions = [row for row in self.results["observations"]
                         if row["mode"] == "unicast-fan-out" and row["phase"] == "interruption"]
        interruptions[0].update(outcome="delivered", elapsed_ms=504)
        interruptions[1]["elapsed_ms"] = 505
        result = self.review()
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["comparison_complete"])
        self.assertTrue(summary["inter_node_unicast_demonstrated"])
        fanout = summary["modes"]["unicast-fan-out"]
        self.assertEqual(fanout["phases"]["interruption"]["delivered"], 1)
        self.assertEqual(fanout["phases"]["interruption"]["queued-and-delivered"], 7)
        self.assertEqual(fanout["first_fresh_after_restore_ms"], 140)
        for private in (BENCH, self.plan["run_id"], self.digest, "android-01", "node-01", "ev-8110", "ev-8111", str(self.results_file)):
            self.assertNotIn(private, result.stdout + result.stderr)

    def test_complete_failed_fanout_cannot_support_unicast_conclusion(self):
        for row in self.results["observations"]:
            if row["mode"] == "unicast-fan-out" and row["phase"] != "interruption":
                row["elapsed_ms"] = 101
                row["duplicates"] = 1
        result = self.review()
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["comparison_complete"])
        self.assertFalse(summary["inter_node_unicast_demonstrated"])
        self.assertTrue(summary["modes"]["batman-adv"]["met_limits"])
        self.assertEqual(summary["modes"]["unicast-fan-out"]["phases"]["baseline"]["over_duplicate_limit"], 8)

    def test_incomplete_or_incomparable_runs_do_not_qualify(self):
        self.results["observations"].pop()
        self.results["runs"]["batman-adv"]["interruption_ms"] = 2020
        self.results["runs"]["prudent-l2"]["path_verified"] = False
        result = self.review()
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertFalse(summary["inter_node_unicast_demonstrated"])
        self.assertTrue(all(not run["complete"] for run in summary["modes"].values()))

    def test_phase_evidence_requires_a_full_watch_and_cannot_mislabel_queued_delivery(self):
        cases = (
            ("baseline", {"sent_ms": 2999, "elapsed_ms": 2}),
            ("interruption", {"elapsed_ms": 504}),
            ("interruption", {"outcome": "delivered", "elapsed_ms": 505}),
            ("interruption", {"outcome": "not-delivered", "elapsed_ms": None, "watch_until_ms": 6004}),
            ("recovered", {"sent_ms": 5004}),
            ("recovered", {"elapsed_ms": 260}),
            ("recovered", {"watch_until_ms": 5149}),
        )
        rows = self.results["observations"]
        for phase, changes in cases:
            with self.subTest(phase=phase, changes=changes):
                index = next(i for i, row in enumerate(rows)
                             if row["mode"] == "unicast-fan-out" and row["phase"] == phase)
                original = rows[index]
                rows[index] = original | changes
                result = self.review()
                self.assertEqual(result.returncode, 1, result.stderr)
                summary = json.loads(result.stdout)
                fanout = summary["modes"]["unicast-fan-out"]
                self.assertFalse(fanout["complete"])
                self.assertEqual(fanout["phases"][phase]["timing-unproven"], 1)
                self.assertFalse(summary["inter_node_unicast_demonstrated"])
                rows[index] = original

    def test_complete_recovery_failure_and_timely_recovery_use_observed_arrivals(self):
        rows = self.results["observations"]
        for row in rows:
            if row["mode"] == "unicast-fan-out" and row["phase"] == "recovered":
                row.update(sent_ms=5200, elapsed_ms=95)
        result = self.review()
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertFalse(summary["inter_node_unicast_demonstrated"])
        self.assertEqual(summary["modes"]["unicast-fan-out"]["first_fresh_after_restore_ms"], 290)
        for row in rows:
            if row["mode"] == "unicast-fan-out" and row["phase"] == "recovered":
                row.update(outcome="not-delivered", elapsed_ms=None)
        result = self.review()
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["comparison_complete"])
        self.assertFalse(summary["inter_node_unicast_demonstrated"])
        self.assertIsNone(summary["modes"]["unicast-fan-out"]["first_fresh_after_restore_ms"])

    def test_plan_drift_or_duplicate_rows_fail(self):
        self.results["observations"].append(self.results["observations"][0])
        result = self.review()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("duplicate or outside", result.stderr)
        self.plan["trials"] = 3
        self.plan_file.write_text(json.dumps(self.plan))
        result = self.review()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("approved digest", result.stderr)

    def test_clients_must_cover_multiple_nodes(self):
        self.plan["clients"]["android-02"] = "node-01"
        self.plan_file.write_text(json.dumps(self.plan))
        result = self.invoke("--validate-plan")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("separate HaLow nodes", result.stderr)
