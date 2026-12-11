"""Regression tests through the real shell/CLI measurement path (ADR-0104)."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/measure.sh"
SPEC = importlib.util.spec_from_file_location("observation_measure", ROOT / "scripts/measure.py")
MEASURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MEASURE)
SITES = MEASURE.DEFAULT_SITES


def revoke(now=1000, index=1):
    return {"chaos_at_ms": now, "kind": "revoke", "bucket_index": index}


def restore(now):
    return {"chaos_at_ms": now, "kind": "restore", "bucket_index": -1}


def observed(site, now=1001, index=1, **extra):
    return {"site_did": site, "now_ms": now, "revoked_this_tick": [f"{index:02x}" * 32], "errors": [], **extra}


class MeasurementTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="prudent-observation-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.logs = self.directory / "logs"
        self.logs.mkdir()
        self.chaos = self.directory / "chaos.log"
        self.summary = self.directory / "summary.json"
        self.records = self.directory / "records.jsonl"
        self.write_rows(self.chaos, [revoke()])
        for site in SITES:
            self.write_rows(self.log_path(site), [observed(site)])

    def log_path(self, site):
        return self.logs / (site.replace(":", "_") + ".log")

    def write_rows(self, path, rows):
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))

    def run_cli(self, **changes):
        env = dict(os.environ, CHAOS_LOG=str(self.chaos), SITE_LOGS_DIR=str(self.logs),
                   OUT_RECORDS=str(self.records), OUT_P95=str(self.summary), P95_TARGET_MS="60000")
        env.pop("EXPECTED_SITES", None)
        env.update(changes)
        result = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=10)
        report = json.loads(self.summary.read_text()) if self.summary.exists() else None
        return result, report

    def assert_rejected(self, **changes):
        result, report = self.run_cli(**changes)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(report["observation_gate_pass"])
        self.assertNotIn("gate_pass", report)
        return report

    def test_complete_five_site_observation_is_not_enforcement(self):
        result, report = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(report["observation_gate_pass"])
        self.assertEqual(report["enforcement"], "not_measured")
        self.assertEqual(report["measurement"], "poller_observation")
        self.assertNotIn("gate_pass", report)
        self.assertEqual((report["expected_count"], report["sample_count"], report["missing_count"]), (5, 5, 0))
        self.assertEqual(report["input_errors"], [])
        self.assertEqual(report["agent_error_count"], 0)

    def test_one_of_five_sites_cannot_pass(self):
        for site in SITES[1:]:
            self.log_path(site).unlink()
        report = self.assert_rejected()
        self.assertEqual(report["missing_sites"], SITES[1:])
        self.assertEqual((report["sample_count"], report["missing_count"]), (1, 4))
        self.assertIsNone(report["p95_ms"], "incomplete coverage must not publish a percentile")
        rows = [json.loads(line) for line in self.records.read_text().splitlines()]
        self.assertEqual(sum(row["outcome"] == "missing" for row in rows), 4)

    def test_missing_observation_does_not_disappear_from_denominator(self):
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[0], revoked_this_tick=[])])
        report = self.assert_rejected()
        self.assertEqual(report["missing_count"], 1)
        self.assertEqual(report["expected_count"], 5)

    def test_matching_thumbprint_in_unrelated_field_is_not_observation(self):
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[0], revoked_this_tick=[], note="01" * 32)])
        self.assert_rejected()

    def test_earlier_matching_line_does_not_hide_later_valid_observation(self):
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[0], 900), observed(SITES[0], 1002)])
        result, report = self.run_cli()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["p95_ms"], 2)

    def test_repeated_revoke_without_restore_is_counted_noop(self):
        self.write_rows(self.chaos, [revoke(), revoke(1002)])
        result, report = self.run_cli()
        self.assertEqual(result.returncode, 0)
        self.assertEqual((report["event_count"], report["noop_count"], report["expected_count"]), (1, 1, 5))

    def test_restore_revoke_needs_its_own_observation(self):
        self.write_rows(self.chaos, [revoke(), restore(2000), revoke(3000)])
        report = self.assert_rejected()
        self.assertEqual((report["event_count"], report["restore_count"], report["missing_count"]), (2, 1, 5))
        for site in SITES:
            self.write_rows(self.log_path(site), [observed(site), observed(site, 3002)])
        result, report = self.run_cli()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["p95_ms"], 2)

    def test_observation_after_restore_cannot_credit_previous_revoke(self):
        self.write_rows(self.chaos, [revoke(), restore(1001)])
        report = self.assert_rejected()
        self.assertEqual(report["missing_count"], 5)

    def test_empty_run_cannot_pass(self):
        self.chaos.write_text("")
        report = self.assert_rejected()
        self.assertEqual(report["sample_count"], 0)
        self.assertEqual(report["expected_count"], 0)

    def test_missing_chaos_invalidates_previous_success(self):
        result, _ = self.run_cli()
        self.assertEqual(result.returncode, 0)
        self.chaos.unlink()
        report = self.assert_rejected()
        self.assertTrue(report["input_errors"])

    def test_malformed_truncated_duplicate_and_nonfinite_json_fail(self):
        for content in ('{oops}\n', '{"kind":', '{"x":1,"x":2}\n', '{"x":NaN}\n', '[1,2]\n'):
            with self.subTest(content=content):
                self.chaos.write_text(content)
                self.assertTrue(self.assert_rejected()["input_errors"])

    def test_wrong_site_log_line_cannot_be_credited(self):
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[1])])
        report = self.assert_rejected()
        self.assertTrue(report["input_errors"])
        self.assertEqual(report["missing_count"], 1)

    def test_chaos_clock_regression_and_ambiguous_restore_reject(self):
        for rows in ([revoke(), revoke(999, 2)], [revoke(), restore(1000)]):
            self.write_rows(self.chaos, rows)
            self.assertTrue(self.assert_rejected()["input_errors"])

    def test_site_clock_regression_rejects_partial_samples(self):
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[0]), observed(SITES[0], 1000)])
        report = self.assert_rejected()
        self.assertEqual(report["missing_count"], 1)
        self.assertTrue(report["input_errors"])

    def test_bool_negative_and_out_of_range_times_and_indices_reject(self):
        for field, value in (("chaos_at_ms", True), ("chaos_at_ms", -1), ("chaos_at_ms", 2**64),
                             ("bucket_index", True), ("bucket_index", -1), ("bucket_index", 256)):
            self.write_rows(self.chaos, [{**revoke(), field: value}])
            self.assertTrue(self.assert_rejected()["input_errors"])

    def test_invalid_revoked_array_rejects(self):
        for value in ("01" * 32, ["01" * 32] * 2, ["not-a-thumbprint"], [1]):
            self.write_rows(self.log_path(SITES[0]), [observed(SITES[0], revoked_this_tick=value)])
            self.assertTrue(self.assert_rejected()["input_errors"])

    def test_agent_failure_is_visible_without_claiming_enforcement(self):
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[0], errors=[{"agent":"nebula","message":"write failed"}])])
        result, report = self.run_cli()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["agent_error_count"], 1)
        self.assertEqual(report["enforcement"], "not_measured")

    def test_actual_example_omits_empty_error_field(self):
        row = observed(SITES[0])
        del row["errors"]
        self.write_rows(self.log_path(SITES[0]), [row])
        result, report = self.run_cli()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["agent_error_count"], 0)

    def test_invalid_agent_error_and_unknown_event_kind_reject(self):
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[0], errors=[None])])
        self.assertTrue(self.assert_rejected()["input_errors"])
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[0])])
        self.write_rows(self.chaos, [{**revoke(), "kind":"unknown"}])
        self.assertTrue(self.assert_rejected()["input_errors"])

    def test_exact_target_fails(self):
        for site in SITES:
            self.write_rows(self.log_path(site), [observed(site, 61000)])
        report = self.assert_rejected()
        self.assertEqual(report["p95_ms"], 60000)

    def test_nearest_rank_p95_and_complete_denominator(self):
        self.write_rows(self.chaos, [revoke(1000, i) for i in range(20)])
        self.write_rows(self.log_path(SITES[0]), [observed(SITES[0], 1000 + i, i) for i in range(20)])
        result, report = self.run_cli(EXPECTED_SITES=SITES[0], P95_TARGET_MS="19")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(report["p95_ms"], 18)
        self.assertEqual(report["sample_count"], 20)
        self.assert_rejected(EXPECTED_SITES=SITES[0], P95_TARGET_MS="18")

    def test_invalid_rosters_and_targets_invalidate_previous_success(self):
        for changes in ({"EXPECTED_SITES":""}, {"EXPECTED_SITES":",".join([SITES[0]]*2)},
                        {"EXPECTED_SITES":"../oops"}, {"EXPECTED_SITES":",".join(f"did:web:x{i}" for i in range(65))},
                        {"EXPECTED_SITES":"did:web:a:b,did:web:a_b"}, {"EXPECTED_SITES":"x" * 16449},
                        {"P95_TARGET_MS":"0"}, {"P95_TARGET_MS":"86400001"}, {"P95_TARGET_MS":"nonsense"}):
            self.assertEqual(self.run_cli()[0].returncode, 0)
            self.assert_rejected(**changes)

    def test_output_paths_cannot_overwrite_inputs_or_each_other(self):
        before = self.chaos.read_bytes()
        result, _ = self.run_cli(OUT_P95=str(self.chaos))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.chaos.read_bytes(), before)
        site_before = self.log_path(SITES[0]).read_bytes()
        result, _ = self.run_cli(OUT_P95=str(self.log_path(SITES[0])))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.log_path(SITES[0]).read_bytes(), site_before)
        result, _ = self.run_cli(OUT_RECORDS=str(self.summary))
        self.assertEqual(result.returncode, 2)

    def test_oversize_line_rejects_before_json_decode(self):
        self.chaos.write_bytes(b" " * (MEASURE.MAX_LINE_BYTES + 1) + b"\n")
        self.assertTrue(self.assert_rejected()["input_errors"])

    def test_work_and_retained_memory_limits_fail_without_partial_pass(self):
        for name, value in (("MAX_EVENTS", 0), ("MAX_LINES", 0), ("MAX_FILE_BYTES", 1),
                            ("MAX_OBSERVATIONS", 0), ("MAX_PAIRS", 1)):
            with self.subTest(cap=name), patch.object(MEASURE, name, value):
                report, _ = MEASURE.measure(self.chaos, self.logs, SITES, 60000)
                self.assertFalse(report["observation_gate_pass"])
                self.assertTrue(report["input_errors"])


if __name__ == "__main__":
    unittest.main()
