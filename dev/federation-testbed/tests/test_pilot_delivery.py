"""Exercise frozen field-route coverage and redacted output through the CLI."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-pilot-delivery.py"
MODES = ("nebula-online", "plain-lan", "outage-restarted")
ISO_MODE = "outage-isolated"
OBSERVATION_MS = 15_000
FILE_HASH = "a" * 64
APPROVAL_DIGEST = "b1" * 32


class PilotDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="private-pilot-delivery-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.plan_file = self.directory / "approved.json"
        self.results_file = self.directory / "restricted.json"
        sites = [
            [
                f"{site}-{platform}-{i + 1:02}"
                for platform, count in (("ios", 5), ("android", 5), ("linux", 2))
                for i in range(count)
            ]
            for site in ("a", "b")
        ]
        self.plan = {
            "version": 1,
            "endpoints": [
                {"id": label, "behind_router": label.endswith("linux-01")}
                for site in sites for label in site
            ],
            "deadlines_ms": {mode: {"text": 500, "file": 1000} for mode in MODES},
            "routes": [
                {"mode": mode, "sender": sender, "receiver": receiver}
                for mode in MODES
                for i, site in enumerate(sites)
                for sender, receiver in zip(site, sites[1 - i] if mode == "nebula-online" else site[1:] + site[:1])
            ],
        }
        self.observations = [
            {**route, "outcome": "observed", "text_matches": True, "text_ms": 500, "file_ms": 1000,
             "sent_sha256": FILE_HASH, "received_sha256": FILE_HASH, "evidence": f"ev-{i:04}"}
            for i, route in enumerate(self.plan["routes"], start=1)
        ]

        self.plan["deadlines_ms"][ISO_MODE] = {"observation": OBSERVATION_MS}
        isolation_routes = [
            {"mode": ISO_MODE, "sender": "a-ios-01", "receiver": "b-ios-01"},
            {"mode": ISO_MODE, "sender": "b-ios-01", "receiver": "a-ios-01"},
        ]
        self.plan["routes"].extend(isolation_routes)
        self.isolation_observations = [
            {**route, "outcome": "observed", "evidence": "ev-7001", "observation_ms": OBSERVATION_MS,
             "text_received": False, "file_received": False,
             "text_sender_state": "pending", "file_sender_state": "failed"}
            for route in isolation_routes
        ]

    def invoke(self, *, digest_override=None, result_digest_override=None, results_override=None,
               approved_run=APPROVAL_DIGEST):
        encoded = json.dumps(self.plan).encode()
        self.plan_file.write_bytes(encoded)
        digest = hashlib.sha256(encoded).hexdigest()
        if results_override is None:
            results = {
                "version": 1, "plan_sha256": result_digest_override or digest, "approval_sha256": APPROVAL_DIGEST,
                "observations": self.observations + self.isolation_observations,
            }
            self.results_file.write_text(json.dumps(results))
        else:
            self.results_file.write_text(results_override)
        process = subprocess.run([
            sys.executable, "-B", str(SCRIPT),
            "--plan", str(self.plan_file), "--approved-plan-sha256", digest_override or digest,
            "--approval-sha256", approved_run,
            "--results", str(self.results_file),
        ], check=False, capture_output=True, text=True, timeout=10)
        return process, json.loads(process.stdout) if process.stdout else None

    def draft_inputs(self):
        return {key: self.plan[key] for key in ("version", "endpoints", "deadlines_ms")}

    def draft(self, inputs):
        source = self.directory / "draft-inputs.json"
        source.write_text(json.dumps(inputs))
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--draft-plan-from", str(source)],
            check=False, capture_output=True, text=True, timeout=10,
        )

    def test_minimum_draft_covers_all_routes_with_routed_isolation_pair(self):
        generated = self.draft(self.draft_inputs())
        self.assertEqual(generated.returncode, 0, generated.stderr)
        draft = json.loads(generated.stdout)
        self.assertEqual(len(draft["routes"]), 74)
        isolation = [row for row in draft["routes"] if row["mode"] == ISO_MODE]
        self.assertEqual(isolation, [
            {"mode": ISO_MODE, "sender": "a-linux-01", "receiver": "b-linux-01"},
            {"mode": ISO_MODE, "sender": "b-linux-01", "receiver": "a-linux-01"},
        ])

    def test_uneven_roster_draft_is_stable_and_works_with_the_approved_plan_check(self):
        inputs = self.draft_inputs()
        inputs["endpoints"].append({"id": "a-linux-03", "behind_router": True})
        generated = self.draft(inputs)
        self.assertEqual(generated.returncode, 0, generated.stderr)
        inputs["endpoints"].reverse()
        reordered = self.draft(inputs)
        self.assertEqual(reordered.returncode, 0, reordered.stderr)
        self.assertEqual(generated.stdout, reordered.stdout)

        plan_bytes = generated.stdout.encode()
        draft = json.loads(plan_bytes)
        self.assertEqual(draft["deadlines_ms"], inputs["deadlines_ms"])
        online = [row for row in draft["routes"] if row["mode"] == "nebula-online"]
        self.assertTrue(all(row["sender"][0] != row["receiver"][0] for row in online))
        digest = hashlib.sha256(plan_bytes).hexdigest()
        self.plan_file.write_bytes(plan_bytes)
        self.results_file.write_text(json.dumps({
            "version": 1, "plan_sha256": digest, "approval_sha256": APPROVAL_DIGEST,
            "observations": [
                (self.isolation_observations[0] if route["mode"] == ISO_MODE else self.observations[0]) | route
                for route in draft["routes"]
            ],
        }))
        result = subprocess.run([
            sys.executable, "-B", str(SCRIPT),
            "--plan", str(self.plan_file), "--approved-plan-sha256", digest,
            "--approval-sha256", APPROVAL_DIGEST,
            "--results", str(self.results_file),
        ], check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["endpoint_count"], 25)
        self.assertEqual(summary["modes"]["nebula-online"]["pass"], 26)
        self.assertEqual(summary["modes"]["plain-lan"]["pass"], 25)
        self.assertEqual(summary["modes"]["outage-restarted"]["pass"], 25)
        self.assertEqual(summary["cross_site_isolation"]["pass"], 2)
        self.assertNotIn("a-linux-03", result.stdout + result.stderr)

    def test_invalid_draft_has_no_output(self):
        inputs = self.draft_inputs()
        roster = inputs["endpoints"][:-1]
        deadlines = inputs["deadlines_ms"] | {ISO_MODE: {"observation": 0}}
        for invalid in (inputs | {"endpoints": roster}, inputs | {"deadlines_ms": deadlines}):
            with self.subTest(invalid=invalid):
                result = self.draft(invalid)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")

    def test_worksheet_lists_every_route_as_missing_under_the_approved_run(self):
        completed, _ = self.invoke()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        digest = hashlib.sha256(self.plan_file.read_bytes()).hexdigest()
        command = [
            sys.executable, "-B", str(SCRIPT), "--plan", str(self.plan_file),
            "--approved-plan-sha256", digest, "--approval-sha256", APPROVAL_DIGEST, "--worksheet",
        ]
        result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        sheet = json.loads(result.stdout)
        self.assertEqual(sheet["plan_sha256"], digest)
        self.assertEqual(sheet["approval_sha256"], APPROVAL_DIGEST)
        self.assertCountEqual(sheet["observations"], [
            route | {"outcome": "missing", "evidence": None} for route in self.plan["routes"]
        ])
        recorded, report = self.invoke(results_override=result.stdout)
        self.assertEqual(recorded.returncode, 1, recorded.stderr)
        self.assertFalse(report["delivery_checks_pass"])
        self.assertFalse(report["isolation_checks_pass"])
        self.plan_file.write_bytes(self.plan_file.read_bytes() + b"\n")
        rejected = subprocess.run(command, check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertEqual(rejected.stdout, "")

    def test_complete_results_are_aggregated_and_redacted(self):
        process, result = self.invoke()
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertTrue(result["delivery_checks_pass"])
        self.assertTrue(result["isolation_checks_pass"])
        self.assertEqual(result["cross_site_isolation"]["pass"], 2)
        self.assertEqual(result["endpoint_count"], 24)
        for entry in result["modes"].values():
            self.assertEqual(entry["pass"], 24)
            self.assertEqual(entry["max_text_ms"], 500)
            self.assertEqual(entry["max_file_ms"], 1000)
        for restricted in ("a-ios-01", "b-android-05", "ev-0001", "ev-7001", FILE_HASH,
                           APPROVAL_DIGEST, str(self.directory)):
            self.assertNotIn(restricted, process.stdout + process.stderr)

    def test_delivery_from_an_older_run_fails_with_the_same_plan(self):
        process, report = self.invoke(approved_run="b2" * 32)
        self.assertEqual(process.returncode, 2)
        self.assertIn("jointly approved pilot run", process.stderr)
        self.assertIsNone(report)

    def test_missing_receiver_cannot_disappear_from_denominator(self):
        dropped = self.observations.pop(0)
        process, result = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertFalse(result["delivery_checks_pass"])
        mode = result["modes"][dropped["mode"]]
        self.assertEqual((mode["expected"], mode["pass"], mode["missing"]), (24, 23, 1))
        self.assertIsNone(mode["max_file_ms"])

    def test_late_and_bad_content_are_counted_as_distinct_failures(self):
        self.observations[0]["text_ms"] = 501
        self.observations[1]["received_sha256"] = "b" * 64
        self.observations[2]["text_matches"] = False
        self.observations[3] = {**self.plan["routes"][3], "outcome": "failed", "evidence": "ev-9999"}
        self.observations[4] = {**self.plan["routes"][4], "outcome": "missing", "evidence": None}
        process, result = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        mode = result["modes"]["nebula-online"]
        self.assertEqual(
            (mode["pass"], mode["late"], mode["content-mismatch"], mode["failed"], mode["missing"]),
            (19, 1, 2, 1, 1),
        )
        self.assertIsNone(mode["max_text_ms"])

    def test_plan_cannot_shrink_to_a_passing_sample(self):
        self.plan["routes"].pop(len(self.observations) - 1)
        self.observations.pop()
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("every sender and receiver", process.stderr)

    def test_roster_requires_approved_endpoint_mix(self):
        self.plan["endpoints"].pop()
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("approved platform roster", process.stderr)

    def test_roster_requires_client_behind_router(self):
        for endpoint in self.plan["endpoints"]:
            endpoint["behind_router"] = False
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("client-behind-router", process.stderr)

    def test_behind_router_endpoint_requires_inbound_and_outbound_cross_site_routes(self):
        online_routes = {
            route["sender"]: index for index, route in enumerate(self.plan["routes"])
            if route["mode"] == "nebula-online"
        }

        def swap_receivers(one, another):
            first, second = online_routes[one], online_routes[another]
            for records in (self.plan["routes"], self.observations):
                records[first]["receiver"], records[second]["receiver"] = (
                    records[second]["receiver"], records[first]["receiver"]
                )

        # Use distinct routed and non-routed cross-Site endpoints so each
        # subtest removes only one required direction.
        swap_receivers("a-linux-01", "a-linux-02")
        swap_receivers("b-linux-01", "b-linux-02")
        for first, second in (("a-linux-01", "b-ios-01"), ("b-linux-02", "a-ios-01")):
            with self.subTest(replaced_route=first):
                swap_receivers(first, second)
                try:
                    process, result = self.invoke()
                    self.assertEqual(process.returncode, 2, process.stderr)
                    self.assertIsNone(result)
                    self.assertIn("client-behind-router", process.stderr)
                finally:
                    swap_receivers(first, second)

    def test_cross_site_lan_routes_are_rejected(self):
        route = next(route for route in self.plan["routes"] if route["mode"] == "plain-lan")
        route["receiver"] = "b-ios-01"
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("within one Site", process.stderr)

    def test_duplicate_and_unplanned_observations_are_rejected(self):
        original = self.observations[0]
        self.observations.append(dict(original))
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.observations[-1]["receiver"] = "b-ios-03"
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("unplanned or duplicate", process.stderr)

    def test_plan_and_results_must_match_the_independent_digest(self):
        for options in ({"digest_override": FILE_HASH}, {"result_digest_override": FILE_HASH}):
            process, result = self.invoke(**options)
            self.assertEqual(process.returncode, 2, process.stderr)
            self.assertIsNone(result)
            self.assertIn("approved plan", process.stderr)

    def test_malformed_inputs_do_not_echo_private_data(self):
        restricted = "smp://restricted.example/a/slot"
        self.observations[0]["queue_url"] = restricted
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertNotIn(restricted, process.stdout + process.stderr)
        self.assertNotIn(str(self.directory), process.stdout + process.stderr)
        process, result = self.invoke(results_override='{"version": 1, "version": 1}')
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)

    def test_missing_isolation_observation_fails_with_complete_positive_delivery(self):
        self.isolation_observations.pop()
        process, result = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertTrue(result["delivery_checks_pass"])
        self.assertFalse(result["isolation_checks_pass"])
        self.assertEqual(result["cross_site_isolation"]["missing"], 1)

    def test_short_isolation_window_and_unexpected_delivery_fail(self):
        self.isolation_observations[0]["observation_ms"] -= 1
        for delivered in ({"file_received": True}, {"text_sender_state": "delivered"}):
            with self.subTest(delivered=delivered):
                self.isolation_observations[1].update(delivered)
                process, result = self.invoke()
                self.assertEqual(process.returncode, 1, process.stderr)
                self.assertTrue(result["delivery_checks_pass"])
                self.assertFalse(result["isolation_checks_pass"])
                counts = result["cross_site_isolation"]
                self.assertEqual((counts["incomplete-window"], counts["unexpected-delivery"]), (1, 1))
                self.isolation_observations[1].update(
                    file_received=False, text_sender_state="pending",
                )

    def test_isolation_plan_requires_cross_site_routes_in_both_directions(self):
        removed = self.plan["routes"].pop()
        self.isolation_observations.pop()
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("both cross-Site directions", process.stderr)

        self.plan["routes"].append({**removed, "receiver": "b-ios-02"})
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("isolation routes must cross Sites", process.stderr)

    def test_isolation_requires_valid_independent_receiver_observation(self):
        del self.isolation_observations[0]["text_received"]
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("invalid isolation observation fields", process.stderr)

    def test_boolean_durations_are_not_integers(self):
        self.observations[0]["text_ms"] = True
        process, result = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIsNone(result)
        self.assertIn("monotonic elapsed time", process.stderr)


if __name__ == "__main__":
    unittest.main()
