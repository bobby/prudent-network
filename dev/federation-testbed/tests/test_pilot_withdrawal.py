"""Exercise field withdrawal coverage and redaction through the CLI."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-pilot-withdrawal.py"
APPROVAL_DIGEST = "b1" * 32
LIVE = ("ordinary", "delayed-apply", "failed-apply")
CASES = LIVE + ("restart", "older-restore")


class PilotWithdrawalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="pilot-withdrawal-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.plan_file = self.directory / "approved.json"
        self.results_file = self.directory / "private.json"
        self.roster_file = self.directory / "private-issuance-roster.json"
        self.receipt_dir = self.directory / "receipts"
        self.receipt_dir.mkdir(mode=0o700)
        self.snapshot = self.directory / "withdrawals.cose"
        self.snapshot.write_bytes(b"synthetic signed artifact for the injected verifier")
        self.publisher = self.directory / "publisher.cbor"
        self.publisher.write_bytes(b"synthetic publisher pin")
        self.verifier = self.directory / "verify-inventory"
        self.verifier.write_text(f"#!{sys.executable}\n" + """
import json
from pathlib import Path
import sys

args = sys.argv[1:]
if len(args) != 7 or args[0] != "verify-nebula-withdrawals":
    sys.exit(1)
options = dict(zip(args[1::2], args[2::2], strict=True))
if options["--deployment"] != "21" * 32:
    sys.exit(1)
if Path(options["--snapshot"]).read_bytes() != b"synthetic signed artifact for the injected verifier":
    sys.exit(1)
print(Path(__file__).with_name("verified.json").read_text())
""")
        self.verifier.chmod(0o700)
        self.mock_verifier = True
        self.snapshot_generation = 3
        self.fingerprints = ["31" * 32, "32" * 32]
        self.blocklist = self.fingerprints.copy()
        self.unrecorded = 0
        self.plan = {
            "version": 1,
            "deployment": "21" * 32,
            "publisher_deployment_sha256": self.publisher_binding(),
            "receivers": [
                {"id": "a-r01", "cases": list(CASES), "paths": ["ipv4-tcp"]},
                {"id": "b-r01", "cases": ["ordinary"], "paths": ["ipv4-tcp"]},
            ],
            "credentials": [
                {"id": label, "fingerprint": fingerprint}
                for label, fingerprint in zip(("cred-01", "cred-02"), self.fingerprints, strict=True)
            ],
            "receipt_collections": {case: f"{index:064x}" for index, case in enumerate(CASES, 1)},
            "limits": {case: {"deadline_ms": 1500, "watch_ms": 8000} for case in CASES},
            "issuance_baseline": {"subject": "46" * 32, "earliest_baseline_ms": 1234567},
        }
        self.roster = {
            "version": 1, "generation": 2, "inventory_sha256": "55" * 32,
            "deployment": self.plan["deployment"], "subject": self.plan["issuance_baseline"]["subject"],
            "earliest_baseline_ms": self.plan["issuance_baseline"]["earliest_baseline_ms"],
            "fingerprints": self.fingerprints.copy(),
        }
        self.approve_roster()
        self.observations = []
        for row in self.plan["receivers"]:
            for credential in self.plan["credentials"]:
                for case in row["cases"]:
                    observed = {
                        "receiver": row["id"], "credential": credential["id"], "case": case,
                        "path": "ipv4-tcp", "outcome": "observed",
                        "evidence": "ev-0608", "baseline_allowed": True,
                        "control_delivered_ms": 1500 if case in LIVE else 1000,
                        "apply_ms": 700, "fresh_denial_ms": 800, "sustained_ms": 8000, "applied_generation": 3,
                        "credential_valid_for_ms": 16000,
                        "watch_started_ms": 1500 if case in LIVE else 900,
                    }
                    if case in LIVE:
                        observed["established_denial_ms"] = 1500
                    self.observations.append(observed)

    def publisher_binding(self):
        return hashlib.sha256(bytes.fromhex("21" * 32) + self.publisher.read_bytes()).hexdigest()

    def approve_roster(self):
        raw = json.dumps(self.roster).encode()
        self.roster_file.write_bytes(raw)
        self.plan["issuance_baseline"]["roster_sha256"] = hashlib.sha256(raw).hexdigest()

    def target(self):
        return {"generation": self.snapshot_generation, "pki": {"blocklist": self.blocklist},
                "withdrawn_subjects_without_records": self.unrecorded}

    def receipt(self, case, receiver):
        inventory = json.dumps(self.target(), sort_keys=True, separators=(",", ":")).encode("ascii")
        return {
            "receiver": receiver,
            "collection_id": self.plan["receipt_collections"][case],
            "target_generation": self.snapshot_generation,
            "last_acknowledged_generation": self.snapshot_generation,
            "reload_pending": False,
            "withdrawn_subjects_without_records": self.unrecorded,
            "inventory_sha256": hashlib.sha256(inventory).hexdigest(),
            "publisher_deployment_sha256": self.plan["publisher_deployment_sha256"],
        }

    def invoke(self, *, plan_digest=None, publication=True, result_fields=None,
               receipts=True, receipt_changes=None, approved_run=APPROVAL_DIGEST, include_rollout_reference=False,
               mobile_only=False):
        if receipts:
            for row in self.plan["receivers"]:
                for case in row["cases"]:
                    receiver = row["id"]
                    path = self.receipt_dir / f"{case}-{receiver}.json"
                    change = (receipt_changes or {}).get((case, receiver), {})
                    if change is None:
                        path.unlink(missing_ok=True)
                    elif isinstance(change, bytes):
                        path.write_bytes(change)
                    else:
                        path.write_text(json.dumps(self.receipt(case, receiver) | change))
        raw = json.dumps(self.plan).encode()
        self.plan_file.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        results = {
            "version": 1, "plan_sha256": digest, "approval_sha256": APPROVAL_DIGEST, "withdrawal_generation": 3,
            "withdrawal_snapshot_sha256": hashlib.sha256(self.snapshot.read_bytes()).hexdigest(),
            "observations": self.observations,
        }
        self.results_file.write_text(json.dumps(results | (result_fields or {})))
        if self.mock_verifier:
            self.verifier.with_name("verified.json").write_text(json.dumps(self.target()))
        command = [
            sys.executable, "-B", str(SCRIPT), "--plan", str(self.plan_file),
            "--approved-plan-sha256", plan_digest or digest, "--results", str(self.results_file),
            "--approval-sha256", approved_run, "--issuance-roster", str(self.roster_file),
        ]
        if receipts:
            command.extend(("--receipt-directory", str(self.receipt_dir)))
        if publication:
            command.extend(("--snapshot", str(self.snapshot), "--publisher", str(self.publisher),
                            "--prudent-meshd", str(self.verifier)))
        if mobile_only:
            command.append("--mobile-only")
        if include_rollout_reference:
            command.append("--include-rollout-reference")
        process = subprocess.run(command, text=True, capture_output=True, timeout=20)
        return process, json.loads(process.stdout) if process.stdout else None

    def test_complete_evidence_is_aggregated_without_identifiers(self):
        process, report = self.invoke()
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertTrue(report["withdrawal_checks_pass"])
        self.assertEqual(report["cases"]["ordinary"]["pass"], 4)
        self.assertEqual(report["cases"]["ordinary"]["max_denial_ms"], 1500)
        self.assertEqual(report["cases"]["restart"]["max_denial_ms"], 1000)
        self.assertEqual(report["cases"]["ordinary"]["max_apply_ms"], 700)
        self.assertEqual(report["publication"], {
            "missing_fingerprints": 0, "withdrawn_subjects_without_records": 0,
        })
        self.assertEqual(report["cases"]["ordinary"]["receipts"]["acknowledged"], 2)
        self.assertEqual(report["cases"]["restart"]["receipts"]["acknowledged"], 1)
        for private in ("a-r01", "b-r01", "cred-02", "ev-0608", str(self.plan_file), *self.fingerprints,
                        self.plan["deployment"], self.plan["publisher_deployment_sha256"], APPROVAL_DIGEST,
                        self.roster["subject"], self.roster["inventory_sha256"],
                        self.plan["issuance_baseline"]["roster_sha256"], str(self.roster_file),
                        *self.plan["receipt_collections"].values(), str(self.receipt_dir),
                        self.receipt("ordinary", "a-r01")["inventory_sha256"]):
            self.assertNotIn(private, process.stdout + process.stderr)

    def test_worksheet_lists_all_probes_without_claiming_a_publication(self):
        self.plan["receivers"][0]["paths"].append("ipv6-udp")
        completed, _ = self.invoke()
        self.assertEqual(completed.returncode, 1, completed.stderr)
        digest = hashlib.sha256(self.plan_file.read_bytes()).hexdigest()
        command = [
            sys.executable, "-B", str(SCRIPT), "--plan", str(self.plan_file),
            "--approved-plan-sha256", digest, "--approval-sha256", APPROVAL_DIGEST,
            "--issuance-roster", str(self.roster_file), "--worksheet",
        ]
        result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        sheet = json.loads(result.stdout)
        self.assertEqual(sheet["plan_sha256"], digest)
        self.assertEqual(sheet["approval_sha256"], APPROVAL_DIGEST)
        self.assertIsNone(sheet["withdrawal_generation"])
        self.assertIsNone(sheet["withdrawal_snapshot_sha256"])
        self.assertCountEqual(sheet["observations"], [
            {"receiver": receiver["id"], "credential": credential["id"], "case": case,
             "path": path, "outcome": "missing", "evidence": None}
            for receiver in self.plan["receivers"] for credential in self.plan["credentials"]
            for case in receiver["cases"] for path in receiver["paths"]
        ])
        self.assertNotIn(self.roster["subject"], result.stdout)
        for fingerprint in self.fingerprints:
            self.assertNotIn(fingerprint, result.stdout)
        self.assertEqual(self.invoke(result_fields=sheet)[0].returncode, 2)

        sheet["withdrawal_generation"] = self.snapshot_generation
        sheet["withdrawal_snapshot_sha256"] = hashlib.sha256(self.snapshot.read_bytes()).hexdigest()
        recorded, report = self.invoke(result_fields=sheet)
        self.assertEqual(recorded.returncode, 1, recorded.stderr)
        self.assertFalse(report["withdrawal_checks_pass"])
        self.assertEqual(sum(case["missing"] for case in report["cases"].values()), len(sheet["observations"]))

        self.roster_file.write_bytes(self.roster_file.read_bytes() + b"\n")
        rejected = subprocess.run(command, check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertEqual(rejected.stdout, "")

    def test_withdrawal_from_an_older_run_fails_with_the_same_plan_and_receipts(self):
        process, report = self.invoke(approved_run="b2" * 32)
        self.assertEqual(process.returncode, 2)
        self.assertIn("jointly approved pilot run", process.stderr)
        self.assertIsNone(report)

    def test_ipv4_observations_cannot_satisfy_an_approved_ipv6_path(self):
        self.plan["receivers"][0]["paths"].extend(("ipv6-tcp", "ipv6-udp"))
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        ordinary = report["cases"]["ordinary"]
        self.assertEqual(ordinary["paths"]["ipv4-tcp"], {"expected": 4, "pass": 4})
        self.assertEqual(ordinary["paths"]["ipv6-tcp"], {"expected": 2, "pass": 0})
        self.assertEqual(ordinary["paths"]["ipv6-udp"], {"expected": 2, "pass": 0})
        self.assertEqual(ordinary["receipts"]["acknowledged"], 2)
        self.assertIsNone(ordinary["max_denial_ms"])
        self.assertFalse(report["withdrawal_checks_pass"])

        for row in list(self.observations):
            if row["receiver"] == "a-r01":
                self.observations.append(row | {"path": "ipv6-tcp"})
                udp = row | {"path": "ipv6-udp"}
                udp.pop("established_denial_ms", None)
                self.observations.append(udp)
        process, report = self.invoke()
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertTrue(report["withdrawal_checks_pass"])

        udp = next(row for row in self.observations
                   if row["path"] == "ipv6-udp" and row["case"] == "ordinary")
        udp["control_delivered_ms"] = None
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["cases"]["ordinary"]["paths"]["ipv6-udp"], {"expected": 2, "pass": 1})
        self.assertEqual(report["cases"]["ordinary"]["paths"]["ipv4-tcp"], {"expected": 4, "pass": 4})
        udp["control_delivered_ms"] = 1500

        # A fresh denial on TCP can't substitute for the established-flow result.
        tcp = next(row for row in self.observations
                   if row["path"] == "ipv6-tcp" and row["case"] == "ordinary")
        del tcp["established_denial_ms"]
        self.assertEqual(self.invoke()[0].returncode, 2)

    def test_unapproved_and_duplicate_paths_are_invalid(self):
        self.observations[0]["path"] = "ipv6-udp"
        self.assertEqual(self.invoke()[0].returncode, 2)

        self.observations[0]["path"] = "ipv4-tcp"
        for paths in ([], ["ipv4-tcp", "ipv4-tcp"], ["ipv6"]):
            self.plan["receivers"][0]["paths"] = paths
            self.assertEqual(self.invoke()[0].returncode, 2)

    def test_evidence_requires_receiver_receipts(self):
        process, _ = self.invoke(receipts=False)
        self.assertEqual(process.returncode, 2, "a signed publication alone passed without receiver receipts")

    def test_every_receiver_case_needs_a_matching_receipt_even_when_traffic_passes(self):
        changes = {
            ("ordinary", "b-r01"): None,
            ("restart", "a-r01"): self.receipt("ordinary", "a-r01"),
            ("delayed-apply", "a-r01"): {"inventory_sha256": "ab" * 32},
            ("failed-apply", "a-r01"): {"reload_pending": True},
            ("older-restore", "a-r01"): {"last_acknowledged_generation": None},
        }
        process, report = self.invoke(receipt_changes=changes)
        self.assertEqual(process.returncode, 1, process.stderr)
        for case, reason in zip(CASES, ("missing", "mismatch", "unconfirmed",
                                       "wrong-collection", "unconfirmed"), strict=True):
            result = report["cases"][case]
            self.assertEqual(result["pass"], result["expected"])
            self.assertEqual(result["receipts"][reason], 1)
            self.assertIsNone(result["max_apply_ms"])

    def test_receipt_encoding_receiver_and_publisher_must_match(self):
        changes = {
            ("ordinary", "a-r01"): {"receiver": "b-r01"},
            ("ordinary", "b-r01"): {"publisher_deployment_sha256": "ab" * 32},
            ("delayed-apply", "a-r01"): {"reload_pending": 0},
            ("failed-apply", "a-r01"): b'{"receiver":1,"receiver":2}',
            ("restart", "a-r01"): b" " * 4097,
        }
        process, report = self.invoke(receipt_changes=changes)
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["cases"]["ordinary"]["receipts"]["mismatch"], 2)
        for case in ("delayed-apply", "failed-apply", "restart"):
            self.assertEqual(report["cases"][case]["receipts"]["invalid"], 1)

    def test_case_collection_ids_must_be_distinct(self):
        collections = self.plan["receipt_collections"]
        collections["restart"] = collections["ordinary"]
        process, _ = self.invoke()
        self.assertEqual(process.returncode, 2)
        self.assertIn("distinct receipt collection ID", process.stderr)

    def test_evidence_requires_the_signed_publication(self):
        process, _ = self.invoke(publication=False)
        self.assertEqual(process.returncode, 2, "observations alone passed without a signed publication")

    def test_missing_recovery_row_and_failed_control_prevent_acceptance(self):
        self.observations = [
            row for row in self.observations
            if not (row["case"] == "older-restore" and row["credential"] == "cred-02")
        ]
        self.observations[0]["control_delivered_ms"] = None
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1)
        self.assertFalse(report["withdrawal_checks_pass"])
        self.assertEqual(report["cases"]["older-restore"]["missing"], 1)
        self.assertEqual(report["cases"]["ordinary"]["control-failed"], 1)
        self.assertIsNone(report["cases"]["ordinary"]["max_apply_ms"])

    def test_wrong_generation_short_watch_early_and_no_baseline_are_failures(self):
        failures = {
            "ordinary": ("applied_generation", 2, "wrong-generation"),
            "delayed-apply": ("sustained_ms", 7999, "short-watch"),
            "failed-apply": ("established_denial_ms", 1501, "early-watch"),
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
        ordinary["credential_valid_for_ms"] = 9500
        restart["credential_valid_for_ms"] = 8900

        process, report = self.invoke()

        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["cases"]["ordinary"]["credential-expiry"], 1)
        self.assertEqual(report["cases"]["restart"]["credential-expiry"], 1)

        ordinary["credential_valid_for_ms"] = 9501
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

    def test_publication_must_cover_every_planned_fingerprint(self):
        self.blocklist.pop()
        self.unrecorded = 2
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertFalse(report["withdrawal_checks_pass"])
        self.assertEqual(report["publication"], {
            "missing_fingerprints": 1, "withdrawn_subjects_without_records": 2,
        })
        self.assertEqual(report["cases"]["ordinary"]["pass"], 4)

    def test_signed_publication_cannot_substitute_for_the_third_credential_observations(self):
        self.roster["fingerprints"].append("33" * 32)
        self.blocklist.append("33" * 32)
        self.approve_roster()
        process, report = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIn("planned credentials differ from the approved issuance roster", process.stderr)
        self.assertIsNone(report)

    def test_roster_must_match_the_exact_approved_bytes(self):
        with self.roster_file.open("ab") as file:
            file.write(b"\n")
        process, report = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIn("credential roster differs from the approved digest", process.stderr)
        self.assertIsNone(report)

    def test_roster_must_cover_the_approved_subject_and_cutoff(self):
        for field, value in (("subject", "47" * 32), ("earliest_baseline_ms", 1234568)):
            with self.subTest(field=field):
                previous = self.roster[field]
                self.roster[field] = value
                self.approve_roster()
                process, report = self.invoke()
                self.assertEqual(process.returncode, 2, process.stderr)
                self.assertIn("credential roster differs from the approved issuance scope", process.stderr)
                self.assertIsNone(report)
                self.roster[field] = previous

    def test_publication_must_advance_the_pre_withdrawal_generation(self):
        self.roster["generation"] = self.snapshot_generation
        self.approve_roster()
        process, report = self.invoke()
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertIn("publication does not advance the approved issuance baseline", process.stderr)
        self.assertIsNone(report)

    def test_publication_is_bound_to_the_exact_bytes_generation_and_publisher(self):
        process, report = self.invoke(result_fields={"withdrawal_snapshot_sha256": "ab" * 32})
        self.assertEqual(process.returncode, 2)
        self.assertIsNone(report)
        self.snapshot_generation = 4
        self.assertEqual(self.invoke()[0].returncode, 2)
        self.snapshot_generation = 3
        self.publisher.write_bytes(b"a different publisher pin")
        self.assertEqual(self.invoke()[0].returncode, 2)

    def test_certificate_labels_cannot_share_the_same_fingerprint(self):
        self.plan["credentials"][1]["fingerprint"] = self.fingerprints[0]
        self.assertEqual(self.invoke()[0].returncode, 2)

    def test_acknowledgement_near_the_end_cannot_qualify_the_full_watch(self):
        self.observations[0]["apply_ms"] = 9499
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["cases"]["ordinary"]["watch-before-apply"], 1)
        self.assertFalse(report["withdrawal_checks_pass"])

        self.observations[0]["apply_ms"] = 1500
        process, report = self.invoke()
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertTrue(report["withdrawal_checks_pass"])

    def test_watch_started_after_deadline_cannot_qualify_earlier_denial(self):
        self.observations[0]["watch_started_ms"] = 1501
        self.observations[0]["control_delivered_ms"] = 1501
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["cases"]["ordinary"]["late"], 1)

    def test_control_must_deliver_during_the_watch_on_the_tested_path(self):
        for control in (1499, 9501):
            with self.subTest(control=control):
                self.observations[0]["control_delivered_ms"] = control
                process, report = self.invoke()
                self.assertEqual(process.returncode, 1, process.stderr)
                self.assertEqual(report["cases"]["ordinary"]["control-outside-watch"], 1)

    def test_control_after_the_deadline_cannot_qualify_earlier_denial(self):
        self.observations[0]["control_delivered_ms"] = 1501
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["cases"]["ordinary"]["late"], 1)

    @unittest.skipUnless(os.environ.get("PRUDENT_FIELD_TEST_MESHD"), "requires the production signer")
    def test_production_snapshot(self):
        self.mock_verifier = False
        self.verifier = Path(os.environ["PRUDENT_FIELD_TEST_MESHD"])
        self.publisher = Path(os.environ["PRUDENT_FIELD_TEST_PUBLISHER"])
        self.plan["publisher_deployment_sha256"] = self.publisher_binding()

        def sign():
            inventory = self.directory / "inventory.json"
            inventory.write_text(json.dumps(self.target()))
            self.snapshot.unlink(missing_ok=True)
            result = subprocess.run([
                str(self.verifier), "sign-nebula-withdrawals", "--snapshot", str(inventory),
                "--deployment", self.plan["deployment"], "--publisher", str(self.publisher),
                "--keys-dir", os.environ["PRUDENT_FIELD_TEST_KEYS"], "--out", str(self.snapshot),
            ], text=True, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)

        sign()
        process, report = self.invoke(include_rollout_reference=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertTrue(report["withdrawal_checks_pass"])
        self.assertEqual(report["verified_rollout_reference"], {
            "generation": self.snapshot_generation,
            "inventory_sha256": self.receipt("ordinary", "a-r01")["inventory_sha256"],
        })
        process, report = self.invoke()
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertNotIn("verified_rollout_reference", report)

        self.blocklist.pop()
        sign()
        process, report = self.invoke()
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["publication"]["missing_fingerprints"], 1)

        self.blocklist = self.fingerprints.copy()
        self.snapshot_generation = 4
        sign()
        self.assertEqual(self.invoke()[0].returncode, 2)

        self.snapshot_generation = 3
        sign()
        tampered = bytearray(self.snapshot.read_bytes())
        tampered[-1] ^= 1
        self.snapshot.write_bytes(tampered)
        process, report = self.invoke()
        self.assertEqual(process.returncode, 2)
        self.assertIsNone(report)
        self.assertIn("unable to verify the retained signed withdrawal publication", process.stderr)

        # One phone only reaches Site B. Its publication must still cover
        # both issued certificates and cannot qualify the full trial.
        self.plan["receivers"] = self.plan["receivers"][1:]
        for field in ("limits", "receipt_collections"):
            self.plan[field] = {"ordinary": self.plan[field]["ordinary"]}
        self.observations = [row for row in self.observations if row["receiver"] == "b-r01"]
        sign()
        self.assertEqual(self.invoke()[0].returncode, 2)
        process, report = self.invoke(mobile_only=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(report["measurement"], "observed-mobile-withdrawal")
        self.assertEqual(report["cases"]["ordinary"]["pass"], 2)
        self.blocklist.pop()
        sign()
        process, report = self.invoke(mobile_only=True)
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(report["publication"]["missing_fingerprints"], 1)

    def test_unapproved_plan_or_single_site_is_invalid(self):
        self.assertEqual(self.invoke(plan_digest="0" * 64)[0].returncode, 2)
        self.plan["receivers"].pop()
        self.assertEqual(self.invoke()[0].returncode, 2)


if __name__ == "__main__":
    unittest.main()
