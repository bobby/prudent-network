from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

APPLIER = Path(__file__).resolve().parents[1] / "scripts" / "nebula-receiver-apply.py"
STATE = ".prudent-withdrawals.json"
FRAGMENT = "90-prudent-withdrawals.yaml"
DENIED = "21" * 32
UNEXPLAINED = "42" * 32
COLLECTION_ID = "74" * 32


class ReceiverContinuityTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        workspace = Path(temporary.name)
        self.config = workspace / "receiver"
        self.continuity = workspace / "retained"
        for path in (self.config, self.continuity):
            path.mkdir(mode=0o700)

    def call(self, *operation):
        return subprocess.run(
            (sys.executable, "-B", APPLIER, "--config-dir", self.config,
             "--continuity-dir", self.continuity, *operation),
            capture_output=True, text=True, timeout=5, check=False,
        )

    def fragment(self, blocklist):
        return {"pki": {"blocklist": blocklist, "disconnect_invalid": True}}

    def seed_legacy(self):
        state = {
            "target": {"generation": 3, "pki": {"blocklist": [DENIED]},
                       "withdrawn_subjects_without_records": 0},
            "last_acknowledged_generation": 3,
            "reload_pending": False,
            "source": "ab" * 32,
        }
        (self.config / STATE).write_text(json.dumps(state))
        (self.config / FRAGMENT).write_text(json.dumps(self.fragment([DENIED])))
        return state

    def recover(self, target, pin, *options):
        directory = self.config.parent
        snapshot = directory / "snapshot.cose"
        snapshot.write_text(json.dumps(target))
        publisher = directory / "publisher.cbor"
        publisher.write_bytes(pin)
        verifier = directory / "verified-fixture"
        verifier.write_text(f"#!{sys.executable}\n"
                            "from pathlib import Path\n"
                            "import sys\n"
                            "print(Path(sys.argv[sys.argv.index('--snapshot') + 1]).read_text())\n")
        verifier.chmod(0o700)
        return self.call("recover-signed", "--snapshot", snapshot, "--publisher", publisher,
                         "--prudent-meshd", verifier, "--deployment", "12" * 32,
                         "--expected-sha256", sha256(snapshot.read_bytes()).hexdigest(), *options)

    def test_offline_recovery_preserves_existing_denies_and_publisher(self):
        state = self.seed_legacy()
        pin = b"synthetic publisher"
        state["source"] = sha256(bytes.fromhex("12" * 32) + pin).hexdigest()
        state_path = self.continuity / STATE
        fragment_path = self.config / FRAGMENT
        state_path.write_text(json.dumps(state))
        saved_state = state_path.read_bytes()
        saved_fragment = fragment_path.read_bytes()
        advanced = {**state["target"], "generation": 4}

        for target, presented_pin, reason in (
            (advanced, b"another publisher", "retained publisher and deployment"),
            ({**advanced, "pki": {"blocklist": []}}, pin, "remove a retained fingerprint"),
            ({**state["target"], "withdrawn_subjects_without_records": 1}, pin, "conflicts with the retained generation"),
        ):
            recovered = self.recover(target, presented_pin)
            self.assertEqual(recovered.returncode, 1)
            self.assertIn(reason, recovered.stderr)
            self.assertEqual(state_path.read_bytes(), saved_state)
            self.assertEqual(fragment_path.read_bytes(), saved_fragment)

        fragment_path.write_text(json.dumps(self.fragment([DENIED, UNEXPLAINED])))
        conflicting_fragment = fragment_path.read_bytes()
        recovered = self.recover(advanced, pin)
        self.assertEqual(recovered.returncode, 1)
        self.assertIn("fragment conflicts", recovered.stderr)
        self.assertEqual(state_path.read_bytes(), saved_state)
        self.assertEqual(fragment_path.read_bytes(), conflicting_fragment)

    def test_lost_state_requires_an_explicit_complete_recovery(self):
        pin = b"synthetic publisher"
        state_path = self.continuity / STATE
        fragment_path = self.config / FRAGMENT
        fragment_path.write_text(json.dumps(self.fragment([DENIED])))
        surviving_fragment = fragment_path.read_bytes()
        target = {"generation": 4, "withdrawn_subjects_without_records": 0,
                  "pki": {"blocklist": [DENIED]}}

        missing = self.recover(target, pin)
        self.assertEqual(missing.returncode, 1)
        self.assertIn("independent Nebula withdrawal state is missing", missing.stderr)

        for rejected_target, reason in (
            ({**target, "withdrawn_subjects_without_records": 1}, "complete approved withdrawal snapshot"),
            ({**target, "pki": {"blocklist": []}}, "fragment conflicts"),
        ):
            rejected = self.recover(rejected_target, pin, "--state-lost")
            self.assertEqual(rejected.returncode, 1)
            self.assertIn(reason, rejected.stderr)
            self.assertFalse(state_path.exists())
            self.assertEqual(fragment_path.read_bytes(), surviving_fragment)

        staged = self.recover(target, pin, "--state-lost")
        self.assertEqual(staged.returncode, 0, staged.stderr)
        self.assertTrue(json.loads(staged.stdout)["reload_pending"])
        self.assertIsNone(json.loads(staged.stdout)["last_acknowledged_generation"])
        saved_state = state_path.read_bytes()
        duplicate = self.recover(target, pin, "--state-lost")
        self.assertEqual(duplicate.returncode, 1)
        self.assertIn("state already exists", duplicate.stderr)
        self.assertEqual(state_path.read_bytes(), saved_state)
        self.assertEqual(fragment_path.read_bytes(), surviving_fragment)
        self.assertEqual(self.call("prepare-start").returncode, 0)

    def test_lost_state_recovery_cannot_replace_a_broken_symlink(self):
        target = {"generation": 4, "pki": {"blocklist": []},
                  "withdrawn_subjects_without_records": 0}
        state_path = self.continuity / STATE
        state_path.symlink_to("missing-backup")
        result = self.recover(target, b"synthetic publisher", "--state-lost")
        self.assertEqual(result.returncode, 1)
        self.assertIn("state already exists", result.stderr)
        self.assertEqual(state_path.readlink(), Path("missing-backup"))

    def test_initialization_alone_refuses_start(self):
        self.assertEqual(self.call("init-continuity").returncode, 0)
        error = self.call("prepare-start")
        self.assertEqual(error.returncode, 1)
        self.assertIn("stage an approved signed withdrawal snapshot", error.stderr)
        self.assertFalse((self.config / FRAGMENT).exists())

    def test_migration_repairs_older_fragment_before_start(self):
        state = self.seed_legacy()
        self.assertEqual(self.call("init-continuity").returncode, 0)
        self.assertEqual(json.loads((self.continuity / STATE).read_text()), state)

        (self.config / STATE).unlink()
        (self.config / FRAGMENT).write_text(json.dumps(self.fragment([])))
        status = json.loads(self.call("status").stdout)
        self.assertTrue(status["reload_pending"])
        self.assertEqual(status["last_acknowledged_generation"], 3)
        self.assertEqual(self.call("prepare-start").returncode, 0)
        self.assertEqual(json.loads((self.config / FRAGMENT).read_text()), self.fragment([DENIED]))
        self.assertEqual(json.loads((self.continuity / STATE).read_text()),
                         {**state, "reload_pending": True})

    def test_matching_fragment_requires_fresh_acknowledgement_at_start(self):
        state = self.seed_legacy()
        self.assertEqual(self.call("init-continuity").returncode, 0)
        fragment = (self.config / FRAGMENT).read_bytes()

        for _ in range(2):
            self.assertEqual(self.call("prepare-start").returncode, 0)
            self.assertEqual((self.config / FRAGMENT).read_bytes(), fragment)
            self.assertEqual(json.loads((self.continuity / STATE).read_text()),
                             {**state, "reload_pending": True})
            result = self.call("status", "--receipt", "site-a", "--collection-id", COLLECTION_ID)
            self.assertEqual(result.returncode, 0)
            receipt = json.loads(result.stdout)
            self.assertEqual(receipt["target_generation"], 3)
            self.assertEqual(receipt["last_acknowledged_generation"], 3)
            self.assertTrue(receipt["reload_pending"])

    def test_receipt_binds_inventory_without_listing_fingerprints(self):
        self.seed_legacy()
        self.assertEqual(self.call("init-continuity").returncode, 0)
        result = self.call("status", "--receipt", "site-a", "--collection-id", COLLECTION_ID)
        self.assertEqual(result.returncode, 0)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["receiver"], "site-a")
        self.assertEqual(receipt["collection_id"], COLLECTION_ID)
        self.assertEqual(receipt["last_acknowledged_generation"], 3)
        self.assertEqual(receipt["publisher_deployment_sha256"], "ab" * 32)
        self.assertRegex(receipt["inventory_sha256"], r"^[a-f0-9]{64}$")
        self.assertNotIn(DENIED, result.stdout)

    def test_receipts_require_a_valid_collection_id(self):
        self.seed_legacy()
        self.assertEqual(self.call("init-continuity").returncode, 0)
        for options in (("--receipt", "site-a"),
                        ("--receipt", "site-a", "--collection-id", "too-short"),
                        ("--collection-id", COLLECTION_ID)):
            result = self.call("status", *options)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")

    def test_pending_target_survives_crash_before_fragment_write(self):
        state = self.seed_legacy()
        state["last_acknowledged_generation"] = 2
        state["reload_pending"] = True
        (self.continuity / STATE).write_text(json.dumps(state))
        (self.config / FRAGMENT).unlink()

        self.assertEqual(self.call("prepare-start").returncode, 0)
        self.assertEqual(json.loads((self.config / FRAGMENT).read_text()), self.fragment([DENIED]))
        status = json.loads(self.call("status").stdout)
        self.assertTrue(status["reload_pending"])
        self.assertEqual(status["last_acknowledged_generation"], 2)

    def test_missing_floor_and_conflicting_denies_refuse_start(self):
        self.seed_legacy()
        self.assertEqual(self.call("prepare-start").returncode, 1)
        self.assertEqual(self.call("init-continuity").returncode, 0)
        self.assertEqual(self.call("init-continuity").returncode, 1)
        conflicting = json.dumps(self.fragment([DENIED, UNEXPLAINED]))
        (self.config / FRAGMENT).write_text(conflicting)
        self.assertEqual(self.call("prepare-start").returncode, 1)
        self.assertEqual((self.config / FRAGMENT).read_text(), conflicting)


if __name__ == "__main__":
    unittest.main()
