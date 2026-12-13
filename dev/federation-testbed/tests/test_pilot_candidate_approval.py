"""Exercise candidate approval and artifact substitution through the operator CLI."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/pilot-candidate-approval.py"


class PilotCandidateApprovalTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="private-candidate-approval-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.run_id = "52" * 32
        self.files = {
            "candidate-record": self.directory / "candidate-private.txt",
            "delivery-plan": self.directory / "delivery-plan.json",
            "withdrawal-plan": self.directory / "withdrawal-plan.json",
        }
        self.files["candidate-record"].write_bytes(b"synthetic-private-topology\n")
        self.files["delivery-plan"].write_bytes(b'{"version":1,"routes":[]}\n')
        self.files["withdrawal-plan"].write_bytes(b'{"version":1,"receivers":[]}\n')

    def invoke(self, command, *options):
        files = [argument for name, path in self.files.items() for argument in (f"--{name}", str(path))]
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), command, "--run-id", self.run_id, *files, *options],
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
        for private in ("synthetic-private-topology", str(self.directory), "candidate-private.txt"):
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
        self.files["candidate-record"].write_bytes(b"different candidate or limits")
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
