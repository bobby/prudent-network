"""Exercise candidate approval and artifact substitution through the operator CLI."""

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import test_pilot_delivery as delivery_fixture
import test_pilot_withdrawal as withdrawal_fixture

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/pilot-candidate-approval.py"
EMPTY_FEDERATION_POLICY = b"prudent-federation-publication-sites-v1\n"


def clock_config(holdover, uncertainty):
    return (f"[authenticated_time]\nmax_holdover_ms = {holdover}\n"
            f"max_uncertainty_ms = {uncertainty}\n").encode()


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
        targets = {
            endpoint["id"]: ("simplex", "nebula") if "-linux-" in endpoint["id"] else ("simplex", "nebula", "witness")
            for endpoint in self.delivery.plan["endpoints"]
        }
        targets.update({receiver["id"]: ("nebula", "time-guard") for receiver in self.withdrawal.plan["receivers"]})
        for site in ("a", "b"):
            for role, component in (("issuer", "enrollment"), ("projection", "prudent-meshd"),
                                    ("smp", "smp"), ("xftp", "xftp")):
                targets[f"{site}-{role}"] = (component,)
        self.source_files = {}
        deployment = self.withdrawal.plan["deployment"]
        for site in ("a", "b"):
            for phase in ("initial", "restored"):
                status_label, status_field = (
                    ("issuer-status-snapshot", "status_snapshot") if (site, phase) == ("a", "restored")
                    else ("issuer-status-tls-root", "status_tls_root_der")
                )
                files = {label: self.directory / f"private-{site}-{phase}-{label}"
                         for label in ("issuer-config", "issuer-log-tls-root", "projection-config",
                                       "projection-catalogue", "projection-site-root", "federation-policy",
                                       status_label, "status-pin-01", "status-pin-02")}
                for label, path in files.items():
                    path.write_text(f"synthetic authority source {site}/{phase}/{label}")
                files["federation-policy"].write_bytes(EMPTY_FEDERATION_POLICY)
                files["issuer-config"].write_text(
                    f"admission_audience = '{deployment}'\nstatus_max_age_ms = 30_000\n"
                    f"log_tls_root_der = {json.dumps(str(files['issuer-log-tls-root']))}\n"
                    f"{status_field} = {json.dumps(str(files[status_label]))}\n"
                )
                with files["issuer-config"].open("ab") as issuer:
                    issuer.write(clock_config(3000 if site == "a" else 6000, 100))
                files["projection-config"].write_text(
                    f"admission_snapshot_path = {json.dumps(str(files['projection-catalogue']))}\n"
                    f"site_root_pubkey_path = {json.dumps(str(files['projection-site-root']))}\n"
                    "[status_history]\n"
                    f"issuer_key_paths = {json.dumps([str(files['status-pin-02']), str(files['status-pin-01'])])}\n"
                )
                self.source_files[site, phase] = files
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
            "site_time_sources": {
                "a": {"policy_sha256": "75" * 32, "max_holdover_ms": 3000},
                "b": {"policy_sha256": "76" * 32, "max_holdover_ms": 6000},
            },
            "site_authority_sources": {
                site: {phase: {
                    label: hashlib.sha256(path.read_bytes()).hexdigest()
                    for label, path in self.source_files[site, phase].items()
                } for phase in ("initial", "restored")} for site in ("a", "b")
            },
            "site_privacy": {
                "a": {"policy_sha256": "83" * 32, "retention_ms": {
                    "smp-messages": 1000, "smp-metadata": 2000, "smp-backup": 5000,
                    "xftp-files": 2000, "xftp-metadata": 3000, "xftp-backup": None,
                    "store-01": 1000, "store-02": 5000,
                }},
                "b": {"policy_sha256": "87" * 32, "retention_ms": {
                    "smp-messages": 1000, "smp-metadata": None, "smp-backup": None,
                    "xftp-files": 2000, "xftp-metadata": 500, "xftp-backup": 5000,
                    "store-01": 500,
                }},
            },
            "authority_exercise": {
                "policy_sha256": "a0" * 32, "site_roots": {"a": "a1" * 32, "b": "a2" * 32},
                "single_root_site": "a", "unapproved_root": "a3" * 32,
                "rotation_site": "b", "successor_root": "a4" * 32,
            },
            "simplex_profiles": {
                site: {"direct": "require-pq", "private-group": "observe"} for site in ("a", "b")
            },
            "simplex_correspondents": {
                site: {"verifier": f"{site}-ios-02", "original": f"{site}-linux-01",
                       "additional": f"{site}-android-02", "replacement": f"{site}-android-04"} for site in ("a", "b")
            },
            "simplex_groups": {
                site: {"endpoints": {"owner": f"{site}-android-01", "retained": f"{site}-ios-03",
                                     "excluded": f"{site}-linux-01"},
                       "minimum_observation_ms": 8_000}
                for site in ("a", "b")
            },
            "simplex_impairment": {
                "policy_sha256": "89" * 32,
                "endpoints": {"a": "a-ios-01", "b": "b-ios-01"},
                "deadlines_ms": {"text": 3_000, "file": 8_000},
            },
            "receiver_rollout": {
                site: {"receiver": f"{site}-r01", "runbook_sha256": "60" * 32,
                       "configuration_sha256": {
                           name: hashlib.sha256(f"{site}-{name}".encode()).hexdigest()
                           for name in ("nebula-base", "nebula-ca", "publisher", "transport-ca", "receiver-env",
                                        "receiver-time", "time-source-unit", "time-guard-unit", "time-drop-in",
                                        "withdrawal-drop-in", "sync-unit", "sync-timer", "nebula-unit", "extra-01")
                       },
                       "fallback": {component: {"release": "private-fallback", "runtime_version": "private prior version",
                                                "sha256": hashlib.sha256(f"fallback-{component}".encode()).hexdigest()}
                                    for component in ("nebula", "time-guard")}}
                for site in ("a", "b")
            },
            "mobile_enrollment": {
                "ios": {"original": "a-ios-01", "replacement": "a-ios-05", "receivers": ["a-r01", "b-r01"]},
                "android": {"original": "b-android-01", "replacement": "b-android-05", "receivers": ["b-r01"]},
            },
            "artifacts": {
                target: {component: {"release": "private-release-tag", "runtime_version": "private running version",
                                     "sha256": hashlib.sha256(component.encode()).hexdigest()}
                         for component in components}
                for target, components in targets.items()
            },
            "private_record": "synthetic-private-topology",
        }
        self.phones = self.directory / "phone-withdrawals"
        for index, platform in enumerate(("ios", "android")):
            folder = self.phones / platform
            (folder / "receipts").mkdir(parents=True)
            plan = deepcopy(self.withdrawal.plan)
            labels = self.candidate["mobile_enrollment"][platform]["receivers"]
            plan["receivers"] = [row | {"cases": ["ordinary"]} for row in plan["receivers"] if row["id"] in labels]
            plan["limits"] = {"ordinary": plan["limits"]["ordinary"]}
            plan["receipt_collections"] = {"ordinary": hashlib.sha256(platform.encode()).hexdigest()}
            for row in plan["credentials"]:
                row["fingerprint"] = hashlib.sha256((platform + row["id"]).encode()).hexdigest()
            issued = sorted(row["fingerprint"] for row in plan["credentials"])
            self.withdrawal.blocklist.extend(issued)
            self.withdrawal.blocklist.sort()
            subject = f"{index + 80:02x}" * 32
            roster = json.dumps(self.withdrawal.roster | {"subject": subject, "fingerprints": issued}).encode()
            (folder / "roster.json").write_bytes(roster)
            plan["issuance_baseline"].update(subject=subject, roster_sha256=hashlib.sha256(roster).hexdigest())
            (folder / "plan.json").write_text(json.dumps(plan))
        self.write_candidate()
        self.files["delivery-plan"].write_text(json.dumps(self.delivery.plan))
        self.files["withdrawal-plan"].write_text(json.dumps(self.withdrawal.plan))

    def write_candidate(self):
        self.files["candidate-record"].write_text(json.dumps(self.candidate))

    def invoke(self, command, *options):
        files = [argument for name, path in self.files.items() for argument in (f"--{name}", str(path))]
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), command, "--run-id", self.run_id, *files,
             "--issuance-roster", str(self.withdrawal.roster_file), "--mobile-withdrawals", self.phones, *options],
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
        expected["mobile_withdrawal_plan_sha256"] = {
            platform: hashlib.sha256((self.phones / platform / "plan.json").read_bytes()).hexdigest()
            for platform in ("ios", "android")
        }
        canonical = json.dumps(expected, separators=(",", ":"), sort_keys=True).encode("ascii")
        approval = hashlib.sha256(canonical).hexdigest()
        self.assertEqual(prepared, expected | {"approval_sha256": approval})
        result = self.verify(approval, approval)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), prepared | {"matching_site_digests": 2})
        for private in ("synthetic-private-topology", self.candidate["site_time_sources"]["a"]["policy_sha256"],
                        self.candidate["deployment"], str(self.directory), "candidate-private.json"):
            self.assertNotIn(private, result.stdout + result.stderr)

    def test_participant_notice_uses_approved_limits_without_private_identifiers(self):
        self.candidate["site_privacy"]["a"]["retention_ms"]["store-02"] = 86_400_000
        self.candidate["site_time_sources"]["b"]["max_holdover_ms"] = 6001
        self.write_candidate()
        approval = self.prepare()["approval_sha256"]
        result = self.invoke("participant-notice", "--site-a-approved-sha256", approval,
                             "--site-b-approved-sha256", approval)
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in ("planned outage lasts 15 seconds", "signed status age is 1 minute",
                     "evidence up to 30 seconds old", "clock uncertainty is 100 ms",
                     "Site A can rely on its last trusted time sample for up to 3 seconds",
                     "Site B can rely on its last trusted time sample for up to 6,001 ms",
                     "no extra disaster grace period", "no anonymity", "remote withdrawal",
                     "| Message backups | 5 seconds | no copy permitted |",
                     "| File transfer records | 3 seconds | 500 ms |",
                     "Site A also permits other storage for up to 1 day"):
            self.assertIn(text, result.stdout)
        for private in (self.run_id, approval, self.candidate["deployment"], self.candidate["candidate_tree"],
                        "a-ios-01", "store-02", self.candidate["private_record"], str(self.directory)):
            self.assertNotIn(private, result.stdout + result.stderr)
        self.assertNotRegex(result.stdout, r"[0-9a-f]{40}")

    def test_participant_notice_withholds_output_on_stale_or_split_approval(self):
        first = self.prepare()["approval_sha256"]
        self.candidate["operating_limits"]["retained_authority_max_age_ms"] -= 1
        self.write_candidate()
        second = self.prepare()["approval_sha256"]
        for other in (first, second):
            result = self.invoke("participant-notice", "--site-a-approved-sha256", first,
                                 "--site-b-approved-sha256", other)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, "")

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

    def artifact_command(self, target, *components):
        approval = self.prepare()["approval_sha256"]
        options = ["--site-a-approved-sha256", approval, "--site-b-approved-sha256", approval,
                   "--target", target]
        for name in components:
            path = self.directory / f"private={name}"
            path.write_bytes(name.encode())
            options.extend(["--component", f"{name}={path}"])
        return options

    def test_verify_artifacts_checks_actual_phone_packages_and_both_approvals(self):
        package = b"x" * (1024**2 + 1)
        approved = self.candidate["artifacts"]["a-ios-01"]
        approved["witness"]["sha256"] = hashlib.sha256(package).hexdigest()
        self.write_candidate()
        options = self.artifact_command("a-ios-01", "witness", "simplex", "nebula")
        path = self.directory / "private=witness"
        path.write_bytes(package)
        result = self.invoke("verify-artifacts", *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "version": 1, "target": "a-ios-01", "rollout_phase": None,
            "approval_sha256": options[1],
            "file_sha256": {name: release["sha256"] for name, release in approved.items()},
        })
        self.assertNotIn(str(path), result.stdout)
        for arguments in (options[:-2], options[:-2] + options[-4:-2],
                          options + ["--runbook", path], options[:3] + ["ab" * 32] + options[4:],
                          options[:5] + ["a-issuer"] + options[6:]):
            result = self.invoke("verify-artifacts", *arguments)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
        path.write_bytes(package[:-1] + b"y")
        result = self.invoke("verify-artifacts", *options)
        self.assertEqual(result.returncode, 2)
        self.assertIn("artifact differs", result.stderr)
        self.assertEqual(result.stdout, "")
        for value in (str(path), "a-ios-01", approved["witness"]["sha256"]):
            self.assertNotIn(value, result.stderr)

    def test_verify_artifacts_rejects_missing_empty_fifo_and_oversized_files(self):
        options = self.artifact_command("b-smp", "smp")
        path = self.directory / "private=smp"
        path.unlink()
        for kind in ("missing", "empty", "oversized", "fifo"):
            with self.subTest(kind=kind):
                if kind == "empty":
                    path.touch()
                elif kind == "oversized":
                    with path.open("wb") as stream:
                        stream.truncate(2 * 1024**3 + 1)
                elif kind == "fifo":
                    path.unlink()
                    os.mkfifo(path)
                result = self.invoke("verify-artifacts", *options)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotIn(str(path), result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_verify_artifacts_limits_fallback_to_approved_receiver_phase_and_runbook(self):
        runbook = self.directory / "private-runbook"
        runbook.write_bytes(b"approved procedure")
        plan = self.candidate["receiver_rollout"]["a"]
        plan["runbook_sha256"] = hashlib.sha256(runbook.read_bytes()).hexdigest()
        clock = clock_config(3000, 100)
        plan["configuration_sha256"]["receiver-time"] = hashlib.sha256(clock).hexdigest()
        self.write_candidate()
        options = self.artifact_command("a-r01", "nebula", "time-guard")
        configuration = self.candidate["receiver_rollout"]["a"]["configuration_sha256"]
        for name in configuration:
            path = self.directory / name
            path.write_bytes(clock if name == "receiver-time" else f"a-{name}".encode())
            options.extend(["--receiver-file", f"{name}={path}"])

        def check(phase, expected):
            result = self.invoke("verify-artifacts", *options, "--runbook", runbook, "--rollout-phase", phase)
            self.assertEqual(result.returncode, expected, result.stderr)
            if expected:
                self.assertEqual(result.stdout, "")
                self.assertNotIn(str(runbook), result.stderr)
            else:
                self.assertEqual(json.loads(result.stdout)["rollout_phase"], phase)
                self.assertEqual(json.loads(result.stdout)["configuration_sha256"], configuration)

        check("candidate-installed", 0)
        # Offline handoff drill. Only the staged package paths change.
        fallback_options = options.copy()
        for name in ("nebula", "time-guard"):
            package = self.directory / f"fallback-{name}"
            package.write_bytes(f"fallback-{name}".encode())
            original = self.directory / f"private={name}"
            index = fallback_options.index(f"{name}={original}")
            fallback_options[index] = f"{name}={package}"
        result = self.invoke("verify-artifacts", *fallback_options, "--runbook", runbook,
                             "--rollout-phase", "candidate-installed")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("artifact differs from the approved deployment", result.stderr)
        check("candidate-installed", 0)
        for changed in (options[:-2], options[:-2] + options[-4:-2]):
            result = self.invoke("verify-artifacts", *changed, "--runbook", runbook,
                                 "--rollout-phase", "candidate-installed")
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
        for name in ("time-drop-in", "publisher", "nebula-ca", "extra-01"):
            with self.subTest(name=name):
                path = self.directory / name
                original = path.read_bytes()
                path.write_bytes(f"b-{name}".encode())
                check("candidate-installed", 2)
                path.write_bytes(original)
        check("candidate-restored", 0)
        check("fallback-installed", 2)
        options = fallback_options
        check("fallback-installed", 0)
        guard = self.directory / "time-guard-unit"
        guard.write_bytes(b"changed guard")
        check("fallback-installed", 2)
        guard.write_bytes(b"a-time-guard-unit")
        check("candidate-restored", 2)
        self.assertEqual(self.invoke("verify-artifacts", *options).returncode, 2)
        self.assertEqual(self.invoke("verify-artifacts", *options, "--rollout-phase", "fallback-installed").returncode, 2)
        for raw in (clock_config(3001, 100), clock_config(3000, 101), clock_config("true", 100),
                    b"# no clock", b"x" * 16385):
            with self.subTest(clock=raw[:48]):
                (self.directory / "receiver-time").write_bytes(raw)
                configuration["receiver-time"] = hashlib.sha256(raw).hexdigest()
                self.write_candidate()
                approval = self.prepare()["approval_sha256"]
                options[1] = options[3] = approval
                check("fallback-installed", 2)
        (self.directory / "receiver-time").write_bytes(clock)
        configuration["receiver-time"] = hashlib.sha256(clock).hexdigest()
        self.write_candidate()
        options[1] = options[3] = self.prepare()["approval_sha256"]
        check("fallback-installed", 0)
        runbook.write_bytes(b"replaced")
        check("fallback-installed", 2)

    def test_authority_source_command_hashes_the_actual_files_for_the_approved_phase(self):
        approval = self.prepare()["approval_sha256"]
        approved = ("--site-a-approved-sha256", approval, "--site-b-approved-sha256", approval)
        age = self.candidate["operating_limits"]["retained_authority_max_age_ms"]
        deployment = self.candidate["deployment"]
        configured = ("--status-max-age-ms", str(age), "--projection-deployment", deployment.upper())
        files = self.source_files["b", "restored"]
        sources = [argument for label, path in files.items() for argument in ("--source", f"{label}={path}")]
        result = self.invoke("verify-authority-sources", *approved, "--site", "b", "--phase", "restored", *configured, *sources)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "version": 1,
            "approval_sha256": approval,
            "site": "b",
            "phase": "restored",
            "status_max_age_ms": age,
            "issuer_status_max_age_ms": age,
            "deployment": {"issuer": deployment, "projection": deployment},
            "projection_federation_sha256": hashlib.sha256(EMPTY_FEDERATION_POLICY).hexdigest(),
            "file_sha256": self.candidate["site_authority_sources"]["b"]["restored"],
        })
        wrong_phase = self.invoke("verify-authority-sources", *approved, "--site", "b", "--phase", "initial", *configured, *sources)
        self.assertEqual(wrong_phase.returncode, 2, wrong_phase.stderr)
        self.assertFalse(wrong_phase.stdout)
        for wrong_sources in (sources[:-2], sources[:-2] + sources[:2]):
            rejected = self.invoke("verify-authority-sources", *approved, "--site", "b", "--phase", "restored", *configured, *wrong_sources)
            self.assertEqual(rejected.returncode, 2, rejected.stderr)
            self.assertFalse(rejected.stdout)
        wrong_age = self.invoke(
            "verify-authority-sources", *approved, "--site", "b", "--phase", "restored",
            "--status-max-age-ms", str(age + 1), "--projection-deployment", deployment, *sources,
        )
        self.assertEqual(wrong_age.returncode, 2, wrong_age.stderr)
        self.assertIn("differs from the approved retained authority bound", wrong_age.stderr)
        self.assertFalse(wrong_age.stdout)
        foreign = "65" * 32
        wrong_deployment = self.invoke(
            "verify-authority-sources", *approved, "--site", "b", "--phase", "restored",
            "--status-max-age-ms", str(age), "--projection-deployment", foreign, *sources,
        )
        self.assertEqual(wrong_deployment.returncode, 2, wrong_deployment.stderr)
        self.assertIn("projection deployment differs", wrong_deployment.stderr)
        self.assertFalse(wrong_deployment.stdout)
        self.assertNotIn(foreign, wrong_deployment.stderr)
        files["projection-site-root"].write_text("substituted pin")
        rejected = self.invoke("verify-authority-sources", *approved, "--site", "b", "--phase", "restored", *configured, *sources)
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertIn("differs from the approved digest", rejected.stderr)
        self.assertFalse(rejected.stdout)
        self.assertNotIn(str(self.directory), rejected.stderr)
        self.assertNotIn("substituted pin", rejected.stderr)

        snapshot_sources = [argument for label, path in self.source_files["a", "restored"].items()
                            for argument in ("--source", f"{label}={path}")]
        result = self.invoke("verify-authority-sources", *approved, "--site", "a", "--phase", "restored",
                             *configured, *snapshot_sources)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("issuer-status-snapshot", json.loads(result.stdout)["file_sha256"])

    def test_authority_source_command_checks_the_actual_federation_site_arguments(self):
        sites = ("did:web:private-b.example", "did:web:Private-a.example.")

        def flags(values):
            return [arg for did in values for arg in ("--federation-publication-site", did)]

        command = [sys.executable, "-B", str(SCRIPT), "federation-policy"]
        generated = subprocess.run(command + flags(sites), capture_output=True, timeout=10)
        self.assertEqual(generated.returncode, 0, generated.stderr)
        self.assertEqual(generated.stdout, EMPTY_FEDERATION_POLICY + (
            "did:web:Private-a.example.\ndid:web:private-b.example\n"
        ).encode("ascii"))
        empty = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertEqual(empty.stdout, EMPTY_FEDERATION_POLICY)

        files = self.source_files["b", "restored"]
        files["federation-policy"].write_bytes(generated.stdout)
        digest = hashlib.sha256(generated.stdout).hexdigest()
        self.candidate["site_authority_sources"]["b"]["restored"]["federation-policy"] = digest
        self.write_candidate()
        approval = self.prepare()["approval_sha256"]
        options = ("--site-a-approved-sha256", approval, "--site-b-approved-sha256", approval,
                   "--site", "b", "--phase", "restored", "--status-max-age-ms", "30000",
                   "--projection-deployment", self.candidate["deployment"])
        sources = [arg for label, path in files.items() for arg in ("--source", f"{label}={path}")]
        result = self.invoke("verify-authority-sources", *options, *sources, *flags(reversed(sites)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["projection_federation_sha256"], digest)
        for did in sites:
            self.assertNotIn(did, result.stdout + result.stderr)

        for observed, error in (
            ((), "differ from the approved policy"),
            (sites[:1], "differ from the approved policy"),
            (sites + ("did:web:private-extra.example",), "differ from the approved policy"),
            ((sites[0], sites[1].lower()), "differ from the approved policy"),
            (sites + sites[:1], "duplicate federation publication Site"),
            (("did:web:private-b.example:private-path",), "host-only federation Site DIDs"),
            (tuple(f"did:web:private-{i}.example" for i in range(65)), "bounded list"),
        ):
            with self.subTest(observed=observed):
                refused = self.invoke("verify-authority-sources", *options, *sources, *flags(observed))
                self.assertEqual(refused.returncode, 2, refused.stderr)
                self.assertIn(error, refused.stderr)
                self.assertFalse(refused.stdout)
                self.assertNotIn("private-", refused.stderr)

    def test_authority_source_command_checks_the_files_referenced_by_both_toml_configs(self):
        files = self.source_files["b", "restored"]
        digests = self.candidate["site_authority_sources"]["b"]["restored"]
        configured = ("--status-max-age-ms", "30000", "--projection-deployment", self.candidate["deployment"])
        sources = [argument for label, path in files.items() for argument in ("--source", f"{label}={path}")]
        unrelated = self.source_files["a", "initial"]["status-pin-01"]
        for config, original, replacement, error in (
            ("issuer-config", str(files["issuer-log-tls-root"]), str(unrelated), "issuer-log-tls-root"),
            ("issuer-config", str(files["issuer-status-tls-root"]), str(unrelated), "issuer-status-tls-root"),
            ("issuer-config", "status_tls_root_der", "status_snapshot", "approved source kind"),
            ("projection-config", str(files["projection-catalogue"]), str(unrelated), "projection-catalogue"),
            ("projection-config", str(files["projection-site-root"]), str(unrelated), "projection-site-root"),
            ("projection-config", str(files["status-pin-01"]), str(unrelated), "approved set"),
            ("projection-config", str(files["status-pin-01"]), str(files["status-pin-02"]), "approved set"),
        ):
            with self.subTest(config=config, error=error):
                path = files[config]
                before = path.read_text()
                raw = before.replace(original, replacement)
                self.assertNotEqual(raw, before)
                path.write_text(raw)
                digests[config] = hashlib.sha256(path.read_bytes()).hexdigest()
                self.write_candidate()
                approval = self.prepare()["approval_sha256"]
                rejected = self.invoke(
                    "verify-authority-sources", "--site-a-approved-sha256", approval,
                    "--site-b-approved-sha256", approval, "--site", "b", "--phase", "restored",
                    *configured, *sources,
                )
                self.assertEqual(rejected.returncode, 2, rejected.stderr)
                self.assertIn(error, rejected.stderr)
                self.assertFalse(rejected.stdout)
                self.assertNotIn(str(self.directory), rejected.stderr)
                path.write_text(before)
                digests[config] = hashlib.sha256(path.read_bytes()).hexdigest()

    def test_authority_source_command_checks_issuer_policy_in_the_approved_toml(self):
        path = self.source_files["b", "restored"]["issuer-config"]
        files = self.candidate["site_authority_sources"]["b"]["restored"]
        arguments = [
            argument for label, source in self.source_files["b", "restored"].items()
            for argument in ("--source", f"{label}={source}")
        ]
        issuer = f'status_max_age_ms = 30000\nadmission_audience = "{self.candidate["deployment"]}"\n'.encode()
        for raw, message in (
            (issuer, "missing authenticated time"),
            (issuer + clock_config(6001, 100), "max_holdover_ms outside approved bounds"),
            (issuer + clock_config(6000, 101), "max_uncertainty_ms outside approved bounds"),
            (issuer + clock_config(6000, 0), "max_uncertainty_ms outside approved bounds"),
            (b'# private-marker', "issuer status age differs"),
            (b'status_max_age_ms = 30_001 # private-marker', "issuer status age differs"),
            (b'status_max_age_ms = 30000.0 # private-marker', "issuer status age differs"),
            (b'status_max_age_ms = "30000" # private-marker', "issuer status age differs"),
            (b'[authenticated_time]\nstatus_max_age_ms = 30_000 # private-marker', "issuer status age differs"),
            (b'status_max_age_ms = 30_000 # private-marker', "issuer admission audience differs"),
            (b'status_max_age_ms = 30_000\nadmission_audience = "' + b'65' * 32 + b'" # private-marker',
             "issuer admission audience differs"),
            (b'status_max_age_ms = 30_000\n[authenticated_time]\nadmission_audience = "private-marker"',
             "issuer admission audience differs"),
            (b'status_max_age_ms = 30_000\nstatus_max_age_ms = 30_000 # private-marker',
             "invalid issuer configuration TOML"),
            (b'\xff', "invalid issuer configuration TOML"),
            (b'#' + b'x' * 16_384 + b'\nstatus_max_age_ms = 30_000', "file exceeds the byte limit"),
        ):
            with self.subTest(message=message, raw_prefix=raw[:40]):
                path.write_bytes(raw)
                files["issuer-config"] = hashlib.sha256(raw).hexdigest()
                self.write_candidate()
                approval = self.prepare()["approval_sha256"]
                rejected = self.invoke(
                    "verify-authority-sources", "--site-a-approved-sha256", approval,
                    "--site-b-approved-sha256", approval, "--site", "b", "--phase", "restored",
                    "--status-max-age-ms", "30000", "--projection-deployment", self.candidate["deployment"], *arguments,
                )
                self.assertEqual(rejected.returncode, 2, rejected.stderr)
                self.assertIn(message, rejected.stderr)
                self.assertFalse(rejected.stdout)
                self.assertNotIn(str(self.directory), rejected.stderr)
                self.assertNotIn("private-marker", rejected.stderr)
                self.assertNotIn("65" * 32, rejected.stderr)

    def test_prepare_rejects_missing_pins_and_conflicting_issuer_status_sources(self):
        files = self.candidate["site_authority_sources"]["a"]["initial"]
        self.candidate["site_authority_sources"]["a"]["initial"] = {
            label: digest for label, digest in files.items() if label != "projection-site-root"
        }
        self.write_candidate()
        rejected = self.invoke("prepare")
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertIn("missing required authority source", rejected.stderr)
        self.candidate["site_authority_sources"]["a"]["initial"] = files | {"issuer-status-snapshot": "62" * 32}
        self.write_candidate()
        rejected = self.invoke("prepare")
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertIn("exactly one issuer status source", rejected.stderr)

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
        time_policy = self.candidate["site_time_sources"].pop("b")
        self.write_candidate()
        rejected = self.invoke("prepare")
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("invalid Site time policies", rejected.stderr)
        self.assertEqual(rejected.stdout, "")

        self.candidate["site_time_sources"]["b"] = time_policy
        for key, invalid in (("policy_sha256", "0" * 64), ("max_holdover_ms", True)):
            good = time_policy[key]
            time_policy[key] = invalid
            self.write_candidate()
            rejected = self.invoke("prepare")
            self.assertEqual(rejected.returncode, 2, rejected.stderr)
            self.assertIn("invalid Site time policy digest or holdover limit", rejected.stderr)
            self.assertEqual(rejected.stdout, "")
            time_policy[key] = good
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
        for folder in self.phones.iterdir():
            plan_bytes = (folder / "plan.json").read_bytes()
            plan = json.loads(plan_bytes)
            labels = [row["id"] for row in plan["receivers"]]
            for label in labels:
                receipt = withdrawal.receipt("ordinary", label)
                receipt["collection_id"] = plan["receipt_collections"]["ordinary"]
                (folder / "receipts" / f"ordinary-{label}.json").write_text(json.dumps(receipt))
            (folder / "publisher.cbor").write_bytes(withdrawal.publisher.read_bytes())
            (folder / "snapshot.cose").write_bytes(withdrawal.snapshot.read_bytes())
            results = json.loads(withdrawal.results_file.read_bytes())
            results["plan_sha256"] = hashlib.sha256(plan_bytes).hexdigest()
            results["observations"] = [row for row in results["observations"]
                                       if row["case"] == "ordinary" and row["receiver"] in labels]
            (folder / "results.json").write_text(json.dumps(results))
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
        fail_closed = {"new_access": False, "existing_traffic": False,
                       "issuance": False, "local_withdrawal": True}
        for site in ("a", "b"):
            policy = self.candidate["site_time_sources"][site]
            cap = policy["max_holdover_ms"]
            examples = {
                "holdover": (cap, 100, False, {"new_access": True, "existing_traffic": True}),
                "holdover-expired": (cap + 1, 100, False, fail_closed),
                "uncertainty-exceeded": (cap, 101, False, fail_closed),
                "clock-discontinuity": (None, None, False, fail_closed),
                "restart-without-time": (None, None, False, {
                    "new_access": False, "issuance": False, "local_withdrawal": True,
                }),
                "fresh-time-recovery": (1, 90, True, {"new_access": True, "withdrawn_access": False}),
            }
            self.assertEqual(set(self.outage["time"][site]), set(examples))
            for case, (age, width, renewed, probes) in examples.items():
                self.assertEqual(self.outage["time"][site][case], {"outcome": "missing", "evidence": None})
                traffic = {key: value for key, value in probes.items() if key.endswith(("access", "traffic"))}
                self.outage["time"][site][case] = {
                    "outcome": "observed", "evidence": "ev-9802",
                    "observed_policy_sha256": policy["policy_sha256"],
                    "observation_age_upper_ms": age, "clock_uncertainty_ms": width,
                    "new_observation": renewed,
                    "probes": {key: value for key, value in probes.items() if key not in traffic},
                    "receiver_time": {
                        receiver["id"]: {
                            "observation_age_upper_ms": age,
                            "clock_uncertainty_ms": width,
                            "new_observation": renewed,
                            "evidence": "ev-9812",
                        }
                        for receiver in withdrawal.plan["receivers"] if receiver["id"].startswith(site + "-")
                    },
                    "receiver_probes": {
                        receiver["id"]: {path: traffic.copy() for path in receiver["paths"]}
                        for receiver in withdrawal.plan["receivers"] if receiver["id"].startswith(site + "-")
                    },
                }
        policy = self.candidate["authority_exercise"]
        roots = policy["site_roots"]
        rotated = roots | {"b": policy["successor_root"]}
        for case, observed in (
            ("single-root", {"a": roots["a"], "b": roots["a"]}),
            ("bilateral", roots | {"unapproved": policy["unapproved_root"]}),
            ("delta-set", roots),
            ("issuer-rotation", rotated),
            ("operator-restore", rotated),
        ):
            row = self.outage["authority_exercise"][case]
            self.assertTrue(all(value is None for value in row["checks"].values()))
            self.assertIsNone(row["observed_roots"])
            row.update(observed_policy_sha256=policy["policy_sha256"], observed_roots=observed.copy(),
                       checks=dict.fromkeys(row["checks"], True), evidence="ev-9805")
        for site, phases in self.candidate["site_authority_sources"].items():
            for phase, files in phases.items():
                row = self.outage["authority_sources"][site][phase]
                self.assertEqual(
                    row, dict.fromkeys(("file_sha256", "deployment", "projection_federation_sha256",
                                        "status_age", "delta_age", "issuer_status_age", "evidence"))
                )
                row.update(
                    file_sha256=files.copy(), evidence="ev-9806",
                    deployment=dict.fromkeys(("issuer", "projection"), self.candidate["deployment"]),
                    projection_federation_sha256=files["federation-policy"],
                    status_age={
                        "status_max_age_ms": 30_000,
                        "issued_at_ms": 11_000, "valid_until_ms": 71_000, "not_after_ms": 41_000,
                        "accepted": {"earliest_ms": 15_000, "latest_ms": 15_050, "status_sha256": "62" * 32},
                        "refused": {"earliest_ms": 41_000, "latest_ms": 41_050, "status_sha256": "62" * 32},
                        "refused_without_output": True,
                    },
                )
                row["issuer_status_age"] = deepcopy(row["status_age"])
                del row["issuer_status_age"]["not_after_ms"]
                row["issuer_status_age"]["slot_reused_after_fresh_status"] = True
                row["status_age"].update(delta_issued_at_ms=13_000, delta_valid_until_ms=73_000)
                row["delta_age"] = deepcopy(row["status_age"])
                row["delta_age"].update(issued_at_ms=13_000, valid_until_ms=73_000,
                                        delta_issued_at_ms=11_000, delta_valid_until_ms=71_000)
                for sample in ("accepted", "refused"):
                    row["status_age"][sample]["delta_fingerprint"] = "81" * 32
                    row["delta_age"][sample].update(delta_fingerprint="82" * 32, status_sha256="83" * 32)
        self.assertEqual(set(self.outage["authority_restore"]), {"a", "b"})
        for histories in self.outage["authority_restore"].values():
            self.assertEqual(set(histories), {"issuer-status", "issuer-slots", "projection-status", "projection-checkpoint"})
            for row in histories.values():
                self.assertTrue(all(value is None for value in row.values()))
                row.update(
                    retained_sha256="91" * 32, older_sha256="92" * 32, restored_sha256="91" * 32,
                    older_refused=True, restored_accepted=True, evidence="ev-9803",
                )
        for site, row in self.outage["publisher_time"].items():
            self.assertTrue(all(value is None for value in row.values()))
            row.update(
                observed_policy_sha256=self.candidate["site_time_sources"][site]["policy_sha256"],
                history_before_sha256="d1" * 32, history_after_sha256="d1" * 32, status_requests=0,
                reported_time_unavailable=True, retained_withdrawal_published=True,
                fresh_withdrawal_published=False, fresh_withdrawal_published_after_recovery=True,
                evidence="ev-9804",
            )
        self.write_outage()
        worksheet = self.invoke("privacy-worksheet", *approved)
        self.assertEqual(worksheet.returncode, 0, worksheet.stderr)
        self.privacy = json.loads(worksheet.stdout)
        self.assertEqual(self.privacy["approval_sha256"], approval)
        self.privacy_file = self.directory / "privacy-observations.json"
        expected = {"relay-content", "correspondent", "group-access", "egress", "restricted-access"}
        for site, row in self.privacy["sites"].items():
            self.assertIsNone(row["observed_policy_sha256"])
            self.assertEqual(set(row["checks"]), expected)
            policy = self.candidate["site_privacy"][site]
            row["observed_policy_sha256"] = policy["policy_sha256"]
            for check in row["checks"].values():
                self.assertEqual(check, {name: {"outcome": "missing", "evidence": None}
                                         for name in ("control", "boundary")})
                check.update(control={"outcome": "pass", "evidence": "ev-9901"},
                             boundary={"outcome": "pass", "evidence": "ev-9902"})
            for store, limit in policy["retention_ms"].items():
                self.assertEqual(row["retention"][store], {"outcome": "missing", "evidence": None})
                if limit is None:
                    row["retention"][store] = {
                        "outcome": "observed", "control_evidence": "ev-9905",
                        "inspection_evidence": "ev-9906", "present": False,
                    }
                    continue
                row["retention"][store] = {
                    "outcome": "observed", "presence_evidence": "ev-9903",
                    "inspection_evidence": "ev-9904", "age_ms": limit, "deleted": True,
                }
        self.write_privacy()
        worksheet = self.invoke("artifact-worksheet", *approved)
        self.assertEqual(worksheet.returncode, 0, worksheet.stderr)
        self.artifacts = json.loads(worksheet.stdout)
        self.artifact_file = self.directory / "artifact-observations.json"
        self.assertEqual(self.artifacts["approval_sha256"], approval)
        self.assertEqual(set(self.artifacts["targets"]), set(self.candidate["artifacts"]))
        for target, components in self.artifacts["targets"].items():
            for component, row in components.items():
                if component == "witness":
                    self.assertEqual(row, {"observed": None, "evidence": None, "status_max_age_ms": None})
                    row["status_max_age_ms"] = self.candidate["operating_limits"]["retained_authority_max_age_ms"]
                else:
                    self.assertEqual(row, {"observed": None, "evidence": None})
                row.update(observed=self.candidate["artifacts"][target][component].copy(), evidence="ev-9501")
        for platform, row in self.artifacts["mobile_enrollment"].items():
            self.assertEqual(row["trial"], self.candidate["mobile_enrollment"][platform])
            self.assertIsNone(row["evidence"])
            row["evidence"] = "ev-9502"
            for check in row["observed"]:
                self.assertIsNone(row["observed"][check])
                row["observed"][check] = True
            for paths in row["traffic"].values():
                for checks in paths.values():
                    for check in checks:
                        self.assertIsNone(checks[check])
                        checks[check] = True
        for site, trial in self.artifacts["receiver_rollout"].items():
            rollout = self.candidate["receiver_rollout"][site]
            self.assertEqual(trial["receiver"], rollout["receiver"])
            self.assertIsNone(trial["runbook_sha256"])
            trial.update(runbook_sha256=rollout["runbook_sha256"], independent_operator_confirmed=True)
            receipt = withdrawal.receipt("ordinary", rollout["receiver"])
            for phase, row in trial["phases"].items():
                self.assertIsNone(row["observed"])
                builds = rollout["fallback"] if phase == "fallback-installed" else self.candidate["artifacts"][rollout["receiver"]]
                row.update(observed={component: release.copy() for component, release in builds.items()},
                           configuration_sha256=rollout["configuration_sha256"].copy(),
                           generation=receipt["target_generation"], inventory_sha256=receipt["inventory_sha256"],
                           retired_certificate_otherwise_valid=True, evidence="ev-9503")
                for checks in row["traffic"].values():
                    checks.update(dict.fromkeys(checks, True))
        self.write_artifacts()
        worksheet = self.invoke("simplex-worksheet", *approved)
        self.assertEqual(worksheet.returncode, 0, worksheet.stderr)
        self.simplex = json.loads(worksheet.stdout)
        self.simplex_file = self.directory / "simplex-observations.json"
        self.assertEqual(self.simplex["approval_sha256"], approval)
        for site, surfaces in self.simplex["sites"].items():
            pair = self.candidate["simplex_correspondents"][site]
            group = self.candidate["simplex_groups"][site]["endpoints"]
            direct = surfaces["direct"]
            self.assertEqual(set(direct), {"original", "changed-app-key", "device-addition", "replacement"})
            for phases, first, second, receive in (
                (direct["original"], pair["verifier"], pair["original"], "on"),
                (direct["changed-app-key"], pair["verifier"], pair["original"], "on"),
                (direct["device-addition"], pair["verifier"], pair["additional"], "on"),
                (direct["replacement"], pair["verifier"], pair["replacement"], "on"),
                (surfaces["private-group"], group["owner"], group["retained"], "unreported"),
            ):
                self.assertEqual(set(phases), {"before-restart", "after-restart"})
                for row in phases.values():
                    fields = ("endpoints", "endpoint_states", "verified_connection", "evidence")
                    self.assertEqual(row, dict.fromkeys(fields))
                    row.update(endpoints={"first": first, "second": second}, verified_connection=True, endpoint_states={
                        "first": {"send": "on", "receive": "on"},
                        "second": {"send": "on", "receive": receive},
                    }, evidence="ev-9603")
        for site, observation in self.simplex["correspondents"].items():
            self.assertEqual(observation["endpoints"], self.candidate["simplex_correspondents"][site])
            self.assertEqual(set(observation["cases"]),
                             {"original", "changed-app-key", "device-addition", "replacement", "replacement-after-restart"})
            for row in observation["cases"].values():
                self.assertTrue(all(value is None for value in row.values()))
                row.update(dict.fromkeys(row, True), evidence="ev-9604")
        for site, observation in self.simplex["private_groups"].items():
            group = self.candidate["simplex_groups"][site]
            self.assertEqual(observation["endpoints"], group["endpoints"])
            self.assertEqual(set(observation["cases"]),
                             {"uninvited", "removed-online", "after-reconnect", "after-restart"})
            for row in observation["cases"].values():
                self.assertTrue(all(value is None for value in row.values()))
                row.update({key: not key.startswith("excluded_received_") for key in row})
                row.update(observation_ms=group["minimum_observation_ms"], evidence="ev-9605")
        impairment = self.simplex["impairment"]
        self.assertIsNone(impairment["observed_policy_sha256"])
        approved_impairment = self.candidate["simplex_impairment"]
        self.assertEqual(impairment["endpoints"], approved_impairment["endpoints"])
        self.assertEqual(set(impairment["directions"]), {"a-to-b", "b-to-a"})
        impairment["observed_policy_sha256"] = approved_impairment["policy_sha256"]
        for row in impairment["directions"].values():
            self.assertTrue(all(value is None for value in row.values()))
            row.update(delayed_packets=8, dropped_packets=1, reordered_packets=2, active_through_delivery=True,
                       approved_route_only=True, verified_connection=True,
                       endpoint_states={peer: {"send": "on", "receive": "on"} for peer in ("first", "second")},
                       text_matches=True, text_ms=3_000, file_ms=8_000, sent_sha256="13" * 32,
                       received_sha256="13" * 32, network_evidence="ev-9606", delivery_evidence="ev-9607")
        self.write_simplex()
        options = (
            *approved, "--outage-results", self.outage_file, "--privacy-results", self.privacy_file,
            "--artifact-results", self.artifact_file, "--simplex-results", self.simplex_file,
            "--delivery-results", delivery.results_file, "--withdrawal-results", withdrawal.results_file,
            "--snapshot", withdrawal.snapshot,
            "--publisher", withdrawal.publisher, "--prudent-meshd", withdrawal.verifier,
            "--receipt-directory", withdrawal.receipt_dir,
        )
        return options, delivery, withdrawal

    def write_outage(self):
        self.outage_file.write_text(json.dumps(self.outage))

    def write_privacy(self):
        self.privacy_file.write_text(json.dumps(self.privacy))

    def write_artifacts(self):
        self.artifact_file.write_text(json.dumps(self.artifacts))

    def write_simplex(self):
        self.simplex_file.write_text(json.dumps(self.simplex))

    def test_review_checks_all_evidence_and_preserves_redaction(self):
        options, delivery, withdrawal = self.prepare_review()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["review_checks_pass"])
        self.assertEqual(summary["mobile_withdrawals"], {"expected": 2, "pass": 2, "withdrawal_checks_pass": True})
        self.assertTrue(summary["outage"]["outage_checks_pass"])
        self.assertEqual(summary["outage"]["sites"]["pass"], 2)
        self.assertEqual(summary["outage"]["time"]["pass"], 12)
        self.assertEqual(summary["outage"]["authority_restore"]["pass"], 8)
        self.assertEqual(summary["outage"]["authority_sources"]["pass"], 4)
        self.assertEqual(summary["outage"]["authority_exercise"]["pass"], 5)
        self.assertEqual(summary["outage"]["publisher_time"]["pass"], 2)
        self.assertEqual(summary["privacy"]["checks"]["pass"], 10)
        self.assertEqual(summary["privacy"]["retention"]["pass"], 12)
        self.assertEqual(summary["privacy"]["absence"]["pass"], 3)
        self.assertTrue(summary["artifacts"]["artifact_checks_pass"])
        self.assertEqual(summary["artifacts"]["mobile_enrollment"]["pass"], 2)
        self.assertEqual(summary["artifacts"]["receiver_rollout"]["pass"], 6)
        self.assertTrue(summary["artifacts"]["receiver_rollout"]["receiver_rollout_checks_pass"])
        self.assertNotIn("verified_rollout_reference", summary["withdrawal"])
        self.assertEqual(summary["artifacts"]["pass"],
                         sum(len(components) for components in self.candidate["artifacts"].values()))
        self.assertTrue(summary["simplex"]["simplex_profile_checks_pass"])
        self.assertEqual(summary["simplex"]["correspondents"]["pass"], 10)
        self.assertEqual(summary["simplex"]["private_groups"]["pass"], 8)
        self.assertTrue(summary["simplex"]["impairment"]["impairment_checks_pass"])
        self.assertEqual(summary["simplex"]["surfaces"]["direct"]["active"], 16)
        self.assertEqual(summary["simplex"]["surfaces"]["private-group"]["unreported"], 4)
        self.assertTrue(summary["delivery"]["delivery_checks_pass"])
        self.assertTrue(summary["delivery"]["isolation_checks_pass"])
        self.assertTrue(summary["withdrawal"]["withdrawal_checks_pass"])
        approval = self.prepare()["approval_sha256"]
        for private in (approval, self.run_id, str(delivery.plan_file), str(withdrawal.roster_file),
                        "ev-9800", "ev-9801", "ev-9802", "ev-9803", "ev-9804", "d1" * 32, "91" * 32, "92" * 32, str(self.outage_file),
                        self.candidate["site_time_sources"]["a"]["policy_sha256"], "ev-9901", "ev-9904",
                        "ev-9905", "ev-9906", "smp-backup", "xftp-files", str(self.privacy_file),
                        "store-01", self.candidate["site_privacy"]["a"]["policy_sha256"],
                        withdrawal.roster["subject"], *withdrawal.fingerprints, "a-ios-01", "a-android-04",
                        "b-android-05", "ev-9502", "ev-9604", "ev-9605", "ev-9805", "62" * 32,
                        self.candidate["authority_exercise"]["policy_sha256"],
                        *self.candidate["authority_exercise"]["site_roots"].values(),
                        self.candidate["authority_exercise"]["unapproved_root"],
                        self.candidate["authority_exercise"]["successor_root"], "ev-9806",
                        self.candidate["site_authority_sources"]["a"]["initial"]["projection-site-root"]):
            self.assertNotIn(private, result.stdout + result.stderr)

    def test_authority_exercise_requires_independent_roots_and_a_fresh_successor(self):
        policy = self.candidate["authority_exercise"]
        for changes in ({"site_roots": dict.fromkeys(("a", "b"), policy["site_roots"]["a"])},
                        {"successor_root": policy["site_roots"]["b"]},
                        {"rotation_site": "unknown"}):
            with self.subTest(changes=changes):
                self.candidate["authority_exercise"] = policy | changes
                self.write_candidate()
                result = self.invoke("prepare")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("invalid authority exercise policy or root roster", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_delta_withdrawal_requires_a_current_base_member_and_actual_receiver_denial(self):
        options, _, _ = self.prepare_review()
        checks = self.outage["authority_exercise"]["delta-set"]["checks"]
        for field in ("base_member_still_current", "delta_withdrawal_enforced_at_both_sites",
                      "omitted_restriction_rejected", "retained_control_delivered"):
            with self.subTest(field=field):
                self.assertIs(checks[field], True)
                checks[field] = False
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["review_checks_pass"])
                self.assertTrue(report["withdrawal"]["withdrawal_checks_pass"])
                self.assertEqual(report["outage"]["authority_exercise"]["unexpected-outcome"], 1)
                self.assertNotIn("ev-9805", result.stdout + result.stderr)
                checks[field] = True

    def test_authority_exercise_blocks_unapproved_access_and_restore_with_a_stale_root(self):
        options, _, _ = self.prepare_review()
        cases = self.outage["authority_exercise"]
        cases["bilateral"]["checks"]["unapproved_root_rejected"] = False
        cases["operator-restore"]["observed_roots"]["b"] = self.candidate["authority_exercise"]["site_roots"]["b"]
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["review_checks_pass"])
        self.assertEqual(report["outage"]["authority_exercise"]["unexpected-outcome"], 1)
        self.assertEqual(report["outage"]["authority_exercise"]["policy-drift"], 1)
        self.assertTrue(report["outage"]["authority_restore"]["authority_restore_checks_pass"])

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

    def test_review_requires_retained_only_publication_during_clock_loss(self):
        options, _, _ = self.prepare_review()
        observation = self.outage["publisher_time"]["b"].copy()
        for changes, failure in (
            ({"status_requests": 1}, "refresh-during-clock-loss"),
            ({"history_after_sha256": "d2" * 32}, "refresh-during-clock-loss"),
            ({"fresh_withdrawal_published": True}, "unexpected-publication"),
            ({"fresh_withdrawal_published_after_recovery": False}, "unexpected-publication"),
        ):
            with self.subTest(changes=changes):
                self.outage["publisher_time"]["b"] = observation | changes
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["review_checks_pass"])
                self.assertEqual(report["outage"]["publisher_time"][failure], 1)
                self.assertTrue(report["withdrawal"]["withdrawal_checks_pass"])
                self.assertNotIn("ev-9804", result.stdout + result.stderr)

    def test_review_rejects_missing_and_unapproved_source_evidence(self):
        options, _, _ = self.prepare_review()
        sources = self.outage["authority_sources"]
        sources["a"]["initial"] = dict.fromkeys(sources["a"]["initial"])
        changed = sources["b"]["restored"]["file_sha256"]
        changed["projection-site-root"] = "64" * 32
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["outage"]["authority_sources"], {
            "expected": 4, "pass": 2, "missing": 1, "digest-mismatch": 1,
            "missing-deployment": 0, "deployment-mismatch": 0,
            "missing-federation-policy": 0, "federation-policy-mismatch": 0,
            "missing-age-trial": 0, "age-policy-mismatch": 0,
            "age-boundary-unproven": 0, "unexpected-age-outcome": 0,
            "issuer-missing-age-trial": 0, "issuer-age-policy-mismatch": 0,
            "issuer-age-boundary-unproven": 0, "issuer-unexpected-age-outcome": 0,
            "delta-missing-age-trial": 0, "delta-age-policy-mismatch": 0,
            "delta-age-boundary-unproven": 0, "delta-unexpected-age-outcome": 0,
            "authority_source_checks_pass": False,
        })
        self.assertFalse(summary["review_checks_pass"])
        self.assertNotIn(changed["projection-site-root"], result.stdout + result.stderr)

    def test_review_requires_matching_issuer_and_projection_deployments_at_each_phase(self):
        options, _, _ = self.prepare_review()
        sources = self.outage["authority_sources"]
        foreign = "65" * 32
        sources["a"]["initial"]["deployment"]["issuer"] = foreign
        sources["b"]["restored"]["deployment"]["projection"] = foreign
        sources["a"]["restored"]["deployment"] = None
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        report = summary["outage"]["authority_sources"]
        self.assertEqual(report["deployment-mismatch"], 2)
        self.assertEqual(report["missing-deployment"], 1)
        self.assertEqual(report["pass"], 1)
        self.assertFalse(summary["review_checks_pass"])
        for value in (foreign, self.candidate["deployment"], "ev-9806"):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_review_requires_the_observed_federation_policy_at_both_phases(self):
        options, _, _ = self.prepare_review()
        sources = self.outage["authority_sources"]
        wrong = "65" * 32
        sources["a"]["initial"]["projection_federation_sha256"] = None
        sources["b"]["restored"]["projection_federation_sha256"] = wrong
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)["outage"]["authority_sources"]
        self.assertEqual(report["missing-federation-policy"], 1)
        self.assertEqual(report["federation-policy-mismatch"], 1)
        self.assertEqual(report["pass"], 2)
        self.assertFalse(report["authority_source_checks_pass"])
        self.assertNotIn(wrong, result.stdout + result.stderr)
        self.assertNotIn("ev-9806", result.stdout + result.stderr)

    def test_projection_age_trials_isolate_delta_and_status_cutoffs(self):
        options, _, _ = self.prepare_review()
        row = self.outage["authority_sources"]["a"]["initial"]
        trial = row["delta_age"]
        for change, reason in (
            (None, "missing-age-trial"),
            ({"issued_at_ms": 11_050}, "age-boundary-unproven"),
            ({"delta_issued_at_ms": 11_001}, "age-boundary-unproven"),
            ({"refused": trial["refused"] | {"delta_fingerprint": "85" * 32}}, "age-boundary-unproven"),
            ({"not_after_ms": 41_001}, "unexpected-age-outcome"),
            ({"status_max_age_ms": 30_001}, "age-policy-mismatch"),
        ):
            with self.subTest(change=change):
                row["delta_age"] = None if change is None else trial | change
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(json.loads(result.stdout)["outage"]["authority_sources"][f"delta-{reason}"], 1)
                self.assertNotIn("82" * 32, result.stdout + result.stderr)
        row["delta_age"] = trial
        row["status_age"]["delta_issued_at_ms"] = 11_000
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["outage"]["authority_sources"]["age-boundary-unproven"], 1)

    def test_review_requires_the_approved_status_age_and_both_observed_boundary_cases(self):
        options, _, _ = self.prepare_review()
        row = self.outage["authority_sources"]["b"]["restored"]
        original = deepcopy(row["status_age"])
        for update, reason in (
            ({"status_max_age_ms": 30_001}, "age-policy-mismatch"),
            ({"not_after_ms": 41_001}, "unexpected-age-outcome"),
            ({"refused_without_output": False}, "unexpected-age-outcome"),
            ({"refused": original["refused"] | {"status_sha256": "63" * 32}}, "age-boundary-unproven"),
            ({"refused": original["refused"] | {"earliest_ms": 40_999}}, "age-boundary-unproven"),
            ({"refused": original["refused"] | {"latest_ms": 41_101}}, "age-boundary-unproven"),
            ({"refused": original["refused"] | {"earliest_ms": 71_000, "latest_ms": 71_050}},
             "age-boundary-unproven"),
        ):
            with self.subTest(update=update):
                row["status_age"] = original | update
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["outage"]["authority_sources"][reason], 1)
                self.assertFalse(report["review_checks_pass"])
                self.assertNotIn("62" * 32, result.stdout + result.stderr)
        row["status_age"] = None
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["outage"]["authority_sources"]["missing-age-trial"], 1)

    def test_review_requires_the_issuer_cutoff_and_a_reusable_slot_after_denial(self):
        options, _, _ = self.prepare_review()
        row = self.outage["authority_sources"]["b"]["restored"]
        trial = deepcopy(row["issuer_status_age"])
        for altered, reason in (
            (None, "issuer-missing-age-trial"),
            (trial | {"status_max_age_ms": 30_001}, "issuer-age-policy-mismatch"),
            (trial | {"refused": trial["refused"] | {"earliest_ms": 40_999}}, "issuer-age-boundary-unproven"),
            (trial | {"refused": trial["refused"] | {"status_sha256": "63" * 32}}, "issuer-age-boundary-unproven"),
            (trial | {"refused_without_output": False}, "issuer-unexpected-age-outcome"),
            (trial | {"slot_reused_after_fresh_status": False}, "issuer-unexpected-age-outcome"),
        ):
            with self.subTest(reason=reason):
                row["issuer_status_age"] = altered
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["outage"]["authority_sources"][reason], 1)
                self.assertFalse(report["review_checks_pass"])
                self.assertNotIn("62" * 32, result.stdout + result.stderr)

    def test_review_requires_restore_evidence_from_both_sites(self):
        options, _, _ = self.prepare_review()
        histories = self.outage["authority_restore"]["b"]
        histories["issuer-status"] = dict.fromkeys(histories["issuer-status"])
        histories["projection-status"]["older_sha256"] = histories["projection-status"]["retained_sha256"]
        histories["projection-checkpoint"]["older_refused"] = False
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        restore = summary["outage"]["authority_restore"]
        self.assertEqual(restore["pass"], 5)
        self.assertEqual(restore["missing"], 1)
        self.assertEqual(restore["digest-mismatch"], 1)
        self.assertEqual(restore["unexpected-startup-result"], 1)
        self.assertFalse(summary["review_checks_pass"])

        del histories["issuer-status"]
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("invalid authority restore history roster", result.stderr)
        self.assertFalse(result.stdout)

    def test_issuer_restore_trials_must_use_the_same_approved_state(self):
        options, _, _ = self.prepare_review()
        slots = self.outage["authority_restore"]["a"]["issuer-slots"]
        slots.update(retained_sha256="89" * 32, restored_sha256="89" * 32)
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("issuer restore trials must use the same independently retained state", result.stderr)
        self.assertNotIn(slots["retained_sha256"], result.stderr)

    def test_review_rejects_a_restore_that_does_not_match_the_retained_state(self):
        options, _, _ = self.prepare_review()
        row = self.outage["authority_restore"]["a"]["projection-checkpoint"]
        row["restored_sha256"] = "85" * 32
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["outage"]["authority_restore"]["digest-mismatch"], 1)
        self.assertNotIn(row["restored_sha256"], result.stdout + result.stderr)

    def test_review_rejects_time_policy_drift_and_missing_site_evidence(self):
        options, _, _ = self.prepare_review()
        self.outage["time"]["a"]["holdover"]["observed_policy_sha256"] = (
            self.candidate["site_time_sources"]["b"]["policy_sha256"]
        )
        self.outage["time"]["b"]["restart-without-time"] = {"outcome": "missing", "evidence": None}
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertFalse(summary["review_checks_pass"])
        self.assertEqual(summary["outage"]["sites"]["pass"], 2)
        self.assertEqual(summary["outage"]["time"]["policy-drift"], 1)
        self.assertEqual(summary["outage"]["time"]["missing"], 1)
        self.assertTrue(summary["withdrawal"]["withdrawal_checks_pass"])

    def test_review_requires_independent_time_boundaries_and_fresh_recovery(self):
        options, _, _ = self.prepare_review()
        time = deepcopy(self.outage["time"])
        cap = self.candidate["site_time_sources"]["a"]["max_holdover_ms"]
        for case, changed, result_type in (
            ("holdover", {"new_observation": True}, "time-boundary-unproven"),
            ("holdover-expired", {"observation_age_upper_ms": cap}, "time-boundary-unproven"),
            ("holdover-expired", {"clock_uncertainty_ms": 101}, "time-boundary-unproven"),
            ("uncertainty-exceeded", {"observation_age_upper_ms": cap + 1}, "time-boundary-unproven"),
            ("fresh-time-recovery", {"new_observation": False}, "time-boundary-unproven"),
            ("clock-discontinuity", {"probes": {"issuance": True, "local_withdrawal": True}}, "unexpected-access"),
        ):
            with self.subTest(case=case, changed=changed):
                self.outage["time"] = deepcopy(time)
                self.outage["time"]["a"][case].update(changed)
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                summary = json.loads(result.stdout)
                self.assertFalse(summary["review_checks_pass"])
                self.assertEqual(summary["outage"]["time"][result_type], 1)

    def test_review_checks_each_approved_receiver_and_path_without_disclosing_labels(self):
        options, _, _ = self.prepare_review()
        recovery = self.outage["time"]["a"]["fresh-time-recovery"]
        probes = recovery["receiver_probes"]
        receiver, paths = next(iter(probes.items()))
        path = next(iter(paths))
        paths[path]["withdrawn_access"] = True
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["outage"]["time"]["unexpected-access"], 1)
        self.assertNotIn(receiver, result.stdout + result.stderr)

        omitted_path = paths.pop(path)
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("Site time receiver paths", result.stderr)
        self.assertNotIn(receiver, result.stderr)

        paths[path] = omitted_path
        del probes[receiver]
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("Site time receiver roster", result.stderr)
        self.assertNotIn(receiver, result.stderr)

    def test_site_time_evidence_cannot_supply_a_receiver_time_boundary(self):
        options, _, _ = self.prepare_review()
        time = deepcopy(self.outage["time"])
        cap = self.candidate["site_time_sources"]["a"]["max_holdover_ms"]
        for case, changes in (
            ("holdover", None),
            ("holdover-expired", {"observation_age_upper_ms": cap}),
            ("uncertainty-exceeded", {"clock_uncertainty_ms": 100}),
            ("fresh-time-recovery", {"new_observation": False}),
        ):
            with self.subTest(case=case):
                self.outage["time"] = deepcopy(time)
                rows = self.outage["time"]["a"][case]["receiver_time"]
                receiver = next(iter(rows))
                rows[receiver] = None if changes is None else rows[receiver] | changes
                self.write_outage()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)["outage"]["time"]
                self.assertEqual(report["receiver-time-boundary-unproven"], 1)
                self.assertEqual(report["time-boundary-unproven"], 0)
                self.assertFalse(report["time_checks_pass"])
                for value in (receiver, "ev-9812"):
                    self.assertNotIn(value, result.stdout + result.stderr)

        self.outage["time"] = deepcopy(time)
        rows = self.outage["time"]["a"]["holdover"]["receiver_time"]
        receiver = next(iter(rows))
        del rows[receiver]
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("receiver time observation roster", result.stderr)
        self.assertNotIn(receiver, result.stderr)
        self.assertFalse(result.stdout)

    def test_review_rejects_malformed_time_cases(self):
        options, _, _ = self.prepare_review()
        self.outage["time"]["b"]["clock-discontinuity"]["clock_uncertainty_ms"] = 0
        self.write_outage()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("must leave both measurements null", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("ev-9802", result.stderr)

    def test_prepare_rejects_an_omitted_approved_artifact(self):
        for target in ("a-smp", "b-projection"):
            with self.subTest(target=target):
                removed = self.candidate["artifacts"].pop(target)
                self.write_candidate()
                result = self.invoke("prepare")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("artifact target roster", result.stderr)
                self.assertNotIn(target, result.stderr)
                self.candidate["artifacts"][target] = removed

    def test_review_rejects_artifact_drift_and_keeps_results_private(self):
        options, _, _ = self.prepare_review()
        row = self.artifacts["targets"]["a-smp"]["smp"]
        row["observed"]["runtime_version"] = "private different running version"
        self.artifacts["targets"]["b-xftp"]["xftp"] = {"observed": None, "evidence": None}
        self.write_artifacts()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["review_checks_pass"])
        self.assertEqual(report["artifacts"]["mismatch"], 1)
        self.assertEqual(report["artifacts"]["missing"], 1)
        for value in ("a-smp", "b-xftp", "private-release-tag", "private different running version",
                      row["observed"]["sha256"], row["evidence"]):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_each_witness_build_must_show_the_jointly_approved_status_age(self):
        options, _, _ = self.prepare_review()
        targets = self.artifacts["targets"]
        targets["a-android-05"]["witness"]["status_max_age_ms"] = 30_001
        targets["b-ios-05"]["witness"]["status_max_age_ms"] = None
        self.write_artifacts()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["review_checks_pass"])
        self.assertEqual(report["artifacts"]["mismatch"], 1)
        self.assertEqual(report["artifacts"]["missing"], 1)
        self.assertNotIn("a-android-05", result.stdout)
        targets["a-android-05"]["witness"]["status_max_age_ms"] = True
        self.write_artifacts()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("invalid observed witness status age", result.stderr)

    def test_review_rejects_mixed_run_artifact_results(self):
        options, _, _ = self.prepare_review()
        self.artifacts["approval_sha256"] = "99" * 32
        self.write_artifacts()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("artifact results do not refer to the jointly approved pilot run", result.stderr)

    def test_mobile_worksheets_cover_issued_certificates_and_only_the_planned_ingresses(self):
        binding = self.prepare()
        for platform, trial in self.candidate["mobile_enrollment"].items():
            folder = self.phones / platform
            command = [
                sys.executable, "-B", str(withdrawal_fixture.SCRIPT), "--mobile-only", "--worksheet",
                "--plan", folder / "plan.json", "--issuance-roster", folder / "roster.json",
                "--approved-plan-sha256", binding["mobile_withdrawal_plan_sha256"][platform],
                "--approval-sha256", binding["approval_sha256"],
            ]
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertCountEqual(json.loads(result.stdout)["observations"], [
                {"receiver": label, "credential": credential, "case": "ordinary",
                 "path": "ipv4-tcp", "outcome": "missing", "evidence": None}
                for label in trial["receivers"] for credential in ("cred-01", "cred-02")
            ])
            command.remove("--mobile-only")
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")

    def test_mobile_approval_pins_each_roster_plan_path_collection_and_limit(self):
        approval = self.prepare()["approval_sha256"]
        ios = self.phones / "ios"
        for name in ("plan.json", "roster.json"):
            path = ios / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            self.assertEqual(self.verify(approval, approval).returncode, 2)
            path.write_bytes(original)
        plan = json.loads((ios / "plan.json").read_bytes())
        for change in (
            {"receivers": plan["receivers"][:1]},
            {"receivers": [row | {"paths": ["ipv4-udp"]} for row in plan["receivers"]]},
            {"receipt_collections": {"ordinary": self.withdrawal.plan["receipt_collections"]["ordinary"]}},
            {"limits": {"ordinary": {"deadline_ms": 1501, "watch_ms": 8000}}},
            {"limits": {"ordinary": {"deadline_ms": 1500, "watch_ms": 7999}}},
        ):
            with self.subTest(change=change):
                (ios / "plan.json").write_text(json.dumps(plan | change))
                result = self.invoke("prepare")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
        android = self.phones / "android"
        reused = json.loads((android / "plan.json").read_bytes())
        reused.update(receivers=plan["receivers"], receipt_collections=plan["receipt_collections"])
        (ios / "plan.json").write_text(json.dumps(reused))
        (ios / "roster.json").write_bytes((android / "roster.json").read_bytes())
        self.assertIn("distinct credentials", self.invoke("prepare").stderr)

    def test_mobile_review_needs_timed_renewal_denial_and_receipts_even_with_positive_witness(self):
        options, _, withdrawal = self.prepare_review()
        folder = self.phones / "android"
        results = folder / "results.json"
        observed = json.loads(results.read_bytes())
        renewal = observed["observations"][-1]
        self.assertEqual(renewal["credential"], "cred-02")
        for change in ({"established_denial_ms": 1600}, {"credential_valid_for_ms": 9500},
                       {"applied_generation": 2}, {"control_delivered_ms": None}):
            with self.subTest(change=change):
                observed["observations"][-1] = renewal | change
                results.write_text(json.dumps(observed))
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                summary = json.loads(result.stdout)
                self.assertFalse(summary["review_checks_pass"])
                self.assertTrue(summary["withdrawal"]["withdrawal_checks_pass"])
                self.assertTrue(summary["artifacts"]["mobile_enrollment"]["mobile_checks_pass"])
                self.assertEqual(summary["mobile_withdrawals"]["pass"], 1)
        observed["observations"][-1] = renewal
        results.write_text(json.dumps(observed))
        receipt = folder / "receipts/ordinary-b-r01.json"
        receipt.write_bytes((withdrawal.receipt_dir / receipt.name).read_bytes())
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["mobile_withdrawals"]["pass"], 1)
        (folder / "snapshot.cose").write_bytes(b"substituted")
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(str(folder), result.stderr)

    def test_mobile_enrollment_approval_rejects_wrong_platform_and_unknown_ingress(self):
        trial = self.candidate["mobile_enrollment"]["ios"]
        for changes in ({"replacement": "a-android-05"}, {"replacement": trial["original"]},
                        {"receivers": ["a-r99"]}, {"receivers": ["a-r01", "a-r01"]}):
            with self.subTest(changes=changes):
                self.candidate["mobile_enrollment"]["ios"] = trial | changes
                self.write_candidate()
                result = self.invoke("prepare")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("mobile trial requires", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_mobile_membership_is_required_independently_of_tunnel_and_contact_checks(self):
        options, _, _ = self.prepare_review()
        for platform in ("ios", "android"):
            checks = self.artifacts["mobile_enrollment"][platform]["observed"]
            for field in ("original_membership_current", "aged_status_refused_after_restart",
                          "fresh_status_restored", "revoked_membership_refused",
                          "replacement_membership_current"):
                with self.subTest(platform=platform, field=field):
                    self.assertIs(checks[field], True)
                    checks[field] = False
                    self.write_artifacts()
                    result = self.invoke("review", *options)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertFalse(report["review_checks_pass"])
                    self.assertTrue(report["withdrawal"]["withdrawal_checks_pass"])
                    self.assertTrue(report["simplex"]["correspondents"]["correspondent_checks_pass"])
                    self.assertEqual(report["artifacts"]["mobile_enrollment"]["unexpected-outcome"], 1)
                    self.assertNotIn("ev-9502", result.stdout + result.stderr)
                    checks[field] = True

        del checks["revoked_membership_refused"]
        self.write_artifacts()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("mobile enrollment checks", result.stderr)

    def test_mobile_worksheet_covers_renewal_and_replacement_on_both_ip_families(self):
        paths = ["ipv4-tcp", "ipv4-udp", "ipv6-tcp", "ipv6-udp"]
        for file in (self.files["withdrawal-plan"], *self.phones.glob("*/plan.json")):
            plan = json.loads(file.read_bytes())
            for receiver in plan["receivers"]:
                receiver["paths"] = paths
            file.write_text(json.dumps(plan))
        approval = self.prepare()["approval_sha256"]
        result = self.invoke("artifact-worksheet", "--site-a-approved-sha256", approval,
                             "--site-b-approved-sha256", approval)
        self.assertEqual(result.returncode, 0, result.stderr)
        for phone in json.loads(result.stdout)["mobile_enrollment"].values():
            for receiver in phone["trial"]["receivers"]:
                traffic = phone["traffic"][receiver]
                self.assertEqual(set(traffic), set(paths))
                for path, checks in traffic.items():
                    self.assertIsNone(checks["renewal_delivered"])
                    self.assertIsNone(checks["replacement_delivered_before_restart"])
                    self.assertIsNone(checks["replacement_delivered_after_restart"])
                    self.assertIsNone(checks["retired_fresh_denied_after_restart"])
                    self.assertIsNone(checks["retained_delivered_after_restart"])
                    self.assertEqual("retired_existing_denied" in checks, path.endswith("-tcp"))

    def test_mobile_renewal_and_replacement_require_delivery_on_each_approved_path(self):
        options, _, _ = self.prepare_review()
        for platform, phone in self.artifacts["mobile_enrollment"].items():
            observed = phone["observed"]
            self.assertTrue(observed["renewal_certificate_matched_after_restart"])
            checks = next(iter(phone["traffic"]["b-r01"].values()))
            for row, key in ((observed, "renewal_certificate_matched_after_restart"),
                             (checks, "renewal_delivered"), (checks, "replacement_delivered_before_restart"),
                             (checks, "replacement_delivered_after_restart"),
                             (checks, "retired_fresh_denied_after_restart"),
                             (checks, "retained_delivered_after_restart")):
                with self.subTest(platform=platform, check=key):
                    row[key] = False
                    self.write_artifacts()
                    result = self.invoke("review", *options)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertFalse(report["review_checks_pass"])
                    self.assertEqual(report["artifacts"]["mobile_enrollment"]["unexpected-outcome"], 1)
                    self.assertTrue(report["withdrawal"]["withdrawal_checks_pass"])
                    row[key] = True

            del checks["renewal_delivered"]
            self.write_artifacts()
            result = self.invoke("review", *options)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("mobile withdrawal traffic", result.stderr)
            self.assertEqual(result.stdout, "")
            checks["renewal_delivered"] = True

    def test_mobile_enrollment_requires_stock_handoff_and_retired_traffic_denial(self):
        options, _, _ = self.prepare_review()
        phone = self.artifacts["mobile_enrollment"]["ios"]
        for checks, check in ((phone["observed"], "different_host_key_rejected"),
                              (phone["traffic"]["a-r01"]["ipv4-tcp"], "retired_existing_denied")):
            with self.subTest(check=check):
                checks[check] = False
                self.write_artifacts()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["review_checks_pass"])
                self.assertEqual(report["artifacts"]["mobile_enrollment"]["unexpected-outcome"], 1)
                self.assertTrue(report["withdrawal"]["withdrawal_checks_pass"])
                checks[check] = True

        del phone["traffic"]["b-r01"]
        self.write_artifacts()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("mobile withdrawal receivers", result.stderr)
        self.assertNotIn("b-r01", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_rollout_plan_requires_an_approved_local_receiver_and_distinct_fallback(self):
        plan = self.candidate["receiver_rollout"]["a"]
        receiver = plan["receiver"]
        for change, message in (
            ({"receiver": "b-r01"}, "approved receiver at each Site"),
            ({"fallback": self.candidate["artifacts"][receiver]}, "distinct approved fallback"),
            ({"configuration_sha256": {}}, "invalid receiver configuration"),
            ({"configuration_sha256": plan["configuration_sha256"] | {"publisher": "00" * 32}},
             "invalid receiver configuration"),
            ({"configuration_sha256": plan["configuration_sha256"] | {"extra-33": "99" * 32}},
             "invalid receiver configuration"),
        ):
            with self.subTest(change=list(change)):
                self.candidate["receiver_rollout"]["a"] = plan | change
                self.write_candidate()
                result = self.invoke("prepare")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertNotIn("b-r01", result.stderr)

    def test_receiver_rollout_checks_fallback_artifacts_and_retains_the_exact_withdrawal(self):
        options, _, _ = self.prepare_review()
        trial = self.artifacts["receiver_rollout"]["a"]
        fallback = trial["phases"]["fallback-installed"]
        for changes, reason in (
            ({"observed": self.candidate["artifacts"]["a-r01"]}, "artifact-mismatch"),
            ({"configuration_sha256": fallback["configuration_sha256"] | {"receiver-time": "88" * 32}},
             "configuration-mismatch"),
            ({"generation": fallback["generation"] - 1}, "withdrawal-mismatch"),
            ({"inventory_sha256": "99" * 32}, "withdrawal-mismatch"),
            ({"traffic": {"ipv4-tcp": {"retired_denied": False, "control_delivered": True}}}, "traffic-failed"),
            ({"retired_certificate_otherwise_valid": False}, "traffic-failed"),
        ):
            with self.subTest(changes=list(changes)):
                trial["phases"]["fallback-installed"] = fallback | changes
                self.write_artifacts()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["review_checks_pass"])
                self.assertTrue(report["withdrawal"]["withdrawal_checks_pass"])
                self.assertEqual(report["artifacts"]["receiver_rollout"][reason], 1)
                for private in ("a-r01", "ev-9503", fallback["inventory_sha256"], "private-fallback", "88" * 32):
                    self.assertNotIn(private, result.stdout + result.stderr)

    def test_receiver_rollout_requires_the_second_operator_on_the_approved_runbook(self):
        options, _, _ = self.prepare_review()
        trial = self.artifacts["receiver_rollout"]["b"]
        for changes in ({"independent_operator_confirmed": False}, {"runbook_sha256": "77" * 32}):
            self.artifacts["receiver_rollout"]["b"] = trial | changes
            self.write_artifacts()
            result = self.invoke("review", *options)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            self.assertFalse(report["review_checks_pass"])
            self.assertEqual(report["artifacts"]["receiver_rollout"]["pass"], 6)
            self.assertEqual(report["artifacts"]["receiver_rollout"]["operator_pass"], 1)

    def test_simplex_correspondent_plan_requires_a_routed_device_and_a_distinct_replacement(self):
        pair = self.candidate["simplex_correspondents"]["a"]
        for changes, message in (
            ({"original": "a-ios-03"}, "behind a router"),
            ({"additional": "a-android-04"}, "distinct approved endpoints"),
            ({"additional": "b-android-02"}, "distinct approved endpoints"),
            ({"replacement": "a-linux-01"}, "distinct approved endpoints"),
            ({"replacement": "b-android-04"}, "distinct approved endpoints"),
        ):
            with self.subTest(changes=changes):
                self.candidate["simplex_correspondents"]["a"] = pair | changes
                self.write_candidate()
                result = self.invoke("prepare")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertNotIn(next(iter(changes.values())), result.stderr)

    def test_device_addition_requires_independent_keys_and_continued_original_access(self):
        options, _, _ = self.prepare_review()
        cases = self.simplex["correspondents"]["a"]["cases"]
        addition = cases["device-addition"]
        for check in ("prior_verification_inapplicable", "original_approval_verified", "independent_device_keys",
                      "separate_status_slot", "both_devices_current", "original_contact_still_verified"):
            with self.subTest(check=check):
                cases["device-addition"] = addition | {check: False}
                self.write_simplex()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["review_checks_pass"])
                self.assertEqual(report["simplex"]["correspondents"]["verification-failed"], 1)
                self.assertNotIn("ev-9604", result.stdout + result.stderr)
        cases["device-addition"] = addition
        direct = self.simplex["sites"]["a"]["direct"]
        direct["device-addition"]["after-restart"] = direct["replacement"]["after-restart"]
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("ratchet endpoints differ", result.stderr)
        self.assertNotIn("a-android-04", result.stdout + result.stderr)

    def test_simplex_correct_ratchet_state_cannot_cover_failed_correspondent_checks(self):
        options, _, _ = self.prepare_review()
        cases = self.simplex["correspondents"]["b"]["cases"]
        cases["changed-app-key"]["prior_verification_inapplicable"] = False
        cases["replacement-after-restart"] = dict.fromkeys(cases["replacement-after-restart"])
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["simplex"]["simplex_profile_checks_pass"])
        self.assertFalse(report["review_checks_pass"])
        self.assertEqual(report["simplex"]["correspondents"]["verification-failed"], 1)
        self.assertEqual(report["simplex"]["correspondents"]["missing"], 1)
        self.assertNotIn("ev-9604", result.stdout + result.stderr)

        self.simplex["correspondents"]["b"]["endpoints"]["replacement"] = "b-android-03"
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("differ from the approved roster", result.stderr)
        self.assertNotIn("b-android-03", result.stderr)

    def test_review_rejects_incomplete_or_failed_private_group_removal_checks(self):
        options, _, _ = self.prepare_review()
        cases = self.simplex["private_groups"]["b"]["cases"]
        cases["uninvited"]["observation_ms"] -= 1
        cases["after-reconnect"]["removal_during_link_outage"] = False
        cases["after-restart"]["excluded_received_attachment_offer"] = True
        cases["removed-online"] = dict.fromkeys(cases["removed-online"])
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        group = report["simplex"]["private_groups"]
        self.assertFalse(report["review_checks_pass"])
        self.assertEqual(group["short-observation"], 1)
        self.assertEqual(group["unexpected-outcome"], 2)
        self.assertEqual(group["missing"], 1)
        self.assertTrue(report["withdrawal"]["withdrawal_checks_pass"])
        self.assertNotIn("ev-9605", result.stdout + result.stderr)

        self.simplex["private_groups"]["b"]["endpoints"]["excluded"] = "b-linux-02"
        self.write_simplex()
        mismatch = self.invoke("review", *options)
        self.assertEqual(mismatch.returncode, 2, mismatch.stderr)
        self.assertIn("differs from the approved roster", mismatch.stderr)
        self.assertNotIn("b-linux-02", mismatch.stderr)

    def test_same_name_sender_attribution_is_required_before_both_removals(self):
        options, _, _ = self.prepare_review()
        cases = self.simplex["private_groups"]["a"]["cases"]
        for name in ("removed-online", "after-reconnect"):
            row = cases[name]
            for field in ("same_display_name", "separately_verified_contacts", "identical_messages",
                          "retained_sender_matched", "excluded_sender_matched"):
                self.assertIs(row[field], True)
        cases["removed-online"]["retained_sender_matched"] = False
        cases["after-reconnect"]["excluded_sender_matched"] = False
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["review_checks_pass"])
        self.assertEqual(report["simplex"]["private_groups"]["unexpected-outcome"], 2)
        self.assertTrue(report["simplex"]["correspondents"]["correspondent_checks_pass"])
        self.assertNotIn("ev-9605", result.stdout + result.stderr)

        del cases["removed-online"]["same_display_name"]
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("ev-9605", result.stdout + result.stderr)

    def test_simplex_ratchet_samples_require_the_same_approved_verified_connection(self):
        options, _, _ = self.prepare_review()
        surfaces = self.simplex["sites"]["a"]
        row = surfaces["direct"]["replacement"]["after-restart"]
        for label in ("a-linux-01", "b-android-04", "private-contact"):
            with self.subTest(label=label):
                row["endpoints"]["second"] = label
                self.write_simplex()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("ratchet endpoints", result.stderr)
                self.assertNotIn(label, result.stdout + result.stderr)
        row["endpoints"]["second"] = "a-android-04"
        row["verified_connection"] = False
        surfaces["private-group"]["after-restart"]["verified_connection"] = False
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["review_checks_pass"])
        for counts in report["simplex"]["surfaces"].values():
            self.assertEqual(counts["connection-failed"], 1)
            self.assertEqual(counts["pq-gap"], 0)
        for private in ("a-android-04", "ev-9603", "endpoint_states"):
            self.assertNotIn(private, result.stdout + result.stderr)

    def test_prepare_rejects_group_without_a_routed_excluded_device(self):
        self.candidate["simplex_groups"]["a"]["endpoints"]["excluded"] = "a-linux-02"
        self.write_candidate()
        result = self.invoke("prepare")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("require a routed device", result.stderr)
        self.assertNotIn("a-linux-02", result.stderr)

    def test_prepare_requires_an_approved_route_for_each_impairment_direction(self):
        self.candidate["simplex_impairment"]["endpoints"]["b"] = "b-ios-02"
        self.write_candidate()
        result = self.invoke("prepare")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("approved Nebula routes in both directions", result.stderr)
        self.assertNotIn("b-ios-02", result.stderr)

    def test_review_requires_qualified_delivery_and_all_impairments_in_both_directions(self):
        options, _, _ = self.prepare_review()
        impairment = self.simplex["impairment"]
        reverse = impairment["directions"]["b-to-a"]
        for changes, reason in (
            (dict.fromkeys(reverse), "missing"),
            ({"reordered_packets": 0}, "impairment-unobserved"),
            ({"active_through_delivery": False}, "impairment-unobserved"),
            ({"approved_route_only": False}, "route-failed"),
            ({"verified_connection": False}, "connection-failed"),
            ({"received_sha256": "14" * 32}, "delivery-failed"),
            ({"file_ms": 8_001}, "late"),
        ):
            with self.subTest(changes=list(changes)):
                impairment["directions"]["b-to-a"] = reverse | changes
                self.write_simplex()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["review_checks_pass"])
                self.assertEqual(report["simplex"]["simplex_profile_checks_pass"],
                                 reason not in ("missing", "connection-failed"))
                self.assertEqual(report["simplex"]["impairment"][reason], 1)
                self.assertEqual(report["simplex"]["impairment"]["pass"], 1)
                for private in ("ev-9606", "ev-9607", "b-ios-01", "delayed_packets", "13" * 32):
                    self.assertNotIn(private, result.stdout + result.stderr)

    def test_impaired_contact_honors_either_sites_direct_policy(self):
        self.candidate["simplex_profiles"]["a"]["direct"] = "observe"
        self.write_candidate()
        options, _, _ = self.prepare_review()
        row = self.simplex["impairment"]["directions"]["a-to-b"]
        row["endpoint_states"]["first"]["send"] = "off"
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)["simplex"]
        self.assertFalse(summary["simplex_profile_checks_pass"])
        counts = summary["impairment"]
        self.assertEqual((counts["pq-gap"], counts["ratchets"]["mixed"]), (1, 1))
        self.assertFalse(counts["impairment_checks_pass"])
        self.assertNotIn("endpoint_states", result.stdout)

        for field, invalid in (("verified_connection", 1), ("approved_route_only", None),
                               ("endpoint_states", {"first": {"send": "on", "receive": "on"}})):
            with self.subTest(field=field):
                original = row[field]
                row[field] = invalid
                self.write_simplex()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 2, result.stderr)
                row[field] = original

    def test_impaired_contact_observation_still_requires_verified_endpoints(self):
        for profile in self.candidate["simplex_profiles"].values():
            profile["direct"] = "observe"
        self.write_candidate()
        options, _, _ = self.prepare_review()
        row = self.simplex["impairment"]["directions"]["b-to-a"]
        row["endpoint_states"]["second"]["receive"] = "unreported"
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        counts = json.loads(result.stdout)["simplex"]["impairment"]
        self.assertEqual(counts["ratchets"]["unreported"], 1)
        row["verified_connection"] = False
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["simplex"]["impairment"]["connection-failed"], 1)

    def test_review_rejects_impairment_policy_drift_and_wrong_endpoint(self):
        options, _, _ = self.prepare_review()
        impairment = self.simplex["impairment"]
        impairment["observed_policy_sha256"] = "88" * 32
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        counts = json.loads(result.stdout)["simplex"]["impairment"]
        self.assertEqual(counts["pass"], 2)
        self.assertFalse(counts["policy_matches"])
        self.assertFalse(counts["impairment_checks_pass"])

        impairment["endpoints"]["b"] = "b-ios-02"
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("endpoints differ from the approved roster", result.stderr)
        self.assertNotIn("b-ios-02", result.stderr)

    def test_review_rejects_one_direction_downgrade_after_restart(self):
        options, _, _ = self.prepare_review()
        direct = self.simplex["sites"]["a"]["direct"]
        for case, phases in direct.items():
            with self.subTest(case=case):
                endpoint = phases["after-restart"]["endpoint_states"]["second"]
                endpoint["receive"] = "off"
                self.write_simplex()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["review_checks_pass"])
                self.assertFalse(report["simplex"]["simplex_profile_checks_pass"])
                counts = report["simplex"]["surfaces"]["direct"]
                self.assertEqual((counts["active"], counts["mixed"], counts["pq-gap"]), (15, 1, 1))
                self.assertNotIn("ev-9603", result.stdout + result.stderr)
                self.assertNotIn("endpoint_states", result.stdout + result.stderr)
                endpoint["receive"] = "on"

    def test_review_requires_each_new_contact_even_with_a_verified_original(self):
        options, _, _ = self.prepare_review()
        direct = self.simplex["sites"]["b"]["direct"]
        for case in ("changed-app-key", "device-addition", "replacement"):
            with self.subTest(case=case):
                original = direct.pop(case)
                self.write_simplex()
                result = self.invoke("review", *options)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("direct contact cases", result.stderr)
                direct[case] = original
        row = direct["changed-app-key"]["before-restart"]
        row.update(dict.fromkeys(row))
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        counts = json.loads(result.stdout)["simplex"]["surfaces"]["direct"]
        self.assertEqual((counts["missing"], counts["pq-gap"]), (1, 1))

    def test_review_requires_observation_even_for_observe_policy(self):
        options, _, _ = self.prepare_review()
        row = self.simplex["sites"]["b"]["private-group"]["before-restart"]
        row.update(dict.fromkeys(row))
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        counts = json.loads(result.stdout)["simplex"]["surfaces"]["private-group"]
        self.assertEqual(counts["missing"], 1)
        self.assertEqual(counts["pq-gap"], 0)

    def test_review_rejects_mixed_run_simplex_results(self):
        options, _, _ = self.prepare_review()
        self.simplex["approval_sha256"] = "99" * 32
        self.write_simplex()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("SimpleX results do not refer to the jointly approved pilot run", result.stderr)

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

    def test_candidate_requires_privacy_policy_and_store_limits_for_both_sites(self):
        del self.candidate["site_privacy"]["b"]
        self.write_candidate()
        result = self.invoke("prepare")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Site privacy policies", result.stderr)
        self.assertEqual(result.stdout, "")
        self.candidate["site_privacy"]["b"] = {"policy_sha256": "87" * 32, "retention_ms": {}}
        self.write_candidate()
        result = self.invoke("prepare")
        self.assertEqual(result.returncode, 2)
        self.assertIn("store retention limits", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_candidate_requires_explicit_relay_store_coverage(self):
        policy = self.candidate["site_privacy"]["a"]
        limits = policy["retention_ms"]
        for invalid in ({"store-01": 500}, {k: v for k, v in limits.items() if k != "smp-backup"},
                        (limits | {"xftp-files": None}), (limits | {"smp-messages": None}),
                        (limits | {"store-01": None}), (limits | {"xftp-backup": False})):
            with self.subTest(invalid=invalid):
                policy["retention_ms"] = invalid
                self.write_candidate()
                result = self.invoke("prepare")
                self.assertEqual(result.returncode, 2)
                self.assertIn("store retention limits", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_relay_policy_changes_require_new_approval_and_bound_retained_stores(self):
        stores = self.candidate["site_privacy"]["b"]["retention_ms"]
        stores.update({f"store-{i:02}": 500 for i in range(2, 28)})
        self.write_candidate()
        approval = self.prepare()["approval_sha256"]
        stores["smp-backup"] = 1000
        self.write_candidate()
        self.assertNotEqual(self.prepare()["approval_sha256"], approval)
        self.assertEqual(self.verify(approval, approval).returncode, 2)
        stores["store-28"] = 500
        self.write_candidate()
        result = self.invoke("prepare")
        self.assertEqual(result.returncode, 2)
        self.assertIn("too many retained stores", result.stderr)

    def test_review_requires_backup_evidence_even_when_active_queue_was_emptied(self):
        options, _, _ = self.prepare_review()
        first = self.privacy["sites"]["a"]["retention"]
        second = self.privacy["sites"]["b"]["retention"]
        first["smp-backup"]["deleted"] = False
        first["xftp-backup"] = {"outcome": "missing", "evidence": None}
        second["smp-backup"]["present"] = True
        result = self.review_privacy(options)
        self.assertEqual(result["retention"]["still-present"], 1)
        self.assertEqual(result["absence"]["unexpected-copy"], 1)
        self.assertEqual(result["absence"]["missing"], 1)

    def test_review_rejects_substituted_or_uncontrolled_absence_evidence(self):
        options, _, _ = self.prepare_review()
        rows = self.privacy["sites"]["b"]["retention"]
        for invalid in (rows["smp-messages"], dict(rows["smp-backup"], control_evidence=None),
                        dict(rows["smp-backup"], present=0)):
            rows["smp-backup"] = invalid
            self.write_privacy()
            result = self.invoke("review", *options)
            self.assertEqual(result.returncode, 2)
            self.assertIn("absence observation", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_review_rejects_privacy_drift_and_missing_positive_control(self):
        options, _, _ = self.prepare_review()
        self.privacy["sites"]["b"]["observed_policy_sha256"] = "99" * 32
        self.privacy["sites"]["a"]["checks"]["group-access"]["control"] = {
            "outcome": "missing", "evidence": None,
        }
        result = self.review_privacy(options)
        self.assertEqual(result["policies"]["changed"], 1)
        self.assertEqual(result["checks"]["missing"], 1)

    def test_review_rejects_deletion_past_approved_limits_and_retained_record(self):
        options, _, _ = self.prepare_review()
        self.privacy["sites"]["a"]["retention"]["store-01"]["age_ms"] += 1
        self.privacy["sites"]["b"]["retention"]["store-01"]["deleted"] = False
        result = self.review_privacy(options)
        self.assertEqual(result["retention"]["past-limit"], 1)
        self.assertEqual(result["retention"]["still-present"], 1)

    def review_privacy(self, options):
        self.write_privacy()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertFalse(summary["review_checks_pass"])
        self.assertFalse(summary["privacy"]["privacy_checks_pass"])
        self.assertTrue(summary["delivery"]["delivery_checks_pass"])
        return summary["privacy"]

    def test_review_rejects_privacy_observations_from_other_run_or_incomplete_store_list(self):
        options, _, _ = self.prepare_review()
        old = self.privacy["approval_sha256"]
        self.privacy["approval_sha256"] = "99" * 32
        self.write_privacy()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2)
        self.assertIn("privacy results do not refer", result.stderr)
        self.assertEqual(result.stdout, "")
        self.privacy["approval_sha256"] = old
        self.privacy["sites"]["a"]["retention"].pop("store-01")
        self.write_privacy()
        result = self.invoke("review", *options)
        self.assertEqual(result.returncode, 2)
        self.assertIn("retention observations", result.stderr)
        self.assertEqual(result.stdout, "")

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
