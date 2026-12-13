"""Fault injection against an independently captured RustSec/Cargo graph snapshot."""
import copy
import datetime as dt
import importlib.util
import json
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("advisory_scopes", ROOT / "dev/check-advisory-scopes.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class ScopeGateTests(unittest.TestCase):
    def setUp(self):
        captured = json.loads((Path(__file__).parent / "fixtures/advisory-scope-baseline.json").read_text())
        self.audit, self.metadata = captured["audit"], captured["metadata"]
        self.advisory_hashes = captured["advisory_hashes"]
        self.policy = tomllib.loads((ROOT / "security/advisory-scopes.toml").read_text())
        self.configs = {n: tomllib.loads((ROOT / n).read_text()) for n in ("deny.toml", ".cargo/audit.toml")}
        self.today = dt.date(2026, 12, 10)

    def check(self, **kwargs):
        return gate.evaluate(self.policy, self.audit, self.metadata, self.configs, self.today, self.advisory_hashes, **kwargs)

    def notice(self, package):
        return next(w for w in self.audit["warnings"]["unmaintained"] if w["package"]["name"] == package)

    def node(self, package):
        return next(n for n in self.metadata["resolve"]["nodes"] if n["id"].split(":")[1].split("@")[0] == package)

    def test_captured_real_report_and_graph_pass(self):
        self.assertEqual(len(self.check()["reviewed_maintenance_notices"]), 5)

    def test_vulnerability_on_previously_allowed_package_is_rejected(self):
        finding = copy.deepcopy(self.notice("chrono"))
        self.audit["vulnerabilities"] = {"found": True, "count": 1, "list": [finding]}
        with self.assertRaisesRegex(gate.GateError, "vulnerability record"):
            self.check()

    def test_reclassification_unknown_and_duplicate_notices_fail(self):
        original = copy.deepcopy(self.audit)
        for change in ["unsound", "new", "duplicate"]:
            with self.subTest(change=change):
                self.audit = copy.deepcopy(original)
                finding = self.notice("chrono")
                if change == "unsound":
                    finding["advisory"]["informational"] = "unsound"
                elif change == "new":
                    finding["advisory"]["id"] = "RUSTSEC-2027-9999"
                else:
                    self.audit["warnings"]["unmaintained"].append(copy.deepcopy(finding))
                with self.assertRaises(gate.GateError): self.check()

    def test_package_version_checksum_and_source_drift_fail(self):
        for field, value in [("version", "0.4.45"), ("checksum", "0" * 64), ("source", "git+https://example.invalid/fork")]:
            with self.subTest(field=field):
                old = self.notice("chrono")["package"][field]
                self.notice("chrono")["package"][field] = value
                with self.assertRaises(gate.GateError): self.check()
                self.notice("chrono")["package"][field] = old

    def test_changed_advisory_text_requires_review(self):
        self.advisory_hashes["RUSTSEC-2026-0543"] = "0" * 64
        with self.assertRaisesRegex(gate.GateError, "advisory record changed"): self.check()

    def test_feature_scope_expansion_fails(self):
        self.node("chrono")["features"].append("unreviewed-feature")
        with self.assertRaisesRegex(gate.GateError, "feature scope"): self.check()

    def test_new_production_consumer_fails(self):
        self.node("prudent-mesh")["deps"].append({"pkg": "registry:chrono@0.4.44", "dep_kinds": [{"kind": None, "target": None}]})
        with self.assertRaisesRegex(gate.GateError, "scope changed"): self.check()

    def test_parent_version_change_fails(self):
        next(p for p in self.metadata["packages"] if p["name"] == "dcbor")["version"] = "0.25.3"
        with self.assertRaisesRegex(gate.GateError, "scope changed"): self.check()

    def test_hax_diagnostic_dependency_becoming_unconditional_fails(self):
        edge = next(d for d in self.node("hax-lib-macros")["deps"] if d["pkg"] == "registry:proc-macro-error2@2.0.1")
        edge["dep_kinds"][0]["target"] = None
        with self.assertRaisesRegex(gate.GateError, "scope changed"): self.check()

    def test_simulation_runtime_becoming_production_dependency_fails(self):
        edge = next(d for d in self.node("prudent-mesh")["deps"] if d["pkg"] == "registry:madsim@0.2.34")
        edge["dep_kinds"][0]["target"] = None
        with self.assertRaisesRegex(gate.GateError, "reviewed"): self.check()

    def test_simulator_library_becoming_production_dependency_fails(self):
        edge = next(d for d in self.node("prudent-mesh")["deps"] if d["pkg"] == "workspace:prudent-sim@0.1.0")
        edge["dep_kinds"][0]["kind"] = None
        with self.assertRaisesRegex(gate.GateError, "reviewed"): self.check()

    def test_crypto_oracle_becoming_runtime_dependency_fails(self):
        for name in ["libcrux-ml-dsa", "libcrux-ml-kem"]:
            edge = next(d for d in self.node("prudent-conformance")["deps"] if d["pkg"] == "registry:" + name + "@0.0.13")
            edge["dep_kinds"][0]["kind"] = None
            with self.subTest(package=name):
                with self.assertRaisesRegex(gate.GateError, "reviewed kind"): self.check()
            edge["dep_kinds"][0]["kind"] = "dev"

    def test_compile_time_macro_becoming_runtime_library_fails(self):
        next(p for p in self.metadata["packages"] if p["name"] == "paste")["targets"] = [{"kind": ["lib"]}]
        with self.assertRaisesRegex(gate.GateError, "procedural macro"): self.check()

    def test_hax_parent_becoming_runtime_library_fails(self):
        next(p for p in self.metadata["packages"] if p["name"] == "hax-lib-macros")["targets"] = [{"kind": ["lib"]}]
        with self.assertRaisesRegex(gate.GateError, "procedural macro"): self.check()

    def test_binding_generator_parent_becoming_runtime_library_fails(self):
        parent = next(p for p in self.metadata["packages"] if p["name"] == "askama_derive")
        parent["targets"] = [{"kind": ["lib"]}]
        with self.assertRaisesRegex(gate.GateError, "parent is no longer a procedural macro"):
            self.check()

    def test_expiration_and_future_review_fail(self):
        for today in [dt.date(2027, 1, 16), dt.date(2026, 12, 9)]:
            self.today = today
            with self.assertRaisesRegex(gate.GateError, "review required"): self.check()

    def test_filtered_raw_audit_fails(self):
        for field, value in [("ignore", ["RUSTSEC-2027-9999"]), ("target_arch", ["aarch64"]), ("target_os", ["linux"]), ("severity", "high"), ("unknown_filter", True)]:
            with self.subTest(field=field):
                old = copy.deepcopy(self.audit["settings"])
                self.audit["settings"][field] = value
                with self.assertRaises(gate.GateError): self.check()
                self.audit["settings"] = old

    def test_omitted_warning_category_fails(self):
        self.audit["settings"]["informational_warnings"].remove("unsound")
        with self.assertRaises(gate.GateError): self.check()

    def test_resolved_notice_requires_removing_stale_allowance(self):
        self.audit["warnings"]["unmaintained"].remove(self.notice("chrono"))
        with self.assertRaisesRegex(gate.GateError, "stale allowances"): self.check()

    def test_audit_and_deny_config_drift_fails(self):
        for name in self.configs:
            with self.subTest(config=name):
                self.configs[name]["advisories"]["ignore"].append("RUSTSEC-2027-9999")
                with self.assertRaisesRegex(gate.GateError, "ignore list"): self.check()
                self.configs[name]["advisories"]["ignore"].pop()

    def test_unreviewed_hax_build_flags_fail(self):
        for flags in ["--cfg hax", "--cfg=hax", "--cfg\x1fhax"]:
            with self.subTest(flags=flags):
                with self.assertRaisesRegex(gate.GateError, "cfg\\(hax\\)"): self.check(rustflags=flags)
        self.check(rustflags="--cfg madsim")

    def test_policy_typos_and_duplicate_ids_fail(self):
        original = copy.deepcopy(self.policy)
        for scope in ["top", "allowance", "guard", "duplicate"]:
            self.policy = copy.deepcopy(original)
            if scope == "top": self.policy["unknown"] = True
            elif scope == "allowance": self.policy["allowances"][0]["unknown"] = True
            elif scope == "guard": self.policy["guards"][0]["unknown"] = True
            else: self.policy["allowances"].append(copy.deepcopy(self.policy["allowances"][0]))
            with self.subTest(scope=scope):
                with self.assertRaises(gate.GateError): self.check()


if __name__ == "__main__": unittest.main()
