#!/usr/bin/env python3
"""Fail closed on unreviewed RustSec findings or changed allowance scopes (ADR-0094)."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "security/advisory-scopes.toml"
MAX_JSON_BYTES = 32 * 1024 * 1024


class GateError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise GateError(message)


def load_json(path):
    require(path.stat().st_size <= MAX_JSON_BYTES, f"oversized report: {path}")
    return json.loads(path.read_text())


def parent_edges(metadata, package_id):
    packages = {p["id"]: p for p in metadata["packages"]}
    require(len(packages) == len(metadata["packages"]), "duplicate metadata package IDs")
    result = []
    for node in metadata["resolve"]["nodes"]:
        for dep in node["deps"]:
            if dep["pkg"] != package_id:
                continue
            parent = packages[node["id"]]
            for edge in dep["dep_kinds"]:
                result.append({"package": parent["name"], "version": parent["version"],
                               "source": parent["source"] or "workspace",
                               "kind": edge["kind"] or "normal", "target": edge["target"] or ""})
    return sorted(result, key=lambda e: json.dumps(e, sort_keys=True))


def unique_package(metadata, name, version):
    matches = [p for p in metadata["packages"] if p["name"] == name and p["version"] == version]
    require(len(matches) == 1, f"expected one metadata package {name}@{version}")
    return matches[0]


def evaluate(policy, audit, metadata, configs, today, advisory_hashes, rustflags=""):
    require(set(policy) == {"schema", "owner", "reviewed_on", "review_by", "advisory_kind", "registry", "allowances", "guards"}, "unknown or missing policy fields")
    require(policy["schema"] == 1, "unknown scope-policy schema")
    require(policy["owner"].strip(), "allowance owner is required")
    reviewed = dt.date.fromisoformat(policy["reviewed_on"])
    expires = dt.date.fromisoformat(policy["review_by"])
    require(reviewed <= today <= expires, f"allowance review required: valid {reviewed} through {expires}")
    require(policy["advisory_kind"] == "unmaintained", "only maintenance notices can be allowed")
    require(not re.search(r"--cfg(?:=|\s+)hax(?:=|\s|$)", rustflags.replace("\x1f", " ")),
            "cfg(hax) formal extraction is outside the reviewed build scope")
    settings = dict(audit["settings"])
    warnings_enabled = settings.pop("informational_warnings")
    require(set(warnings_enabled) == {"unmaintained", "unsound", "notice"}, "raw audit omitted informational categories")
    require(settings == {"target_arch": [], "target_os": [], "severity": None, "ignore": []},
            "raw audit used ignores, target/severity filters, or unreviewed settings")
    vulnerabilities = audit["vulnerabilities"]
    require(not vulnerabilities["found"] and vulnerabilities["count"] == 0 and not vulnerabilities["list"],
            "a vulnerability record is never covered by maintenance allowances")
    allowances = {a["id"]: a for a in policy["allowances"]}
    require(len(allowances) == len(policy["allowances"]), "duplicate allowance IDs")
    for name, config in configs.items():
        ids = config["advisories"]["ignore"]
        require(len(ids) == len(set(ids)) and set(ids) == set(allowances), f"{name}: ignore list differs from reviewed policy")
    seen = set()
    for kind, entries in audit["warnings"].items():
        for finding in entries:
            advisory = finding.get("advisory") or {}
            ident = advisory.get("id")
            require(kind == "unmaintained" and advisory.get("informational") == "unmaintained",
                    f"unreviewed finding class: {kind} / {ident}")
            require(ident in allowances and ident not in seen, f"unknown or repeated advisory: {ident}")
            seen.add(ident)
            rule = allowances[ident]
            required = {"id", "package", "version", "checksum", "reason", "proc_macro", "parents", "features", "advisory_sha256"}
            require(required <= set(rule) <= required | {"parents_proc_macro"}, f"{ident}: unknown or missing allowance fields")
            for parent in rule["parents"]:
                require(set(parent) == {"package", "version", "source", "kind", "target"}, f"{ident}: invalid parent scope fields")
            require(advisory_hashes.get(ident) == rule["advisory_sha256"], f"{ident}: advisory record changed; review new information")
            package = finding["package"]
            require(advisory["package"] == rule["package"], f"{ident}: advisory package changed")
            for field in ("name", "version", "checksum", "source"):
                expected = rule["package"] if field == "name" else policy["registry"] if field == "source" else rule[field]
                require(package.get(field) == expected, f"{ident}: package {field} changed")
            pkg = unique_package(metadata, rule["package"], rule["version"])
            require(pkg["source"] == policy["registry"], f"{ident}: dependency source changed")
            node = next(n for n in metadata["resolve"]["nodes"] if n["id"] == pkg["id"])
            require(sorted(node["features"]) == sorted(rule["features"]), f"{ident}: resolved feature scope changed")
            actual = parent_edges(metadata, pkg["id"])
            expected = sorted(rule["parents"], key=lambda e: json.dumps(e, sort_keys=True))
            require(actual == expected, f"{ident}: importer/version/kind/target scope changed")
            if rule["proc_macro"]:
                require(any(t["kind"] == ["proc-macro"] for t in pkg["targets"]), f"{ident}: no longer a procedural macro")
            if rule.get("parents_proc_macro"):
                for parent in rule["parents"]:
                    p = unique_package(metadata, parent["package"], parent["version"])
                    require(any(t["kind"] == ["proc-macro"] for t in p["targets"]), f"{ident}: parent is no longer a procedural macro")
            require(rule["reason"].strip(), f"{ident}: missing risk rationale")
    require(seen == set(allowances), f"remove or review stale allowances: {sorted(set(allowances) - seen)}")
    for guard in policy["guards"]:
        require({"package", "version"} < set(guard) <= {"package", "version", "all_incoming_target", "all_incoming_kind"}, "unknown or missing guard fields")
        pkg = unique_package(metadata, guard["package"], guard["version"])
        edges = parent_edges(metadata, pkg["id"])
        require(edges, f"{guard['package']}: scoped consumer disappeared; review allowance")
        for field in ("kind", "target"):
            key = "all_incoming_" + field
            if key in guard:
                require(all(e[field] == guard[key] for e in edges), f"{guard['package']}: reviewed {field} scope changed")
    return {"owner": policy["owner"], "review_by": policy["review_by"],
            "vulnerability_records": 0, "reviewed_maintenance_notices": sorted(seen)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="isolated RustSec Git checkout (created/fetched by cargo-audit)")
    parser.add_argument("--no-fetch", action="store_true", help="local reproduction using an already refreshed database")
    parser.add_argument("--report-dir", type=Path, default=ROOT / "target/advisory-review")
    parser.add_argument("--cargo-audit-bin", default=shutil.which("cargo-audit"))
    args = parser.parse_args()
    require(args.cargo_audit_bin, "install cargo-audit before running the scope gate")
    report_dir = args.report_dir.resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    for name in ("scope-summary.json", "metadata.json", "unfiltered-audit.json", "audit.stderr"):
        (report_dir / name).unlink(missing_ok=True)
    audit_path = report_dir / "unfiltered-audit.json"
    lock_bytes = (ROOT / "Cargo.lock").read_bytes()
    # A copied lockfile in an empty working directory avoids repository config.
    # Report settings are also checked, including any global config effects.
    with tempfile.TemporaryDirectory(prefix="prudent-unfiltered-audit-") as directory:
        temp = Path(directory)
        (temp / "Cargo.lock").write_bytes(lock_bytes)
        command = [args.cargo_audit_bin, "audit", "--file", str(temp / "Cargo.lock"),
                   "--db", str(args.db.resolve()), "--deny", "warnings", "--json"]
        if args.no_fetch:
            command.append("--no-fetch")
        with audit_path.open("w") as output, (report_dir / "audit.stderr").open("w") as errors:
            result = subprocess.run(command, cwd=temp, stdout=output, stderr=errors, timeout=180, check=False)
        require(result.returncode in (0, 1), f"raw audit failed ({result.returncode}); see {report_dir / 'audit.stderr'}")
    metadata_path = report_dir / "metadata.json"
    with metadata_path.open("w") as output:
        subprocess.run(["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"],
                       cwd=ROOT, stdout=output, check=True, timeout=180)
    require((ROOT / "Cargo.lock").read_bytes() == lock_bytes, "lockfile changed during audit; retry on a stable tree")
    policy = tomllib.loads(POLICY.read_text())
    configs = {name: tomllib.loads((ROOT / name).read_text()) for name in (".cargo/audit.toml", "deny.toml")}
    flags = os.environ.get("RUSTFLAGS", "") + " " + os.environ.get("CARGO_ENCODED_RUSTFLAGS", "")
    advisory_hashes = {}
    for rule in policy["allowances"]:
        require(re.fullmatch(r"RUSTSEC-\d{4}-\d{4}", rule["id"]) is not None and
                re.fullmatch(r"[A-Za-z0-9_-]+", rule["package"]) is not None, "invalid advisory path components")
        record = args.db.resolve() / "crates" / rule["package"] / (rule["id"] + ".md")
        require(record.stat().st_size <= 1024 * 1024, "oversized accepted advisory record")
        advisory_hashes[rule["id"]] = hashlib.sha256(record.read_bytes()).hexdigest()
    summary = evaluate(policy, load_json(audit_path), load_json(metadata_path), configs,
                       dt.datetime.now(dt.timezone.utc).date(), advisory_hashes, flags)
    summary["status"] = "passed"
    summary["lockfile_sha256"] = hashlib.sha256(lock_bytes).hexdigest()
    summary["policy_sha256"] = hashlib.sha256(POLICY.read_bytes()).hexdigest()
    summary["allowances"] = policy["allowances"]
    summary["advisory_db_commit"] = subprocess.check_output(
        ["git", "-C", str(args.db.resolve()), "rev-parse", "HEAD"], text=True, timeout=10).strip()
    (report_dir / "scope-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Scope gate passed: zero vulnerability records; {len(summary['reviewed_maintenance_notices'])} reviewed maintenance notices")
    print(f"Owner: {summary['owner']}; review by {summary['review_by']}; raw report: {audit_path}")


if __name__ == "__main__":
    try:
        main()
    except (GateError, KeyError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"Advisory scope gate failed: {exc}", file=sys.stderr)
        sys.exit(1)
