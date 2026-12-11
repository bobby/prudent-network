#!/usr/bin/env python3
"""Independently validate signed credential reference shapes (ADR-0098).

CDDL checks shape, while production tests check signatures and issuer/bucket
binding. Expired credentials remain shape-valid; missing bucket numbers do not.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile


def check_cases(command, root, schema, cases):
    accepted = rejected = 0
    for fixture, valid in cases:
        result = subprocess.run([*command, str(schema), "validate", str(fixture)],
            cwd=root / "dev/cddl-oracle", capture_output=True, text=True,
            check=False, timeout=60)
        if result.returncode not in (0, 1) or (result.returncode == 0) != valid:
            raise SystemExit(f"Unexpected reference CDDL result: {fixture.name}\n{result.stdout[-3000:]}\n{result.stderr[-3000:]}")
        accepted += valid
        rejected += not valid
    return accepted, rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cddl-bin", help="override locked Ruby cddl executable")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    command = [args.cddl_bin] if args.cddl_bin else ["bundle", "exec", "cddl"]
    corpus = root / "spec/vectors/credentials"
    schemes = [
        ("member-vc", "member_vc_claim", "member", 10),
        ("x-site-tc", "x_site_tc_claim", "xsite", 10),
        ("federation-group", "federation_group_claim", "fg", 5),
        ("capability-delta", "capability_delta_claim", "delta", 5),
    ]
    accepted = rejected = 0
    with tempfile.TemporaryDirectory(prefix="prudent-reference-cddl-") as temp:
        for prefix, claim, short, count in schemes:
            schema = Path(temp) / (prefix + ".cddl")
            definitions = (root / f"spec/cddl/credentials/{prefix}.cddl").read_text()
            schema.write_text(f"root = [bstr, {{}}, bstr .cbor {claim}, [2*2 [bstr, {{}}, bstr]]]\n" + definitions)
            positive = sorted((corpus / "positive").glob(prefix + "-*.cbor"))
            if len(positive) != count:
                raise SystemExit(f"unexpected positive {prefix} count: {len(positive)}")
            cases = [(p, True) for p in positive]
            cases.append((corpus / f"negative/missing-bucket-{short}-001.cbor", False))
            if prefix == "capability-delta":
                cases.append((corpus / "negative/missing-status-ref-delta-001.cbor", False))
            counts = check_cases(command, root, schema, cases)
            accepted += counts[0]
            rejected += counts[1]
        schema = Path(temp) / "bucket.cddl"
        definitions = (root / "spec/cddl/status-list/bucket.cddl").read_text()
        schema.write_text("root = [bstr, {}, bstr .cbor status_list_bucket_claim, bstr]\n" + definitions)
        status = root / "spec/vectors/status-list"
        cases = [(status / f"positive/{name}.cbor", True) for name in
                 ("bucket-valid", "bucket-revoked", "bucket-refreshed")]
        cases += [(status / f"negative/{name}.cbor", True) for name in
                  ("bucket-empty-interval", "bucket-reversed-interval", "bucket-overlong-interval", "bucket-cleared-revocation")]
        cases += [(status / f"negative/{name}.cbor", False) for name in
                  ("bucket-missing-url", "bucket-unknown-field", "bucket-url-too-long", "bucket-legacy", "bucket-missing-expiry", "bucket-missing-generation")]
        counts = check_cases(command, root, schema, cases)
        accepted += counts[0]
        rejected += counts[1]
    if (accepted, rejected) != (37, 11):
        raise SystemExit(f"unexpected corpus counts: {accepted}, {rejected}")
    print("Status reference CDDL: 37 shape-valid signed claims/buckets accepted; 11 invalid reference/bucket shapes rejected (lifetime/transition semantics checked separately)")


if __name__ == "__main__":
    main()
