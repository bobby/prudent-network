#!/usr/bin/env python3
"""Independent CDDL shape oracle for ADR-0100; lifetime semantics are separate."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cddl-bin")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    command = [args.cddl_bin] if args.cddl_bin else ["bundle", "exec", "cddl"]
    corpus = root / "spec/vectors/reaffirmation"
    flow = (root / "spec/cddl/credentials/reaffirmation-flow.cddl").read_text()
    rac = (root / "spec/cddl/credentials/reaffirmation.cddl").read_text()
    cases = [
        ("request", "reaffirm_request", flow, False, ["request-legacy", "request-extra-field"]),
        ("challenge", "reaffirm_challenge", flow, True, ["challenge-legacy", "challenge-extra-field"]),
        ("proof", "reaffirm_proof", flow, False, ["proof-legacy", "proof-extra-field"]),
        ("rac", "reaffirmation_credential_claim", rac, True, ["rac-legacy", "rac-extra-field"]),
    ]
    counts = [0, 0]
    with tempfile.TemporaryDirectory(prefix="prudent-rac-cddl-") as temp:
        for name, claim, definitions, signed, negatives in cases:
            schema = Path(temp) / f"{name}.cddl"
            top = f"[bstr, {{}}, bstr .cbor {claim}, bstr]" if signed else claim
            schema.write_text(f"root = {top}\n" + definitions)
            tests = [(corpus / f"positive/{name}.cbor", True)]
            tests += [(corpus / f"negative/{negative}.cbor", False) for negative in negatives]
            if name == "rac":
                tests += [(p, True) for p in sorted((root / "spec/vectors/credentials/positive").glob("rac-*.cbor"))]
                tests += [(corpus / f"negative/{n}.cbor", True) for n in ["rac-overlong", "rac-empty-interval"]]
            for fixture, expected in tests:
                result = subprocess.run([*command, str(schema), "validate", str(fixture)],
                    cwd=root / "dev/cddl-oracle", capture_output=True, text=True, timeout=60)
                if result.returncode not in (0, 1) or (result.returncode == 0) != expected:
                    raise SystemExit(f"Unexpected RAC CDDL result for {fixture.name}\n{result.stdout[-2000:]}\n{result.stderr[-2000:]}")
                counts[0 if expected else 1] += 1
    if counts != [11, 8]:
        raise SystemExit(f"unexpected corpus counts: {counts}")
    print("RAC CDDL: 11 shape-valid fixtures accepted; 8 legacy/extra-field shapes rejected. Lifetime negatives require semantic rejection.")


if __name__ == "__main__":
    main()
