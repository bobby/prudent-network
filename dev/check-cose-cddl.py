#!/usr/bin/env python3
"""Validate the actual COSE corpus against the ADR-0090 schema.

CDDL validates shapes, not canonical encodings or authentication. Rust/Go tests
cover those separately. All paths are repository-controlled public fixtures.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cddl-bin", default="cddl")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    definitions = (root / "spec/cddl/core/types.cddl").read_text() + "\n" + (
        root / "spec/cddl/core/cose.cddl"
    ).read_text()
    schemes = {
        "hybrid44": "hybrid_envelope_44",
        "hybrid65": "hybrid_envelope_65",
        "sign1": "ed25519_envelope",
    }
    cases = []
    for fixture in sorted((root / "spec/vectors/cose/positive").glob("*.cbor")):
        cases.append((fixture, fixture.name.split("-")[0], True))
    for fixture in sorted((root / "spec/vectors/cose/interop").glob("*.cbor")):
        cases.append((fixture, fixture.name.split("-")[1], True))
    for fixture in sorted((root / "spec/vectors/cose/negative").glob("*.cbor")):
        cases.append((fixture, "hybrid44", False))
    if len(cases) != 23:
        raise SystemExit(f"expected 23 COSE shape fixtures, found {len(cases)}")
    with tempfile.TemporaryDirectory(prefix="prudent-cose-cddl-") as temp:
        schemas = {}
        for scheme, entry in schemes.items():
            schema = Path(temp) / f"{scheme}.cddl"
            schema.write_text(f"root = {entry}\n" + definitions)
            schemas[scheme] = schema
        for fixture, scheme, accept in cases:
            result = subprocess.run(
                [args.cddl_bin, "--ci", "validate", "--cddl", str(schemas[scheme]), "--cbor", str(fixture)],
                capture_output=True, text=True, check=False,
            )
            if (result.returncode == 0) != accept:
                raise SystemExit(f"unexpected CDDL result: {fixture.relative_to(root)}\n{result.stdout}\n{result.stderr}")
            if not accept and result.returncode != 1:
                raise SystemExit(f"CDDL tool failure, not a schema rejection: {result.returncode}\n{result.stderr}")
    print("COSE CDDL: 17 positive shapes accepted; 6 negative shapes rejected")


if __name__ == "__main__":
    main()
