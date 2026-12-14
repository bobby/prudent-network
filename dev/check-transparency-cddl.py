#!/usr/bin/env python3
"""Check the locked ADR-0091 bundle shape corpus. Crypto checks are separate."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cddl-bin", help="Ruby cddl executable override; default uses locked bundle in dev/cddl-oracle")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    definitions = "\n".join((root / path).read_text() for path in (
        "spec/cddl/core/types.cddl", "spec/cddl/core/cose.cddl",
        "spec/cddl/credentials/transparency-bundle.cddl"))
    command = [args.cddl_bin] if args.cddl_bin else ["bundle", "exec", "cddl"]
    corpus = root / "spec/vectors/transparency"
    cases = [(corpus / f"positive/{name}.cbor", True) for name in ("rust-logged44", "rust-logged44-two-leaf")]
    cases.append((root / "spec/vectors/oid4vci-enrollment/logged-member.cbor", True))
    cases += [(corpus / f"negative/{name}.cbor", False) for name in (
        "missing-receipt", "bare-cose", "single-leg", "proof-too-long")]
    with tempfile.TemporaryDirectory(prefix="prudent-transparency-cddl-") as temp:
        schema = Path(temp) / "bundle.cddl"
        schema.write_text("root = logged_hybrid44\n" + definitions)
        for fixture, accept in cases:
            result = subprocess.run([*command, str(schema), "validate", str(fixture)],
                cwd=root / "dev/cddl-oracle", capture_output=True, text=True, check=False)
            if (result.returncode == 0) != accept or result.returncode not in (0, 1):
                raise SystemExit(f"Unexpected CDDL result: {fixture}\n{result.stdout}\n{result.stderr}")
    print("Transparency CDDL: 3 positive bundles accepted; 4 negative shapes rejected")


if __name__ == "__main__":
    main()
