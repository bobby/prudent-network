#!/usr/bin/env python3
"""Validate actual protected-store values with the independent Ruby CDDL oracle.

Only local CBOR shape is checked here. Production tests separately exercise
signature/pin/ID provenance, accounting, transactions, crash and restart policy.
"""
import argparse
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cddl-bin", help="override locked Ruby cddl executable")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    command = [args.cddl_bin] if args.cddl_bin else ["bundle", "exec", "cddl"]
    corpus = root / "spec/vectors/status-history"
    for folder, expected, count in [("positive", True, 3), ("negative", False, 6)]:
        cases = sorted((corpus / folder).glob("*.cbor"))
        if len(cases) != count:
            raise SystemExit(f"Unexpected {folder} corpus size: {len(cases)}")
        for fixture in cases:
            result = subprocess.run(
                [*command, str(root / "spec/cddl/local/status-history.cddl"), "validate", str(fixture)],
                cwd=root / "dev/cddl-oracle", capture_output=True, text=True,
                check=False, timeout=60)
            if result.returncode not in (0, 1) or (result.returncode == 0) != expected:
                raise SystemExit(f"Unexpected local CDDL result: {fixture.name}\n{result.stdout[-2000:]}\n{result.stderr[-2000:]}")
    print("Local status history CDDL: 3 actual-store shapes accepted; 6 invalid shapes rejected")


if __name__ == "__main__":
    main()
