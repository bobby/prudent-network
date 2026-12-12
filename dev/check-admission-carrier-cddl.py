#!/usr/bin/env python3
"""Independent CDDL validation of ADR-0097 carrier shapes.

CDDL does not establish authentication or aggregate serialized-byte budgets.
Rust's production carrier tests cover those separate checks.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cddl-bin", help="override locked Ruby cddl executable")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    command = [args.cddl_bin] if args.cddl_bin else ["bundle", "exec", "cddl"]
    corpus = root / "spec/vectors/admission-carriers"
    schemas = {
        "vc-presentation": "spec/cddl/trust/vc-presentation.cddl",
        "vc-result": "spec/cddl/trust/vc-result.cddl",
        "signed-bootstrap": "spec/cddl/bootstrap/signed-bootstrap-list.cddl",
    }
    checked = {True: 0, False: 0}
    with tempfile.TemporaryDirectory(prefix="prudent-carrier-cddl-") as temp:
        for prefix, definition in schemas.items():
            schema = Path(temp) / (prefix + ".cddl")
            rule = "signed-bootstrap-list" if prefix == "signed-bootstrap" else prefix
            schema.write_text(f"root = {rule}\n" + (root / definition).read_text())
            for kind, accept in (("positive", True), ("negative", False)):
                for fixture in sorted((corpus / kind).glob(prefix + "-*.cbor")):
                    result = subprocess.run([*command, str(schema), "validate", str(fixture)],
                        cwd=root / "dev/cddl-oracle", capture_output=True, text=True,
                        check=False, timeout=60)
                    if result.returncode not in (0, 1) or (result.returncode == 0) != accept:
                        raise SystemExit(f"Unexpected carrier CDDL result: {fixture.name}\n{result.stdout[-3000:]}\n{result.stderr[-3000:]}")
                    checked[accept] += 1
    if checked != {True: 4, False: 23}:
        raise SystemExit(f"Unexpected carrier corpus count: {checked}")
    print("Carrier CDDL: 4 positive shapes accepted; 23 negative shapes rejected")


if __name__ == "__main__":
    main()
