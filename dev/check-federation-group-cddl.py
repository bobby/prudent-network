#!/usr/bin/env python3
"""Independent CDDL validation of actual signed group payloads (ADR-0096).

Schema validity is separate from signature authentication, time and revocation.
The locked Ruby validator decodes the COSE payload with .cbor; no Rust or custom
extraction/parser code chooses the fields to validate.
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
    # COSE shape is independently checked by check-cose-cddl.py. This wrapper
    # makes the third bstr subject to the actual group claim schema as well.
    wrapper = "root = [bstr, {}, bstr .cbor federation_group_claim, [2*2 [bstr, {}, bstr]]]\n"
    definitions = (root / "spec/cddl/credentials/federation-group.cddl").read_text()
    command = [args.cddl_bin] if args.cddl_bin else ["bundle", "exec", "cddl"]
    corpus = root / "spec/vectors/credentials"
    positive = sorted((corpus / "positive").glob("federation-group-*.cbor"))
    if len(positive) != 5:
        raise SystemExit("expected exactly five locked positive group fixtures")
    # Expired is a well-formed claim: time rejection belongs to the verifier.
    cases = [(path, True) for path in positive]
    cases += [(corpus / "negative/expired-temporal-fg-001.cbor", True),
              (corpus / "negative/missing-status-ref-fg-001.cbor", False)]
    with tempfile.TemporaryDirectory(prefix="prudent-group-cddl-") as temp:
        schema = Path(temp) / "group.cddl"
        schema.write_text(wrapper + definitions)
        for fixture, accept in cases:
            result = subprocess.run([*command, str(schema), "validate", str(fixture)],
                cwd=root / "dev/cddl-oracle", capture_output=True, text=True,
                check=False, timeout=60)
            if result.returncode not in (0, 1) or (result.returncode == 0) != accept:
                raise SystemExit(f"Unexpected group CDDL result: {fixture}\n{result.stdout}\n{result.stderr}")
    print("Group CDDL: 6 well-formed signed payloads accepted; missing status reference rejected")


if __name__ == "__main__":
    main()
