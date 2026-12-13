#!/usr/bin/env python3
"""Validate the signed ADR-0151 fixture shapes with the Ruby CDDL oracle."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cddl-bin", help="override locked Ruby cddl executable")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    command = [args.cddl_bin] if args.cddl_bin else ["bundle", "exec", "cddl"]
    helper_spec = spec_from_file_location("reference_cddl", root / "dev/check-status-reference-cddl.py")
    if helper_spec is None or helper_spec.loader is None:
        raise RuntimeError("CDDL oracle helper unavailable")
    helper = module_from_spec(helper_spec)
    helper_spec.loader.exec_module(helper)

    corpus = root / "spec/vectors/nebula-withdrawals"
    positive = sorted((corpus / "positive").glob("*.cbor"))
    negative = sorted((corpus / "negative").glob("*.cbor"))
    if len(positive) != 2 or len(negative) != 10:
        raise SystemExit("Unexpected Nebula withdrawal witness count")
    cases = [(path, True) for path in positive]
    for path in negative:
        if path.stem == "noncanonical-key":
            continue  # Canonicality is checked by both runtime decoders.
        cases.append((path, path.stem != "unknown-key"))
    definitions = (root / "spec/cddl/admission/nebula-withdrawals.cddl").read_text()
    with tempfile.TemporaryDirectory(prefix="prudent-nebula-cddl-") as temporary:
        schema = Path(temporary) / "withdrawals.cddl"
        schema.write_text("root = signed-nebula-withdrawals\n" + definitions)
        counts = helper.check_cases(command, root, schema, cases)
        publisher = root / "spec/cddl/admission/site-root-pubkey.cddl"
        pin_counts = helper.check_cases(command, root, publisher, [(corpus / "publisher.cbor", True)])
    if counts != (10, 1) or pin_counts != (1, 0):
        raise SystemExit(f"Unexpected CDDL acceptance counts: {counts}, publisher {pin_counts}")
    print("Nebula withdrawal CDDL: publisher pin and 10 shape-valid envelopes accepted, one unknown-key shape rejected")


if __name__ == "__main__":
    main()
