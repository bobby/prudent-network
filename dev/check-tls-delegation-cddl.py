#!/usr/bin/env python3
"""Independent CDDL shape oracle for ADR-0108, not live TLS authentication.

Rust/Go separately check canonical CBOR, signatures, expected bindings and time.
CDDL cannot authenticate external AAD, compare interval endpoints or evaluate
the receiver's identity/network expectation. Two noncanonical payload witnesses
are deliberately left to the strict parsers rather than a permissive CDDL reader.
"""
import argparse
from pathlib import Path
from importlib.util import module_from_spec, spec_from_file_location
import tempfile

helper_spec = spec_from_file_location("prudent_reference_cddl", Path(__file__).with_name("check-status-reference-cddl.py"))
if helper_spec is None or helper_spec.loader is None:
    raise RuntimeError("CDDL oracle helper unavailable")
helper = module_from_spec(helper_spec)
helper_spec.loader.exec_module(helper)
check_cases = helper.check_cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cddl-bin")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    command = [args.cddl_bin] if args.cddl_bin else ["bundle", "exec", "cddl"]
    corpus = root / "spec/vectors/tls-delegation"
    positives = sorted((corpus / "positive").glob("*.cbor"))
    negatives = sorted((corpus / "negative").glob("*.cbor"))
    if len(positives) != 4 or len(negatives) != 28:
        raise SystemExit("Unexpected TLS delegation corpus size")
    shape_valid = {
        "other-tls-key", "other-subject", "other-network", "other-address",
        "other-start", "other-end", "wrong-purpose", "ed-corrupt", "ml-corrupt",
        "empty-interval", "reversed-interval",
    }
    cases = [(path, True) for path in positives]
    cases += [(path, path.stem in shape_valid) for path in negatives
              if path.stem not in {"noncanonical-uint", "duplicate-key"}]
    with tempfile.TemporaryDirectory(prefix="prudent-tls-cddl-") as temp:
        schema = Path(temp) / "tls-delegation.cddl"
        schema.write_text(
            "root = [bstr, {}, bstr .cbor tls-key-delegation, [2*2 [bstr, {}, bstr]]]\n"
            + (root / "spec/cddl/tls/key-delegation.cddl").read_text())
        counts = check_cases(command, root, schema, cases)
    if counts != (15, 15):
        raise SystemExit(f"Unexpected TLS CDDL counts: {counts}")
    print("TLS delegation CDDL: 15 shape-valid accepted, 15 invalid rejected; canonicality, signatures, binding and interval order checked by Rust/Go")


if __name__ == "__main__":
    main()
