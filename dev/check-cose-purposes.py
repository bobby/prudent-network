#!/usr/bin/env python3
"""Check the closed COSE purpose map and independently encode RFC 9052 inputs."""

import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "spec/vectors/cose"
PAYLOAD = b"public COSE purpose witness\0\xff"
SITE = b"did:web:site.example"
BINDINGS = {
    "empty": b"",
    "network-gid": bytes(range(5)),
    "public-directory-site": b"prudent-public-bootstrap-v1\0" + SITE,
    "group-id": bytes(range(16)),
    "deployment": bytes(range(32)),
    "deployment-member": bytes(range(64)),
    "enrollment-audience-device-issuer": bytes(range(96)),
    "did-site-root": bytes(range(64)),
    "status-catalogue": bytes(range(64)),
    "meshcore-site-group-device-rotation": bytes(range(112)),
    "disaster-deployment": bytes(range(133)),
    "root-scope": bytes(range(32)),
}
SCOPES = {"admission", "nebula", "native mesh", "l2", "other consumers"}


def bytestring(value):
    size = len(value)
    if size < 24:
        return bytes([0x40 | size]) + value
    return bytes([0x58, size]) + value


def inputs(purpose, profile, binding):
    purpose = purpose.encode("ascii")
    aad = b"prudent-cose-v1\0" + len(purpose).to_bytes(8, "big") + purpose
    aad += len(binding).to_bytes(8, "big") + binding
    content_type = b'\x03\x78\x18application/octet-stream'
    algorithm_ed25519 = b"\x01\x32"
    if profile == "sign1":
        protected = bytestring(b"\xa2" + algorithm_ed25519 + content_type)
        ed = b"\x84\x6aSignature1" + protected + bytestring(aad) + bytestring(PAYLOAD)
        return ed.hex(), "-"
    body = bytestring(b"\xa1" + content_type)
    rest = bytestring(aad) + bytestring(PAYLOAD)
    prefix = b"\x85\x69Signature" + body
    ed = prefix + bytestring(b"\xa1" + algorithm_ed25519) + rest
    ml = prefix + bytestring(b"\xa1\x01\x38\x2f") + rest
    return ed.hex(), ml.hex()


def witness():
    registry = (ROOT / "PROTOCOLS.md").read_text().split("The purpose registry is closed:", 1)[1]
    registry = set(re.findall(r"^\| [^\n]+? \| `([a-z0-9-]+)` \|$", registry.split("**TLS delegation", 1)[0], re.M))
    rust = (ROOT / "crates/prudent-core/src/codec/cose_context.rs").read_text()
    labels = set(re.findall(r'Self::\w+ => b"([a-z0-9-]+)",', rust))
    go = (ROOT / "crates/reference-impl-go/cose/profile.go").read_text()
    go_registry = go.split("switch purpose {", 1)[1].split("default:", 1)[0]
    if registry != labels or registry != set(re.findall(r'"([a-z0-9-]+)"', go_registry)):
        raise SystemExit("COSE purpose registries differ across the specification, Rust and Go")

    lines = ["# purpose\tprofile\tbinding\taad_binding_hex\ted_sig_structure_hex\tml_sig_structure_hex\n"]
    seen = set()
    for line in (CORPUS / "purposes.tsv").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        purpose, profile, binding_name, scope, evidence = line.split("\t")
        pair = (purpose, binding_name)
        path = Path(evidence)
        if (
            pair in seen
            or profile not in {"sign1", "hybrid44"}
            or binding_name not in BINDINGS
            or scope not in SCOPES
            or path.is_absolute()
            or ".." in path.parts
            or not (ROOT / path).exists()
        ):
            raise SystemExit(f"Invalid COSE purpose evidence row: {line}")
        seen.add(pair)
        binding = BINDINGS[binding_name]
        ed, ml = inputs(purpose, profile, binding)
        lines.append(f"{purpose}\t{profile}\t{binding_name}\t{binding.hex() or '-'}\t{ed}\t{ml}\n")
    mapped = {purpose for purpose, _ in seen}
    if mapped != registry:
        raise SystemExit(f"COSE purpose evidence differs from the registry: {sorted(mapped ^ registry)}")
    return "".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--regenerate", action="store_true")
    args = parser.parse_args()
    path = CORPUS / "purpose-inputs.tsv"
    expected = witness()
    if args.regenerate:
        path.write_text(expected)
    elif path.read_text() != expected:
        raise SystemExit("COSE purpose signing input drifted")
    print("Checked complete COSE purpose evidence and independent RFC 9052 signing inputs.")


if __name__ == "__main__":
    main()
