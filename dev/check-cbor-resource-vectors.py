#!/usr/bin/env python3
"""Independent byte witness for ADR-0086's structural CBOR boundary vectors."""

from pathlib import Path
import struct


def main():
    root = Path(__file__).resolve().parent.parent
    vectors = root / "spec" / "vectors" / "parser"
    expected = {
        "positive/depth-32.cbor": b"\x81" * 32 + b"\x00",
        "negative/depth-33.cbor": b"\x81" * 33 + b"\x00",
        "negative/map-entries-16385.cbor": struct.pack(">BH", 0xB9, 16_385),
    }
    for name, data in expected.items():
        actual = (vectors / name).read_bytes()
        if actual != data:
            raise SystemExit(f"CBOR resource witness mismatch: {name}")
    print(f"CBOR resource witness: {len(expected)} vectors match independent bytes")


if __name__ == "__main__":
    main()
