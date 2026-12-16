"""Generate synthetic, packaging-only inputs for the mobile build checks."""

import json
from pathlib import Path
import sys

from pack_profile import KEY_SIZES, SIZE_BOUNDS


def write_fixture(directory):
    directory.mkdir()
    metadata = {
        "issuer_did": "did:web:pilot.example",
        "issuer_url": "https://pilot.example/enroll/",
        "required_capability": "mesh.peer",
        "status_max_age_ms": 30000,
        "status_history_id": "11" * 32,
        "log_origin": "log.example/pilot",
        "log_verifier_key": "packaging-fixture",
        "log_tiles_url": "https://log.example/pilot/",
    }
    (directory / "site.json").write_text(json.dumps(metadata))
    for name, size in KEY_SIZES.items():
        (directory / name).write_bytes(bytes(size))
    for name in SIZE_BOUNDS.keys() - {"site.json"}:
        (directory / name).write_bytes(b"packaging fixture")


if __name__ == "__main__":
    write_fixture(Path(sys.argv[1]))
