#!/usr/bin/env python3
"""Exercise the real Rust example -> JSON log -> measurement CLI, without Docker.

Synthetic local keys/views only. This does not run or test upstream enforcement.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent
SITE = "did:web:site0.testbed"


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value) + "\n")
    temporary.replace(path)


def wait_for_row(process, path, predicate):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"example exited early: {process.returncode}")
        # Last line can be incomplete while the real process appends it.
        for line in path.read_bytes().splitlines(keepends=True):
            if line.endswith(b"\n"):
                row = json.loads(line)
                if predicate(row):
                    return row
        time.sleep(0.02)
    raise AssertionError("real example did not publish the expected observation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="prudent-example-observation-") as temporary:
        root = Path(temporary)
        logs = root / "logs"
        logs.mkdir()
        log = logs / "did_web_site0.testbed.log"
        config = root / "config.json"
        chaos = root / "chaos.json"
        decisions = root / "chaos.log"
        output = root / "output"
        # Exactly the mock-key convention of bootstrap.sh. Exclude lora.member:
        # radio key distribution is a separate fixture, not this measurement.
        member = {
            "thumbprint_hex": "01" * 32, "bucket_index": 1,
            "ed25519_hex": "01" * 32, "x25519_hex": "01" * 32,
            "mlkem_hex": "01" * 1184, "mldsa_hex": "01" * 1312,
            "capabilities": ["mesh.peer", "service.client"], "valid_until": 1_900_000_000_000,
        }
        write_json(config, {
            "site_did": SITE, "bucket_url": "https://site0.testbed/status/0.cbor",
            "bucket_size": 1024, "site_root_ed25519_seed": "10" * 32,
            "lora_group_id": [48] * 16, "meshcore_rng_seed": [32] * 32,
            "members": [member],
        })
        write_json(chaos, {"revoked_indices": []})
        with log.open("wb") as stdout, (root / "stderr.log").open("wb") as stderr:
            process = subprocess.Popen([
                str(args.daemon.resolve()), "--config", str(config), "--chaos", str(chaos),
                "--output-dir", str(output), "--tick-interval-secs", "1",
            ], stdout=stdout, stderr=stderr)
            try:
                first = wait_for_row(process, log, lambda row: row["active_members"] == 1)
                assert not first["revoked_this_tick"]
                assert not first.get("errors")
                decision = time.time_ns() // 1_000_000
                write_json(decisions, {"chaos_at_ms": decision, "kind": "revoke", "bucket_index": 1})
                write_json(chaos, {"revoked_indices": [1]})
                last = wait_for_row(process, log, lambda row: "01" * 32 in row["revoked_this_tick"])
                assert last["active_members"] == 0
                assert not last.get("errors")
                assert last["now_ms"] >= decision
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        environment = {
            **os.environ, "EXPECTED_SITES": SITE, "CHAOS_LOG": str(decisions),
            "SITE_LOGS_DIR": str(logs), "OUT_RECORDS": str(root / "records.jsonl"),
            "OUT_P95": str(root / "summary.json"), "P95_TARGET_MS": "60000",
        }
        subprocess.run(["bash", str(ROOT / "scripts/measure.sh")], env=environment, check=True)
        summary = json.loads((root / "summary.json").read_text())
        assert summary["observation_gate_pass"] and summary["expected_count"] == 1
        assert summary["sample_count"] == 1 and summary["agent_error_count"] == 0
        assert summary["enforcement"] == "not_measured"
        assert (output / "nebula" / ("01" * 32 + ".revoked.yaml")).exists()
        print("Real Rust example -> measurement CLI passed; upstream enforcement not measured")


if __name__ == "__main__":
    main()
