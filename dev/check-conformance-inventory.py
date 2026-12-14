#!/usr/bin/env python3
"""Check the scope and open evidence in the Prudent conformance inventory."""

import argparse
from collections import Counter
from pathlib import Path
import tomllib

PILOT_SCOPES = {"shared", "admission", "nebula"}
OTHER_SCOPES = {"native mesh", "l2", "mls", "other consumers", "supporting evidence"}


def compare_inventory(label, listed, on_disk):
    counts = Counter(listed)
    return [
        *(f"Repeated {label} entry: {path}" for path, count in sorted(counts.items()) if count > 1),
        *(f"Unassigned {label}: {path}" for path in sorted(on_disk - counts.keys())),
        *(f"Missing {label}: {path}" for path in sorted(counts.keys() - on_disk)),
    ]


def check_inventory(root):
    spec = root / "spec"
    with (spec / "conformance-inventory.toml").open("rb") as stream:
        contracts = tomllib.load(stream)["contract"]

    schemas = {
        path.relative_to(spec).as_posix()
        for base, pattern in [("cddl", "*.cddl"), ("local", "*.sql")]
        for path in (spec / base).rglob(pattern)
    }
    corpora = {path.name for path in (spec / "vectors").iterdir() if path.is_dir()}
    errors = compare_inventory("schema", (path for row in contracts for path in row["schemas"]), schemas)
    errors += compare_inventory("corpus", (path for row in contracts for path in row["corpora"]), corpora)

    names = set()
    scopes = {row["scope"] for row in contracts}
    errors.extend(f"Missing pilot scope: {scope}" for scope in sorted(PILOT_SCOPES - scopes))
    for row in contracts:
        name, scope = row["name"], row["scope"]
        if name in names:
            errors.append(f"Repeated contract: {name}")
        names.add(name)
        if scope not in PILOT_SCOPES | OTHER_SCOPES:
            errors.append(f"{name}: unknown scope {scope!r}")
        if not row["evidence"]:
            errors.append(f"{name}: missing evidence references")
        for evidence in row["evidence"]:
            path = Path(evidence)
            if path.is_absolute() or ".." in path.parts or not (root / path).exists():
                errors.append(f"{name}: missing or invalid evidence path {evidence!r}")
    return contracts, schemas, corpora, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pilot-v1", action="store_true", help="require the pilot freeze inventory to be complete")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    contracts, schemas, corpora, errors = check_inventory(root)
    if args.pilot_v1:
        errors.extend(
            f"Pilot v1 evidence open for {row['name']}: {gap}"
            for row in contracts
            if row["scope"] in PILOT_SCOPES
            for gap in row["open"]
        )
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Inventoried {len(schemas)} schema files and {len(corpora)} vector corpora in {len(contracts)} contract groups.")


if __name__ == "__main__":
    main()
