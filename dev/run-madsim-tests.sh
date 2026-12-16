#!/usr/bin/env bash
# The pinned madsim Builder ignores MADSIM_TEST_NUM when determinism checking
# is enabled. Run each seed explicitly so ten seeds means ten checked seeds.
# Arguments are passed to cargo test. Defaults match the CI workspace lane.
# To reproduce one seed: MADSIM_TEST_SEED=7 MADSIM_TEST_NUM=1 dev/run-madsim-tests.sh
set -euo pipefail

first_seed="${MADSIM_TEST_SEED:-1}"
seed_count="${MADSIM_TEST_NUM:-10}"
# Bash arithmetic is signed. Bound the starting seed and count here rather
# than silently wrap; individual u64 seeds can still be run with cargo directly.
if [[ ! "$first_seed" =~ ^[0-9]{1,15}$ ]] ||
   [[ ! "$seed_count" =~ ^[0-9]{1,4}$ ]]; then
  echo 'Expected a decimal seed (at most 15 digits) and a seed count in 1..1000' >&2
  exit 2
fi
first_seed=$((10#$first_seed))
seed_count=$((10#$seed_count))
if (( seed_count < 1 || seed_count > 1000 )); then
  echo 'Seed count must be in 1..1000' >&2
  exit 2
fi

export RUSTFLAGS="${RUSTFLAGS:---cfg madsim}"
if [[ "$RUSTFLAGS" != *'--cfg madsim'* && "$RUSTFLAGS" != *'--cfg=madsim'* ]]; then
  echo 'RUSTFLAGS must enable cfg(madsim)' >&2
  exit 2
fi
export MADSIM_TEST_NUM=1
export MADSIM_TEST_CHECK_DETERMINISM=1
if (( $# == 0 )); then
  # Keep the signed status and disaster round restart tests in the same
  # seeded runs as the in-memory policy tests (ADR-0141, L18, L22).
  set -- --workspace --release --features prudent-mesh/group,prudent-admission/durable-status
fi

for (( offset=0; offset<seed_count; offset++ )); do
  export MADSIM_TEST_SEED=$((first_seed + offset))
  printf 'Checking madsim seed %s (%s/%s)\n' "$MADSIM_TEST_SEED" "$((offset + 1))" "$seed_count"
  if cargo test "$@"; then
    :
  else
    # Preserve the existing capture-madsim-regression.sh marker format.
    printf 'FAIL seed=0x%064x\n' "$MADSIM_TEST_SEED" >&2
    exit 1
  fi
done
