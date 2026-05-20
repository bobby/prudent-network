#!/usr/bin/env bash
# Phase 1C.5 federation-testbed bootstrap.
#
# Generates per-Site configs (configs/siteN/config.json) and an
# initial empty chaos.json on the shared volume. Run once before
# `docker compose up`.
#
# The configs share a 100-member roster (the same 100 members are
# registered with every Site so revocation propagation can be
# measured across all 5 Sites simultaneously). Each member's
# four-pubkey identity is derived from a deterministic seed so the
# bootstrap is reproducible.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIGS_DIR="$ROOT_DIR/configs"
mkdir -p "$CONFIGS_DIR"

NUM_SITES="${NUM_SITES:-5}"
NUM_MEMBERS="${NUM_MEMBERS:-100}"
BUCKET_SIZE="${BUCKET_SIZE:-1024}"

# Render the member roster. Each member's hex fields are filled
# deterministically from `<member_index>` so the testbed is byte-
# reproducible across operator machines.
#
# Phase 1C.5 simplification: the four pubkeys are mock-filled (all
# bytes = member_index), not real generated key material. This is
# enough to exercise the agents' projection paths since the agents
# treat the pubkeys as opaque byte sequences. A Phase 1D refinement
# would derive real keysets via
# `prudent_core::identity::derive_keyset_from_seed` in a small Rust
# bootstrap helper (~50 LoC). Documented in ADR-0029
# §"Bootstrap simplifications."

# Repeat hex byte `$1` n=$2 times → 2n-char hex string.
repeat_hex() {
  local b="$1" n="$2"
  printf "%${n}s" "" | tr ' ' 'X' | sed "s/X/$b/g"
}

# Build a JSON array of $1 repeated $2 times (integer values).
json_byte_array() {
  local val="$1" n="$2"
  local out="["
  local i=0
  while (( i < n )); do
    if (( i > 0 )); then out+=","; fi
    out+="$val"
    i=$((i + 1))
  done
  out+="]"
  printf '%s' "$out"
}

render_members() {
  local members_json="["
  local i=0
  while (( i < NUM_MEMBERS )); do
    if (( i > 0 )); then members_json+=","; fi
    local hex2
    hex2=$(printf '%02x' $((i % 256)))
    local thumbprint x25519 mlkem mldsa
    thumbprint=$(repeat_hex "$hex2" 32)   # 32 bytes = 64 hex chars
    x25519=$(repeat_hex "$hex2" 32)
    mlkem=$(repeat_hex "$hex2" 1184)
    mldsa=$(repeat_hex "$hex2" 1312)
    local capabilities='["mesh.peer","mesh.gateway","service.client","lora.member","audit.read"]'
    members_json+=$(jq -n \
      --arg t "$thumbprint" \
      --arg ed "$thumbprint" \
      --arg x "$x25519" \
      --arg mlkem "$mlkem" \
      --arg mldsa "$mldsa" \
      --argjson idx "$i" \
      --argjson caps "$capabilities" \
      '{
        thumbprint_hex: $t,
        bucket_index: $idx,
        ed25519_hex: $ed,
        x25519_hex: $x,
        mlkem_hex: $mlkem,
        mldsa_hex: $mldsa,
        capabilities: $caps,
        valid_until: 1900000000000
      }')
    i=$((i + 1))
  done
  members_json+="]"
  printf '%s' "$members_json"
}

MEMBERS_JSON=$(render_members)

s=0
while (( s < NUM_SITES )); do
  site_dir="$CONFIGS_DIR/site$s"
  mkdir -p "$site_dir"
  # Per-Site seeds: each Site's ed25519 + meshcore-rng seed is a fresh
  # all-bytes-equal-to-(0x10+s) / (0x20+s) value. Distinct per site,
  # reproducible across operator machines.
  site_seed_byte=$((0x10 + s))
  rng_seed_byte=$((0x20 + s))
  site_seed_hex=$(repeat_hex "$(printf '%02x' "$site_seed_byte")" 32)

  # `lora_group_id` is a `[u8; 16]` JSON array; the Rust daemon
  # deserialises directly. Each Site gets a distinct 16-byte stretch
  # starting at 0x30+s.
  group_id_arr="["
  k=0
  while (( k < 16 )); do
    if (( k > 0 )); then group_id_arr+=","; fi
    group_id_arr+=$(( (0x30 + s + k) % 256 ))
    k=$((k + 1))
  done
  group_id_arr+="]"

  # `meshcore_rng_seed` is a `[u8; 32]` JSON array. (The previous
  # `tonumber(16)` jq expression was invalid — `tonumber` is nullary
  # in jq. This shell builder is byte-explicit + jq-free.)
  rng_seed_arr=$(json_byte_array "$rng_seed_byte" 32)

  jq -n \
    --arg site_did "did:web:site$s.testbed" \
    --arg bucket_url "https://site$s.testbed/status/0.cbor" \
    --argjson bucket_size "$BUCKET_SIZE" \
    --arg site_seed "$site_seed_hex" \
    --argjson group_id "$group_id_arr" \
    --argjson rng_seed "$rng_seed_arr" \
    --argjson members "$MEMBERS_JSON" \
    '{
      site_did: $site_did,
      bucket_url: $bucket_url,
      bucket_size: $bucket_size,
      site_root_ed25519_seed: $site_seed,
      lora_group_id: $group_id,
      meshcore_rng_seed: $rng_seed,
      members: $members
    }' \
    > "$site_dir/config.json"
  s=$((s + 1))
done

# Seed empty chaos file in the shared dir (bind-mounted into every
# Site container at `/shared/`). Also clear any stale chaos.log /
# site-logs from a previous run so measure.sh doesn't re-process
# events from the prior gate.
SHARED_DIR="$ROOT_DIR/.shared"
mkdir -p "$SHARED_DIR" "$SHARED_DIR/site-logs"
echo '{"revoked_indices": []}' > "$SHARED_DIR/chaos.json"
: > "$SHARED_DIR/chaos.log"
rm -f "$SHARED_DIR/site-logs"/*.log 2>/dev/null || true
rm -f "$SHARED_DIR/measurements.jsonl" "$SHARED_DIR/p95.json" 2>/dev/null || true

echo "bootstrap complete: $NUM_SITES Sites × $NUM_MEMBERS members."
echo "configs at: $CONFIGS_DIR/site{0..$((NUM_SITES-1))}/config.json"
echo "shared chaos at: $SHARED_DIR/chaos.json"
echo "site-logs target at: $SHARED_DIR/site-logs/"
