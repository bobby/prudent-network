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
# would derive real keysets via `prudent_core::identity::derive_keyset_from_seed`
# in a small Rust bootstrap helper (~50 LoC). Documented in ADR-0029
# §"Bootstrap simplifications."

render_members() {
  local out=()
  for i in $(seq 0 $((NUM_MEMBERS - 1))); do
    local hex2
    hex2=$(printf '%02x' $((i % 256)))
    local thumbprint
    thumbprint=$(printf '%s' "${hex2}" | awk '{for(j=0;j<32;j++) printf "%s", $0}')
    local capabilities='["mesh.peer","mesh.gateway","service.client","lora.member","audit.read"]'
    out+=("$(jq -n \
      --arg t "$thumbprint" \
      --arg ed "$thumbprint" \
      --arg x "$(printf '%s' "${hex2}" | awk '{for(j=0;j<32;j++) printf "%s", $0}')" \
      --arg mlkem "$(printf '%s' "${hex2}" | awk '{for(j=0;j<1184;j++) printf "%s", $0}')" \
      --arg mldsa "$(printf '%s' "${hex2}" | awk '{for(j=0;j<1312;j++) printf "%s", $0}')" \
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
      }')")
  done
  printf '%s\n' "${out[@]}" | jq -s '.'
}

MEMBERS_JSON=$(render_members)

for s in $(seq 0 $((NUM_SITES - 1))); do
  site_dir="$CONFIGS_DIR/site$s"
  mkdir -p "$site_dir"
  # Each Site has a distinct site_root_ed25519_seed + meshcore_rng_seed
  # so per-Site outputs are distinct + reproducible.
  site_seed=$(printf '%02x' $((0x10 + s)) | awk '{for(j=0;j<32;j++) printf "%s", $0}')
  rng_seed=$(printf '%02x' $((0x20 + s)) | awk '{for(j=0;j<32;j++) printf "%s", $0}')
  group_id_dec=$(printf '[%s]' "$(seq -s, $((0x30 + s)) $((0x30 + s + 15)) | tr ',' '\n' | head -16 | tr '\n' ',' | sed 's/,$//')")

  jq -n \
    --arg site_did "did:web:site$s.testbed" \
    --arg bucket_url "https://site$s.testbed/status/0.cbor" \
    --argjson bucket_size "$BUCKET_SIZE" \
    --arg site_seed "$site_seed" \
    --arg rng_seed "$rng_seed" \
    --argjson members "$MEMBERS_JSON" \
    --argjson group_id "$group_id_dec" \
    '{
      site_did: $site_did,
      bucket_url: $bucket_url,
      bucket_size: $bucket_size,
      site_root_ed25519_seed: $site_seed,
      lora_group_id: $group_id | map(. % 256),
      meshcore_rng_seed: ($rng_seed | [scan(".{2}") | tonumber(16) // (. as $h | "0x\($h)" | tonumber)]),
      members: $members
    }' \
    > "$site_dir/config.json"
done

# Seed empty chaos file.
SHARED_DIR="$ROOT_DIR/.shared"
mkdir -p "$SHARED_DIR"
echo '{"revoked_indices": []}' > "$SHARED_DIR/chaos.json"

echo "bootstrap complete: $NUM_SITES Sites × $NUM_MEMBERS members."
echo "configs at: $CONFIGS_DIR/site{0..$((NUM_SITES-1))}/config.json"
echo "shared chaos at: $SHARED_DIR/chaos.json"
