#!/usr/bin/env bash
# Demo 4 — one credential, four data planes.
#
# Runs the multi_agent_demo test in --ignored mode, then prints a
# friendly summary of what each agent emitted at tick 1 (admission)
# vs. tick 2 (revocation). Suitable for screen recording.
#
# Subprocess yggdrasild interop (feeds the emitted allowlist into a
# real yggdrasild v0.5 binary) lives in
# `crates/prudent-admission/tests/yggdrasil_e2e.rs` under its own
# `#[ignore]` gate, and runs automatically there if `yggdrasil` is on
# PATH. This script intentionally stays pure-Rust so it works without
# external dependencies; the install command for opt-in interop is
# printed at the end.

set -euo pipefail

cd "$(dirname "$0")/../.."

OUT=target/viz-output/four-planes

echo "==> Building + running multi_agent_demo …"
cargo test --release -p prudent-admission \
    --test multi_agent_demo \
    --features agent-nebula,agent-yggdrasil,agent-meshcore,agent-tor \
    -- --ignored --nocapture

if [[ ! -d "${OUT}" ]]; then
    echo "ERROR: expected artifacts under ${OUT}; did the test run?" >&2
    exit 1
fi

print_section() {
    local title="$1"
    echo
    echo "── ${title} ────────────────────────────────────────"
}

list_dir() {
    local dir="$1"
    if [[ ! -d "${dir}" ]]; then
        echo "  (missing: ${dir})"
        return
    fi
    (cd "${dir}" && find . -type f | sort | sed 's|^\./|  |')
}

print_section "TICK 1 — both members admitted"
echo "  Nebula:"
list_dir "${OUT}/tick1/nebula"
echo "  Yggdrasil:"
list_dir "${OUT}/tick1/yggdrasil"
echo "  MeshCore:"
list_dir "${OUT}/tick1/meshcore"
echo "  Tor:"
list_dir "${OUT}/tick1/tor"

print_section "TICK 2 — bravo revoked"
echo "  Nebula:"
list_dir "${OUT}/tick2/nebula"
echo "  Yggdrasil:"
list_dir "${OUT}/tick2/yggdrasil"
echo "  MeshCore:"
list_dir "${OUT}/tick2/meshcore"
echo "  Tor:"
list_dir "${OUT}/tick2/tor"

print_section "DIFF — what changed between ticks"
diff -rq "${OUT}/tick1" "${OUT}/tick2" || true

print_section "Inspecting Yggdrasil allowlist"
echo "  tick 1:"
sed 's/^/    /' "${OUT}/tick1/yggdrasil/allowed-peers.json" \
    | head -25
echo "  tick 2:"
sed 's/^/    /' "${OUT}/tick2/yggdrasil/allowed-peers.json" \
    | head -25

print_section "Optional: subprocess yggdrasild interop"
if command -v yggdrasil >/dev/null 2>&1; then
    YGG_VER="$(yggdrasil -version 2>&1 | head -1 || true)"
    echo "  yggdrasil binary on PATH: ${YGG_VER}"
    echo "  Run the integration test that spins two yggdrasild processes:"
    echo "      cargo test --release -p prudent-admission \\"
    echo "          --features agent-yggdrasil \\"
    echo "          --test yggdrasil_e2e \\"
    echo "          upstream_yggdrasil_accepts_allowlist -- --ignored --nocapture"
else
    cat <<'EOF'
  No `yggdrasil` binary found on PATH. To enable the subprocess interop
  case in yggdrasil_e2e.rs:

      # macOS
      brew install yggdrasil

      # Linux (Debian/Ubuntu) — see https://yggdrasil-network.github.io/installation.html
      sudo apt install yggdrasil

  Then re-run this script; the interop instructions above will print.
EOF
fi

print_section "DONE"
echo "  One VC issuance → four config artifacts at:"
echo "    ${OUT}"
