# ADR-0072 — `prudent-meshd` daemon track close-out (3-D.0 → 3-D.3c)

**Status:** Accepted
**Date:** 2026-05-29
**Author:** Bobby Calderwood

## Context

The `prudent-meshd` daemon track turns the `prudent-mesh` library — the
`TreeRunner`, the QUIC `PeerEndpoint`, the data-plane forwarder, the
admission-integrated trust modes — into a production binary that an
operator installs on a node, points at a config file, and leaves
running. It is the software substrate for the Demo-3 H1 hardware bench
(two HaLow radios + `ping6` over the IPv6 ULA), and unlike the demo's
cross-compile / OpenWrt packaging, the daemon's **on-disk config
schema, key file layout, signal semantics, and observability surface
are sticky** — once published, operators script around them, so they
got wire-format-grade discipline up front.

The track was planned and executed across four ADRs under the L24
stop-and-report cadence:

- **ADR-0068** — config + PEM key file layout + signal/stats/runtime
  surface (the sticky on-disk contracts).
- **ADR-0069** — production runtime design: how `run_runtime` wires the
  `TreeRunner` ↔ QUIC accept/connect loops ↔ data-plane forwarder, and
  the 3-D.3a/b/c sub-batch plan.
- **ADR-0070** — the `PeerDelivery` trait + synchronous outbound
  dispatch (decouples the runner's send path from the sim transport).
- **ADR-0071** — the `SiteRootPubkey` on-disk wire format (the
  operator-installed trust anchor the admission gate verifies against).

This ADR closes the track: it records what shipped across the
sub-batches, the known limitations carried forward, the CI-red episode
that the track's completion surfaced (and its repair), and the gate
disposition now that `main` is green again.

## What the daemon track shipped

### 3-D.0 / 3-D.1 — config + key files (ADR-0068; `8e680df`, `4befbb3`)

`crates/prudent-mesh/src/daemon/{config,keyfile}.rs` (feature
`daemon`). TOML config at `/etc/prudent-mesh/config.toml` referencing a
sibling `keys/` dir with four PKCS#8 PEM files (Ed25519, ML-DSA-44,
X25519, ML-KEM-768), each `mode 0600` with `Zeroize`-on-drop parse, and
three CBOR artifacts (Site root pubkey, signed bootstrap list, member
VC(s)). `network_gid` is **not** a TOML field — it is read from the
inner `network_gid` of the bootstrap list (Wave C), so the operator
cannot put the daemon on the wrong network by mistyping a duplicated
field. The `data_plane = "kernel" | "disabled"` selector is explicit at
parse time — no silent fallback to a no-op TUN on open failure.

### 3-D.2 — binary + signals + stats + SIGHUP reload (`33f0527`, `e6b4358`)

`crates/prudent-mesh/src/bin/prudent-meshd.rs` + `daemon/{signals,
stats}.rs`. The binary loads config + keys + bootstrap list, binds the
QUIC endpoint, and stays up. A Unix-domain-socket `stats` surface
exposes the metrics registry. `SIGHUP` triggers a **sanity-check
reload**: re-read config + key set + bootstrap list and probe the
trust-anchor files, logging `info!`/`warn!` per outcome, but the
running endpoint is untouched — reload failures are never fatal. The
point is to surface operator-introduced errors (typo'd path, corrupt
CBOR) loudly *before* a restart discovers them the hard way.

### 3-D.3a — production runtime glue (ADR-0069; `1d2fe45` → `b3602fc`)

`daemon/runtime.rs` `run_runtime`. The production task graph: an accept
loop (one tokio task), a bootstrap connect loop (≤32 concurrent, 5 s
timeout, 60 s ± 10 s jitter retry), one inbound task per peer, and the
`TreeRunner` itself. `QuicDelivery` + the dual-indexed `QuicPeerLinks`
registry (thumbprint **and** IPv6) back the `PeerDelivery` trait
(ADR-0070). mTLS so the accept loop can recover peer identity from the
client cert. Shutdown ordering: endpoint close → inbound tasks return →
registry deregister → broadcast shutdown → runner last, with a 5 s join
budget.

### 3-D.3b — TUN + forwarder; `ping6` works (`472a078` → `736e3e0`)

`DirectPeersNextHopTable` live-reads `QuicPeerLinks`; `run_runtime`
becomes generic over `Arc<T: TunDevice>` and spawns `outbound_loop`;
`peer_inbound_task` wraps `inbound_loop_for_connection` so received Data
frames write to the local TUN (`Local`) or relay to the next-hop peer
(`Forward`). The binary opens a real `KernelTunDevice` at the
L15-derived IPv6. **Gate:** two daemons exchange bidirectional `ping6`
end-to-end over `MemoryTunDevice` (`tests/runtime_ping6.rs`).

### 3-D.3c — admission gate on the daemon path (ADR-0071; `eab2bfb` → `10adc18`)

The `SiteRootPubkey` on-disk format (ADR-0071) + daemon loaders for the
Site root, the member VC(s), and the admission `Verifier`. `run_daemon`
wires `TrustMode::AdmissionGated` into `PeerEndpoint::bind`; the inbound
task runs `vc_negotiate` post-handshake, **pre-PeerUp**, so a peer with
a bad/revoked/wrong-scope VC is rejected before it registers. Per-variant
failure counters (below). **Gate:** two-daemon admission e2e — good-VC
peer connects and pings; wrong-scope VC is rejected at the gate, the
connection closes cleanly with a named code, and no peer registers
(`tests/runtime_admission_e2e.rs`).

### Cross-cutting surface

- **15 `production_*` counters** (L11/L28, dedicated per failure mode):
  `production_accept_loop_iterations_total`,
  `production_peer_connected_total` / `…_disconnected_total`,
  `production_bootstrap_connect_attempts_total` / `…_failures_total`,
  `production_runner_mailbox_full_total`,
  `production_peer_down_send_failed_total`,
  `production_envelope_encode_failed_total`,
  `production_nonce_mint_rng_failures_total`,
  `production_per_peer_outbound_loop_errors_total`, and six per-variant
  `production_vc_negotiation_*_total`
  (`peer_rejected` / `peer_vc_invalid` / `stream_failed` / `timeout` /
  `codec_failed` / `connection_closed`).
- **17 daemon integration tests** across eight files
  (`runtime_accept_loop`, `runtime_bootstrap_loop`, `runtime_outbound_loop`,
  `runtime_quic_delivery`, `runtime_ping6`, `runtime_two_daemons`,
  `runtime_admission_e2e`, `daemon_sighup_reload`), gated
  `#![cfg(all(unix, feature = "daemon", not(madsim)))]`.

## Known limitations (carried forward)

- **The `daemon` runtime is `#[cfg(not(madsim))]`.** It binds real Unix
  I/O and mints production nonces with an internal `getrandom::fill`
  (`mint_nonce`), so it is excluded from the L18/ADR-0009 determinism
  lane by construction. The madsim-exercised `TreeRunner` tests feed a
  seeded `NonceMaterial` instead. Routing the daemon's nonce source
  through a swappable trait (cf. `Clock`) is the prerequisite to ever
  relaxing this gate — see the rationale now pinned at `daemon::mod` and
  the `mint_nonce` call site (`bce724d`).
- **No second-implementation (Go) coverage of the daemon.** The daemon
  is a Rust-only runtime around wire types that the Go conformance suite
  already byte-checks; the daemon process itself is not part of the
  two-implementation gate.
- **`ping6` e2e runs over `MemoryTunDevice`, not a kernel TUN, in CI.**
  CI lacks `CAP_NET_ADMIN`; the kernel-TUN path is exercised by the
  binary on the H1 bench, not in the per-PR lanes.
- **AEM reconciler diff extraction remains OPEN** (ROADMAP §4.3,
  unchanged by this track): production AEM exchanges frames but does not
  yet merge memberships through the reconcilers.

## The CI-red episode and its repair

Completing the daemon track surfaced that the **`Rust` CI workflow had
been red on `main` since 2026-05-22** (last green `4ad29610`) — roughly
a week and eight commits, across the daemon track *and* Phase 3F, while
every sub-phase ADR claimed "gate met." The gates had been validated
with a local `cargo test` under each sub-phase's active feature set,
which is structurally blind to most of the CI matrix: feature-gated
modules (`#[cfg(feature = "daemon")]`) never compile under a
default-feature local run, cfg-gated test files (`#![cfg(madsim)]`)
never run, and `fmt` / `doc` / `cddl` are not `cargo test` at all.

Seven independent breakages had accumulated, each masking the next (a
test-target compile error stops cargo before later targets are reached):

1. `fmt` — daemon module + a few core files never `rustfmt`'d.
2. `cddl compile-cddl` — `0xNN` frame-tag literals read as "Invalid
   hexfloat"; converted to decimal in `datagram.cddl`.
3. `cargo doc` (`-D warnings`) — ~19 broken intra-doc links.
4. madsim — `bootstrap_sim.rs` set non-existent struct fields.
5. `no-default` — `scale_100_node_ring` 60 s budget too tight on the
   2-core CI runner after the 3F AEM per-actor overhead; ceiling → 180 s.
6. madsim — `soak_1k_node.rs` `const`-eval of `option_env!().and_then()`
   (E0015); converted to helper fns.
7. tokio — `runtime_ping6` asserted delivery-lagged data-plane counters
   synchronously (a test/instrumentation race, not a product bug); now
   polled with a deadline (+ two latent siblings hardened).

An eighth, deeper gap was found while verifying the repair: the clippy
lane ran with **default** features, so daemon-gated lints were checked by
no lane at all — fixed by running clippy `--all-features` and clearing
four latent violations.

Repaired across two PRs: **#1** (`ae07b3b`, the seven breakages) and
**#2** (`bce724d`, the clippy lane + L22 sharpen + daemon `not(madsim)`
rationale). Both confirmed green on the full CI matrix before merge.

## Gate disposition

| Gate | Result |
|------|--------|
| `cargo fmt --all -- --check` | ✅ Clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | ✅ Clean |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features` | ✅ Clean |
| `cargo test --workspace --release --all-features` (tokio) | ✅ Pass |
| `cargo test --workspace --no-default-features` | ✅ Pass |
| `RUSTFLAGS="--cfg madsim" cargo test --workspace --release` | ✅ Pass |
| `cddl compile-cddl` over `spec/cddl/**` | ✅ Pass |
| 17 daemon integration tests (`--features daemon,admission-trust,admission-bootstrap`) | ✅ Pass |
| `Rust` workflow on `main` | ✅ Green at `bce724d` (first green since 2026-05-22) |

## Lessons applied

- **L1 / L3 (CDDL-first, explicit `ByteString`)** — the `SiteRootPubkey`
  on-disk format (ADR-0071) is CDDL-specified with per-pubkey
  `bstr .size` fields before the Rust type.
- **L4 / L15 / L25 (hybrid sigs, cross-binding, domain separation)** —
  the admission gate verifies the member VC's hybrid `COSE_Sign` and
  derives the peer's expected IPv6 from the same four-pubkey thumbprint
  the VC subject carries; the bootstrap signer path reuses the same
  length-prefixed signing discipline.
- **L7 (size caps)** — every adversary-decoded field in the config /
  key file / trust-anchor loaders is capped at the decode boundary with
  a discriminated `DaemonError` variant.
- **L11 / L28 (visible, dedicated failure counters)** — 15 `production_*`
  counters, one per failure mode (six per-variant for VC negotiation
  alone); no differential-only or absence-of-increment signals.
- **L18 / L26 (determinism)** — the daemon's internal-RNG nonce mint is
  quarantined behind the `not(madsim)` gate; the determinism lane only
  ever sees caller-supplied `NonceMaterial`. Rationale now explicit at
  the gate and the call site.
- **L22 (feature-unification blind spot, *sharpened by this track*)** —
  the week of red CI is the cost that drove the L22 sharpening: a
  per-sub-phase "gate met" claim must run the actual CI lane set, not a
  default-feature local proxy; a CI-repair's deliverable is the
  confirmed-green run. The clippy lane now runs `--all-features` so
  feature-gated lints are covered.
- **L24 (stop-and-report)** — each sub-batch landed as its own commit
  with a review-followup before the next; this ADR is the track-level
  close-out.
- **L27 (negative invariants)** — every daemon e2e asserts the quiet
  paths stay quiet (no encode failures, no forwarding drops, no
  malformed-data counts, no spurious VC-negotiation failure ticks on the
  happy path).

## What the daemon track does not do

- It does not add a new session protocol over QUIC (ADR-0047 stands —
  applications see a normal IPv6 interface).
- It does not change the L15 binding, the wire formats, or any
  protocol-level behaviour — it is runtime glue + on-disk config around
  the existing `prudent-mesh` library.
- It does not bring the daemon process into the two-implementation
  byte-equality gate (the wire types it loads are already covered there;
  the process is not).
- It does not close the AEM reconciler-diff-extraction OPEN item.

## References

- ADR-0068 — daemon config + key file + runtime surface
- ADR-0069 — production runtime: `TreeRunner` ↔ QUIC ↔ data plane
- ADR-0070 — `PeerDelivery` trait + synchronous outbound
- ADR-0071 — `SiteRootPubkey` on-disk wire format
- ADR-0067 — Phase 3F close-out (the production AEM surface the daemon wraps)
- ADR-0059 / ADR-0063 — admission-integrated trust modes (consumed by 3-D.3c)
- ADR-0064 — signed bootstrap list (consumed by the daemon's bootstrap loader)
- ROADMAP §2 L22 (sharpened), L24 — the CI-lane + cadence discipline
- ROADMAP §7.1 — Phase 3 sub-phase index (3F + 3-D entries added alongside this ADR)
