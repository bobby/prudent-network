# ADR-0068 — `prudent-meshd` daemon: config + key file + runtime surface

**Status:** Accepted
**Date:** 2026-05-26
**Author:** Bobby Calderwood

## Context

`prudent-meshd` is the production daemon entry point for Prudent Mesh — the binary that runs on every node, loads its member identity from disk, spawns the `TreeRunner`, and stays up. It first lands in service of the Demo 3 H1 hardware bench (two-Radxa HaLow + ping6 over the IPv6 ULA), but unlike the demo's cross-compile script and OpenWrt packaging, the daemon's **configuration schema, key file layout, signal semantics, and observability surface are sticky** — once published, they shape every Prudent Mesh deployment. Wire-format-grade discipline applies: the on-disk shapes have to be right the first time, because operators script around them.

The pre-existing Demo 3 plan called for "a minimal daemon" without locking these decisions. This ADR pins the six design questions raised in the planning conversation that produced this commit. Each was decided after walking through 2-3 alternatives with explicit tradeoffs; this ADR records the chosen answer + the alternative that came closest + the reason the chosen one won.

The ADR is `Accepted` ahead of any code so the implementation cannot drift from it without an explicit superseding ADR.

## Decisions

### 1. Config + key layout on disk: TOML config + four PEM key files

`/etc/prudent-mesh/config.toml` references a sibling `keys/` directory holding four PEM files, one per algorithm: `ed25519.pem`, `mldsa.pem`, `x25519.pem`, `mlkem.pem`. Each file `mode 0600`, `Zeroize` drop on parse, plaintext at rest. The TOML config additionally references three CBOR files for the public/signed wire artifacts the daemon needs at boot: Site root pubkey envelope, signed bootstrap list (ADR-0064), and the Member VC(s) for this node.

**Rationale.**

- PEM is the durable convention for private key material at rest. Operators expect to see PEM keyfiles; tooling (`openssl`, `ssh-keygen` derivative wrappers, configuration management) expects PEM.
- Splitting into four files lets each key rotate / zeroize independently. Single-multi-block PEM was the runner-up; rejected because rotation flexibility matters more than copy-atomicity, and grep-ability is genuinely useful when debugging key-loading failures.
- TOML for config (not JSON, not YAML, not CBOR) because it's the Rust-ecosystem standard, has comments + multi-line strings, and is human-editable. The signed CBOR artifacts stay CBOR — they're wire-format artifacts with hybrid signatures already, and re-encoding into TOML would break L5 byte-equality.

**Implementation resolution** (3-D.1, commit `4befbb3`): all four algorithms ship with standard PKCS#8 PEM (label `PRIVATE KEY`, algorithm distinguished by the OID inside the PKCS#8 structure per RFC 5958). Ed25519, ML-DSA-44, and ML-KEM-768 use their crates' native `EncodePrivateKey` / `DecodePrivateKey` impls (ed25519 via `pkcs8 0.10`, ml-dsa + ml-kem via `pkcs8 0.11`). X25519 is hand-encoded against RFC 8410 OID `1.3.101.110` because `x25519-dalek 2.0.1` does not expose a `pkcs8` feature. `ml-kem 0.3.2` does support PKCS#8 via its `pkcs8.rs` module (gated on both `pkcs8` AND `alloc` features — the workspace pin sets both). The "fallback PEM label `BEGIN PRUDENT ML-KEM-768 PRIVATE KEY`" path described in earlier drafts of this paragraph is unused and not part of the wire-format contract.

**`network_gid` derivation** (Wave C — Demo-3 post-3-D.2 cleanup pass): the daemon does **not** configure `network_gid` in TOML. The 40-bit RFC 4193 ULA prefix is the inner `network_gid` field of the operator's `bootstrap_list_path` file (`MESH_ROUTING §5.2`). `run_daemon` loads the bootstrap list before binding the QUIC endpoint and extracts the GID from there. Rationale: the operator already types the bootstrap path; typing the GID separately is duplicative, error-prone (a mismatch silently puts the daemon on the wrong network), and runs counter to L11's "make divergence impossible at the type/wire level rather than catching it at runtime."

Earlier 3-D.1 drafts of this ADR specified a hex-encoded `network_gid` TOML field with whitespace tolerance. That field is gone; Wave C removed the field plus its dedicated `decode_network_gid` + `hex_nibble` helpers + two error variants. The bootstrap list itself carries `network_gid` as a 5-byte `ByteString` (`spec/cddl/bootstrap/bootstrap-list.cddl`), so the wire-format presentation is independent of TOML.

In 3-D.2 the bootstrap file is currently a static unsigned `BootstrapList` (operator has fs-level trust); 3-D.3c will swap it to a `SignedBootstrapList` (ADR-0064) verified against trust anchors. Both shapes return the same inner `BootstrapList` to the daemon, so the GID extraction is unchanged across that switchover.

**`data_plane` selector** (3-D.3b.4 — data-plane wiring sub-batch): the daemon's TUN backend is selected explicitly at config-parse time via the `data_plane` field. Two values:

- `data_plane = "kernel"` (default; assumed when the field is absent) — production. The daemon opens a real `KernelTunDevice` at the L15-derived IPv6, bringing the interface up. Requires `CAP_NET_ADMIN` on Linux or root on macOS; on other platforms the daemon refuses to start with `DaemonError::UnsupportedPlatform`.
- `data_plane = "disabled"` — headless. The daemon uses `NoOpTunDevice`: outbound packets are discarded at the TUN boundary, no packets are ever received from the host. The mesh's control plane (peer discovery, root election, peer-table maintenance) still runs end-to-end; only IPv6 carriage is silenced. Used by the daemon-binary subprocess tests (CI lacks `CAP_NET_ADMIN`) and by operator diagnostic / staging deployments that want to observe control-plane behaviour without opening a real kernel interface.

The explicit selector — instead of silent fallback to NoOp on TUN-open failure — is ADR-0069 §5's "no silent 'daemon runs but ping6 fails'" rule: operators must opt into headless mode by name. A typo (`"kerbel"`) is a hard parse error rather than a silent fallback.

### 2. CLI surface: clap subcommands on one binary — `run` / `genkey` / `check-config`

The binary is one `cargo build` artifact, deployed as one OpenWrt opkg, with subcommands as the only interaction surface:

- `prudent-meshd run --config <path>` — the daemon entry point. Loads config, spawns `TreeRunner`, blocks on shutdown signal.
- `prudent-meshd genkey --out-dir <path> [--force]` — generates a fresh four-algorithm PEM keyset from `OsRng`-sourced 32-byte seed material. `--force` overwrites existing files.
- `prudent-meshd check-config <config-path>` — parses + validates the config without binding any sockets. Exits 0 on success, non-zero with discriminated stderr message on failure.

A fourth subcommand `stats --socket <path> <query>` queries the running daemon's counters over the UDS (see decision 6).

**Rationale.** One binary, one opkg, one init.d script. The keygen + config-check are admin-touched tasks the operator runs locally on the same Radxa as the running daemon; spawning a parallel `prudent-keygen` binary adds packaging surface for no operational gain. clap-derive subcommands are the idiomatic Rust pattern and what `prudent-sim`'s `prudent-fleet` already uses.

### 3. Signals: SIGTERM + SIGINT graceful shutdown; SIGHUP sanity-check reload

`SIGTERM` and `SIGINT` both trigger graceful shutdown:

1. Stop accepting new QUIC connections.
2. Drain in-flight connections (best-effort, bounded grace period — proposed 5 seconds, configurable in v1.1).
3. Run `Zeroize` drops on key material.
4. Exit 0.

`SIGHUP` triggers a **sanity-check reload** (Wave D — Demo-3 post-3-D.2 cleanup): the daemon re-reads its config + key set + bootstrap list and probes the existence of the trust-anchor files, logging `info!` on success and `warn!` on each failure. **The running endpoint is unaffected** — no certs are rebuilt, no sockets are rebound, no in-flight QUIC connections are disturbed. The point is to surface operator-introduced errors (typo'd path, corrupted CBOR, missing keyfile) loudly *before* the operator restarts the daemon and discovers the breakage the hard way. Reload failures are never fatal: the daemon stays up with its existing (working) state.

The full live-swap of re-verified trust anchors into the running `TreeRunner` is still out of scope until 3-D.3c, when the runner accept-loop + trust-anchor consumption surface lands. Earlier ADR drafts said "no SIGHUP at all in v1"; that posture was overcautious — a read-only sanity-check reload composes onto the eventual live-swap without locking us into any state-machine decisions, and the operator value at the v1.1 freeze (catching config typos without a restart-to-find-out) is real.

**Still explicitly NOT in v1:** `SIGUSR1` partial reload, `SIGUSR2` stats dump. Both deferrable to v1.1+ once operational experience says they're worth the engineering cost.

**Rationale.** Reload-without-restart is operationally nice but requires teaching `TreeRunner` to accept live config swaps without dropping in-flight QUIC connections or invalidating the AEM engine's per-peer state — a meaningful engineering surface. v1's deployment model is "edit config, restart daemon"; OpenWrt's procd + systemd both make restarts cheap. We can earn SIGHUP later if operators ask for it; we can't take it back if we ship it and have to maintain its invariants.

### 4. Trust anchors at boot: load from disk, no OID4VCI client in the daemon

The daemon reads three trust-relevant files at startup:

1. **Site root pubkey envelope** (path from config; CBOR per ADR-0001).
2. **Signed bootstrap list** (path from config; CBOR per ADR-0064).
3. **Member VC(s)** for this node (one or more paths from config; CBOR).

If any are missing or fail signature verification, the daemon refuses to start with a discriminated error pointing at the failed path.

**Explicitly NOT in v1:** the daemon contains no OID4VCI client. Provisioning (issuing a Member VC, copying it to the device) is a separate flow — manual scp, ansible, an admission-side helper, whatever fits the deployment. The daemon stays focused on the running-mesh-node responsibility.

**Rationale.** OID4VCI inside the daemon means an HTTP client + token-handling surface + a first-boot vs. steady-state code path divergence — all to remove one provisioning step. The provisioning step is rare (per-device, once) and easy to script; the runtime complexity is permanent. Wrong trade for v1. If/when we want truly hands-off zero-touch provisioning (e.g., factory-pre-flash + first-boot fetch), we revisit; the `--config` flag stays the same and a `pre-authorized-code = "..."` field gets added.

### 5. Network binding: IPv6-only `[::]:16384` default

The daemon defaults to `listen = "[::]:16384"` in TOML. IPv6-only — no IPv4 listener, no dual-stack. Port `16384` is in the IANA user range (49152–65535 is dynamic/private; 1024–49151 is registered; 16384 is currently unassigned in the registered range and well-known enough as a power-of-two to be memorable). Operator overrides via `listen = "[::]:<other>"` or by specifying a specific interface address.

**Explicitly NOT in v1:** dual-stack listening, IPv4-mapped-v6 acceptance, multi-listen on a list of addresses.

**Rationale.** Every Prudent Mesh address is an IPv6 ULA derived from the four-pubkey thumbprint per `PROTOCOLS §4.1` (the L15 binding). The mesh data plane is IPv6-only by spec. Binding to IPv4 only adds attack surface from sources that can never legitimately participate. If a future deployment needs IPv4 reachability for some specific reason (e.g., tunneling over an IPv4-only L3 link), it can be added through a v1.1 `listen_v4` field; the v1 default is the correct one and shouldn't be hedged.

### 6. Observability: `tracing` to stderr; counters via `stats` subcommand over a UDS

Two distinct surfaces:

1. **Logs.** `tracing` + `tracing-subscriber` writing to **stderr**, level controlled by the `RUST_LOG` environment variable (`EnvFilter::from_default_env()`). Default level `info`. systemd's journal and OpenWrt's procd both capture stderr into log streams, so operators see daemon output via `journalctl -u prudent-meshd` / `logread`.

2. **Counters.** A Unix domain socket at `stats_socket = "/tmp/prudent-meshd.sock"` (configurable). The daemon listens on this UDS and accepts line-based queries (`get aem_ticks_elapsed_total\n` → `1234\n`). The same binary's `stats` subcommand connects to it: `prudent-meshd stats --socket /tmp/prudent-meshd.sock get aem_ticks_elapsed_total`. Operators can also use `nc -U` directly for ad-hoc debugging.

**Explicitly NOT in v1:** HTTP server, Prometheus scrape endpoint, JSON-shaped output, structured event streaming. All are reasonable Phase 1 follow-ons; a Prometheus exporter that wraps the UDS is a particularly natural add.

**Rationale.**

- **stderr** is the Unix daemon convention. `tracing-subscriber` defaults to stderr; going stdout requires explicit override. Stderr leaves stdout open for future data-emitting subcommands (e.g., `prudent-meshd export <something>`). The 12-factor "logs on stdout" guideline is intended for ephemeral containers under platform-managed log aggregators; our deployment target is OpenWrt + bare-metal Linux daemons where stderr is durable convention.
- **UDS** for counters keeps the daemon's externally-reachable footprint at exactly one port (the QUIC listener from decision 5). No HTTP server, no extra port to firewall, no auth-on-metrics-endpoint design surface. Local-only by definition (filesystem permissions on the socket file are the access control).

## What this ADR rules out (v1)

| Punted | Reason | Possible re-evaluation |
|---|---|---|
| OID4VCI client in the daemon | Adds HTTP + token state for a once-per-device step | Phase 1 hands-off provisioning story |
| `SIGHUP` config reload | Requires live-swap support in `TreeRunner` | v1.1 if operators ask repeatedly |
| Prometheus scrape endpoint | Adds HTTP server + access-control surface | Phase 1 — natural wrapper over the UDS |
| Dual-stack IPv4+IPv6 listen | Attack surface for sources that can't be members | Only if a legitimate v4-tunnel use case appears |
| HTTP/REST admin API | Same surface arguments as Prometheus | Not planned; `nc -U` covers operator needs |
| Encrypted-at-rest keyfiles | Operator does FDE; passphrase-at-boot is operationally painful | If a deployment forbids FDE and demands per-key encryption |
| Daemon-managed VC renewal | Requires admission-side coordination + scheduling | Phase 1 with a separate `renew` subcommand or out-of-band cron |

## Consequences

- One new binary (`prudent-meshd`) + a new module tree (`prudent_mesh::daemon`) under the existing `prudent-mesh` crate. No new crate.
- Workspace `Cargo.toml` gains `pkcs8` feature flips on `ed25519-dalek`; `ml-dsa` already has it; `ml-kem` runs with `["zeroize", "pkcs8", "pem", "alloc"]`. `x25519-dalek 2.0.1` has no `pkcs8` feature, so X25519 is hand-encoded against RFC 8410 OID `1.3.101.110` using the `pkcs8 0.10` types re-exported from `ed25519-dalek`.
- New direct deps for `prudent-mesh` (all `daemon`-feature-gated): `clap`, `toml`, `serde`, `tracing-subscriber`, `getrandom 0.3`, `libc` (`umask` for the stats UDS).
- The TOML config schema and PEM keyfile layout become **wire-format-grade contracts** — changing them requires a superseding ADR + a migration path. Operators script around them.

## Related

- ADR-0001: cryptographic algorithm registry (the four algorithms whose private keys the daemon loads).
- ADR-0064: bootstrap signature verification (daemon reads the signed bootstrap list).
- ADR-0066: AEM production integration (daemon spawns the third tick task).
- ADR-0067: Phase 3F closeout (the production routing surface the daemon wraps).
- Lessons: L7 (per-field decode caps on TOML strings + Vecs), L10 (`Zeroize` on parsed keys), L11 (signature-verification failures are visible errors), L18 (no internal non-determinism in code on the madsim path — the daemon's `genkey` is the boundary where `OsRng` legitimately enters).
