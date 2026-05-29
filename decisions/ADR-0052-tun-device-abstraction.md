# ADR-0052 — `prudent_mesh::tun` device abstraction (Phase 2C.5)

**Status:** Accepted — crate choice (`tappers`) **superseded by ADR-0073** (`tun-rs`); trait shape + test posture remain in force
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0047 (Yggdrasil-class IP overlay), ADR-0048 (inter-peer framing — IPv6 header floor), ADR-0051 (`quinn` glue); `MESH_ROUTING.md §4.4` (user-facing IPv6 interface); ADR-0001 (license + dependency baseline — `tun` 0.7+ is WTFPL, outside the allowlist); lessons **L7** (size caps), **L11** (discriminated outcomes), **L18** / **L26** (no internal non-determinism)

## Context

`MESH_ROUTING.md §4.4` mandates a user-facing IPv6 interface backed by a TUN device. Outbound flow: apps write IPv6 packets via the kernel socket API, the kernel routes them to the TUN device, the mesh runtime reads them, extracts the destination address, reverse-derives the peer thumbprint via [`PeerTable::find_by_address`](crate::peer::PeerTable::find_by_address) (Phase 2C.1, ADR-0048), runs the §3.5 forwarding decision, and encapsulates over the §4.1 QUIC datagram channel (Phase 2C.4, ADR-0051). Inbound flow: incoming `Data` frame → forwarding decision → if `Local` write to TUN.

Phase 2C.5's scope is the TUN device layer — a uniform async surface across the production OS impls (Linux, macOS) and a test impl that lets the future 2C.7 forwarder integration be exercised under unprivileged CI.

Three decisions needed an ADR record: (a) which TUN-device crate to depend on, given the license-allowlist constraint; (b) what trait shape; (c) what test posture.

## Decision

### Crate: `tappers 0.4` (MIT OR Apache-2.0)

The mainstream `tun` crate (0.7 / 0.8, including the `rust-tun` repo) is WTFPL-licensed. WTFPL is not on the `deny.toml` allowlist (ADR-0001 baseline), and adding it would require an explicit baseline change — not justifiable when a license-compatible alternative ships the same surface. The two candidates we evaluated:

- **`tun-rs 2.x`** — Apache-2.0; fork of the upstream `rust-tun` repo with active maintenance. Compatible.
- **`tappers 0.4`** — MIT OR Apache-2.0 from the pkts-rs org; cross-platform (Linux + macOS + iOS + FreeBSD + Solaris + Windows-wintun); native tokio support (`AsyncTun::send` / `recv`); cleaner API surface than the `tun` family. We picked this one.

`tappers` is gated `[target.'cfg(any(target_os = "linux", target_os = "macos"))'.dependencies]` so non-supported targets compile without it.

### Trait shape: native `async fn` + generic dispatch (no `dyn TunDevice`)

```rust
pub trait TunDevice: Send + Sync + 'static {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<usize, TunError>;
    async fn write_packet(&self, packet: &[u8]) -> Result<(), TunError>;
}
```

Native `async fn` in trait (stable since Rust 1.75; workspace pin is 1.89) keeps the consumer zero-cost — no `async_trait` proc-macro expansion, no per-call boxed-future allocation. The 2C.7 forwarder will be generic over `T: TunDevice`, not behind a `dyn`. Object-safety isn't required: the forwarder owns the device for the runner's lifetime.

`MAX_TUN_PACKET_LEN = 65_535` (L7 cap, IPv6 jumbo payload upper bound). The negotiated MTU is normally 1500 B (Ethernet) or 1280 B (IPv6 floor); the cap is generous to allow operator-configured jumbo links but bounded so a kernel quirk can't push a multi-megabyte packet at our allocator.

`TunError` is discriminated (L11): `Io(io::Error)` for OS-side failures, `Parse(PacketParseError)` for IPv6-header-validation failures, `TooLarge { len }` for L7-cap violations.

### Three impls

- **`MemoryTunDevice`** — tokio mpsc-backed test impl. Two channels (host → mesh outbound, mesh → host inbound). A `MemoryTunControl` handle holds the opposite ends so the test driver injects/observes packets.
- **`KernelTunDevice`** — wraps `tappers::tokio::AsyncTun`. Constructor takes an `Ipv6Address`, opens the device, adds the address as a `/64`, brings the interface up. Linux + macOS only.
- **`tun::packet`** module — minimum-viable IPv6 header parse: `check_ipv6_header`, `parse_source`, `parse_destination`, `IPV6_HEADER_LEN`, `IPV6_VERSION`, `PacketParseError`. Pinned against `prudent_core::routing::framing::IPV6_HEADER_MIN_LEN` so the two modules cannot drift.

### Operator metrics (3 new counters)

- `tun_packets_received_total` — outbound from host (read from TUN device).
- `tun_packets_written_total` — inbound to host (written to TUN device).
- `tun_invalid_packets_total` — packets read from TUN that failed IPv6 parse. Operator alert if this climbs.

Counters render in the existing Prometheus text emitter via `metrics::format::render`.

### Test posture: unprivileged unit tests + privileged manual gate

`MemoryTunDevice` + packet-parse tests run under the standard tokio test runtime — no privileges needed. They cover:
- TUN trait contract (outbound round-trip, inbound round-trip, FIFO order, oversize rejection on both directions, dropped-control behaviour, short-buffer rejection)
- IPv6 packet parse (well-formed, too-short, IPv4-version, address byte ranges, source/dest distinctness, framing-module cross-pin)

`KernelTunDevice`'s integration test is `#[ignore]` by default with the message `"requires CAP_NET_ADMIN / root — set PRUDENT_TUN_TEST_KERNEL=1 to enable"`. Standard CI runners don't have these privileges; a future privileged CI lane (or manual operator run) flips the gate.

### Discipline

- **L7** — `MAX_TUN_PACKET_LEN` on both directions; cap enforced before any allocation. The memory impl's mpsc-channel depth (`MEMORY_TUN_CHANNEL_DEPTH = 64`) is a secondary cap on test backpressure.
- **L11** — `TunError` is fully discriminated; `PacketParseError` is fully discriminated; both implement `thiserror::Error` with `Display` for operator logs.
- **L18 / L26** — the `MemoryTunDevice` is fully deterministic given its inputs; the kernel impl is `#[cfg(not(madsim))]`-equivalent (tokio mpsc inside madsim is fine; tappers + kernel I/O is not — and the kernel impl is gated on target-OS anyway, so it doesn't enter the madsim lane). Library code contains no internal randomness or clock reads.

## Consequences

**Positive.**

- The trait + memory impl unblocks Phase 2C.7's forwarder integration without any kernel-privileged CI lane. Test coverage of the integration shape can land before any privileged validation.
- License-allowlist compliance preserved — no ADR-0001 baseline change required.
- The kernel impl is thin (~150 lines including tests + the constructor's address-assignment plumbing) so a future swap to a different upstream (e.g., `tun-rs` if `tappers` goes unmaintained) is straightforward.
- Native `async fn` in trait means the future forwarder pays no `Pin<Box<dyn Future>>` cost per packet. At 1500 B / 1.5 Mpps the per-allocation cost matters.
- Three new operator counters give visibility into TUN ingress/egress + the malformed-packet edge case the kernel "shouldn't" produce.

**Negative.**

- `tappers` is younger than the `rust-tun` family (0.4 vs 0.8). The API surface is also less battle-tested. Mitigation: the trait + the `KernelTunDevice` adapter localise the surface to ~150 lines; if `tappers` regresses or stalls, switching impls is bounded.
- The kernel integration test is `#[ignore]` by default. A future privileged CI lane is needed to gate regressions in the kernel impl. Until that lands, the kernel impl's correctness is only validated by code review + manual `PRUDENT_TUN_TEST_KERNEL=1` runs.
- The crate-feature gate on `tappers` is `[target.'cfg(...)']` not `[features]`, so consumers can't opt out of building it on Linux / macOS. This is the right default (Linux + macOS are the supported platforms), but a future embedded target might want a way to compile only the memory impl. Trivial future extension.

**Neutral / discipline.**

- The trait does not include `mtu()`, `name()`, or other device-introspection methods. The kernel impl exposes them via inherent methods (e.g., `KernelTunDevice::name`); the trait stays minimal so test impls don't have to fake these. If the 2C.7 forwarder needs MTU discovery, it can take a separate config parameter or downcast.
- No `Drop` impl that explicitly tears down the device. `tappers` handles cleanup on `AsyncTun` drop; the `MemoryTunDevice` cleans up when the matching control handle drops.
- No batch-read API (`read_packets(&[&mut [u8]])`). The forwarder loop is one packet per iteration; a future batched read can be added without breaking the trait.

## Alternatives considered

### Use `tun-rs 2.x`

Reject. Compatible licensing, but `tappers` has the cleaner API surface (native `tokio::AsyncTun` with `async fn send` / `recv`) and a smaller transitive dep footprint. `tun-rs` would have worked but offered no advantage.

### Use `tun 0.8` with an ADR-0001 baseline amendment

Reject. WTFPL is sometimes treated as effectively public-domain in practice, but our `deny.toml` allowlist is the discipline we ship to: it lists "Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, BSD-2-Clause-Patent, ISC, Unicode-DFS-2016, Unicode-3.0, MPL-2.0, CC0-1.0, CDLA-Permissive-2.0, Zlib". A license alone isn't a strong enough reason to amend the baseline when an equivalent dep is available.

### Hand-roll the TUN device

Reject. Linux + macOS TUN setup is well-trodden (ioctl on Linux, `SYS_CONTROL` + `PF_SYSTEM` on macOS), but the cross-OS adaptation, the IPv6 address assignment, the interface-up handling, and the tokio-friendly async wrapping are 500+ lines we'd own. The audit boundary on `tappers` (Apache-2.0 / MIT, pkts-rs maintainership) is acceptable per ADR-0001.

### Boxed `dyn TunDevice` instead of generic dispatch

Reject. `dyn` would require `async_trait` (boxed futures) or the `trait-variant` macro (immature). Generic dispatch is zero-cost and matches the consumer shape — Phase 2C.7 has one TunDevice type at compile time.

### Ship the forwarder integration in 2C.5 too

Reject. The roadmap explicitly scopes 2C.5 to the TUN device layer and 2C.7 to the full ping6 wiring through 3 nodes. Splitting keeps each commit small + reviewable; the trait + metrics surface here is what 2C.7 will consume. Combining would mean shipping the forwarder twice (once over MemoryTunDevice, once over kernel) before 2C.7's actual 3-node test.

### Use `[features]` instead of `[target.'cfg(...)']` to gate `tappers`

Reject. A `kernel-tun` feature would let consumers opt out of `tappers` even on Linux / macOS, but the default-on choice is already what every consumer of `prudent-mesh` will want. Per-target cfg gating is mechanically simpler + matches the existing tokio cfg-split pattern (ADR-0007).

## Implementation notes

### `MemoryTunDevice` channel depth

`MEMORY_TUN_CHANNEL_DEPTH = 64` was chosen as the smallest depth that supports the planned 2C.7 forwarder tests without flapping. A test that wants to assert backpressure can construct the device with an even smaller bounded channel (future API extension if needed).

### `KernelTunDevice::configure`

Adds the IPv6 address as a `/64` (the host-prefix convention; `MESH_ROUTING.md §2.1` gives a `/48` per network with the IID consuming the low 80 bits, so a `/64` host route is within the network's prefix). Brings the device up via `DeviceState::Up`. The interface name is OS-assigned (e.g., `utun4` on macOS, `tun0` on Linux) unless the caller uses `new_named`.

### `tappers` Netmask type

`tappers::Netmask = u8` — a CIDR prefix length, not a u32 mask. `set_netmask(64)` sets the prefix to `/64`. Our `configure` helper uses this.

### `pub use` re-exports

The `tun::` module re-exports `TunDevice`, `TunError`, `MAX_TUN_PACKET_LEN`, `MemoryTunDevice`, `MemoryTunControl`, `MEMORY_TUN_CHANNEL_DEPTH`, packet helpers + `IPV6_HEADER_LEN` / `IPV6_VERSION`, and (cfg-gated) `KernelTunDevice`. Callers `use prudent_mesh::tun::...` without reaching into submodules.

### What 2C.5 deliberately leaves to later sub-batches

- **Forwarder integration** — `tun_outbound_loop(tun, peer_lookup_fn, forwarding_decision_fn)` and the matching inbound loop. Phase 2C.7.
- **3-node `ping6`** — full mesh integration test with TUN + QUIC + forwarding decision wired together. Phase 2C.7.
- **Connection migration** — Phase 2C.6.
- **Windows wintun** — out of scope until a Prudent ops team requests it.
- **Privileged CI lane** — a future CI configuration with `CAP_NET_ADMIN` will enable the kernel-device integration test.

## References

- `MESH_ROUTING.md §4.4` — user-facing IPv6 interface
- ADR-0001 — license + dependency baseline
- ADR-0048 — inter-peer framing (IPv6 header floor + the `Data` frame the TUN feeds)
- ADR-0051 — `quinn` glue (the QUIC layer the forwarder will push data frames through)
- `tappers` crate (MIT OR Apache-2.0) — https://crates.io/crates/tappers
- RFC 8200 — IPv6 (header layout)
- RFC 4193 — IPv6 ULA (the address space the mesh uses)
