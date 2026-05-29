# ADR-0073 — Swap the kernel TUN backing crate `tappers` → `tun-rs` (H1 hardware bench)

**Status:** Accepted
**Date:** 2026-05-29
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0052 (TUN device abstraction — *superseded in its crate choice by this ADR*), ADR-0068 / ADR-0069 / ADR-0072 (`prudent-meshd` daemon track + H1 hardware bench), ADR-0001 (license + dependency baseline); `MESH_ROUTING.md §4.4`; lessons **L7**, **L11**, **L18** / **L26**

## Context

The H1 hardware bench (ADR-0072) deploys `prudent-meshd` onto two Radxa ROCK 2A
boards (RK3528A, aarch64) running the glassfire-derived OpenWrt 25.12 image
pipeline. OpenWrt's userland is **musl**, so the production binary must
cross-compile to `aarch64-unknown-linux-musl`.

Cross-compiling `prudent-meshd` (built **without** the `admission-trust` feature →
`TrustMode::TofuOpen`) to aarch64 via `cargo-zigbuild` surfaced a hard blocker:

- `aarch64-unknown-linux-gnu` — **builds clean**, no patches (`aws-lc-rs`, `quinn`,
  `tappers`, the whole tree; 50.86 s).
- `aarch64-unknown-linux-musl` — **fails to compile `tappers 0.4.2`** with 13
  errors:
  - `error[E0531]: cannot find … `RTA_NEWDST` / `RTA_PREF` / `RTA_EXPIRES` in crate
    `libc`` — `tappers`' hand-rolled rtnetlink references rtnetlink constants that
    the `libc` crate defines for glibc targets but **not** for musl.
  - `error[E0308]: mismatched types … expected `i32`, found `u64`` at 8 `libc::ioctl`
    call sites — `tappers` passes `SIOC*` constants typed `u64` into `ioctl`, whose
    request parameter is `c_ulong` on glibc but **`c_int` on musl** (the `libc`
    crate's `Ioctl` type alias differs per-target).

Everything else in the link graph cross-compiles to musl cleanly — including the
`aws_lc_rs` rustls provider (the only provider with the `X25519MLKEM768` hybrid PQ
key exchange, which is load-bearing for the Prudent handshake and cannot be swapped
for `ring`), and the pure-Rust `minisketch` / `rbsr` crates. The TUN crate is the
sole blocker.

ADR-0052 explicitly anticipated this: *"a future swap to a different upstream (e.g.
`tun-rs` if `tappers` goes unmaintained) is straightforward"* and rejected `tun-rs`
at the time only because it *"offered no advantage."* There is now a decisive
advantage: musl cross-compilation.

## Decision

**Swap the `KernelTunDevice` backing crate from `tappers 0.4` to `tun-rs 2.8`.**

`tun-rs` (Apache-2.0, on the ADR-0001 allowlist) was empirically verified to
cross-compile cleanly to `aarch64-unknown-linux-musl`. It avoids `tappers`'
breakage by using the pure-Rust `netlink-packet-route` crate for address
configuration rather than hand-rolling rtnetlink against raw `libc` constants — so
there are no musl-vs-glibc `libc`-constant or `ioctl`-signature landmines.

The swap **preserves every reason ADR-0052 chose `tappers`**:

| ADR-0052 requirement | `tappers 0.4` | `tun-rs 2.8` |
|---|---|---|
| License on ADR-0001 allowlist | MIT/Apache | **Apache-2.0** ✅ |
| Native tokio async (`async fn recv`/`send`) | ✅ | ✅ (`async_tokio` feature) |
| Multi-platform (Linux + macOS at minimum) | ✅ | ✅ (Linux/macOS/BSD/Windows) |
| `aarch64-musl` cross-compile | ❌ | ✅ |
| Maintenance | stale | active |

### API mapping

The `tun::kernel` adapter is the only file touching the crate (~120 lines). The
`TunDevice` trait, `MemoryTunDevice`, `NoOpTunDevice`, packet helpers, and all
consumers are unchanged.

| Operation | `tappers` | `tun-rs` |
|---|---|---|
| Open + address + up | `AsyncTun::new()` → `add_addr(AddAddressV6::new(ip).set_netmask(64))` → `set_state(Up)` | `DeviceBuilder::new().ipv6(ip, 64).enable(true).build_async()?` |
| Named device | `AsyncTun::new_named(Interface::new(name))` | `DeviceBuilder::new().name(name)…` |
| Async read | `tun.recv(buf).await` | `dev.recv(buf).await` |
| Async write | `tun.send(buf).await` | `dev.send(buf).await` |
| Interface name | `tun.name()` → `Interface` | `dev.name()` → `String` |

`tun-rs`' `recv`/`send`/`build_async`/`name` all return `std::io::Result`, which
the existing `TunError` (`#[from] std::io::Error`) absorbs via `?` — so the L11
discriminated-error surface is unchanged.

## Consequences

- The OpenWrt (musl) image pipeline is unblocked; no glibc/Debian pivot, no
  hand-rolled `unsafe` TUN, no vendored fork of a third party crate.
- `cfg(target_os = "linux"/"macos")` gating is unchanged; non-supported targets
  still compile only the memory/noop impls.
- The kernel integration test stays `#[ignore]`-gated on `CAP_NET_ADMIN` /
  `PRUDENT_TUN_TEST_KERNEL=1` (ADR-0052 test posture preserved).
- `tun-rs` pulls `netlink-packet-route` + `netconfig-rs` transitively on Linux —
  pure-Rust, Apache/MIT, musl-clean. No C/cmake build step (unlike `aws-lc-sys`,
  which was already in the tree and cross-compiles fine).
- ADR-0052 is marked **Superseded by ADR-0073** *for the crate choice only*; its
  trait shape and test-posture decisions remain in force.

## Alternatives considered

- **Patch `tappers` for musl (vendored fork + `[patch.crates-io]`).** ~11 mechanical
  edits (8 ioctl casts + 3 rtnetlink consts). Rejected: maintaining a fork of a
  stale crate when an actively-maintained, license-compatible, musl-clean
  alternative (`tun-rs`) exists is strictly worse.
- **Hand-roll a single-target Linux/musl TUN (~120 lines `unsafe` libc).** Feasible
  (`open(/dev/net/tun)` + one `TUNSETIFF` ioctl + `ip`/ioctl addressing + tokio
  `AsyncFd`), but Linux-only and a permanent `unsafe`-maintenance burden for no
  advantage over `tun-rs`. Rejected — this is the same "500+ lines we'd own"
  argument ADR-0052 used to reject hand-rolling, still valid.
- **Switch the device rootfs to Debian/Armbian (glibc) and keep `tappers`.** The
  gnu binary builds stock, but this discards the glassfire OpenWrt networking layer
  (UCI 802.11s + WPA3-SAE, hostapd AP, firewall NAT) and moves the GW16167/MM8108
  driver from an OpenWrt feed to Debian dkms. Rejected — far larger change than a
  one-crate swap, and contrary to the stated goal of reusing the glassfire pipeline.

## References

- `tun-rs` — https://crates.io/crates/tun-rs (Apache-2.0)
- ADR-0052 — original `tappers` selection (superseded in crate choice)
- ADR-0072 — `prudent-meshd` daemon track + H1 hardware bench close-out
