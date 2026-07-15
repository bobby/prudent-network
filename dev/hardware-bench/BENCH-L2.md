# Bench runbook — prudent-l2 over batman-adv (ADR-0084, Gate V6)

Two-node hardware bring-up of the **prudent-l2 payload-encryption data plane**
over an existing batman-adv underlay. This is the on-hardware datapath run
(Gate V6); it cannot run on the dev box (needs `CAP_NET_ADMIN` + a real `bat0`
on the boards). Driver use case: **group / multicast** (ATAK CoT) — every
node's egress seals multicast frames under the group DEK and every other node
opens them. Client-behind-node **unicast** needs the batman-adv translation-table
resolver (Gate V4) and is out of scope here.

## Prerequisites

- Two boards reachable over SSH (`radxa@<ip>`), each with:
  - the batman-adv kernel module + `batctl`, `iproute2`, and `nc`
    (netcat-openbsd) **or** `socat`;
  - the shared L15 identity already provisioned at `/etc/prudent-mesh/keys`
    (the four PKCS#8 PEMs `prudent-meshd generate-keys` writes — one identity,
    many planes);
  - a working batman underlay iface (e.g. `mesh0` / the HaLow mesh) that is
    **not** the SSH management link.
- `prudent-l2d` cross-built for the boards:
  ```
  cargo zigbuild -p prudent-l2 --features daemon --bin prudent-l2d \
      --target aarch64-unknown-linux-musl --release
  ```

## Run

From the Mac, in `dev/hardware-bench/`:

```
./bench-batman-l2.sh \
    --node radxa@<A-ip> --node radxa@<B-ip> \
    --iface mesh0 \
    --group-id 0123456789abcdef0123456789abcdef \
    --deploy ../../target/aarch64-unknown-linux-musl/release/prudent-l2d
```

Node **A** is the epoch distributor. The script:

1. exports each node's four public keys (`prudent-l2d export-pubkeys`) and
   assembles one `peers.toml` (A flagged `distributor`), installed on both
   nodes at `/etc/prudent-l2/peers.toml`;
2. writes + `check-config`s `/etc/prudent-l2/config.toml`
   (`substrate = "batman_adv"`, `bridge_iface = prdt-br`,
   `substrate_iface = prdt-sub`);
3. brings batman up on `--iface` → `bat0` and **disables the Distributed ARP
   Table** (`batctl … distributed_arp_table disable`) so batman does not
   intercept/answer ARP/NDP for our encrypted endpoints;
4. creates a Linux bridge `br-prdtl2` carrying `bat0`;
5. starts `prudent-l2d` (which opens `prdt-br` + `prdt-sub` with the node's
   identity MAC), then adds `prdt-sub` to the bridge and puts a client overlay
   IPv6 on `prdt-br`;
6. drives a multicast ping over `prdt-br` on A and asserts
   `frames_sealed(A) > 0` **and** `frames_opened(B) > 0` via the stats UDS.

`--keep` leaves everything up for manual poking; otherwise the daemon +
batman + bridge are torn down on exit.

## Verifying by hand

The stats UDS speaks one request line → Prometheus dump:

```
ssh radxa@<ip> "printf 'scrape\n' | nc -U /run/prudent-l2d.sock"
```

Convergence checklist (in order):
- `batctl o` shows both originators (batman converged);
- `boot_nonce_learned > 0` on each node (the peers exchanged boot nonces —
  the join-triggered replay handles this within a second of both being up);
- on the distributor's members: `epoch_installed > 0` (the group DEK arrived);
- driving group traffic: `frames_sealed` climbs on the sender, `frames_opened`
  on the receiver; `frame_auth_failed` / `epoch_ahead_dropped` should stay 0.

## Footguns

- **Don't** point `--iface` at the SSH-carrying link — the script refuses
  (enslaving it to batman/the bridge drops your control channel). Use `--force`
  only if the SSH path is genuinely elsewhere.
- **DAT must be off.** With DAT on, batman answers ARP from its cache and our
  sealed frames never reach the peer daemon.
- **MTU.** Control frames (a hybrid-signed `PairwiseResp`) are ~5 KiB; the
  substrate TAP is opened at `SUBSTRATE_MTU`, and batman-adv fragments onto the
  physical medium. If control frames are dropped, raise the `bat0` / underlay
  MTU or confirm batman fragmentation is enabled.
- **stale images.** Reflash / redeploy from a musl build that includes the
  control plane (≥ the daemon-wiring PRs) — an older `prudent-l2d` only ran the
  control-plane scaffolding and moved no frames.
- **live-feed mode needs a synced clock at start (`[admission]` only).** In
  live admission-feed mode the distributor's group-epoch `generation` is
  **seeded from the wall clock** (it is not persisted across a restart, so a
  fresh process must exceed any value peers still hold — ADR-0084 §"Generation
  model"). If the distributor board cold-boots with a regressed RTC (no
  battery-backed clock) and `prudent-l2d` starts *before* Roughtime/NTP
  corrects the clock, its epochs read as non-increasing and peers reject them
  until the next membership change. Under systemd, order the daemon
  `After=time-sync.target` (or the Roughtime unit) so the clock is corrected
  before the daemon seeds `generation`. This runbook's group-multicast path
  uses the static `peers.toml` and is unaffected.
