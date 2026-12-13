# Prudent — Reference Material Index

Snapshot of the foundational specifications, IETF drafts, and academic papers cited by the
Prudent design documents (`ADMISSION.md`, `MESH_ROUTING.md`, `PROTOCOLS.md`, `ROADMAP.md`).
One subdirectory per item; each has a short `NOTES.md` covering provenance + which spec sections it backs.

All 38 items downloaded successfully. No outstanding manual-fetch items.

| Short ID | Title | Source | Cites in (spec §) |
|---|---|---|---|
| `rfc-4193-ula` | RFC 4193 — Unique Local IPv6 Unicast Addresses | rfc-editor.org (txt) | MESH_ROUTING §2.1 |
| `rfc-3972-cga` | RFC 3972 — Cryptographically Generated Addresses | rfc-editor.org (txt) | MESH_ROUTING §2.2 |
| `rfc-7343-orchidv2` | RFC 7343 — ORCHIDv2 | rfc-editor.org (txt) | MESH_ROUTING §2.2 |
| `rfc-8032-ed25519` | RFC 8032 — EdDSA (Ed25519/Ed448) | rfc-editor.org (txt) | PROTOCOLS §3.1 |
| `rfc-7748-x25519` | RFC 7748 — Curves for Security (X25519/X448) | rfc-editor.org (txt) | PROTOCOLS §3.2 |
| `rfc-8439-chacha20-poly1305` | RFC 8439 — ChaCha20-Poly1305 AEAD | rfc-editor.org (txt) | PROTOCOLS §3.3 |
| `rfc-9000-quic` | RFC 9000 — QUIC v1 transport | rfc-editor.org (txt) | MESH_ROUTING §4.1 |
| `rfc-9221-quic-datagrams` | RFC 9221 — Unreliable QUIC Datagrams | rfc-editor.org (txt) | MESH_ROUTING §4.3 |
| `rfc-9420-mls` | RFC 9420 — Messaging Layer Security | rfc-editor.org (txt) | MESH_ROUTING §12 (deferred) |
| `rfc-9200-ace-oauth` | RFC 9200 — ACE-OAuth | rfc-editor.org (txt) | ADMISSION §11 |
| [`rfc-9596-cwt-vc`](rfc-9596-cwt-vc/NOTES.md) | RFC 9596 — COSE `typ` header | RFC Editor archive | PROTOCOLS §3.1 |
| `rfc-8949-cbor` | RFC 8949 — CBOR | rfc-editor.org (txt) | PROTOCOLS §2 |
| `rfc-8610-cddl` | RFC 8610 — CDDL | rfc-editor.org (txt) | ROADMAP §3 |
| `draft-tls-ecdhe-mlkem` | Archived draft revision 04. [Current TLS hybrid KEX specification](https://www.rfc-editor.org/rfc/rfc10024.html) | IETF archive | PROTOCOLS §3.2 |
| `draft-pquip-hybrid-sigs` | draft-ietf-pquip-hybrid-signature-spectrums-07 | ietf.org/archive/id (txt) | PROTOCOLS §3.1 |
| [`draft-cose-dilithium`](draft-cose-dilithium/NOTES.md) | Archived draft revision 11. [Current COSE ML-DSA specification](https://www.rfc-editor.org/rfc/rfc9964.html) | IETF archive | PROTOCOLS §3.1 |
| `draft-cose-kyber` | draft-steele-cose-kyber-00 (individual; no WG doc) | ietf.org/archive/id (txt) | PROTOCOLS §3.2 |
| `draft-ntp-roughtime` | draft-ietf-ntp-roughtime-19 | ietf.org/archive/id (txt) | ADMISSION §8.2 |
| `draft-dcbor` | draft-mcnally-deterministic-cbor-17 | ietf.org/archive/id (txt) | PROTOCOLS §2 |
| `fips-203-mlkem` | FIPS 203 — ML-KEM | nvlpubs.nist.gov (pdf) | PROTOCOLS §3.2 |
| `fips-204-mldsa` | FIPS 204 — ML-DSA | nvlpubs.nist.gov (pdf) | PROTOCOLS §3.1 |
| `cuckoo-filter-conext-2014` | Cuckoo Filter (Fan et al., CoNEXT 2014) | cs.cmu.edu (pdf) | MESH_ROUTING §3.3 |
| `outfox-wpes-2025` | Outfox PQ mix packet format (Rial et al.) | arxiv.org/abs/2412.19937 (pdf) | MESH_ROUTING §9.4 |
| `anonymity-trilemma-2018` | Das/Meiser/Mohammadi/Kate, Anonymity Trilemma | eprint.iacr.org/2017/954 (pdf) | MESH_ROUTING §12.2 |
| `erlay-ccs-2019` | Erlay (Naumenko et al., CCS 2019) | arxiv.org/abs/1905.10518 (pdf) | MESH_ROUTING §6.2 |
| `yggdrasil-scaling-2024` | Yggdrasil scaling analysis | ceur-ws.org Vol-3790 paper 10 (pdf) | MESH_ROUTING §11 |
| `stainton-kem-sphinx-2023` | Post Quantum Sphinx (Stainton) — "do not implement" | eprint.iacr.org/2023/1960 (pdf) | MESH_ROUTING §9.4 |
| `w3c-vc-data-model-2.0` | W3C VC Data Model 2.0 | w3.org/TR (html) | ADMISSION §3.2 |
| `w3c-did-1.1` | W3C DID 1.1 | w3.org/TR (html) | ADMISSION §3.1, §9 |
| `w3c-bitstring-status-list` | W3C Bitstring Status List | w3.org/TR (html) | ADMISSION §3.3 |
| `oid4vci-final-2025` | OpenID for Verifiable Credential Issuance 1.0 (Final) | openid.net/specs (html) | ADMISSION §6.1 |
| `sigstore-rekor-v2` | Sigstore Rekor overview + rekor-tiles v2 README | docs.sigstore.dev + github.com/sigstore/rekor-tiles | ADMISSION §3.4 |
| `bip-0330-erlay` | BIP-0330 — Transaction Relay via Set Reconciliation | github.com/bitcoin/bips (mediawiki) | MESH_ROUTING §6.2 |
| `libminisketch` | sipa/minisketch reference impl + algorithmic README | github.com/sipa/minisketch (md) | MESH_ROUTING §6.2 |
| `negentropy-spec` | hoytech/negentropy README + protocol-v1 spec | github.com/hoytech/negentropy (md) | MESH_ROUTING §6.2 |
| `nostr-nip-77` | Nostr NIP-77 — Negentropy syncing | github.com/nostr-protocol/nips (md) | MESH_ROUTING §6.2 |
| `cjdns-whitepaper` | cjdns whitepaper (DeLisle) | github.com/cjdelisle/cjdns (md) | MESH_ROUTING §1, §3 |
| `maybenot-v2` | maybenot-io/maybenot top + crate README | github.com/maybenot-io/maybenot (md) | MESH_ROUTING §9.3 |
| `haven-manet-ip-mesh-radio` | Haven MANET IP Mesh Radio toolkit (live **git submodule**) | github.com/buildwithparallel/haven-manet-ip-mesh-radio | `hardware/DESIGN.md` |

## Notes on substitutions / caveats

- `draft-cose-kyber` — there is **no** WG-adopted `draft-ietf-cose-kyber`. The closest standing reference is the individual submission `draft-steele-cose-kyber-00`; WG-side ML-KEM activity has migrated to LAMPS / CMS drafts. Expect codepoint churn.
- The TLS hybrid key-agreement archive preserves revision 04. The current protocol registry in [Prudent Protocols §3.2](../PROTOCOLS.md#32-kem-key-encapsulation-algorithms) cites RFC 10024.
- `sigstore-rekor-v2` is a composite: the docs.sigstore.dev landing page plus the `rekor-tiles` repo README (which is the v2 implementation spec) — the v2 work has no single canonical IETF/W3C-style document yet.
- Items marked HTML are captured as rendered HTML, not Markdown; the substantive content is preserved but navigation chrome is included.
- `haven-manet-ip-mesh-radio` is the **only live `git submodule`** here (every other item is a frozen snapshot). It is a competitor/interop reference rather than a cited spec — it backs the competitive-landscape and ATAK-integration analyses in `dev/hardware-bench/`, not a normative spec section. Update with `git submodule update --remote research/haven-manet-ip-mesh-radio`. Being a submodule, its directory cannot carry our per-item `NOTES.md`; this row is its provenance record.
