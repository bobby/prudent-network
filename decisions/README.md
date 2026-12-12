# Architecture Decision Records

This directory holds the project's ADRs — the working notes that prose specs cannot carry. Per `ROADMAP §2.5` lesson **L23**: one ADR per non-obvious decision, numbered, statused, and append-only.

## Format

Each ADR lives in its own file named `ADR-NNNN-short-kebab-case-title.md`. Numbering is **strictly append-only**; numbers are never reused, even for superseded or rejected ADRs.

Required frontmatter at the top of every ADR:

```markdown
# ADR-NNNN — Short Title

**Status:** Proposed | Accepted | Superseded by ADR-MMMM | Rejected
**Date:** YYYY-MM-DD
**Deciders:** Names or roles
**Related:** ADR-XXXX, ADR-YYYY (if any)
```

Sections (omit if N/A):

1. **Context** — what problem prompted this decision, what constraints applied
2. **Decision** — what we chose, stated as a declarative claim
3. **Consequences** — positive outcomes, negative outcomes, residual risks
4. **Alternatives considered** — what else was on the table and why it was rejected
5. **Implementation notes** — pointers to code, specs, or follow-up ADRs
6. **References** — cited research papers (in `research/`), spec sections, prior art

## Status transitions

- `Proposed` → `Accepted`: when consensus is reached and the decision is normative
- `Accepted` → `Superseded by ADR-MMMM`: when a later ADR replaces this one. **Never delete a superseded ADR**; its history is part of the record
- `Proposed` → `Rejected`: when the proposal is dropped without a replacement (rare; usually a different ADR supersedes)

## Cross-references

- An ADR that changes a lesson in `ROADMAP §2` must cite the lesson by number (`L#`)
- An ADR that changes a threat surface must update `THREAT_MODEL.md`
- An ADR that changes wire format must update the corresponding CDDL file in `spec/cddl/` and the conformance vectors in `spec/vectors/`
- An ADR that pins a dependency must update `DEPENDENCIES.md` and the workspace `Cargo.toml`

## Index

| # | Title | Status | Date |
|---|-------|--------|------|
| [0126](ADR-0126-https-status-catalogue-refresh.md) | Refresh HTTPS status independently of admission and use current retained observations | Accepted | 2026-12-11 |
| [0127](ADR-0127-retained-revocations-for-session-withdrawal.md) | Enforce recorded member revocations after the signed bucket expires | Accepted | 2026-12-11 |
| [0128](ADR-0128-go-member-credential-conformance.md) | Verify member credential claims independently in Go | Accepted | 2026-12-11 |
| [0129](ADR-0129-go-federation-credential-conformance.md) | Verify federation claims independently in Go | Accepted | 2026-12-11 |
| [0130](ADR-0130-go-remaining-credential-claims.md) | Complete Go claim conformance for the credential corpus | Accepted | 2026-12-11 |
| [0131](ADR-0131-daemon-federation-status-pins.md) | Configure status publishers independently of the native admission anchor | Accepted | 2026-12-11 |
| [0132](ADR-0132-minimize-native-peer-diagnostics.md) | Limit native admission responses and connection diagnostics | Accepted | 2026-12-11 |
| [0133](ADR-0133-native-credential-recipients.md) | Require explicit native credential recipients | Accepted | 2026-12-11 |
| [0134](ADR-0134-native-recipient-presentations.md) | Select native federation evidence per device | Accepted | 2026-12-11 |
| [0140](ADR-0140-durable-offline-redemption.md) | Retain offline offer redemptions in a protected local store | Accepted | 2026-12-11 |
| [0141](ADR-0141-bounded-outage-policy.md) | Bound admission and recovery during outages | Proposed | 2026-12-11 |
| [0142](ADR-0142-scoped-identity-lifecycle.md) | Scope member identity and authorize device-key transitions | Proposed | 2026-12-11 |
| [0143](ADR-0143-disaster-signing-inputs.md) | Distinguish raw disaster authorization signatures by role | Accepted | 2026-12-11 |
| [0144](ADR-0144-rac-member-signing-input.md) | Sign the literal RAC member proof input | Accepted | 2026-12-11 |
| [0145](ADR-0145-retire-unused-aem-failure-message.md) | Retire the unused PinSketch failure wire message | Accepted | 2026-12-11 |
| [0146](ADR-0146-consumer-crypto-profiles.md) | Define cryptographic claims and pilot profile selection | Proposed | 2026-12-11 |
| [0147](ADR-0147-isolate-disaster-verification.md) | Keep checkpoint freshness independent of disaster verification | Accepted | 2026-12-11 |
| [0139](ADR-0139-offline-offer-redemption.md) | Redeem offline offers atomically within issuer scope | Accepted | 2026-12-11 |
| [0138](ADR-0138-group-bound-l2-controls.md) | Bind L2 control signatures to the configured group | Accepted | 2026-12-11 |
| [0137](ADR-0137-network-bound-routing.md) | Bind routing control signatures to the configured network | Accepted | 2026-12-11 |
| [0136](ADR-0136-public-bootstrap-directory.md) | Publish bootstrap endpoints without credential evidence | Accepted | 2026-12-11 |
| [0135](ADR-0135-credential-presentation-cli.md) | Provision native recipient presentation files with the stock daemon | Accepted | 2026-12-11 |
| [0125](ADR-0125-scheduled-checkpoint-refresh.md) | Schedule opt-in log-wide checkpoint refresh in the native daemon | Accepted | 2026-12-11 |
| [0124](ADR-0124-local-checkpoint-ancestry-for-receipts.md) | Verify older receipts against a fresh append-only head using local consistency proofs | Accepted | 2026-12-11 |
| [0123](ADR-0123-operator-checkpoint-tile-refresh.md) | Refresh the pinned checkpoint floor from C2SP hash tiles | Accepted | 2026-12-11 |
| [0122](ADR-0122-status-only-admission-snapshot.md) | Remove unsigned checkpoint state from the local admission snapshot | Accepted | 2026-12-11 |
| [0121](ADR-0121-daemon-pinned-checkpoint-history.md) | Use the pinned checkpoint history and logged member envelopes in the daemon | Accepted | 2026-12-11 |
| [0120](ADR-0120-durable-checkpoint-floor.md) | Persist the authenticated floor for a pinned checkpoint and require a consistency proof for each advance | Accepted | 2026-12-11 |
| [0119](ADR-0119-checkpoint-observation-nonrenewal.md) | An unchanged authenticated checkpoint keeps its original observation time and deadline | Accepted | 2026-12-11 |
| [0118](ADR-0118-daemon-https-status-source.md) | Share a configured status provider between admission and session polling with opt-in bounded HTTPS refresh | Accepted | 2026-12-11 |
| [0117](ADR-0117-native-status-failure-isolation.md) | Apply confirmed native session withdrawals when a different status bucket is unavailable | Accepted | 2026-12-11 |
| [0116](ADR-0116-retain-native-membership-status-references.md) | Keep the status references used to admit a native connection and close it after a poll confirms any is revoked | Accepted | 2026-12-11 |
| [0115](ADR-0115-native-session-authority-expiry.md) | Enforce the original authority deadline on native mesh connections independently of live status polling | Accepted | 2026-12-11 |
| [0114](ADR-0114-native-session-withdrawal.md) | Apply completed native member-status polls to the exact live QUIC connection checked, with ownership validation after source I/O | Accepted | 2026-12-11 |
| [0112](ADR-0112-cached-role-withdrawal.md) | Withdraw cached gateway and federation claims on reduced admission | Accepted | 2026-12-11 |
| [0111](ADR-0111-connection-scoped-peer-ownership.md) | Connection-scoped cleanup, duplicate arbitration and atomic native admission events | Accepted | 2026-12-11 |
| [0109](ADR-0109-ml-dsa-tls-runtime.md) | Adopt standard mutual ML-DSA TLS, COSE delegation and strict certificate bounds; purge classical delegation | Accepted | 2026-12-11 |
| [0108](ADR-0108-tls-key-delegation-and-live-pq-authentication.md) | Bounded COSE TLS-key delegation; staged standard ML-DSA live-authentication migration | Accepted; runtime ADR-0109 | 2026-12-11 |
| [0106](ADR-0106-cached-authority-revocation.md) | Bounded retained-status snapshots before final membership/RAC verification; preserve original authority and async I/O boundaries | Accepted | 2026-12-11 |
| [0105](ADR-0105-revocable-capability-deltas.md) | Mandatory signed Capability Delta revocation references, status checks and captured freshness ceilings | Accepted | 2026-12-11 |
| [0104](ADR-0104-consumer-enforcement-evidence.md) | Consumer-specific enforcement contracts and complete, explicitly observation-only testbed measurement | Accepted | 2026-12-11 |
| [0103](ADR-0103-authorization-time-boundaries.md) | Live injected decision clocks, captured authority deadlines and final checks across source/storage/peer I/O | Accepted | 2026-12-11 |
| [0102](ADR-0102-durable-status-history.md) | Explicit authenticated status history; durable compare/commit, restart recovery and seeded daemon provisioning | Accepted | 2026-12-11 |
| [0101](ADR-0101-status-freshness.md) | Signed status validity/generation, mandatory expected-reference/time fetches and bounded in-process rollback rejection | Accepted | 2026-12-11 |
| [0100](ADR-0100-rac-membership-authority.md) | Full membership RAC issuance, exact credential binding, compact member proofs and authority ceilings | Accepted | 2026-12-11 |
| [0099](ADR-0099-rac-challenge-redemption.md) | Bounded exact nonce/ID retention and validate-before-redeem RAC challenge snapshots | Accepted | 2026-12-11 |
| [0098](ADR-0098-status-reference-binding.md) | Bind signed status evidence to issuer, canonical list URL and explicit bucket number across verifier/poller/configured RAC checks | Accepted | 2026-12-11 |
| [0097](ADR-0097-federation-evidence-carriers.md) | Bounded versioned Group evidence in peer admission and signed bootstrap; remove ignored RAC field | Accepted | 2026-12-11 |
| [0096](ADR-0096-revocable-federation-path-authorization.md) | Require revocable authorization for transitive federation paths | Accepted | 2026-12-11 |
| [0095](ADR-0095-federation-link-revocation.md) | Enforce every federation link's revocation in the production verifier | Accepted | 2026-12-11 |
| [0094](ADR-0094-scoped-maintenance-advisory-policy.md) | Guard temporary maintenance allowances with an unfiltered audit | Accepted | 2026-12-10 |
| [0093](ADR-0093-dalek-and-checkpoint-dependency-update.md) | Update Dalek and the pinned C2SP checkpoint implementation | Accepted | 2026-12-10 |
| [0092](ADR-0092-maintained-oracles-and-dependency-updates.md) | Replace affected conformance oracles and update dependency paths | Accepted | 2026-12-10 |
| [0091](ADR-0091-content-bound-private-transparency.md) | Content-bound transparency with detached private receipts | Accepted | 2026-12-10 |
| [0090](ADR-0090-strict-standard-cose-profile.md) | Strict standard COSE and typed purpose/context | Accepted | 2026-12-10 |
| [0089](ADR-0089-dependency-audit-remediation.md) | Remove unused dependency paths and apply security updates | Accepted | 2026-12-10 |
| [0088](ADR-0088-revocation-observation-deadlines.md) | Measure revocation observation before the deadline | Accepted | 2026-12-10 |
| [0085](ADR-0085-trusted-community-pilot-scope.md) | Trusted-community pilot scope and conditional data-plane gates (#60, #81) | Proposed | 2026-12-10 |
| [0086](ADR-0086-bounded-cbor-resource-validation.md) | Bounded iterative CBOR resource validation before dependency parsing (#68) | Accepted | 2026-12-10 |
| [0087](ADR-0087-standard-cose-purpose-binding.md) | Standard COSE with authenticated purpose/context; maintainer-approved COSE-only L25 amendment (#69) | Accepted | 2026-12-10 |
| [0001](ADR-0001-license-and-dependency-baseline.md) | License and dependency baseline | Accepted | 2026-05-17 |
| [0002](ADR-0002-sim-actor-port.md) | Porting sylvan/sim-actor into `crates/sim-actor/` (path now `crates/prudent-sim/` per ADR-0003) | Accepted | 2026-05-17 |
| [0003](ADR-0003-crate-consolidation.md) | Crate consolidation: six crates grouped by deployable artifact | Accepted | 2026-05-18 |
| [0004](ADR-0004-crypto-primitives-and-hybrid.md) | Crypto primitives, hybrid signatures, and secret-bundle return type (Phase 0.E) | Accepted | 2026-05-18 |
| [0005](ADR-0005-codec-cbor-and-cose-envelope.md) | `prudent_core::codec::cbor` + `codec::cose` (Phase 0.F) | Accepted | 2026-05-18 |
| [0006](ADR-0006-prudent-conformance-crate.md) | `prudent-conformance` crate (Phase 0.G) | Accepted | 2026-05-18 |
| [0007](ADR-0007-madsim-runtime-wiring.md) | Madsim Phase 0.X runtime wiring (Phase 0.H) | Accepted | 2026-05-18 |
| [0008](ADR-0008-prudent-core-no-std-migration.md) | `prudent-core` `no_std + alloc` migration (Phase 0.I) | Accepted | 2026-05-18 |
| [0009](ADR-0009-madsim-multi-seed-coverage.md) | Madsim multi-seed test coverage (Phase 0.J) | Accepted | 2026-05-18 |
| [0010](ADR-0010-prudent-admission-crate-scaffold.md) | `prudent-admission` crate scaffold (Phase 1A.0) | Accepted | 2026-05-18 |
| [0011](ADR-0011-credentials-wire-types.md) | `prudent_core::credentials` + `capability` (Phase 1A.1) | Accepted | 2026-05-18 |
| [0012](ADR-0012-status-list.md) | `prudent_core::status_list` (Phase 1A.2) | Accepted | 2026-05-18 |
| [0013](ADR-0013-did-resolver.md) | `prudent_admission::did_resolver` (Phase 1A.3) | Accepted | 2026-05-18 |
| [0014](ADR-0014-phase-1a-review-followups.md) | Phase 1A.0–1A.3 review follow-ups (per-artifact caps, L15 at decode, capped extractors, `DecompressedBucket`, dedup, `resolve_with_body`) | Accepted | 2026-05-18 |
| [0015](ADR-0015-transparency-rekor-v2.md) | `prudent_admission::transparency` Rekor v2 client (Phase 1A.4) | Accepted | 2026-05-18 |
| [0016](ADR-0016-verifier-state-machine.md) | `prudent_admission::verifier` state machine + L8 chain walker (Phase 1A.5) | Accepted | 2026-05-18 |
| [0017](ADR-0017-phase-1a-deferred-items.md) | Phase 1A deferred items: Capability Delta + Federation Group + signed status provider (Phase 1B.0) | Accepted | 2026-05-18 |
| [0018](ADR-0018-rac-server.md) | RAC challenge-response server + verifier integration (Phase 1B.1) | Accepted | 2026-05-19 |
| [0019](ADR-0019-oid4vci-issuer.md) | OID4VCI Pre-Authorized Code Flow issuer (Phase 1B.2) | Accepted | 2026-05-19 |
| [0020](ADR-0020-offline-offer.md) | Offline (QR-bound) Credential Offer (Phase 1B.3) | Accepted | 2026-05-19 |
| [0021](ADR-0021-disaster-wire-types.md) | Disaster Mode wire types + officer quorum + log chain (Phase 1B.4) | Accepted | 2026-05-19 |
| [0022](ADR-0022-disaster-issuance-and-walt-id-gate.md) | Disaster Mode issuance + verifier acceptance + walt.id interop gate (Phase 1B.5 close-out) | Accepted | 2026-05-19 |
| [0023](ADR-0023-phase-1b-review-followups.md) | Phase 1B.3–1B.5 review follow-ups (domain separation, site_root_sig, verifier auth, atomic log append) | Accepted | 2026-05-19 |
| [0024](ADR-0024-agents-trait-and-poller.md) | Agents module scaffold: `Agent` trait + `RevocationPoller` (Phase 1C.0) | Accepted | 2026-05-19 |
| [0025](ADR-0025-nebula-agent.md) | Nebula CA agent — file emission via per-member YAML manifests (Phase 1C.1) | Accepted | 2026-05-19 |
| [0026](ADR-0026-yggdrasil-agent.md) | Yggdrasil peering-allowlist agent — full-list emission per tick (Phase 1C.2) | Accepted | 2026-05-19 |
| [0027](ADR-0027-meshcore-agent.md) | MeshCore LoRa group PSK rotation agent — KEM-then-DEM + L25 day-one (Phase 1C.3) | Accepted | 2026-05-19 |
| [0028](ADR-0028-tor-agent.md) | Tor v3 client-auth agent — pure projection, thumbprint-keyed filenames (Phase 1C.4) | Accepted | 2026-05-19 |
| [0029](ADR-0029-federation-testbed.md) | 5-Site federation testbed + Phase 1C close-out (Phase 1C.5) | Accepted | 2026-05-19 |
| [0030](ADR-0030-phase-1d-conformance-vectors.md) | Phase 1D.0 credential conformance vectors + Go-impl deferral (Phase 1D.0) | Accepted | 2026-05-20 |
| [0031](ADR-0031-x-site-tc-issuer.md) | X-Site TC issuer — one-shot `build_x_site_tc` + cross-credential L25 gap escalation (Phase 1D.1) | Accepted | 2026-05-20 |
| [0032](ADR-0032-federation-group-issuer.md) | Federation Group issuer — one-shot `build_federation_group`, no L8 check (one-way declaration) (Phase 1D.2) | Accepted | 2026-05-20 |
| [0033](ADR-0033-cross-credential-l25-domain-separation.md) | Cross-credential L25 domain separation — `<credential>_signing_input` helpers + 1D.0 corpus respin (Phase 1D.0 follow-up) | Accepted | 2026-05-20 |
| [0034](ADR-0034-discovery.md) | Push/pull X-Site TC chain discovery — bundle wire type + BFS engine + `BundleFetcher` trait (Phase 1D.3) | Accepted | 2026-05-20 |
| [0035](ADR-0035-snapshot-signer.md) | Status snapshot daily-signing automation — L25 day-one + interval gate (Phase 1D.4) | Accepted | 2026-05-20 |
| [0036](ADR-0036-metrics.md) | Operator metrics + `/metrics` HTTP scrape — typed registry + hand-rolled Prometheus text format + tokio TcpListener server (Phase 1D.5) | Accepted | 2026-05-20 |
| [0037](ADR-0037-phase-1d-closeout.md) | Phase 1D close-out + `ADMISSION.md` v0.9 publication (Phase 1D close-out) | Accepted | 2026-05-20 |
| [0038](ADR-0038-l25-queue-closeout.md) | L25 queue close-out — `Rac` + `DisasterBatch` + `DisasterOfficerSet` + `StatusListBucket` signing inputs (post-1D follow-up) | Accepted | 2026-05-20 |
| [0039](ADR-0039-address-module.md) | `prudent_core::address` — RFC 4193 + ORCHIDv2 + CGA Sec verify; shared `four_pubkey_ikm` helper; mesh-side L15 lock (Phase 2A.0) | Accepted | 2026-05-20 |
| [0084](ADR-0084-prudent-l2.md) | batman-adv (L2) adopted as a data plane for multicast apps (ATAK Mesh SA `239.2.3.1:6969`) + **`prudent-l2`**: userspace E2E payload-encryption shim (`prudent-l2d`) over stock batman-adv — AEAD frames under experimental ethertype 0x88B5/6, pairwise KEM sessions (unicast true E2E, immediate revocation) + epoch-numbered group DEK (membership-scoped, zero-RF-disruption epoch bumps); WPA3-SAE demoted to lazily-rotated outer hygiene (`agent-batman-adv`, ADR-0027 pattern); three-tier consumer taxonomy (adapter agents / in-house planes / substrates); honest caveats: group insider sender-forgery, unauthenticated OGMs, directory-based MAC↔identity binding; 10 blocking gates incl. group-rekey-under-partition. Consolidates the two 2026-07 drafts (WPA3-underlay + prudent-l2) | Proposed | 2026-07-06 |
| [0083](ADR-0083-control-frame-cadence.md) | Control-frame cadence decoupled from the election tick — PeerAdvertisement at `advert_interval` 30 s + 0–5 s jitter (`MESH_ROUTING §3.3`, was ~5/s), self-root refresh at 10 s (= ROOT_TIMEOUT/3, was ~5/s mesh-wide), expedited advert on content change (keeps SIGHUP hot-reload at ~one tick), targeted RootAnnouncement replay on PeerUp (join sync), explicit QUIC keepalive 5 s / idle 30 s (chatter was the accidental keepalive); closes issue #21, found on the 2026-07-02 hardware bench | Accepted | 2026-07-02 |
| [0082](ADR-0082-federation-ula-bound.md) | Federation routing is bounded to ULA space (`fc00::/7`) on both sides — no advert (even `::/0`) can capture internet egress; unrouted ULA destinations drop observably (`ula_no_route_drop`) instead of leaking to the uplink; routing-core mirror retained under an executable parity contract (`tests/federation_parity.rs`) | Accepted | 2026-07-02 |
| [0081](ADR-0081-rekor-logid-discovery-deferred.md) | `did:web` RekorV2 `LogId` discovery deferred — the seeded snapshot is the daemon's `LogId` source (M4.4) | Accepted | 2026-07-01 |
| [0080](ADR-0080-seeded-admission-provisioning.md) | Seeded admission provisioning — operator-seeded files (site root, STH snapshot, status lists) are the daemon functional verifier's floor; replaces the fail-closed stub (M4.1) | Accepted | 2026-07-01 |
| [0079](ADR-0079-kernel-side-data-path-analysis.md) | Kernel-side (WireGuard-style) data path — analysed and **deferred**; userspace TUN datapath is v1 | Accepted | 2026-06-29 |
| [0078](ADR-0078-group-transport-primitive.md) | Group-transport primitive — MLS-keyed (RFC 9420, hybrid PQ ciphersuite, FS+PCS across churn), tree-replicated unicast group channel over the overlay; pulls the deferred group-messaging primitive forward; `GroupFrame` envelope on ADR-0076 carrier rules; membership gated by a capability scope + driven by admission Add/Remove (ADR-0075); no IP multicast / no prefix routing (ADR-0047); application-agnostic | Accepted | 2026-06-29 |
| [0077](ADR-0077-internet-gateway-default-route.md) | Internet-gateway default-route — `is_gateway` flag inside the hybrid-signed `PeerAdvertisement` (unforgeable, capability-downgraded under `admission-trust`); non-member destinations greedy/snake-routed to the nearest gateway for host-kernel NAT/NAT64 egress; gateway loop-guard + hop-limit backstop; host owns the `::/0 dev prdt0` default-route lifecycle | Accepted | 2026-06-28 |
| [0076](ADR-0076-quic-stream-carrier-for-control-frames.md) | Carry PQ-signed control frames over QUIC uni streams, not datagrams — hybrid (Ed25519+ML-DSA) control envelopes run ~2.4–3.3 KB and a QUIC DATAGRAM cannot fragment (RFC 9221), so all control frames hit `TooLarge` on a 1500-MTU link (loopback's 64 K MTU hid it); control → reliable uni streams, data plane stays on datagrams; new lesson **L29** | Accepted | 2026-06-06 |
| [0075](ADR-0075-mid-session-revocation-eviction.md) | Thumbprint-based withdrawal in the standalone routing runner | Superseded by ADR-0114 for the native daemon | 2026-06-01 |
| [0074](ADR-0074-cross-protocol-substrate-sim.md) | Cross-protocol substrate simulation — new `prudent-interop` test-only crate; one `AgentState` revocation delta fans out to all four consumer projections (Nebula/Yggdrasil/MeshCore/Tor) + the Prudent Mesh `RevocationMutation` path; models propagation not credential crypto; `gateway_node`/`disaster_consumers`/networked PeerTable eviction deferred (Tier 3 of the simulation-coverage effort) | Accepted | 2026-05-31 |
| [0073](ADR-0073-tun-crate-swap-tappers-to-tun-rs.md) | Swap kernel TUN backing crate `tappers` → `tun-rs` (Apache-2.0) — `tappers 0.4.2` fails `aarch64-unknown-linux-musl` cross-compile (missing rtnetlink `libc` consts + glibc-vs-musl `ioctl` signature); `tun-rs` is musl-clean, keeps tokio-async + multi-platform; supersedes ADR-0052's crate choice (trait shape + test posture unchanged); H1 hardware bench | Accepted | 2026-05-29 |
| [0072](ADR-0072-prudent-meshd-daemon-track-closeout.md) | `prudent-meshd` daemon track close-out (3-D.0 → 3-D.3c) — config/keys/signals, `run_runtime` task graph, TUN+forwarder ping6, pre-PeerUp admission VC gate; 15 `production_*` counters; 17 daemon integration tests; records the week-long CI-red episode + repair (PRs #1/#2) | Accepted | 2026-05-29 |
| [0071](ADR-0071-site-root-pubkey-wire-format.md) | `SiteRootPubkey` on-disk wire format — operator-installed trust anchor (field-per-pubkey, no validity window); `to_trusted_root` gated on `admission-trust` (3-D.3c.0a) | Accepted | 2026-05-28 |
| [0070](ADR-0070-peer-delivery-trait-and-sync-outbound.md) | `PeerDelivery` trait + synchronous outbound dispatch; relocate transport/runner traits into `prudent-mesh` (flip the mesh/sim dep arrow) — supersedes ADR-0069 D1/D3 (Wave B) | Accepted | 2026-05-27 |
| [0069](ADR-0069-prudent-meshd-production-runtime.md) | `prudent-meshd` production runtime: `TreeRunner` ↔ QUIC accept/connect ↔ data plane wiring + the 3-D.3a/b/c sub-batch plan | Accepted (D1/D3 superseded by ADR-0070) | 2026-05-26 |
| [0068](ADR-0068-prudent-meshd-config.md) | `prudent-meshd` daemon: TOML config + four PKCS#8 PEM key files + signal/UDS-stats/runtime surface (3-D.0/3-D.1/3-D.2) | Accepted | 2026-05-26 |
| [0067](ADR-0067-phase-3f-closeout.md) | Phase 3F close-out: AEM production integration — `ReconciliationEngine` in `TreeRunner`, third tick task, demerit/disconnect dispatch, 10-node madsim convergence | Accepted | 2026-05-26 |
| [0066](ADR-0066-aem-production-integration.md) | AEM production integration — engine + reconcilers in the production runtime; tags `0x05`/`0x06`; disconnect cleanup-before-close ordering invariant | Accepted | 2026-05-25 |
| [0065](ADR-0065-disaster-mode-scope.md) | Disaster Mode QUIC admission uses `mesh.peer` (no scope narrowing) | Accepted | 2026-05-25 |
| [0064](ADR-0064-bootstrap-signature-verification.md) | Admission-served bootstrap signature verification (v1) — `SignedBootstrapList` + `mesh.bootstrap` scope + RFC COSE purpose/context | Accepted (carrier superseded by ADR-0097) | 2026-05-25 |
| [0063](ADR-0063-phase-3e-closeout.md) | Phase 3E close-out: QUIC trust-mode swap wiring — `ArcSwap<TrustMode>` cell, runner-published disaster mode, late-attach safety, 3 metrics | Accepted | 2026-05-25 |
| [0062](ADR-0062-phase-3d-closeout.md) | Phase 3D close-out: Disaster Mode integrated path — `CachedSnapshot` + `build_verifier`, `enter/exit_disaster_mode`, retroactive batch ingestion | Accepted | 2026-05-25 |
| [0061](ADR-0061-phase-3c-closeout.md) | Phase 3C close-out: admission-attested root election — `ElectionMode::V2AdmissionAttested`, `authorized_roots` gate, `handle_tick` convergence guard | Accepted | 2026-05-24 |
| [0060](ADR-0060-phase-3b-closeout.md) | Phase 3B close-out: `RevocationMutation` flood protocol — frame tag `0x04`, `RevocationCache` LRU-1024, dedup→forward; 200/1k/5k/10k-node propagation gates | Accepted | 2026-05-24 |
| [0059](ADR-0059-phase-3a-closeout.md) | Phase 3A close-out: post-handshake VC presentation protocol over QUIC bidi stream 0; `TrustMode`, `negotiate_vc`, `admission-trust` feature; 6 metrics | Accepted (carrier superseded by ADR-0097) | 2026-05-24 |
| [0058](ADR-0058-phase-2f-closeout.md) | Phase 2F close-out: operations + scale — metrics server, 1k-node soak gate, EC2 benchmark scripts, RTT/tree-depth metrics, `MESH_ROUTING.md` v1.0 | Accepted | 2026-05-24 |
| [0057](ADR-0057-phase-2e-closeout.md) | Phase 2E close-out: bootstrap — mDNS + static list + admission-layer-served (`MeshRoutingBootstrap2025`) fetch path | Accepted | 2026-05-24 |
| [0056](ADR-0056-phase-2d-closeout.md) | Phase 2D close-out: anti-entropy mesh (AEM) — engine + PinSketch/Negentropy reconcilers + sim runner; §6 ambiguities resolved | Accepted | 2026-05-23 |
| [0055](ADR-0055-aem-architecture.md) | Anti-entropy architecture — three §6 spec ambiguities resolved: §6.2 PinSketch→Negentropy transition is **signalled** via new `PinSketchFailure` wire artifact; §6.3 expedited trigger uses **100–500 ms jittered window with per-peer coalesce**; §6.4 demerit observation is **per-peer per-60s sliding window** + absolute floor 50 + sustained-5-windows disconnect, no admission-VC exemption. New `prudent_mesh::aem` module + `prudent_core::aem` wire types + `pinsketch_failure_signing_input` L25 helper + 17th project-wide pin row + 7 new MeshMetrics counters (Phase 2D.0) | Accepted | 2026-05-22 |
| [0054](ADR-0054-phase-2c-closeout.md) | Phase 2C close-out — `prudent_mesh::data_plane` (NextHopTable + outbound_loop + inbound_loop_for_connection); 2-node + 3-node ping6 integration tests; IPv6-keyed data plane vs thumbprint-keyed routing layer (translation deferred to post-2C); inventory of ADRs 0047–0054, modules, 15 new metrics; routing-protocol integration + Go byte-equality + p99 benchmark deferred (Phase 2C.7) | Accepted | 2026-05-22 |
| [0053](ADR-0053-quic-connection-migration.md) | QUIC connection migration verification — `PeerEndpoint::rebind` wraps `quinn::Endpoint::rebind`; new `quic_endpoint_rebinds_total` metric; 3 integration tests (single rebind, two consecutive rebinds, failed-rebind retains old socket); p99-latency benchmark deferred to a future harness (Phase 2C.6) | Accepted | 2026-05-22 |
| [0052](ADR-0052-tun-device-abstraction.md) | `prudent_mesh::tun` — `TunDevice` trait (native `async fn` + generic dispatch), `MemoryTunDevice` test impl, `KernelTunDevice` wrapping `tappers::tokio::AsyncTun` (Linux + macOS, license-compatible alternative to WTFPL `tun` crate), IPv6 packet-parse helpers, 3 new operator counters; unprivileged unit tests + `#[ignore]`-gated kernel integration test (Phase 2C.5) | Accepted | 2026-05-22 |
| [0051](ADR-0051-quic-transport.md) | `quinn` glue + `PeerEndpoint` + `PeerConnection` carrying ADR-0048 framed datagrams over the ADR-0049/0050 hybrid TLS link; 10 new `MeshMetrics` counters (handshake outcomes + per-frame-kind send/recv + unknown-tag); concrete (non-trait) API; integration test on `127.0.0.1` ephemeral ports (Phase 2C.4) | Accepted | 2026-05-22 |
| [0050](ADR-0050-hybrid-tls-cert.md) | Hybrid Ed25519+ML-DSA-44 self-signed end-entity cert + verifier — dedicated TLS Ed25519 keypair (L25 fix vs. long-term Ed25519 reuse); hybrid delegation signature binds TLS pubkey to L15 identity; `HybridCertVerifier` reconstructs four-pubkey thumbprint from cert extensions + asserts SubjectCN match (Phase 2C.3) | Superseded by ADR-0108 | 2026-05-22 |
| [0049](ADR-0049-tls-hybrid-kex-config.md) | Hybrid TLS 1.3 KEX configuration — `X25519MLKEM768`-only `CryptoProvider` + TLS 1.3-only `ClientConfig` / `ServerConfig` builders + handshake conformance test (positive + classical-only-rejected negative) (Phase 2C.2) | Accepted | 2026-05-22 |
| [0048](ADR-0048-inter-peer-framing-and-address-reverse-lookup.md) | Inter-peer datagram framing (leading-byte discriminator: 0x01 RootAnn / 0x02 PeerAd / 0x03 Data) + `PeerTable::find_by_address` reverse-lookup index (Phase 2C.0 + 2C.1) | Accepted | 2026-05-22 |
| [0047](ADR-0047-ip-overlay-architecture.md) | Prudent Mesh is a Yggdrasil-class IP overlay; QUIC is the inter-peer link, not the application session abstraction — `MESH_ROUTING §4` rewrite + TUN integration added to Phase 2C (pre-2C clarification) | Accepted | 2026-05-22 |
| [0046](ADR-0046-phase-2b-closeout.md) | Phase 2B (routing primitive) close-out — 100-node madsim convergence gate met; ADR-0041..ADR-0045 inventoried; deferred items routed to 2C+ (Phase 2B.5) | Accepted | 2026-05-22 |
| [0045](ADR-0045-mesh-metrics-and-grinding-detector.md) | Mesh-runtime operator metrics (`MeshMetrics` + Prometheus text renderer) + per-root sliding-window root-grinding detector (alert at >10 re-elections/hour per `MESH_ROUTING §6.4`) (Phase 2B.4) | Accepted | 2026-05-22 |
| [0044](ADR-0044-selection-policy-impls.md) | `SelectionPolicy` production impls (`RandomReachable`, `SignalStrengthTopK`) + `pick_next_hop_with_policy` + runner-side opt-in policy wiring (Phase 2B.3) | Accepted | 2026-05-22 |
| [0043](ADR-0043-forwarding-greedy-snake.md) | Forwarding decision: greedy + snake fallback under `prudent_mesh::routing::forward`; `PeerTable`; tick-driven `PeerAdvertisement` emission; XOR-distance snake (Phase 2B.2) | Accepted | 2026-05-21 |
| [0042](ADR-0042-routing-reelection-freshness-signal.md) | Re-election freshness signal: only `RootAnnouncement` resets the timer — `prudent-mesh` scaffold + root election state machine + `Clock` trait promotion + L14 day-one `SelectionPolicy` skeleton (Phase 2B.1) | Accepted | 2026-05-21 |
| [0041](ADR-0041-routing-wire-types.md) | `prudent_core::routing` — TreeCoordinate, RootAnnouncement, PeerAdvertisement wire types + L25 day-one signing-input helpers (Phase 2B.0) | Accepted | 2026-05-20 |
| [0040](ADR-0040-review-followup-l15-and-domain-separation-hardening.md) | Review follow-up — L15 structural lock (`from_pubkeys` routes through `four_pubkey_ikm`) + project-wide `domain_separated_digest` helper + 13-tag project-wide pin (post-2A.0 review) | Accepted | 2026-05-20 |
