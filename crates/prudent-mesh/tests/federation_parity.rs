//! ADR-0082 §3 — the **executable parity contract** between the two
//! federation routing implementations (issue #20).
//!
//! The two paths:
//!   - the pure routing core, `routing::forward::route_to_federation`,
//!     reached through its production entry `pick_next_hop` (thumbprint/
//!     coordinate-keyed; goes live with the future dynamic-`NextHopTable`
//!     wiring, same status as `route_to_gateway`);
//!   - the live data plane, `daemon::runtime::DirectPeersNextHopTable::
//!     federation_lookup`, reached through its production entry
//!     `NextHopTable::lookup` (address-keyed).
//!
//! The contract (ADR-0082 §3): identical **semantics** — ULA-bounded
//! (`fc00::/7`), own-prefix egress precedes carrier forwarding (loop
//! guard), longest-prefix-match first, deterministic total order, and a
//! ULA destination never falls back to the internet path. The final
//! **tie key deliberately differs** by layer-available data (tree
//! distance → lex-min *thumbprint* in the core; lex-min *address* in the
//! table), so identity agreement is asserted exactly when the tie key
//! cannot be observed: a unique carrier at the maximum matched prefix
//! length. With multiple equally-specific live carriers only the
//! decision class must agree (and the chosen carrier must be one of the
//! eligible set on both sides) — one scenario below constructs
//! anti-monotone identities specifically to *observe* the documented
//! divergence and prove it is bounded to the tie.
//!
//! Every scenario is expressed once and projected into both
//! vocabularies by the harness, then swept:
//!   - a 2×2×5 grid (self_is_gateway × self_covers × peer-state) run
//!     against both a ULA and a global destination — the differential
//!     oracle is the *other implementation* (no hand-computed
//!     expectations), plus two absolute ADR-0082 invariants:
//!       * a ULA destination NEVER classifies as the internet path;
//!       * a non-ULA destination NEVER classifies as federation;
//!   - hand-picked structural cases: LPM across distinct lengths,
//!     live-shorter-beats-dead-longer, equal-length tie (identity
//!     divergence observed + bounded), `::/0` breadth bound both ways,
//!     the `fc..` ULA half, and self+carrier precedence.
//!
//! Live links: `DirectPeersNextHopTable` filters carriers through
//! `QuicPeerLinks::get_by_ipv6`, which stores real `PeerConnection`s —
//! so the harness completes ONE real hybrid QUIC handshake and
//! registers clones of that connection (it is `Arc`-shaped) under each
//! live peer's synthetic identity. Dead peers exist only in the
//! `PeerTable` (advertised, no link) — mirrored in the core by absence
//! from `candidates` (which is the link-neighbour set by contract).

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::net::SocketAddr;
use std::sync::Arc;

use prudent_core::address::{Ipv6Address, Ipv6Prefix, NetworkGid};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_core::routing::{PeerAdvertisement, TreeCoordinate};
use prudent_mesh::daemon::runtime::{DirectPeersNextHopTable, QuicPeerLinks};
use prudent_mesh::data_plane::next_hop::{NextHopDecision, NextHopTable};
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::peer::{PeerCandidate, PeerTable, PeerTier};
use prudent_mesh::quic::{accept, connect, PeerConnection, PeerEndpoint};
use prudent_mesh::routing::forward::{pick_next_hop, ForwardingDecision, ForwardingInputs};
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};

/// Mesh GID — the grid + structural federation cases keep their
/// destinations OUTSIDE fd[GID]::/48 so the table's `is_mesh_local`
/// short-circuit never preempts federation; the dedicated mesh-local
/// guard case (`in_mesh_dest`) deliberately lands INSIDE it to assert
/// both sides drop ahead of federation.
const TEST_GID: NetworkGid = NetworkGid([0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);

const SELF_THUMB: [u8; 32] = [0x11; 32];

fn self_mesh_addr() -> Ipv6Address {
    Ipv6Address([
        0xfd, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ])
}

/// This mesh's own `fd[GID]::/48` — the mesh-local guard boundary. A
/// non-member destination inside it must drop on BOTH sides (the table's
/// `is_mesh_local`, the core's `self_mesh_prefix` guard), never federate.
fn self_mesh_prefix() -> Ipv6Prefix {
    pfx(
        [
            0xfd, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        48,
    )
}

/// A destination INSIDE this mesh's own `fd[GID]::/48` — an in-mesh
/// member address the node holds no route to. Distinct from `self_mesh_addr`.
fn in_mesh_dest() -> Ipv6Address {
    Ipv6Address([
        0xfd, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
    ])
}

fn pfx(bytes: [u8; 16], len: u8) -> Ipv6Prefix {
    Ipv6Prefix::new(bytes, len).expect("canonical prefix")
}

/// The ULA destination the grid + most structural cases route.
fn ula_dest() -> Ipv6Address {
    Ipv6Address([
        0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ])
}

/// A globally-routable (internet) destination.
fn global_dest() -> Ipv6Address {
    Ipv6Address([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ])
}

/// /32 covering `ula_dest`.
fn covering_32() -> Ipv6Prefix {
    pfx(
        [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
    )
}

/// /16 covering `ula_dest` (broader).
fn covering_16() -> Ipv6Prefix {
    pfx([0xfd, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 16)
}

/// /48 covering `ula_dest` (narrower).
fn covering_48() -> Ipv6Prefix {
    pfx(
        [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        48,
    )
}

/// A ULA prefix that does NOT cover `ula_dest`.
fn non_covering() -> Ipv6Prefix {
    pfx(
        [0xfd, 0x11, 0x22, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
    )
}

// ===== scenario vocabulary ==============================================

#[derive(Clone)]
struct PeerSpec {
    /// L15 identity as seen by the routing core.
    thumb: [u8; 32],
    /// Mesh address as seen by the data-plane table. Must never equal a
    /// scenario destination (the table's direct-member `Forward` branch
    /// would preempt federation).
    address: Ipv6Address,
    prefixes: Vec<Ipv6Prefix>,
    is_gateway: bool,
    /// Live = has an open transport link: registered in `QuicPeerLinks`
    /// AND present in the core's `candidates` (the link-neighbour set).
    /// Dead = advertised (in `PeerTable`) but no link — absent from
    /// `candidates` by the forward.rs module contract.
    live: bool,
}

/// Monotone synthetic identity: thumb and address order agree, so the
/// deliberate tie-key difference is unobservable (identity must match).
fn peer(i: usize, prefixes: Vec<Ipv6Prefix>, is_gateway: bool, live: bool) -> PeerSpec {
    let mut address = [0u8; 16];
    address[0] = 0xfd;
    address[1] = 0x77;
    address[15] = (i + 1) as u8;
    PeerSpec {
        thumb: [0x20 + i as u8; 32],
        address: Ipv6Address(address),
        prefixes,
        is_gateway,
        live,
    }
}

struct Scenario {
    name: String,
    self_is_gateway: bool,
    self_prefixes: Vec<Ipv6Prefix>,
    peers: Vec<PeerSpec>,
    dest: Ipv6Address,
}

/// Decision class shared by both vocabularies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Class {
    FederationEgress,
    /// Forwarded toward a federation carrier; payload = peer index.
    FederationForward(Option<usize>),
    /// Any internet-path outcome (egress locally or toward a gateway).
    Internet,
    Drop,
}

impl Class {
    fn is_federation(self) -> bool {
        matches!(self, Class::FederationEgress | Class::FederationForward(_))
    }
    /// Class equality ignoring the carrier identity payload.
    fn same_kind(self, other: Class) -> bool {
        matches!(
            (self, other),
            (Class::FederationEgress, Class::FederationEgress)
                | (Class::FederationForward(_), Class::FederationForward(_))
                | (Class::Internet, Class::Internet)
                | (Class::Drop, Class::Drop)
        )
    }
}

// ===== projections =======================================================

fn coord(root: [u8; 32], path: Vec<u16>) -> TreeCoordinate {
    TreeCoordinate {
        root_pubkey_thumbprint: root,
        root_sequence: 1,
        path,
    }
}

/// Project into the routing core and classify. Self is the tree root;
/// every live peer is a direct neighbour at depth 1 (matching the
/// data-plane table, whose carriers are all direct peers).
fn run_core(s: &Scenario) -> Class {
    let self_c = coord(SELF_THUMB, vec![]);
    let candidates: Vec<PeerCandidate> = s
        .peers
        .iter()
        .enumerate()
        .filter(|(_, p)| p.live)
        .map(|(i, p)| PeerCandidate {
            thumb: PubkeyThumbprint(p.thumb),
            tree_coord: coord(SELF_THUMB, vec![(i + 1) as u16]),
            tier: PeerTier::Single,
            signal_strength: None,
            last_seen_ms: 0,
            is_gateway: p.is_gateway,
            federated_prefixes: p.prefixes.clone(),
        })
        .collect();
    let inputs = ForwardingInputs {
        self_thumb: PubkeyThumbprint(SELF_THUMB),
        self_coord: &self_c,
        dest_thumb: PubkeyThumbprint([0; 32]),
        dest_coord: None,
        candidates: &candidates,
        dest_is_member: false,
        self_is_gateway: s.self_is_gateway,
        dest_address: Some(s.dest),
        self_federated_prefixes: &s.self_prefixes,
        // ADR-0077 mesh-local guard: the core mirror of the table's
        // `is_mesh_local` short-circuit. Feed it this mesh's own /48 so a
        // destination inside `fd[GID]::/48` drops on the core side exactly
        // as the table drops it (bumping `mesh_no_route_drop`).
        self_mesh_prefix: Some(self_mesh_prefix()),
    };
    match pick_next_hop(&inputs) {
        ForwardingDecision::FederationEgress => Class::FederationEgress,
        ForwardingDecision::ToFederation(t) => {
            Class::FederationForward(s.peers.iter().position(|p| PubkeyThumbprint(p.thumb) == t))
        }
        ForwardingDecision::ToGateway(_) | ForwardingDecision::Egress => Class::Internet,
        ForwardingDecision::Drop => Class::Drop,
        other @ (ForwardingDecision::Local | ForwardingDecision::Forward(_)) => {
            panic!("[{}] core returned {other:?} for a non-member dest", s.name)
        }
    }
}

/// Project into the data-plane table and classify. `Forward` is
/// disambiguated (federation carrier vs internet gateway) by the
/// dedicated counters (L28) on a per-scenario metrics registry.
fn run_table(s: &Scenario, live_conn: &PeerConnection, filler_keyset: &KeySetBytes) -> Class {
    let links = Arc::new(QuicPeerLinks::new(TEST_GID));
    let peer_table = PeerTable::arc();
    for p in &s.peers {
        let adv = PeerAdvertisement {
            node_pubkey_thumbprint: p.thumb,
            node_keyset: filler_keyset.clone(),
            node_address: p.address,
            tree_coord: coord(SELF_THUMB, vec![1]),
            neighbor_count: 1,
            uptime_ms: 0,
            advertised_at: 1_000,
            is_gateway: p.is_gateway,
            federated_prefixes: p.prefixes.clone(),
        };
        let _ = peer_table.update_from_advert(&adv, 1_000);
        if p.live {
            links.register(PubkeyThumbprint(p.thumb), p.address, live_conn.clone());
        }
    }
    let metrics = MeshMetrics::arc();
    let table = DirectPeersNextHopTable::with_gateway(
        self_mesh_addr(),
        links,
        peer_table,
        s.self_is_gateway,
        Arc::clone(&metrics),
    );
    table.set_federated_prefixes(s.self_prefixes.clone());
    match table.lookup(s.dest) {
        NextHopDecision::FederationEgress => Class::FederationEgress,
        NextHopDecision::Forward(a) => {
            if metrics.federation_selected_total() == 1 {
                Class::FederationForward(s.peers.iter().position(|p| p.address == a))
            } else {
                assert_eq!(
                    metrics.gateway_selected_total(),
                    1,
                    "[{}] table Forward without a federation/gateway counter",
                    s.name
                );
                Class::Internet
            }
        }
        NextHopDecision::Egress => Class::Internet,
        NextHopDecision::Drop => Class::Drop,
        NextHopDecision::Local => panic!("[{}] table returned Local for a non-self dest", s.name),
    }
}

// ===== the differential assertion =======================================

/// Live covering carriers' indices at the maximum matched prefix length.
fn eligible_at_max(s: &Scenario) -> Vec<usize> {
    let matched: Vec<(usize, u8)> = s
        .peers
        .iter()
        .enumerate()
        .filter(|(_, p)| p.live)
        .filter_map(|(i, p)| {
            p.prefixes
                .iter()
                .filter(|x| x.contains(&s.dest))
                .map(|x| x.prefix_len())
                .max()
                .map(|len| (i, len))
        })
        .collect();
    let Some(max) = matched.iter().map(|(_, l)| *l).max() else {
        return Vec::new();
    };
    matched
        .into_iter()
        .filter(|(_, l)| *l == max)
        .map(|(i, _)| i)
        .collect()
}

fn assert_parity(s: &Scenario, live_conn: &PeerConnection, filler_keyset: &KeySetBytes) {
    let core = run_core(s);
    let table = run_table(s, live_conn, filler_keyset);

    // 1. Decision classes must agree.
    assert!(
        core.same_kind(table),
        "[{}] decision class diverged: core={core:?} table={table:?}",
        s.name
    );

    // 2. ADR-0082 absolute invariants, on BOTH sides.
    for (side, class) in [("core", core), ("table", table)] {
        if s.dest.is_unique_local() {
            assert_ne!(
                class,
                Class::Internet,
                "[{}] {side}: ULA destination reached the internet path",
                s.name
            );
        } else {
            assert!(
                !class.is_federation(),
                "[{}] {side}: non-ULA destination captured by federation ({class:?})",
                s.name
            );
        }
    }

    // 3. Carrier identity: REQUIRED to match when the tie key cannot be
    //    observed (a unique carrier at the max matched prefix length);
    //    otherwise both picks must at least be eligible.
    if let (Class::FederationForward(c), Class::FederationForward(t)) = (core, table) {
        let eligible = eligible_at_max(s);
        let c = c.unwrap_or_else(|| panic!("[{}] core chose an unknown carrier", s.name));
        let t = t.unwrap_or_else(|| panic!("[{}] table chose an unknown carrier", s.name));
        assert!(
            eligible.contains(&c) && eligible.contains(&t),
            "[{}] a side chose an ineligible carrier: core={c} table={t} eligible={eligible:?}",
            s.name
        );
        if eligible.len() == 1 {
            assert_eq!(
                c, t,
                "[{}] unique-eligible carrier but the sides disagree",
                s.name
            );
        }
    }
}

// ===== the sweep =========================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn federation_routing_parity_core_vs_data_plane() {
    // One real hybrid QUIC handshake backs every "live" registry entry
    // (PeerConnection is Arc-shaped; clones are cheap and identity is
    // irrelevant — the table only asks `get_by_ipv6(..).is_some()`).
    let (keyset, secrets) = derive_keyset_from_seed([0x42; 32]);
    let now: u64 = 1_900_000_000;
    let params = || HybridCertParams {
        not_before_unix_secs: 1_600_000_000,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_mldsa_seed: [0x33; 32],
    };
    let server_bundle =
        build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params()).unwrap();
    let client_bundle =
        build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params()).unwrap();
    let metrics = MeshMetrics::arc();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = PeerEndpoint::bind(
        bind,
        server_bundle,
        TEST_GID,
        TrustMode::TofuOpen,
        metrics.clone(),
    )
    .unwrap();
    let client = PeerEndpoint::bind(
        bind,
        client_bundle,
        TEST_GID,
        TrustMode::TofuOpen,
        metrics.clone(),
    )
    .unwrap();
    let server_addr = server.local_addr().unwrap();
    let server_task =
        tokio::spawn(async move { accept(&server).await.expect("accept ok").expect("incoming") });
    let live_conn = connect(&client, server_addr, "peer.prudent-mesh.local")
        .await
        .expect("hybrid handshake succeeds");
    let server_side = server_task.await.expect("server task");
    let filler_keyset = KeySetBytes::from(&keyset);

    let mut scenarios: Vec<Scenario> = Vec::new();

    // --- the 2×2×5×2 grid -------------------------------------------------
    #[derive(Clone, Copy, Debug)]
    enum PeerState {
        None,
        LiveCovering,
        DeadCovering,
        LiveNonCovering,
        LiveGateway,
    }
    for self_is_gateway in [false, true] {
        for self_covers in [false, true] {
            for peer_state in [
                PeerState::None,
                PeerState::LiveCovering,
                PeerState::DeadCovering,
                PeerState::LiveNonCovering,
                PeerState::LiveGateway,
            ] {
                for dest in [ula_dest(), global_dest()] {
                    let peers = match peer_state {
                        PeerState::None => vec![],
                        PeerState::LiveCovering => vec![peer(0, vec![covering_32()], false, true)],
                        PeerState::DeadCovering => vec![peer(0, vec![covering_32()], false, false)],
                        PeerState::LiveNonCovering => {
                            vec![peer(0, vec![non_covering()], false, true)]
                        }
                        PeerState::LiveGateway => vec![peer(0, vec![], true, true)],
                    };
                    scenarios.push(Scenario {
                        name: format!(
                            "grid: self_gw={self_is_gateway} self_covers={self_covers} \
                             peer={peer_state:?} dest_ula={}",
                            dest.is_unique_local()
                        ),
                        self_is_gateway,
                        self_prefixes: if self_covers {
                            vec![covering_32()]
                        } else {
                            vec![]
                        },
                        peers,
                        dest,
                    });
                }
            }
        }
    }

    // --- structural cases ---------------------------------------------------
    // LPM across distinct lengths: the /32 carrier must win over the /16
    // even though identity order is against it.
    scenarios.push(Scenario {
        name: "lpm: live /16 (idx0) vs live /32 (idx1) → idx1".into(),
        self_is_gateway: false,
        self_prefixes: vec![],
        peers: vec![
            peer(0, vec![covering_16()], false, true),
            peer(1, vec![covering_32()], false, true),
        ],
        dest: ula_dest(),
    });
    // A live broader carrier beats a dead narrower one (liveness filters
    // before LPM — the dead /48 must not shadow the live /16 into a drop).
    scenarios.push(Scenario {
        name: "lpm: dead /48 (idx0) vs live /16 (idx1) → idx1".into(),
        self_is_gateway: false,
        self_prefixes: vec![],
        peers: vec![
            peer(0, vec![covering_48()], false, false),
            peer(1, vec![covering_16()], false, true),
        ],
        dest: ula_dest(),
    });
    // Multi-prefix carrier: its LONGEST match (48) outranks the other
    // side's 32 even though its shortest (16) does not.
    scenarios.push(Scenario {
        name: "lpm: live {16,48} (idx0) vs live /32 (idx1) → idx0".into(),
        self_is_gateway: false,
        self_prefixes: vec![],
        peers: vec![
            peer(0, vec![covering_16(), covering_48()], false, true),
            peer(1, vec![covering_32()], false, true),
        ],
        dest: ula_dest(),
    });
    // Self + carrier both covering: self precedence (loop guard), even on
    // an internet gateway.
    scenarios.push(Scenario {
        name: "self+carrier both cover → FederationEgress".into(),
        self_is_gateway: true,
        self_prefixes: vec![covering_32()],
        peers: vec![peer(0, vec![covering_48()], false, true)],
        dest: ula_dest(),
    });
    // ::/0 breadth bound, both directions: it may carry ULA traffic but
    // can never capture a global destination.
    scenarios.push(Scenario {
        name: "::/0 advert + ULA dest → federation".into(),
        self_is_gateway: false,
        self_prefixes: vec![],
        peers: vec![peer(0, vec![pfx([0u8; 16], 0)], false, true)],
        dest: ula_dest(),
    });
    scenarios.push(Scenario {
        name: "::/0 advert + global dest + self gateway → internet".into(),
        self_is_gateway: true,
        self_prefixes: vec![],
        peers: vec![peer(0, vec![pfx([0u8; 16], 0)], false, true)],
        dest: global_dest(),
    });
    // The fc.. half of ULA space is federation's too.
    scenarios.push(Scenario {
        name: "fc-half ULA dest under fc00::/7 self prefix → FederationEgress".into(),
        self_is_gateway: true,
        self_prefixes: vec![pfx([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7)],
        peers: vec![],
        dest: Ipv6Address([0xfc, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]),
    });
    // Equal-length tie with ANTI-monotone identities (thumb order is the
    // reverse of address order), constructed to OBSERVE the deliberate
    // tie-key divergence: classes must agree and both picks must be
    // eligible, but identity agreement is not required (ADR-0082 §3).
    scenarios.push(Scenario {
        name: "equal-length tie, anti-monotone identities".into(),
        self_is_gateway: false,
        self_prefixes: vec![],
        peers: vec![
            PeerSpec {
                thumb: [0x30; 32], // lex-LARGER thumb…
                address: Ipv6Address([0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]), // …but lex-SMALLER address
                prefixes: vec![covering_32()],
                is_gateway: false,
                live: true,
            },
            PeerSpec {
                thumb: [0x21; 32],
                address: Ipv6Address([0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]),
                prefixes: vec![covering_32()],
                is_gateway: false,
                live: true,
            },
        ],
        dest: ula_dest(),
    });

    // ADR-0077 mesh-local guard: a non-member destination INSIDE this
    // mesh's own fd[GID]::/48 must DROP on both sides, ahead of federation,
    // even when a config-legal broad self prefix (fc00::/7) AND a live
    // covering carrier would otherwise capture it. This is the case the
    // rest of the sweep deliberately cannot reach (every other dest lies
    // outside fd[GID]::/48); without the core `self_mesh_prefix` guard the
    // core would FederationEgress while the table drops (mesh_no_route_drop).
    scenarios.push(Scenario {
        name: "mesh-local dest under fc00::/7 self + live carrier → Drop".into(),
        self_is_gateway: false,
        self_prefixes: vec![pfx([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7)],
        peers: vec![peer(
            0,
            vec![pfx([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7)],
            false,
            true,
        )],
        dest: in_mesh_dest(),
    });

    for s in &scenarios {
        assert_parity(s, &live_conn, &filler_keyset);
    }

    // Keep both connection ends alive through the whole sweep.
    drop(server_side);
    drop(live_conn);
}
