//! `prudent-fleet` — CLI scenario driver for the actor-based Prudent simulator.
//!
//! Default-mode (no `--cfg madsim`) runs the real-tokio parallel
//! runtime, suitable for scale runs measuring actual wall-clock
//! convergence behavior. Under `--cfg madsim` the same binary runs in
//! deterministic virtual time — useful for repro of a specific failure
//! seed but not for scale benchmarking. A startup banner (stderr +
//! tracing) declares which runtime is active so the operator never
//! has to guess (L11).
//!
//! PORT_ADAPT from sylvan's `sylvan-fleet.rs` (524 LoC). Adaptations:
//! - Dropped `--tier` / `--ae-symbols-per-tick` / `--peer-selection`
//!   (Prudent is single-tier; these knobs are sylvan-specific cruft).
//! - Dropped the `Lora` link kind (Prudent does not natively route over
//!   LoRa; those networks reach via explicit MeshCore / Reticulum
//!   gateways).
//! - Renamed binary `sylvan-fleet` → `prudent-fleet`.
//! - The runner is the Phase 0.B [`StubTreeRunner`] (real
//!   `prudent_mesh_routing_core::TreeRunner` arrives in Phase 1).
//! - The per-cluster histogram + BFS connectivity check + JSON shape
//!   are preserved (L11 — operator-visible failure mode).
//!
//! The binary is gated behind the `cli` feature via
//! `required-features = ["cli"]` in `Cargo.toml`. With
//! `--no-default-features` cargo skips this binary entirely; the
//! library still builds.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig};
use prudent_sim::topology::random_mesh;
use prudent_sim::PubkeyThumbprint;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "prudent-fleet",
    about = "Actor-based Prudent simulator (parallel tokio runtime, real wall-clock cadence)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Static N-node mesh on one link kind; measure convergence.
    Converge {
        /// Number of actors to spawn.
        #[arg(long, default_value_t = 30)]
        nodes: u32,
        /// Random-mesh degree per node (0 = full-mesh).
        #[arg(long, default_value_t = 4)]
        mesh_degree: u32,
        /// 32-byte hex top seed (default = all zero).
        #[arg(long)]
        seed: Option<String>,
        /// Link kind applied uniformly.
        #[arg(long, value_enum, default_value_t = LinkKindArg::Ethernet)]
        link_kind: LinkKindArg,
        /// Max wall-clock duration to wait for convergence.
        #[arg(long, value_parser = parse_duration, default_value = "30s")]
        virtual_time_budget: Duration,
        /// Stability window — single elected root must hold this long.
        #[arg(long, value_parser = parse_duration, default_value = "1s")]
        stability_ticks: Duration,
        /// Per-runner advert broadcast cadence.
        #[arg(long, value_parser = parse_duration, default_value = "100ms")]
        advert_interval: Duration,
        /// Output directory for `convergence.json`. When unset, the
        /// summary prints to stdout (the gate command).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum LinkKindArg {
    Halow,
    Ethernet,
    Loopback,
}

impl From<LinkKindArg> for LinkKind {
    fn from(v: LinkKindArg) -> Self {
        match v {
            LinkKindArg::Halow => LinkKind::HaLow,
            LinkKindArg::Ethernet => LinkKind::Ethernet,
            LinkKindArg::Loopback => LinkKind::Loopback,
        }
    }
}

fn parse_duration(value: &str) -> Result<Duration, String> {
    // Use documented systemd unit aliases, including ASCII us and compound durations.
    let mut parser = fundu::CustomDurationParser::with_time_units(&fundu::SYSTEMD_TIME_UNITS);
    parser
        .parse_multiple(true, None)
        .allow_time_unit_delimiter(true);
    let parsed = parser.parse(value).map_err(|e| e.to_string())?;
    Duration::try_from(parsed).map_err(|e| e.to_string())
}

fn parse_seed(opt: Option<String>) -> Result<[u8; 32], anyhow::Error> {
    let Some(s) = opt else {
        return Ok([0u8; 32]);
    };
    let bytes = hex::decode(s.trim_start_matches("0x"))?;
    if bytes.len() != 32 {
        anyhow::bail!(
            "--seed must decode to exactly 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    let cli = Cli::parse();
    // Runtime builder selection cfg-split per ADR-0007: real tokio gets
    // multi-threaded for parallel-scale fleet runs; madsim-tokio is
    // single-threaded deterministic by design and only exposes
    // `new_current_thread`. Both branches go through `.enable_all()`
    // + `.build()` to keep the rest of main() identical.
    //
    // Operator-visible runtime banner per L11 — same binary,
    // semantically different runtime under each lane; never surprise
    // an operator about which one is in play.
    #[cfg(not(madsim))]
    {
        tracing::info!(runtime = "tokio-multi-thread", "prudent-fleet starting");
        eprintln!(
            "prudent-fleet: runtime = tokio multi-threaded (parallel-scale, real wall-clock)"
        );
    }
    #[cfg(madsim)]
    {
        tracing::info!(
            runtime = "madsim-tokio-current-thread",
            "prudent-fleet starting"
        );
        eprintln!(
            "prudent-fleet: runtime = madsim-tokio current-thread (deterministic virtual time)"
        );
    }
    #[cfg(not(madsim))]
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    #[cfg(madsim)]
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let rt = match builder.enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("prudent-fleet: failed to build tokio runtime: {e:#}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("prudent-fleet: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.cmd {
        Cmd::Converge {
            nodes,
            mesh_degree,
            seed,
            link_kind,
            virtual_time_budget,
            stability_ticks,
            advert_interval,
            out_dir,
        } => {
            run_converge(ConvergeArgs {
                nodes,
                mesh_degree,
                top_seed: parse_seed(seed)?,
                link_kind: link_kind.into(),
                virtual_time_budget,
                stability_ticks,
                advert_interval,
                out_dir,
            })
            .await
        }
    }
}

struct ConvergeArgs {
    nodes: u32,
    mesh_degree: u32,
    top_seed: [u8; 32],
    link_kind: LinkKind,
    virtual_time_budget: Duration,
    stability_ticks: Duration,
    advert_interval: Duration,
    out_dir: Option<PathBuf>,
}

async fn run_converge(args: ConvergeArgs) -> anyhow::Result<()> {
    let ConvergeArgs {
        nodes,
        mesh_degree,
        top_seed,
        link_kind,
        virtual_time_budget,
        stability_ticks,
        advert_interval,
        out_dir,
    } = args;

    let seed_hex = format!("0x{}", hex::encode(top_seed));
    tracing::info!(
        nodes,
        mesh_degree,
        ?link_kind,
        seed = %seed_hex,
        "prudent-fleet converge: starting"
    );

    let cfg = FleetConfig::<StubTreeRunner> {
        top_seed,
        runner_cfg: StubTreeRunnerConfig { advert_interval },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_secs(1),
            stability_window: 2,
            csv_out: out_dir.as_ref().map(|d| d.join("checkpoints.csv")),
            ..AggregatorConfig::default()
        },
        mailbox_capacity: 1024,
        default_link_kind: link_kind,
        report_interval: Duration::from_millis(200),
    };

    if let Some(d) = &out_dir {
        std::fs::create_dir_all(d)?;
    }

    let mut fleet = Fleet::<StubTreeRunner>::spawn(cfg);
    let spawn_start = Instant::now();
    let mut ids: Vec<PubkeyThumbprint> = Vec::with_capacity(nodes as usize);
    for idx in 0..nodes {
        ids.push(fleet.spawn_node(idx));
    }
    tracing::info!(
        nodes,
        spawn_ms = spawn_start.elapsed().as_millis() as u64,
        "prudent-fleet converge: actors spawned"
    );

    // Wire topology.
    let wire_start = Instant::now();
    let mut wired = 0usize;
    let neighbours: Vec<Vec<u32>> = if mesh_degree == 0 {
        // Full mesh.
        for a in 0..(nodes as usize) {
            for b in (a + 1)..(nodes as usize) {
                fleet.wire_link(ids[a], ids[b], link_kind).await?;
                wired += 1;
            }
        }
        Vec::new()
    } else {
        let neighbours = random_mesh(top_seed, nodes, mesh_degree);
        if !is_connected(&neighbours) {
            tracing::warn!(
                nodes,
                mesh_degree,
                "prudent-fleet converge: random_mesh produced a disconnected graph; \
                 cluster diagnostics will report per-component convergence"
            );
        }
        for (a_idx, peers) in neighbours.iter().enumerate() {
            for &b_idx in peers {
                if b_idx as usize > a_idx {
                    fleet
                        .wire_link(ids[a_idx], ids[b_idx as usize], link_kind)
                        .await?;
                    wired += 1;
                }
            }
        }
        neighbours
    };
    tracing::info!(
        wired_links = wired,
        wire_ms = wire_start.elapsed().as_millis() as u64,
        "prudent-fleet converge: topology wired"
    );

    // Compute connected components on the wired graph so we can assert
    // per-component convergence — a disconnected mesh cannot converge
    // to a single root, and lumping every node into the same expected
    // bucket would hide that.
    let components: Vec<Vec<usize>> = if mesh_degree == 0 {
        // Full mesh = one component containing every node.
        vec![(0..nodes as usize).collect()]
    } else {
        connected_components(&neighbours)
    };

    let conv_start = Instant::now();
    let result = fleet
        .await_convergence(virtual_time_budget, stability_ticks, advert_interval)
        .await;
    let conv_ms = conv_start.elapsed().as_millis() as u64;

    // Build per-component diagnostics regardless of converge / timeout
    // — operators want the histogram in both cases (L11).
    let mut component_summaries: Vec<serde_json::Value> = Vec::with_capacity(components.len());
    let mut all_converged = true;
    let mut single_elected_root: Option<PubkeyThumbprint> = None;
    for comp in &components {
        let comp_thumbs: Vec<PubkeyThumbprint> = comp.iter().map(|&i| ids[i]).collect();
        let expected_winner: Option<PubkeyThumbprint> = comp_thumbs.iter().copied().min();
        let mut hist: BTreeMap<String, usize> = BTreeMap::new();
        let mut elected_set: BTreeSet<Option<PubkeyThumbprint>> = BTreeSet::new();
        for thumb in &comp_thumbs {
            if let Some(snap) = fleet.snapshot(*thumb) {
                use prudent_sim::runner::TreeSnapshotLike;
                let root = snap.elected_root();
                let key = root
                    .map(|r| format!("0x{}", hex::encode(r.0)))
                    .unwrap_or_else(|| "<none>".to_string());
                *hist.entry(key).or_default() += 1;
                elected_set.insert(root);
            }
        }
        let component_converged = elected_set.len() == 1
            && expected_winner.is_some()
            && elected_set.iter().next().copied().flatten() == expected_winner;
        if !component_converged {
            all_converged = false;
        }
        let winner_hex = expected_winner
            .map(|w| format!("0x{}", hex::encode(w.0)))
            .unwrap_or_else(|| "<empty>".to_string());
        component_summaries.push(serde_json::json!({
            "size": comp.len(),
            "winner": winner_hex,
            "vote_histogram": hist,
            "converged": component_converged,
        }));
    }

    // For a single-component fleet that fully converged, surface the
    // elected root at top-level too — matches the simple shape callers
    // expect.
    let converged_flag = match &result {
        Ok(root) => {
            single_elected_root = Some(*root);
            true
        }
        Err(_) => all_converged && component_summaries.len() == 1,
    };

    let elected_root_hex = single_elected_root
        .map(|r| format!("0x{}", hex::encode(r.0)))
        .unwrap_or_else(|| {
            if component_summaries.len() == 1 {
                component_summaries[0]["winner"]
                    .as_str()
                    .unwrap_or("<none>")
                    .to_string()
            } else {
                "<multiple-components>".to_string()
            }
        });

    let mut summary = serde_json::json!({
        "seed": seed_hex,
        "nodes": nodes,
        "mesh_degree": mesh_degree,
        "link_kind": format!("{link_kind:?}"),
        "converged": converged_flag,
        "elected_root": elected_root_hex,
        "convergence_wall_ms": conv_ms,
        "stability_window_ms": stability_ticks.as_millis() as u64,
        "components": component_summaries,
    });

    if let Err(ref e) = result {
        let distinct = match e {
            prudent_sim::fleet::AwaitConvergenceError::Timeout { distinct_roots } => {
                *distinct_roots
            }
        };
        summary["distinct_roots"] = serde_json::Value::from(distinct);
        tracing::warn!(
            conv_ms,
            distinct_roots = distinct,
            "prudent-fleet converge: await_convergence reported timeout"
        );
    }

    let agg_summary = fleet.shutdown().await;
    tracing::info!(
        reports = agg_summary.reports_received,
        first_converged_ms = ?agg_summary.first_converged_at_wall_ms,
        "prudent-fleet converge: aggregator summary"
    );

    let serialised = serde_json::to_string_pretty(&summary)?;
    if let Some(d) = &out_dir {
        let path = d.join("convergence.json");
        std::fs::write(&path, &serialised)?;
        tracing::info!(path = %path.display(), "prudent-fleet: wrote convergence.json");
    } else {
        println!("{serialised}");
    }

    if converged_flag {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "convergence not reached within virtual-time budget"
        ))
    }
}

/// BFS from node 0 over a symmetric adjacency list. Returns `true` iff
/// every node is reachable.
fn is_connected(neighbours: &[Vec<u32>]) -> bool {
    if neighbours.is_empty() {
        return true;
    }
    let mut visited: HashSet<u32> = HashSet::with_capacity(neighbours.len());
    let mut queue: VecDeque<u32> = VecDeque::new();
    visited.insert(0);
    queue.push_back(0);
    while let Some(a) = queue.pop_front() {
        for &b in &neighbours[a as usize] {
            if visited.insert(b) {
                queue.push_back(b);
            }
        }
    }
    visited.len() == neighbours.len()
}

/// Compute connected components of a symmetric adjacency list. Each
/// component is a `Vec<usize>` of node indices.
fn connected_components(neighbours: &[Vec<u32>]) -> Vec<Vec<usize>> {
    let n = neighbours.len();
    let mut visited = vec![false; n];
    let mut comps: Vec<Vec<usize>> = Vec::new();
    for start in 0..n {
        if visited[start] {
            continue;
        }
        let mut comp: Vec<usize> = Vec::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        visited[start] = true;
        queue.push_back(start);
        while let Some(a) = queue.pop_front() {
            comp.push(a);
            for &b in &neighbours[a] {
                let bi = b as usize;
                if !visited[bi] {
                    visited[bi] = true;
                    queue.push_back(bi);
                }
            }
        }
        comp.sort_unstable();
        comps.push(comp);
    }
    comps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_options_keep_units_and_reject_invalid_values() {
        let cli = Cli::try_parse_from(["prudent-fleet", "converge"]).unwrap();
        let Cmd::Converge {
            virtual_time_budget,
            stability_ticks,
            advert_interval,
            ..
        } = cli.cmd;
        assert_eq!(virtual_time_budget, Duration::from_secs(30));
        assert_eq!(stability_ticks, Duration::from_secs(1));
        assert_eq!(advert_interval, Duration::from_millis(100));
        let cli = Cli::try_parse_from([
            "prudent-fleet",
            "converge",
            "--virtual-time-budget",
            "2m 5s",
            "--stability-ticks",
            "500ms",
            "--advert-interval",
            "250us",
        ])
        .unwrap();
        let Cmd::Converge {
            virtual_time_budget,
            stability_ticks,
            advert_interval,
            ..
        } = cli.cmd;
        assert_eq!(virtual_time_budget, Duration::from_secs(125));
        assert_eq!(stability_ticks, Duration::from_millis(500));
        assert_eq!(advert_interval, Duration::from_micros(250));
        for bad in ["nonsense", "-1s", ""] {
            assert!(Cli::try_parse_from([
                "prudent-fleet",
                "converge",
                &format!("--advert-interval={bad}")
            ])
            .is_err());
        }
    }
}
