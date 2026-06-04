//! Prudent simulation visualizer — Bevy renderer (P1 vertical slice).
//!
//! Loads a captured `RunSummary` trace (from `prudent-viz-capture`), lays
//! the nodes out by routing-tree depth (concentric rings), and replays the
//! event timeline — colouring each node by its `elected_root` as the
//! simulation converges. Edges are drawn as gizmo lines.
//!
//! Verify headlessly via the Bevy Remote Protocol (BRP) HTTP server on
//! `127.0.0.1:15702` (curl, or the bevy_brp_mcp server).
//!
//! Usage: `cargo run -- [path/to/trace.json]`  (default: traces/election-200.json)

use std::collections::{BTreeSet, HashMap};

use bevy::prelude::*;
use bevy::window::WindowResolution;
use bevy_brp_extras::BrpExtrasPlugin;

const NODE_UNELECTED: Color = Color::srgb(0.28, 0.33, 0.40);
const EDGE_COLOR: Color = Color::srgba(0.15, 0.20, 0.30, 0.5);
const LAYOUT_RADIUS: f32 = 360.0;

// ---- Resources ----

#[derive(Resource)]
struct Trace {
    summary: prudent_viz_core::RunSummary,
}

#[derive(Resource)]
struct Playback {
    virtual_ms: f64,
    cursor: usize,
    playing: bool,
    speed: f32,
}

impl Default for Playback {
    fn default() -> Self {
        Self {
            virtual_ms: 0.0,
            cursor: 0,
            playing: true,
            speed: 1.0,
        }
    }
}

#[derive(Resource, Default)]
struct NodeIndex {
    by_thumb: HashMap<String, Entity>,
}

/// Precomputed edge geometry for gizmo drawing.
#[derive(Resource, Default)]
struct Graph {
    edges: Vec<(Vec2, Vec2)>,
}

#[derive(Component)]
struct NodeMarker;

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "traces/election-200.json".to_string());
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("failed to read trace {path}: {e}"));
    let summary: prudent_viz_core::RunSummary =
        serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("failed to parse trace: {e}"));
    eprintln!(
        "[viz-bevy] loaded {}: {} nodes, {} edges, {} events, span 0–{} ms",
        path, summary.node_count, summary.edge_count, summary.event_count, summary.max_ms
    );

    App::new()
        .add_plugins(
            DefaultPlugins.set(WindowPlugin {
                primary_window: Some(Window {
                    title: "Prudent — Bevy simulation visualizer".to_string(),
                    resolution: WindowResolution::new(1280, 860),
                    ..default()
                }),
                ..default()
            }),
        )
        // Bundles RemotePlugin + RemoteHttpPlugin (BRP on 15702) plus the
        // bevy_brp_extras methods (screenshot/input/shutdown) the MCP uses.
        .add_plugins(BrpExtrasPlugin)
        .insert_resource(ClearColor(Color::srgb(0.06, 0.09, 0.16)))
        .insert_resource(Trace { summary })
        .insert_resource(Playback::default())
        .init_resource::<NodeIndex>()
        .init_resource::<Graph>()
        .add_systems(Startup, setup)
        .add_systems(Update, (advance_playback, draw_edges))
        .run();
}

/// Deterministic colour from an `elected_root` thumbprint (mirrors the
/// SVG renderer's hue hash so the two are visually comparable).
fn root_color(root: &str) -> Color {
    let mut h: u32 = 0;
    for b in root.bytes().take(6) {
        h = (h.wrapping_mul(31).wrapping_add(b as u32)) % 360;
    }
    Color::hsl(h as f32, 0.65, 0.52)
}

/// Build the node set, a final parent map, and concentric-ring positions.
fn compute_layout(summary: &prudent_viz_core::RunSummary) -> (Vec<String>, HashMap<String, Vec2>) {
    // Node set: every edge endpoint, plus any node that reports a tick.
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    for e in &summary.edges {
        nodes.insert(e[0].clone());
        nodes.insert(e[1].clone());
    }
    // Final parent per node, taken from the last tick_report we see.
    let mut parent: HashMap<String, String> = HashMap::new();
    for ev in &summary.events {
        if ev.get("kind").and_then(|v| v.as_str()) == Some("tick_report") {
            if let Some(thumb) = ev.get("self_thumb").and_then(|v| v.as_str()) {
                nodes.insert(thumb.to_string());
                if let Some(par) = ev.get("current_parent").and_then(|v| v.as_str()) {
                    parent.insert(thumb.to_string(), par.to_string());
                }
            }
        }
    }
    let nodes: Vec<String> = nodes.into_iter().collect();

    // Depth = steps to a self-parent (root) following the parent chain,
    // capped to break cycles / missing links.
    let depth_of = |start: &str| -> u32 {
        let mut cur = start.to_string();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for d in 0..64u32 {
            match parent.get(&cur) {
                Some(p) if p == &cur => return d,
                Some(p) if !seen.contains(p) => {
                    seen.insert(cur.clone());
                    cur = p.clone();
                }
                _ => return d,
            }
        }
        64
    };
    let depths: HashMap<String, u32> = nodes.iter().map(|n| (n.clone(), depth_of(n))).collect();
    let max_depth = depths.values().copied().max().unwrap_or(0).max(1);

    // Place each depth level on its own concentric ring.
    let mut by_depth: HashMap<u32, Vec<&String>> = HashMap::new();
    for n in &nodes {
        by_depth.entry(depths[n]).or_default().push(n);
    }
    let mut pos: HashMap<String, Vec2> = HashMap::new();
    for (depth, ring) in &by_depth {
        let r = (*depth as f32 / max_depth as f32) * LAYOUT_RADIUS;
        let k = ring.len().max(1);
        for (i, n) in ring.iter().enumerate() {
            let a = (i as f32 / k as f32) * std::f32::consts::TAU;
            let (x, y) = if *depth == 0 {
                (0.0, 0.0)
            } else {
                (r * a.cos(), r * a.sin())
            };
            pos.insert((*n).clone(), Vec2::new(x, y));
        }
    }
    (nodes, pos)
}

fn setup(
    mut commands: Commands,
    trace: Res<Trace>,
    mut node_index: ResMut<NodeIndex>,
    mut graph: ResMut<Graph>,
) {
    commands.spawn(Camera2d);

    let (nodes, pos) = compute_layout(&trace.summary);
    let node_size = (480.0 / (nodes.len().max(1) as f32).sqrt()).clamp(4.0, 16.0);

    for n in &nodes {
        let p = pos.get(n).copied().unwrap_or(Vec2::ZERO);
        let e = commands
            .spawn((
                Sprite {
                    color: NODE_UNELECTED,
                    custom_size: Some(Vec2::splat(node_size)),
                    ..default()
                },
                Transform::from_xyz(p.x, p.y, 1.0),
                NodeMarker,
            ))
            .id();
        node_index.by_thumb.insert(n.clone(), e);
    }

    graph.edges = trace
        .summary
        .edges
        .iter()
        .filter_map(|e| {
            let a = pos.get(&e[0])?;
            let b = pos.get(&e[1])?;
            Some((*a, *b))
        })
        .collect();

    eprintln!(
        "[viz-bevy] spawned {} node entities, {} edges, node_size={node_size:.1}",
        nodes.len(),
        graph.edges.len()
    );
}

fn draw_edges(mut gizmos: Gizmos, graph: Res<Graph>) {
    for (a, b) in &graph.edges {
        gizmos.line_2d(*a, *b, EDGE_COLOR);
    }
}

fn advance_playback(
    time: Res<Time>,
    mut playback: ResMut<Playback>,
    trace: Res<Trace>,
    node_index: Res<NodeIndex>,
    mut sprites: Query<&mut Sprite, With<NodeMarker>>,
) {
    if playback.playing {
        playback.virtual_ms += (time.delta_secs() * playback.speed) as f64 * 1000.0;
    }
    let events = &trace.summary.events;
    while playback.cursor < events.len() {
        let ev = &events[playback.cursor];
        let wall = ev.get("wall_ms").and_then(|v| v.as_u64()).unwrap_or(0) as f64;
        if wall > playback.virtual_ms {
            break;
        }
        if ev.get("kind").and_then(|v| v.as_str()) == Some("tick_report") {
            if let Some(thumb) = ev.get("self_thumb").and_then(|v| v.as_str()) {
                if let Some(&entity) = node_index.by_thumb.get(thumb) {
                    if let Ok(mut sprite) = sprites.get_mut(entity) {
                        sprite.color = ev
                            .get("elected_root")
                            .and_then(|v| v.as_str())
                            .map(root_color)
                            .unwrap_or(NODE_UNELECTED);
                    }
                }
            }
        }
        playback.cursor += 1;
    }
    if playback.cursor >= events.len() {
        playback.playing = false;
    }
}
