//! Prudent simulation visualizer — Bevy renderer.
//!
//! Runs scenarios live (via `prudent-viz-core` on a background thread) or
//! replays a captured trace, lays nodes out by routing-tree depth
//! (concentric rings), and animates each node's `elected_root` as the
//! election converges. An egui panel drives scenario/runner/parameters +
//! playback. BRP (RemotePlugin + bevy_brp_extras) makes it drivable and
//! screenshottable via bevy_brp_mcp.
//!
//! Usage: `cargo run -- [path/to/trace.json]` (optional initial trace).

use std::collections::{BTreeSet, HashMap, HashSet};

use bevy::input::mouse::{MouseMotion, MouseScrollUnit, MouseWheel};
use bevy::prelude::*;
use bevy::asset::RenderAssetUsages;
use bevy::mesh::{Indices, PrimitiveTopology, VertexAttributeValues};
use bevy::window::WindowResolution;
use bevy_brp_extras::BrpExtrasPlugin;
use bevy_egui::{egui, EguiContexts, EguiPlugin, EguiPrimaryContextPass};
use crossbeam_channel::{Receiver, Sender};
use prudent_viz_core::{catalog, RunSummary, RunnerKind};

const NODE_UNELECTED: Color = Color::srgb(0.28, 0.33, 0.40);
const EDGE_COLOR: Color = Color::srgba(0.15, 0.20, 0.30, 0.5);
const LAYOUT_RADIUS: f32 = 360.0;

// ---- Resources ----

#[derive(Resource, Default)]
struct Trace {
    summary: Option<RunSummary>,
}

#[derive(Resource)]
struct Playback {
    virtual_ms: f64,
    cursor: usize,
    playing: bool,
    speed: f32,
    max_ms: f64,
}

impl Default for Playback {
    fn default() -> Self {
        Self {
            virtual_ms: 0.0,
            cursor: 0,
            playing: false,
            speed: 1.0,
            max_ms: 1.0,
        }
    }
}

/// thumbprint → node index (0..n). All nodes live in ONE quad mesh; node
/// `i` owns vertices `[4i, 4i+4)` and its colour is those four verts.
#[derive(Resource, Default)]
struct NodeIndex {
    by_thumb: HashMap<String, usize>,
}

/// Handle to the single node quad-mesh, so playback can mutate per-node
/// colours without touching 100k separate entities.
#[derive(Resource, Default)]
struct NodeMeshHandle(Option<Handle<Mesh>>);

/// Marker for the single node quad-mesh entity.
#[derive(Component)]
struct NodeMesh;

/// Marker for the single static edge-mesh entity (a LineList of all edges,
/// built once per scene), so it can be despawned on rebuild.
#[derive(Component)]
struct EdgeMesh;

/// Live per-node elected root, for the convergence readout.
#[derive(Resource, Default)]
struct LiveRoots {
    by_node: HashMap<String, String>,
}

/// egui-bound control state.
#[derive(Resource)]
struct UiState {
    scenario: String,
    nodes: u32,
    seed_hex: String,
    runner: RunnerKind,
    running: bool,
    /// Real-time seconds (Time::elapsed) when the current run started, for
    /// the liveness counter while `running`.
    run_started_secs: f64,
    status: String,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            scenario: "election".to_string(),
            nodes: 2000,
            seed_hex: "2a".to_string(),
            runner: RunnerKind::Stub,
            running: false,
            run_started_secs: 0.0,
            status: "Pick parameters and Run.".to_string(),
        }
    }
}

enum SimMsg {
    Done(Box<RunSummary>),
    Err(String),
}

/// Send+Sync channel from the background sim thread into the ECS.
#[derive(Resource)]
struct SimBridge {
    tx: Sender<SimMsg>,
    rx: Receiver<SimMsg>,
}

impl Default for SimBridge {
    fn default() -> Self {
        let (tx, rx) = crossbeam_channel::unbounded();
        Self { tx, rx }
    }
}

/// Optional initial trace path passed on the command line.
#[derive(Resource)]
struct InitialTrace(Option<String>);

/// Whether egui currently wants the pointer (hovering/using the panel), so
/// the camera pan/zoom system can stand down and not fight the UI.
#[derive(Resource, Default)]
struct EguiWantsPointer(bool);

fn main() {
    let initial = std::env::args().nth(1);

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
        .add_plugins(BrpExtrasPlugin)
        .add_plugins(EguiPlugin::default())
        .insert_resource(ClearColor(Color::srgb(0.06, 0.09, 0.16)))
        .insert_resource(InitialTrace(initial))
        .init_resource::<Trace>()
        .insert_resource(Playback::default())
        .init_resource::<NodeIndex>()
        .init_resource::<NodeMeshHandle>()
        .init_resource::<LiveRoots>()
        .init_resource::<SimBridge>()
        .init_resource::<EguiWantsPointer>()
        .insert_resource(UiState::default())
        .add_systems(Startup, setup)
        // egui multipass requires the UI system in EguiPrimaryContextPass,
        // not Update (else `available_rect() before Context::run()`).
        .add_systems(EguiPrimaryContextPass, ui_system)
        .add_systems(
            Update,
            (poll_sim, advance_playback, camera_pan_zoom),
        )
        .run();
}

/// Deterministic colour from an `elected_root` thumbprint.
fn root_color(root: &str) -> Color {
    let mut h: u32 = 0;
    for b in root.bytes().take(6) {
        h = (h.wrapping_mul(31).wrapping_add(b as u32)) % 360;
    }
    Color::hsl(h as f32, 0.65, 0.52)
}

fn parse_seed_hex(s: &str) -> [u8; 32] {
    let s = s.trim().trim_start_matches("0x");
    let mut out = [0u8; 32];
    let mut i = 0;
    let mut bi = 0;
    let bytes = s.as_bytes();
    while i + 1 < bytes.len() + 1 && i + 2 <= s.len() && bi < 32 {
        if let Ok(b) = u8::from_str_radix(&s[i..i + 2], 16) {
            out[bi] = b;
            bi += 1;
        }
        i += 2;
    }
    out
}

/// Node set + concentric-ring positions from the routing tree.
fn compute_layout(summary: &RunSummary) -> (Vec<String>, HashMap<String, Vec2>) {
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    for e in &summary.edges {
        nodes.insert(e[0].clone());
        nodes.insert(e[1].clone());
    }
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

/// Build (or rebuild) the node sprites + the static edge mesh for a
/// summary. Caller must despawn existing `NodeMarker` / `EdgeMesh`
/// entities first.
/// Linear RGBA for a mesh ATTRIBUTE_COLOR vertex.
fn color_rgba(c: Color) -> [f32; 4] {
    let l = c.to_linear();
    [l.red, l.green, l.blue, l.alpha]
}

fn build_scene(
    commands: &mut Commands,
    summary: &RunSummary,
    node_index: &mut NodeIndex,
    node_mesh_handle: &mut NodeMeshHandle,
    meshes: &mut Assets<Mesh>,
    materials: &mut Assets<ColorMaterial>,
    playback: &mut Playback,
) {
    let (nodes, pos) = compute_layout(summary);
    let node_size = (480.0 / (nodes.len().max(1) as f32).sqrt()).clamp(3.0, 16.0);
    let half = node_size * 0.5;

    // All nodes in ONE quad mesh with per-vertex colour. The 2D
    // ColorMaterial pipeline multiplies a white base by the vertex colour
    // (VERTEX_COLORS), so one draw call renders every node and playback
    // mutates the colour attribute in place — no per-entity extraction.
    node_index.by_thumb.clear();
    let n = nodes.len();
    let mut positions: Vec<[f32; 3]> = Vec::with_capacity(n * 4);
    let mut colors: Vec<[f32; 4]> = Vec::with_capacity(n * 4);
    let mut indices: Vec<u32> = Vec::with_capacity(n * 6);
    let gray = color_rgba(NODE_UNELECTED);
    for (i, name) in nodes.iter().enumerate() {
        let p = pos.get(name).copied().unwrap_or(Vec2::ZERO);
        positions.push([p.x - half, p.y - half, 0.0]);
        positions.push([p.x + half, p.y - half, 0.0]);
        positions.push([p.x + half, p.y + half, 0.0]);
        positions.push([p.x - half, p.y + half, 0.0]);
        colors.extend_from_slice(&[gray; 4]);
        let b = (i * 4) as u32;
        indices.extend_from_slice(&[b, b + 1, b + 2, b, b + 2, b + 3]);
        node_index.by_thumb.insert(name.clone(), i);
    }
    let mut node_mesh = Mesh::new(PrimitiveTopology::TriangleList, RenderAssetUsages::default());
    node_mesh.insert_attribute(Mesh::ATTRIBUTE_POSITION, positions);
    node_mesh.insert_attribute(Mesh::ATTRIBUTE_COLOR, colors);
    node_mesh.insert_indices(Indices::U32(indices));
    let nh = meshes.add(node_mesh);
    let node_mat = materials.add(ColorMaterial::from(Color::WHITE));
    commands.spawn((
        Mesh2d(nh.clone()),
        MeshMaterial2d(node_mat),
        Transform::from_xyz(0.0, 0.0, 1.0),
        NodeMesh,
    ));
    node_mesh_handle.0 = Some(nh);

    // Edges as a single static LineList mesh — built once, drawn by the
    // GPU every frame for free (vs. 500k per-frame gizmo line_2d calls).
    let mut verts: Vec<[f32; 3]> = Vec::with_capacity(summary.edges.len() * 2);
    for e in &summary.edges {
        if let (Some(a), Some(b)) = (pos.get(&e[0]), pos.get(&e[1])) {
            verts.push([a.x, a.y, 0.0]);
            verts.push([b.x, b.y, 0.0]);
        }
    }
    let mut mesh = Mesh::new(PrimitiveTopology::LineList, RenderAssetUsages::RENDER_WORLD);
    mesh.insert_attribute(Mesh::ATTRIBUTE_POSITION, verts);
    let mesh_handle = meshes.add(mesh);
    let mat = materials.add(ColorMaterial {
        color: EDGE_COLOR,
        ..default()
    });
    commands.spawn((
        Mesh2d(mesh_handle),
        MeshMaterial2d(mat),
        Transform::from_xyz(0.0, 0.0, 0.0),
        EdgeMesh,
    ));

    playback.cursor = 0;
    playback.virtual_ms = 0.0;
    playback.max_ms = summary.max_ms.max(1) as f64;
    playback.playing = true;
}

#[allow(clippy::too_many_arguments)]
fn setup(
    mut commands: Commands,
    initial: Res<InitialTrace>,
    mut trace: ResMut<Trace>,
    mut node_index: ResMut<NodeIndex>,
    mut node_mesh_handle: ResMut<NodeMeshHandle>,
    mut meshes: ResMut<Assets<Mesh>>,
    mut materials: ResMut<Assets<ColorMaterial>>,
    mut playback: ResMut<Playback>,
) {
    commands.spawn(Camera2d);

    if let Some(path) = &initial.0 {
        match std::fs::read(path).map_err(|e| e.to_string()).and_then(|b| {
            serde_json::from_slice::<RunSummary>(&b).map_err(|e| e.to_string())
        }) {
            Ok(summary) => {
                eprintln!(
                    "[viz-bevy] loaded {path}: {} nodes, {} edges, {} events",
                    summary.node_count, summary.edge_count, summary.event_count
                );
                build_scene(
                    &mut commands,
                    &summary,
                    &mut node_index,
                    &mut node_mesh_handle,
                    &mut meshes,
                    &mut materials,
                    &mut playback,
                );
                trace.summary = Some(summary);
            }
            Err(e) => eprintln!("[viz-bevy] could not load {path}: {e}"),
        }
    }
}

/// Receive a completed background run and rebuild the scene.
#[allow(clippy::too_many_arguments)]
fn poll_sim(
    bridge: Res<SimBridge>,
    mut commands: Commands,
    old_q: Query<Entity, Or<(With<NodeMesh>, With<EdgeMesh>)>>,
    mut trace: ResMut<Trace>,
    mut node_index: ResMut<NodeIndex>,
    mut node_mesh_handle: ResMut<NodeMeshHandle>,
    mut meshes: ResMut<Assets<Mesh>>,
    mut materials: ResMut<Assets<ColorMaterial>>,
    mut playback: ResMut<Playback>,
    mut live: ResMut<LiveRoots>,
    mut ui: ResMut<UiState>,
) {
    let Ok(msg) = bridge.rx.try_recv() else {
        return;
    };
    match msg {
        SimMsg::Done(summary) => {
            for e in &old_q {
                commands.entity(e).despawn();
            }
            live.by_node.clear();
            build_scene(
                &mut commands,
                &summary,
                &mut node_index,
                &mut node_mesh_handle,
                &mut meshes,
                &mut materials,
                &mut playback,
            );
            ui.status = format!(
                "✓ {} nodes • {} edges • {:?} • 0–{} ms",
                summary.node_count, summary.edge_count, summary.runner, summary.max_ms
            );
            ui.running = false;
            trace.summary = Some(*summary);
        }
        SimMsg::Err(e) => {
            ui.status = format!("✗ {e}");
            ui.running = false;
        }
    }
}

fn advance_playback(
    time: Res<Time>,
    mut playback: ResMut<Playback>,
    trace: Res<Trace>,
    node_index: Res<NodeIndex>,
    node_mesh_handle: Res<NodeMeshHandle>,
    mut meshes: ResMut<Assets<Mesh>>,
    mut live: ResMut<LiveRoots>,
) {
    let Some(summary) = trace.summary.as_ref() else {
        return;
    };
    if playback.playing {
        playback.virtual_ms += (time.delta_secs() * playback.speed) as f64 * 1000.0;
    }
    let events = &summary.events;
    // Stage colour changes this frame, then apply them to the node mesh in
    // one pass (one re-upload only when something actually changed).
    let mut changed: Vec<(usize, [f32; 4])> = Vec::new();
    while playback.cursor < events.len() {
        let ev = &events[playback.cursor];
        let wall = ev.get("wall_ms").and_then(|v| v.as_u64()).unwrap_or(0) as f64;
        if wall > playback.virtual_ms {
            break;
        }
        if ev.get("kind").and_then(|v| v.as_str()) == Some("tick_report") {
            if let Some(thumb) = ev.get("self_thumb").and_then(|v| v.as_str()) {
                let root = ev.get("elected_root").and_then(|v| v.as_str());
                if let Some(&i) = node_index.by_thumb.get(thumb) {
                    let rgba = root
                        .map(|r| color_rgba(root_color(r)))
                        .unwrap_or_else(|| color_rgba(NODE_UNELECTED));
                    changed.push((i, rgba));
                }
                if let Some(r) = root {
                    live.by_node.insert(thumb.to_string(), r.to_string());
                }
            }
        }
        playback.cursor += 1;
    }
    if !changed.is_empty() {
        if let Some(handle) = &node_mesh_handle.0 {
            if let Some(mesh) = meshes.get_mut(handle) {
                if let Some(VertexAttributeValues::Float32x4(cols)) =
                    mesh.attribute_mut(Mesh::ATTRIBUTE_COLOR)
                {
                    for (i, rgba) in changed {
                        let b = i * 4;
                        if b + 3 < cols.len() {
                            cols[b] = rgba;
                            cols[b + 1] = rgba;
                            cols[b + 2] = rgba;
                            cols[b + 3] = rgba;
                        }
                    }
                }
            }
        }
    }
    if playback.cursor >= events.len() {
        playback.playing = false;
    }
}

#[allow(clippy::too_many_arguments)]
fn ui_system(
    mut contexts: EguiContexts,
    mut ui_state: ResMut<UiState>,
    mut playback: ResMut<Playback>,
    bridge: Res<SimBridge>,
    node_index: Res<NodeIndex>,
    mut live: ResMut<LiveRoots>,
    node_mesh_handle: Res<NodeMeshHandle>,
    mut meshes: ResMut<Assets<Mesh>>,
    mut camera: Query<(&mut Transform, &mut Projection), With<Camera2d>>,
    time: Res<Time>,
    mut egui_wants: ResMut<EguiWantsPointer>,
) {
    let Ok(ctx) = contexts.ctx_mut() else {
        return;
    };

    let mut run_clicked = false;
    let mut reset_clicked = false;
    let mut reset_view = false;

    egui::Window::new("Prudent — controls")
        .default_width(280.0)
        .show(ctx, |ui| {
            ui.heading("Scenario");
            egui::ComboBox::from_id_salt("scenario")
                .selected_text(ui_state.scenario.clone())
                .show_ui(ui, |ui| {
                    for s in catalog().into_iter().filter(|s| s.implemented) {
                        ui.selectable_value(&mut ui_state.scenario, s.id.to_string(), s.title);
                    }
                });

            ui.add_space(6.0);
            ui.label("Runner");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut ui_state.runner, RunnerKind::Stub, "Stub (scale)");
                ui.selectable_value(&mut ui_state.runner, RunnerKind::Real, "Real (fidelity)");
            });
            let max_nodes = match ui_state.runner {
                RunnerKind::Real => 5_000,
                RunnerKind::Stub => 100_000,
            };
            if ui_state.nodes > max_nodes {
                ui_state.nodes = max_nodes;
            }
            ui.add(
                egui::Slider::new(&mut ui_state.nodes, 3..=max_nodes)
                    .text("nodes")
                    .logarithmic(true),
            );
            ui.horizontal(|ui| {
                ui.label("seed");
                ui.text_edit_singleline(&mut ui_state.seed_hex);
            });

            ui.add_space(4.0);
            if ui
                .add_enabled(!ui_state.running, egui::Button::new("▶  Run scenario"))
                .clicked()
            {
                run_clicked = true;
            }
            if ui_state.running {
                let elapsed = time.elapsed_secs_f64() - ui_state.run_started_secs;
                ui.colored_label(
                    egui::Color32::from_rgb(249, 115, 22),
                    format!("running… {elapsed:.0}s  (sim runs on a worker thread)"),
                );
            } else {
                ui.label(&ui_state.status);
            }

            ui.separator();
            ui.heading("Playback");
            ui.horizontal(|ui| {
                if ui.button(if playback.playing { "⏸" } else { "▶" }).clicked() {
                    playback.playing = !playback.playing;
                }
                if ui.button("⟲ reset").clicked() {
                    reset_clicked = true;
                }
                if ui.button("⌖ fit view").clicked() {
                    reset_view = true;
                }
            });
            let max_ms = playback.max_ms;
            ui.add(egui::Slider::new(&mut playback.virtual_ms, 0.0..=max_ms).text("ms"));
            ui.add(egui::Slider::new(&mut playback.speed, 0.1..=20.0).text("speed×"));

            // Convergence readout.
            let total = node_index.by_thumb.len();
            if total > 0 {
                let distinct: HashSet<&String> = live.by_node.values().collect();
                let elected = live.by_node.len();
                if distinct.len() == 1 && elected == total {
                    ui.colored_label(
                        egui::Color32::from_rgb(34, 197, 94),
                        format!("✓ converged — 1 root, all {total} nodes"),
                    );
                } else {
                    ui.colored_label(
                        egui::Color32::from_rgb(249, 115, 22),
                        format!(
                            "{} distinct root(s) • {elected}/{total} elected",
                            distinct.len()
                        ),
                    );
                }
            }
        });

    if reset_clicked {
        playback.cursor = 0;
        playback.virtual_ms = 0.0;
        playback.playing = false;
        live.by_node.clear();
        // Re-grey every node vertex in the node mesh.
        if let Some(handle) = &node_mesh_handle.0 {
            if let Some(mesh) = meshes.get_mut(handle) {
                if let Some(VertexAttributeValues::Float32x4(cols)) =
                    mesh.attribute_mut(Mesh::ATTRIBUTE_COLOR)
                {
                    let gray = color_rgba(NODE_UNELECTED);
                    cols.iter_mut().for_each(|c| *c = gray);
                }
            }
        }
    }

    if reset_view {
        if let Ok((mut transform, mut projection)) = camera.single_mut() {
            transform.translation.x = 0.0;
            transform.translation.y = 0.0;
            if let Projection::Orthographic(ortho) = projection.as_mut() {
                ortho.scale = 1.0;
            }
        }
    }

    if run_clicked {
        ui_state.running = true;
        ui_state.run_started_secs = time.elapsed_secs_f64();
        ui_state.status = "running…".to_string();
        let tx = bridge.tx.clone();
        let scenario = ui_state.scenario.clone();
        let nodes = ui_state.nodes;
        let seed = parse_seed_hex(&ui_state.seed_hex);
        let runner = ui_state.runner;
        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = tx.send(SimMsg::Err(format!("tokio runtime: {e}")));
                    return;
                }
            };
            let res = rt.block_on(prudent_viz_core::run(&scenario, nodes, seed, runner));
            let _ = tx.send(match res {
                Ok(s) => SimMsg::Done(Box::new(s)),
                Err(e) => SimMsg::Err(e),
            });
        });
    }

    egui_wants.0 = ctx.wants_pointer_input() || ctx.is_pointer_over_area();
}

/// Hand-rolled 2D camera control: left-drag to pan, wheel to zoom. Stands
/// down while the pointer is over / using the egui panel.
fn camera_pan_zoom(
    wants: Res<EguiWantsPointer>,
    buttons: Res<ButtonInput<MouseButton>>,
    mut wheel: MessageReader<MouseWheel>,
    mut motion: MessageReader<MouseMotion>,
    mut cam: Query<(&mut Transform, &mut Projection), With<Camera2d>>,
) {
    let Ok((mut transform, mut projection)) = cam.single_mut() else {
        return;
    };
    let Projection::Orthographic(ortho) = projection.as_mut() else {
        return;
    };

    if wants.0 {
        wheel.clear();
        motion.clear();
        return;
    }

    // Wheel zoom (scale clamps so you can't lose the graph entirely).
    for ev in wheel.read() {
        let step = match ev.unit {
            MouseScrollUnit::Line => ev.y,
            MouseScrollUnit::Pixel => ev.y / 50.0,
        };
        let factor = (1.0 - step * 0.12).clamp(0.5, 2.0);
        ortho.scale = (ortho.scale * factor).clamp(0.02, 40.0);
    }

    // Left-drag pan with a "grab" feel — the graph follows the cursor.
    // Screen delta → world units, scaled by zoom. Screen Y is down-positive
    // while world Y is up, so x subtracts and y adds (verified on macOS via
    // the BRP drag test: down-drag moves the camera up, content follows).
    if buttons.pressed(MouseButton::Left) {
        let delta: Vec2 = motion.read().map(|m| m.delta).sum();
        transform.translation.x -= delta.x * ortho.scale;
        transform.translation.y += delta.y * ortho.scale;
    } else {
        motion.clear();
    }
}
