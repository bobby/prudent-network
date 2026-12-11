//! Phase 1C.5 federation-testbed daemon (ADR-0029).
//!
//! Wires synthetic member views → poller → all four consumer agents
//! pipeline into a single long-running binary. Each Site container
//! in `dev/federation-testbed/docker-compose.yml` runs one instance.
//!
//! # Lifecycle
//!
//! 1. Load `config.json` describing the Site (DID, root keys, member
//!    roster).
//! 2. Initialise an `InMemoryStatusProvider` with one bucket
//!    reflecting the current `chaos.json` revocation list.
//! 3. Construct the four agents + the poller.
//! 4. Loop forever on the configured tick interval:
//!    - Re-read `chaos.json`, rebuild the bucket.
//!    - `poller.tick_async(live_decision_clock)` → fresh `AgentState`.
//!    - Run each agent's `apply_state` against the state.
//!    - Emit one JSON event per tick to stdout (the
//!      `measure.sh` script tails this).
//!
//! # Why a loop + per-tick chaos file re-read, not an HTTP admin API
//!
//! Phase 1C.5 ships a maintainer testbed, not a production daemon.
//! The file-based chaos injection lets `chaos.sh` (a plain shell
//! script) trigger events by `jq` + atomic file rename. A real HTTP
//! admin API is Phase 1D operational tooling.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::agents::meshcore::{MeshCoreAgent, MeshCoreAgentConfig};
use prudent_admission::agents::nebula::{NebulaAgent, NebulaAgentConfig};
use prudent_admission::agents::tor::{TorAgent, TorAgentConfig};
use prudent_admission::agents::yggdrasil::{YggdrasilAgent, YggdrasilAgentConfig};
use prudent_admission::agents::{Agent, MemberView, PollerConfig, RevocationPoller, SystemClock};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};
use prudent_core::status_list::StatusListBucket;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("argument error: {e}");
            return std::process::ExitCode::from(2);
        }
    };

    let config_text = match fs::read_to_string(&args.config_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "failed to read config `{}`: {e}",
                args.config_path.display()
            );
            return std::process::ExitCode::from(2);
        }
    };
    let config: SiteConfig = match serde_json::from_str(&config_text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config parse error: {e}");
            return std::process::ExitCode::from(2);
        }
    };

    if let Err(e) = run(&args, &config).await {
        eprintln!("daemon error: {e}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

async fn run(args: &Args, config: &SiteConfig) -> Result<(), String> {
    let site_did = DidUri::new(&config.site_did).map_err(|e| format!("site_did: {e:?}"))?;

    // Build the poller + agents. The InMemoryStatusProvider holds one
    // bucket, updated each tick from the chaos file.
    let provider = Arc::new(InMemoryStatusProvider::new());
    let (poller, _rx) = RevocationPoller::new(
        provider.clone() as Arc<dyn prudent_admission::verifier::status::StatusBucketProvider>,
        PollerConfig::default(),
        Arc::new(SystemClock),
    );

    // Register members.
    for m in &config.members {
        let view = m.to_member_view(&config.bucket_url, &site_did)?;
        poller
            .register_member(view)
            .map_err(|e| format!("register_member: {e}"))?;
    }

    // Construct each agent's output directory.
    let out = PathBuf::from(&args.output_dir);
    fs::create_dir_all(&out).map_err(|e| format!("create output_dir: {e}"))?;
    let nebula_agent = NebulaAgent::new(NebulaAgentConfig::new(out.join("nebula")));
    let yggdrasil_agent = YggdrasilAgent::new(YggdrasilAgentConfig::new(out.join("yggdrasil")));
    let mc_cfg =
        MeshCoreAgentConfig::new(out.join("meshcore"), config.lora_group_id, site_did.clone());
    let mc_signing_key = build_signing_key(&config.site_root_ed25519_seed)?;
    // Seeded ChaCha20Rng so each Site daemon produces deterministic
    // outputs given fixed config (helps the testbed's
    // byte-equality-where-possible discipline). Production deployments
    // pass OsRng — but this daemon is the testbed instrument, not the
    // production daemon.
    let mc_rng = Box::new(ChaCha20Rng::from_seed(config.meshcore_rng_seed));
    let meshcore_agent = MeshCoreAgent::new(mc_cfg, mc_signing_key, mc_rng);
    let tor_agent = TorAgent::new(TorAgentConfig::new(out.join("tor")));

    let mut interval = tokio::time::interval(Duration::from_secs(args.tick_interval_secs));
    // Testbed default. Production deployments size buckets for their
    // member roster; CLAUDE.md "Key Constants" recommends 2^17 =
    // 131_072 per bucket. The 1C.5 testbed has 100 members so 1024
    // is plenty and keeps the gzipped bitstring under 200 bytes.
    let bucket_size = config.bucket_size.unwrap_or(1024);

    let mut generation = 0u64;
    loop {
        interval.tick().await;

        // Re-read chaos file, build a fresh bucket bitstring with
        // the revoked indices set.
        let revoked_indices = read_chaos(&args.chaos_path).unwrap_or_default();
        let published_at = now_ms();
        let bucket = StatusListBucket {
            bucket: 0,
            bucket_url: config.bucket_url.clone(),
            issuer_did: site_did.clone(),
            size: bucket_size,
            frozen: false,
            issued_at: published_at,
            valid_until: published_at
                .checked_add(prudent_core::status_list::MAX_BUCKET_VALIDITY_MS)
                .ok_or("status expiry overflow")?,
            generation,
            bitstring: gzip_bitstring(bucket_size, &revoked_indices),
        };
        provider.insert(&config.bucket_url, bucket);
        generation = generation
            .checked_add(1)
            .ok_or("status generation exhausted")?;

        // Tick the poller against the refreshed provider.
        let state = poller
            .tick_async(prudent_core::clock::DecisionTime::new(Arc::new(
                SystemClock,
            )))
            .await
            .map_err(|e| format!("poller.tick: {e}"))?;

        // Run each agent. Per-agent failures are surfaced into the
        // JSON event line and do NOT abort the tick loop — under
        // chaos a single agent's transient error is exactly the
        // observability signal the testbed wants to measure, not a
        // crash. L11.
        let mut errors: Vec<AgentErrorEntry> = Vec::new();
        let nebula_out = match nebula_agent.apply_state(&state) {
            Ok(o) => Some(o),
            Err(e) => {
                errors.push(AgentErrorEntry::new("nebula", e.to_string()));
                None
            }
        };
        let yggdrasil_out = match yggdrasil_agent.apply_state(&state) {
            Ok(o) => Some(o),
            Err(e) => {
                errors.push(AgentErrorEntry::new("yggdrasil", e.to_string()));
                None
            }
        };
        let meshcore_out = match meshcore_agent.apply_state(&state) {
            Ok(o) => Some(o),
            Err(e) => {
                errors.push(AgentErrorEntry::new("meshcore", e.to_string()));
                None
            }
        };
        let tor_out = match tor_agent.apply_state(&state) {
            Ok(o) => Some(o),
            Err(e) => {
                errors.push(AgentErrorEntry::new("tor", e.to_string()));
                None
            }
        };

        let event = TickEvent {
            site_did: config.site_did.clone(),
            // Record the poller's final publication time, after source/storage
            // work. A timestamp sampled before tick_async undercounts latency.
            // Agent application and downstream enforcement are separate events.
            now_ms: state.now_ms,
            active_members: state.members.len(),
            revoked_this_tick: state.revoked_thumbprints.iter().map(hex32).collect(),
            agents: AgentSummary {
                nebula_manifests: nebula_out.as_ref().map(|o| o.manifests.len()).unwrap_or(0),
                nebula_removals: nebula_out.as_ref().map(|o| o.removals.len()).unwrap_or(0),
                yggdrasil_allowed: yggdrasil_out
                    .as_ref()
                    .map(|o| o.allowed_public_keys.len())
                    .unwrap_or(0),
                yggdrasil_revoked_audit: yggdrasil_out
                    .as_ref()
                    .map(|o| o.revoked_this_tick.len())
                    .unwrap_or(0),
                meshcore_did_rotate: meshcore_out.as_ref().map(|o| o.did_rotate).unwrap_or(false),
                meshcore_emitted: meshcore_out
                    .as_ref()
                    .map(|o| o.emitted_recipients.len())
                    .unwrap_or(0),
                meshcore_removed: meshcore_out
                    .as_ref()
                    .map(|o| o.removed_recipients.len())
                    .unwrap_or(0),
                tor_emitted: tor_out
                    .as_ref()
                    .map(|o| o.emitted_clients.len())
                    .unwrap_or(0),
                tor_removed: tor_out
                    .as_ref()
                    .map(|o| o.removed_clients.len())
                    .unwrap_or(0),
            },
            errors,
        };
        let line = serde_json::to_string(&event).map_err(|e| format!("event JSON: {e}"))?;
        println!("{line}");
        let _ = std::io::stdout().flush();
    }
}

// --- CLI ---------------------------------------------------------------

struct Args {
    config_path: PathBuf,
    chaos_path: PathBuf,
    output_dir: PathBuf,
    tick_interval_secs: u64,
}

fn parse_args() -> Result<Args, String> {
    let mut a = std::env::args().skip(1);
    let mut config_path = None;
    let mut chaos_path = None;
    let mut output_dir = None;
    let mut tick = 30u64;
    while let Some(arg) = a.next() {
        match arg.as_str() {
            "--config" => config_path = a.next().map(PathBuf::from),
            "--chaos" => chaos_path = a.next().map(PathBuf::from),
            "--output-dir" => output_dir = a.next().map(PathBuf::from),
            "--tick-interval-secs" => {
                tick = a
                    .next()
                    .ok_or("--tick-interval-secs needs a value")?
                    .parse()
                    .map_err(|e| format!("--tick-interval-secs: {e}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Args {
        config_path: config_path.ok_or("--config <PATH> required")?,
        chaos_path: chaos_path.ok_or("--chaos <PATH> required")?,
        output_dir: output_dir.ok_or("--output-dir <PATH> required")?,
        tick_interval_secs: tick,
    })
}

// --- Config -----------------------------------------------------------

#[derive(Deserialize)]
struct SiteConfig {
    site_did: String,
    bucket_url: String,
    bucket_size: Option<u32>,
    /// 32-byte hex seed used to derive the Site root Ed25519 signing
    /// key for the MeshCore agent. Testbed-only.
    site_root_ed25519_seed: String,
    /// 16-byte hex group ID for the MeshCore LoRa group.
    lora_group_id: [u8; 16],
    /// 32-byte hex seed for the MeshCore agent's ChaCha20Rng.
    meshcore_rng_seed: [u8; 32],
    members: Vec<MemberCfg>,
}

#[derive(Deserialize)]
struct MemberCfg {
    /// Lowercase hex of the 32-byte subject pubkey thumbprint.
    thumbprint_hex: String,
    /// Bucket index (where this member's revocation bit lives).
    bucket_index: u32,
    /// 32-byte hex Ed25519 pubkey.
    ed25519_hex: String,
    /// 32-byte hex X25519 pubkey.
    x25519_hex: String,
    /// 1184-byte hex ML-KEM-768 pubkey.
    mlkem_hex: String,
    /// 1312-byte hex ML-DSA-44 pubkey.
    mldsa_hex: String,
    /// Capability scope strings (e.g., `["mesh.peer", "service.client"]`).
    capabilities: Vec<String>,
    /// VC expiry (epoch ms).
    valid_until: u64,
}

impl MemberCfg {
    fn to_member_view(&self, bucket_url: &str, issuer: &DidUri) -> Result<MemberView, String> {
        let thumb_bytes =
            decode_hex_32(&self.thumbprint_hex).map_err(|e| format!("thumbprint_hex: {e}"))?;
        let ed = decode_hex_32(&self.ed25519_hex).map_err(|e| format!("ed25519_hex: {e}"))?;
        let x = decode_hex_32(&self.x25519_hex).map_err(|e| format!("x25519_hex: {e}"))?;
        let mlkem = decode_hex(&self.mlkem_hex).map_err(|e| format!("mlkem_hex: {e}"))?;
        let mldsa = decode_hex(&self.mldsa_hex).map_err(|e| format!("mldsa_hex: {e}"))?;
        let caps =
            ScopeSet::from_strings(self.capabilities.clone()).map_err(|e| format!("caps: {e}"))?;
        // vc_id is the leading 16 bytes of the thumbprint hex (testbed
        // shortcut; production VCs use a UUIDv7).
        let mut vc_id = [0u8; 16];
        vc_id.copy_from_slice(&thumb_bytes[..16]);
        Ok(MemberView {
            vc_id,
            issuer: issuer.clone(),
            subject_pubkey_thumbprint: PubkeyThumbprint(thumb_bytes),
            subject_keys: KeySetBytes {
                ed25519: ed,
                mldsa,
                x25519: x,
                mlkem,
            },
            capabilities: caps,
            valid_until: self.valid_until,
            status_list_ref: StatusListRef::new(bucket_url, 0, self.bucket_index)
                .map_err(|e| format!("status_list_ref: {e:?}"))?,
        })
    }
}

// --- Event emission ----------------------------------------------------

#[derive(Serialize)]
struct TickEvent {
    site_did: String,
    now_ms: u64,
    active_members: usize,
    revoked_this_tick: Vec<String>,
    agents: AgentSummary,
    /// Per-agent errors observed this tick. Empty in the happy path.
    /// The testbed continues running past per-agent errors so the
    /// chaos run can complete its measurement window.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<AgentErrorEntry>,
}

#[derive(Serialize)]
struct AgentErrorEntry {
    agent: String,
    message: String,
}

impl AgentErrorEntry {
    fn new(agent: &str, message: String) -> Self {
        Self {
            agent: agent.to_string(),
            message,
        }
    }
}

#[derive(Serialize)]
struct AgentSummary {
    nebula_manifests: usize,
    nebula_removals: usize,
    yggdrasil_allowed: usize,
    yggdrasil_revoked_audit: usize,
    meshcore_did_rotate: bool,
    meshcore_emitted: usize,
    meshcore_removed: usize,
    tor_emitted: usize,
    tor_removed: usize,
}

// --- Chaos file reader -------------------------------------------------

#[derive(Deserialize)]
struct ChaosFile {
    revoked_indices: Vec<u32>,
}

fn read_chaos(path: &Path) -> Result<HashSet<u32>, String> {
    match fs::read_to_string(path) {
        Ok(s) => {
            let c: ChaosFile = serde_json::from_str(&s).map_err(|e| format!("chaos: {e}"))?;
            Ok(c.revoked_indices.into_iter().collect())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(format!("chaos read: {e}")),
    }
}

// --- Helpers -----------------------------------------------------------

fn now_ms() -> u64 {
    // Loud failure on a pre-1970 clock: a silent `0` here corrupts every
    // downstream latency measurement as a 56-year-old chaos event.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before UNIX epoch")
        .as_millis() as u64
}

fn gzip_bitstring(size: u32, revoked: &HashSet<u32>) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked {
        if *idx >= size {
            continue;
        }
        let byte = (*idx / 8) as usize;
        let bit_in_byte = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit_in_byte;
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

fn build_signing_key(seed_hex: &str) -> Result<ed25519_dalek::SigningKey, String> {
    let seed = decode_hex_32(seed_hex).map_err(|e| format!("site_root_ed25519_seed: {e}"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("hex length not even: {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("hex byte: {e}"))?);
    }
    Ok(out)
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    let v = decode_hex(s)?;
    if v.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", v.len()));
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    Ok(a)
}

fn hex32(t: &PubkeyThumbprint) -> String {
    let mut s = String::with_capacity(64);
    for b in t.0.iter() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
