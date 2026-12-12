// let_chains stabilized in Rust 1.82 (Jan 2025)
// Both local stable and Docker stable support it without feature flags

// Removed redundant import of ContextStore
use anyhow::Context;
use aya::Pod;
use aya::maps::{
    MapData,
    perf::{PerfEventArray, PerfEventArrayBuffer},
};
use aya::programs::{KProbe, TracePoint};
use aya::util::online_cpus;
use aya::{Ebpf, EbpfLoader};
use aya_log::EbpfLogger;
use caps::{CapSet, Capability};
use log::{debug, info, warn};
use std::{convert::TryFrom, error::Error, net::IpAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::sync::broadcast;
use tokio::time::{sleep, timeout};

use crate::insights::InsightStore;
use crate::runtime::start_perf_listener;
pub use linnix_ai_ebpf_common::PERCENT_MILLI_UNKNOWN;
pub use linnix_ai_ebpf_common::ProcessEvent as ProcessEventWire;
pub use linnix_ai_ebpf_common::ProcessEventExt as ProcessEvent;
use linnix_ai_ebpf_common::TelemetryConfig;

mod api;
// mod routes; // Deleted (dead code cleanup)

use crate::api::{AppState, all_routes, metrics_routes};
use crate::bpf_config::{CoreRssMode, derive_telemetry_config};
use crate::runtime::probes::{ProbeState, RssProbeMode};
use clap::Parser;
use cognitod::alerts::RuleEngine;
use cognitod::bpf_config;
use cognitod::config;
use cognitod::config::{Config, OfflineGuard};
use cognitod::context;
use cognitod::enforcement;
use cognitod::handler::{HandlerList, JsonlHandler};
use cognitod::insights;
use cognitod::metrics;
use cognitod::metrics::Metrics;
// Re-imported (not `mod runtime;`) so the binary shares the library's single
// compilation of these types instead of building a second, incompatible copy.
use cognitod::runtime;
use cognitod::types;
use cognitod::ui;
use serde_json::json;
use std::{fs, path::Path};

#[repr(transparent)]
#[derive(Copy, Clone)]
struct TelemetryConfigPod(TelemetryConfig);

unsafe impl Pod for TelemetryConfigPod {}

struct BpfRuntimeGuards {
    _bpf: Ebpf,
    _logger: Option<EbpfLogger>,
}

const INSIGHT_STORE_CAPACITY: usize = 50;

fn configured_auth_token(
    env_token: Option<String>,
    config_token: Option<String>,
) -> Option<String> {
    env_token
        .filter(|token| !token.trim().is_empty())
        .or_else(|| config_token.filter(|token| !token.trim().is_empty()))
}

fn configured_slack_signing_secret(
    env_secret: Option<String>,
    config_secret: Option<String>,
) -> Option<String> {
    env_secret
        .filter(|secret| !secret.trim().is_empty())
        .or_else(|| config_secret.filter(|secret| !secret.trim().is_empty()))
}

fn listener_host(listen_addr: &str) -> anyhow::Result<&str> {
    let listen_addr = listen_addr.trim();

    if let Some(bracketed) = listen_addr.strip_prefix('[') {
        let (host, port) = bracketed
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid listen address {listen_addr:?}"))?;
        if host.is_empty() || !port.starts_with(':') || port.len() == 1 {
            anyhow::bail!("invalid listen address {listen_addr:?}");
        }
        return Ok(host);
    }

    let (host, port) = listen_addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid listen address {listen_addr:?}"))?;
    if port.is_empty() {
        anyhow::bail!("invalid listen address {listen_addr:?}");
    }
    Ok(host)
}

fn api_listener_requires_auth(listen_addr: &str) -> anyhow::Result<bool> {
    let host = listener_host(listen_addr)?;

    if host.eq_ignore_ascii_case("localhost") {
        return Ok(false);
    }

    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(!ip.is_loopback()),
        // A hostname can resolve to a non-loopback address. Require a token
        // rather than attempting name resolution before startup.
        Err(_) => Ok(true),
    }
}

fn validate_api_auth(listen_addr: &str, auth_token: Option<&str>) -> anyhow::Result<()> {
    if api_listener_requires_auth(listen_addr)?
        && auth_token.is_none_or(|token| token.trim().is_empty())
    {
        anyhow::bail!(
            "refusing to start HTTP API on {listen_addr} without authentication; \
             set LINNIX_API_TOKEN from a Kubernetes Secret, set api.auth_token, \
             or bind api.listen_addr to a loopback address"
        );
    }
    Ok(())
}

fn circuit_breaker_auto_approve(cb_cfg: &config::CircuitBreakerConfig) -> bool {
    cb_cfg.mode == "enforce" && !cb_cfg.require_human_approval
}

fn circuit_breaker_incident_action(auto_approve: bool) -> &'static str {
    if auto_approve {
        "approved_kill"
    } else {
        "pending_approval"
    }
}

fn attach_kprobe_internal(bpf: &mut Ebpf, program: &str, symbol: &str) -> anyhow::Result<()> {
    let probe: &mut KProbe = bpf
        .program_mut(program)
        .ok_or_else(|| anyhow::anyhow!("{program} program not found"))?
        .try_into()?;
    probe.load()?;
    probe.attach(symbol, 0)?;
    Ok(())
}

fn attach_kprobe_optional(bpf: &mut Ebpf, program: &str, symbol: &str) {
    if let Err(err) = attach_kprobe_internal(bpf, program, symbol) {
        warn!("[cognitod] optional kprobe {symbol} ({program}) not attached: {err:?}");
    }
}

fn attach_tracepoint_internal(
    bpf: &mut Ebpf,
    program: &str,
    category: &str,
    name: &str,
) -> anyhow::Result<()> {
    let tp: &mut TracePoint = bpf
        .program_mut(program)
        .ok_or_else(|| anyhow::anyhow!("{program} program not found"))?
        .try_into()?;
    tp.load()?;
    tp.attach(category, name)?;
    Ok(())
}

fn attach_tracepoint_optional(bpf: &mut Ebpf, program: &str, category: &str, name: &str) {
    if let Err(err) = attach_tracepoint_internal(bpf, program, category, name) {
        warn!("[cognitod] optional tracepoint {category}:{name} ({program}) not attached: {err:?}");
    }
}

fn spawn_metrics_tasks(metrics: Arc<Metrics>) {
    // Roll up events/s every second
    {
        let metrics_clone = Arc::clone(&metrics);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                metrics_clone.rollup();
            }
        });
    }

    // Log metrics summary every 10 seconds
    {
        let metrics_clone = Arc::clone(&metrics);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                interval.tick().await;
                log::debug!(
                    "metrics: events/s={} rb_overflows={} rate_limited={}",
                    metrics_clone.events_per_sec(),
                    metrics_clone.rb_overflows(),
                    metrics_clone.rate_limited_events()
                );
            }
        });
    }
}

#[derive(Parser, Debug)]
#[command(name = "cognitod")]
#[command(about = "Linnix Cognition Daemon")]
struct Args {
    /// Path to config file. Overrides LINNIX_CONFIG; defaults to
    /// /etc/linnix/linnix.toml. Optional (not `default_value`) so that an
    /// unset flag stays distinguishable from one pointing at the default path,
    /// which is what lets LINNIX_CONFIG keep working.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Validate the config file and exit. Reports parse errors and any key the
    /// daemon does not read; exits non-zero if anything is wrong.
    #[arg(long)]
    check_config: bool,
    #[arg(long)]
    handler: Vec<String>,
    #[arg(long)]
    detach: bool,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    probe_only: bool,
}

/// Generate search paths for BPF objects in canonical order:
/// 1. Installed location (/usr/local/share/linnix/)
/// 2. Release build (target/bpfel-unknown-none/release/)
/// 3. Legacy build (target/bpf/)
///
/// Each with relative path variants (., .., ../..) for development flexibility.
fn bpf_search_paths(base_name: &str) -> Vec<String> {
    let mut paths = Vec::new();

    // Canonical install location (production)
    paths.push(format!("/usr/local/share/linnix/{}", base_name));
    paths.push(format!("/usr/local/share/linnix/{}.o", base_name));

    // Development build paths (release target)
    for prefix in &["target", "./target", "../target", "../../target"] {
        paths.push(format!(
            "{}/bpfel-unknown-none/release/{}",
            prefix, base_name
        ));
    }

    // Legacy build paths (kept for backward compatibility)
    for prefix in &["target", "./target", "../target", "../../target"] {
        paths.push(format!("{}/bpf/{}.o", prefix, base_name));
    }

    paths
}

/// Locate and read an eBPF object with clear precedence:
/// 1. Environment variable (if provided) - overrides all
/// 2. Generated search paths - canonical install → dev builds → legacy
fn read_bpf_object(env_var: &str, base_name: &str) -> anyhow::Result<(Vec<u8>, String)> {
    // Priority 1: Environment variable override
    if let Ok(path) = std::env::var(env_var) {
        let data = fs::read(&path)
            .with_context(|| format!("{} points to {}, but failed to read", env_var, path))?;
        return Ok((data, path));
    }

    // Priority 2: Search canonical locations
    let candidates = bpf_search_paths(base_name);
    for candidate in &candidates {
        if Path::new(candidate).exists() {
            return Ok((fs::read(candidate)?, candidate.to_string()));
        }
    }

    // Not found - provide helpful error with search locations
    anyhow::bail!(
        "BPF object '{}' not found. Searched:\n  {}\n\nSet {} to specify custom location, or install to /usr/local/share/linnix/",
        base_name,
        candidates.join("\n  "),
        env_var
    )
}

/// Locate and read the primary eBPF object.
fn read_bpf_bytes() -> anyhow::Result<(Vec<u8>, String)> {
    read_bpf_object("LINNIX_BPF_PATH", "linnix-ai-ebpf-ebpf")
}

/// Locate and read the rss_trace fallback object.
fn read_rss_trace_bytes() -> anyhow::Result<(Vec<u8>, String)> {
    read_bpf_object("LINNIX_RSS_TRACE_BPF_PATH", "rss_trace")
}

fn init_ebpf(
    bpf_bytes: &[u8],
    telemetry_cfg: TelemetryConfig,
) -> anyhow::Result<(BpfRuntimeGuards, Vec<PerfEventArrayBuffer<MapData>>)> {
    let telemetry = TelemetryConfigPod(telemetry_cfg);
    let mut loader = EbpfLoader::new();
    loader.set_global("TELEMETRY_CONFIG", &telemetry, true);
    let mut bpf = loader.load(bpf_bytes)?;

    let logger = match EbpfLogger::init(&mut bpf) {
        Ok(logger) => {
            info!("[cognitod] BPF logger initialized.");
            Some(logger)
        }
        Err(e) => {
            warn!("[cognitod] BPF logger not active: {e}");
            None
        }
    };

    attach_tracepoint_internal(&mut bpf, "linnix_ai_ebpf", "sched", "sched_process_exec")?;

    attach_tracepoint_internal(&mut bpf, "handle_fork", "sched", "sched_process_fork").map_err(
        |e| {
            eprintln!("Failed to attach fork program: {e}");
            e
        },
    )?;
    println!("[cognitod] Fork program loaded and attached.");
    info!("[cognitod] Fork program attached.");

    attach_tracepoint_internal(&mut bpf, "handle_exit", "sched", "sched_process_exit")?;

    attach_kprobe_optional(&mut bpf, "trace_tcp_send", "tcp_sendmsg");
    attach_kprobe_optional(&mut bpf, "trace_tcp_recv", "tcp_recvmsg");
    attach_kprobe_optional(&mut bpf, "trace_vfs_read", "vfs_read");
    attach_kprobe_optional(&mut bpf, "trace_vfs_write", "vfs_write");

    attach_kprobe_optional(&mut bpf, "trace_udp_send", "udp_sendmsg");
    attach_kprobe_optional(&mut bpf, "trace_udp_recv", "udp_recvmsg");
    attach_kprobe_optional(&mut bpf, "trace_unix_stream_send", "unix_stream_sendmsg");
    attach_kprobe_optional(&mut bpf, "trace_unix_stream_recv", "unix_stream_recvmsg");
    attach_kprobe_optional(&mut bpf, "trace_unix_dgram_send", "unix_dgram_sendmsg");
    attach_kprobe_optional(&mut bpf, "trace_unix_dgram_recv", "unix_dgram_recvmsg");

    attach_tracepoint_internal(&mut bpf, "trace_sys_enter", "raw_syscalls", "sys_enter")?;

    attach_tracepoint_optional(&mut bpf, "trace_block_queue", "block", "block_bio_queue");
    attach_tracepoint_optional(&mut bpf, "trace_block_issue", "block", "block_rq_issue");
    attach_tracepoint_optional(
        &mut bpf,
        "trace_block_complete",
        "block",
        "block_rq_complete",
    );

    info!("[cognitod] Program attached. Setting up perf buffers...");

    let events_map = bpf
        .take_map("EVENTS")
        .ok_or_else(|| anyhow::anyhow!("EVENTS map not found"))?;
    let mut perf_array = PerfEventArray::try_from(events_map)?;
    let mut perf_buffers = Vec::new();
    for cpu in online_cpus().map_err(|(_, e)| e)? {
        perf_buffers.push(perf_array.open(cpu, None)?);
    }

    Ok((
        BpfRuntimeGuards {
            _bpf: bpf,
            _logger: logger,
        },
        perf_buffers,
    ))
}

fn init_rss_trace(bpf_bytes: &[u8]) -> anyhow::Result<BpfRuntimeGuards> {
    let mut loader = EbpfLoader::new();
    let mut bpf = loader.load(bpf_bytes)?;

    let logger = match EbpfLogger::init(&mut bpf) {
        Ok(logger) => {
            info!("[cognitod] BPF logger initialized for tracepoint fallback.");
            Some(logger)
        }
        Err(e) => {
            warn!("[cognitod] Tracepoint fallback logger not active: {e}");
            None
        }
    };

    attach_tracepoint_internal(&mut bpf, "trace_rss_stat", "mm", "rss_stat")?;

    Ok(BpfRuntimeGuards {
        _bpf: bpf,
        _logger: logger,
    })
}

fn check_capabilities() -> anyhow::Result<()> {
    if std::env::var("LINNIX_SKIP_CAP_CHECK").is_ok() {
        warn!("Skipping capability check (LINNIX_SKIP_CAP_CHECK set)");
        return Ok(());
    }

    let has_bpf = caps::has_cap(None, CapSet::Effective, Capability::CAP_BPF)
        .context("failed to query CAP_BPF")?;
    let has_perfmon = caps::has_cap(None, CapSet::Effective, Capability::CAP_PERFMON)
        .context("failed to query CAP_PERFMON")?;

    if has_bpf && has_perfmon {
        info!("Running with CAP_BPF + CAP_PERFMON");
        return Ok(());
    }

    // Missing required capabilities
    eprintln!("\nERROR: Missing required capabilities CAP_BPF and CAP_PERFMON");
    eprintln!("\nFix:");
    eprintln!("  sudo setcap cap_bpf,cap_perfmon=ep $(which cognitod)");
    eprintln!("\nOr use Docker:");
    eprintln!(
        "  docker run --cap-add=BPF --cap-add=PERFMON --cap-drop=ALL ghcr.io/linnix-os/cognitod:latest"
    );
    eprintln!(
        "\nRequires: Linux 5.12+ (x86_64) or 5.18+ (arm64) with BTF support (/sys/kernel/btf/vmlinux)"
    );
    eprintln!("Docs: https://docs.linnix.io/installation\n");

    anyhow::bail!("missing CAP_BPF and CAP_PERFMON")
}

fn check_kernel_version(min_major: u32, min_minor: u32) -> anyhow::Result<()> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .context("failed to read /proc/sys/kernel/osrelease")?;
    let version =
        parse_kernel_version(&release).context("unable to parse kernel release string")?;

    if version < (min_major, min_minor) {
        anyhow::bail!(
            "kernel {}.{} lacks required eBPF support (need >= {}.{})",
            version.0,
            version.1,
            min_major,
            min_minor
        );
    }
    Ok(())
}

fn ensure_environment() -> anyhow::Result<()> {
    check_capabilities()?;
    check_kernel_version(5, 8)?;
    Ok(())
}

fn parse_kernel_version(raw: &str) -> Option<(u32, u32)> {
    let version_part = raw.trim().split('-').next()?;
    let mut segments = version_part.split('.');
    let major = segments.next()?.parse().ok()?;
    let minor = segments.next().unwrap_or("0").parse().ok()?;
    Some((major, minor))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();
    let args = Args::parse();

    // Before ensure_environment(): validating a config file needs no
    // capabilities, so this must work as an unprivileged user in CI.
    if args.check_config {
        let path = config::resolve_config_path(args.config.clone());
        let problems = Config::check(&path);
        if problems.is_empty() {
            println!("[cognitod] config OK: {}", path.display());
            return Ok(());
        }
        eprintln!("[cognitod] config has {} problem(s):", problems.len());
        for problem in &problems {
            eprintln!("  - {problem}");
        }
        std::process::exit(1);
    }

    let handler = args.handler.clone();
    let detach = args.detach;
    if detach {
        println!("[cognitod] Detaching eBPF programs...");
        // eBPF programs are not pinned, so dropping the process is enough.
        // This hook allows uninstall scripts to trigger any additional cleanup
        // if necessary.
        return Ok(());
    }
    println!("[cognitod] Starting Cognition Daemon...");

    // Load configuration before the capability check. A malformed file is now
    // fatal rather than silently swapped for defaults, so the daemon can no
    // longer run with settings the operator never chose — and a config error is
    // diagnosable without privileges, so reporting it first is more useful than
    // failing on CAP_BPF and hiding it.
    let mut config = Config::load(args.config.clone()).inspect_err(|e| {
        log::error!("[cognitod] {e:#}");
        log::error!(
            "[cognitod] refusing to start with defaults; fix the file or run \
             `cognitod --check-config` to see what is wrong"
        );
    })?;

    ensure_environment()?;

    // Resolve the LLM env overrides once, here, so every consumer sees the same
    // effective values. Applying them per-call-site let the two LLM paths drift:
    // the shipped systemd unit sets LLM_MODEL=linnix-qwen-v1 while linnix.toml
    // says linnix-3b-distilled, so /insights and the incident analyzer were
    // asking one server for two different models. Precedence is env > TOML >
    // default, matching LINNIX_LISTEN_ADDR and LINNIX_API_TOKEN below.
    if let Ok(endpoint) = std::env::var("LLM_ENDPOINT") {
        config.reasoner.endpoint = endpoint;
    }
    if let Ok(model) = std::env::var("LLM_MODEL") {
        config.reasoner.model = model;
    }
    let config = config;
    let offline_guard = Arc::new(OfflineGuard::new(config.runtime.offline));

    // Initialize metrics and spawn background reporting tasks
    let metrics = Arc::new(Metrics::new());
    spawn_metrics_tasks(Arc::clone(&metrics));

    // --- Prepare kernel instrumentation with graceful fallback ---
    let mut perf_buffers: Vec<PerfEventArrayBuffer<MapData>> = Vec::new();
    let mut transport: &'static str = "userspace";
    let mut _bpf_runtime: Option<BpfRuntimeGuards> = None;
    let mut probe_state = ProbeState::disabled();

    let btf_path = std::env::var("LINNIX_KERNEL_BTF")
        .unwrap_or_else(|_| "/sys/kernel/btf/vmlinux".to_string());
    let btf_available = std::path::Path::new(&btf_path).is_file();
    let tracepoint_available =
        std::path::Path::new("/sys/kernel/tracing/events/mm/rss_stat").is_dir();
    let mut core_signal_ok = false;
    let mut core_mm_ok = false;

    if btf_available {
        match derive_telemetry_config() {
            Ok(result) => {
                core_signal_ok = result.signal_supported;
                core_mm_ok = result.mm_supported;
                let telemetry_cfg = result.config;
                let (bpf_bytes, chosen_path) = read_bpf_bytes()?;
                println!("[cognitod] Using BPF object: {chosen_path}");
                match init_ebpf(&bpf_bytes, telemetry_cfg) {
                    Ok((guards, buffers)) => {
                        transport = "perf";
                        perf_buffers = buffers;
                        _bpf_runtime = Some(guards);
                        probe_state = ProbeState {
                            rss_probe: match result.mode {
                                CoreRssMode::MmStruct => RssProbeMode::CoreMm,
                                CoreRssMode::SignalStruct => RssProbeMode::CoreSignal,
                            },
                            btf_available,
                        };
                    }
                    Err(err) => {
                        warn!(
                            "[cognitod] eBPF initialization failed ({err}); running without kernel instrumentation."
                        );
                    }
                }
            }
            Err(err) => {
                warn!(
                    "[cognitod] Unable to derive telemetry offsets from kernel BTF ({err}); running without kernel instrumentation."
                );
            }
        }
    }

    if matches!(probe_state.rss_probe, RssProbeMode::Disabled) && tracepoint_available {
        match read_rss_trace_bytes() {
            Ok((trace_bytes, chosen_path)) => {
                println!("[cognitod] Using tracepoint fallback object: {chosen_path}");
                match init_rss_trace(&trace_bytes) {
                    Ok(guards) => {
                        transport = "tracepoint";
                        _bpf_runtime = Some(guards);
                        probe_state.rss_probe = RssProbeMode::Tracepoint;
                        info!("[cognitod] Tracepoint fallback mm:rss_stat attached");
                    }
                    Err(err) => {
                        warn!(
                            "[cognitod] Failed to initialize rss tracepoint fallback ({err}); proceeding without RSS probe."
                        );
                    }
                }
            }
            Err(err) => {
                warn!(
                    "[cognitod] Unable to locate rss tracepoint BPF object ({err}); proceeding without RSS probe"
                );
            }
        }
    }

    probe_state.btf_available = btf_available;

    info!(
        "btf=vmlinux {}",
        if btf_available { "present" } else { "absent" }
    );
    info!(
        "core probe mm={} signal={}",
        if core_mm_ok { "ok" } else { "no" },
        if core_signal_ok { "ok" } else { "no" }
    );
    info!(
        "tracepoint {}",
        if tracepoint_available {
            "present"
        } else {
            "absent"
        }
    );
    info!("final rss mode = {}", probe_state.rss_probe.as_str());

    metrics.set_rss_probe_mode(probe_state.rss_probe.metric_value());
    metrics.set_kernel_btf_available(btf_available);

    if args.probe_only {
        let payload = json!({
            "rss_probe": probe_state.rss_probe.as_str(),
            "btf": probe_state.btf_available,
        });
        println!("{payload}");
        return Ok(());
    }

    if args.dry_run {
        println!("[cognitod] Dry run requested; exiting after probe setup.");
        return Ok(());
    }

    if perf_buffers.is_empty() && !matches!(probe_state.rss_probe, RssProbeMode::Tracepoint) {
        info!(
            "[cognitod] Kernel instrumentation disabled; Cognitod will continue in userspace-only mode."
        );
    }

    let k8s_context = cognitod::k8s::K8sContext::new();
    if let Some(ctx) = &k8s_context {
        info!(
            "[cognitod] K8s context initialized (node: {})",
            ctx.node_name
        );
        ctx.clone().start_watcher();
    } else {
        info!("[cognitod] K8s context not available (missing env/tokens)");
    }

    // Retention comes from [telemetry].retention_seconds, which defaults to the
    // 300s this was hardcoded to. max_len stays fixed; only the age window was
    // ever a documented knob.
    let context = Arc::new(context::ContextStore::new(
        config.telemetry.retention(),
        1000,
        k8s_context.clone(),
    ));
    let insight_store = {
        let path = config.logging.insights_file.trim();
        let path = if path.is_empty() {
            None
        } else {
            Some(PathBuf::from(path))
        };
        Arc::new(InsightStore::new(INSIGHT_STORE_CAPACITY, path))
    };

    // Initialize incident store for circuit breaker events
    let incident_db_path = std::env::var("LINNIX_INCIDENT_DB")
        .unwrap_or_else(|_| "/var/lib/linnix/incidents.db".to_string());

    let incident_db_path = std::path::Path::new(&incident_db_path)
        .canonicalize()
        .unwrap_or_else(|_| {
            if std::path::Path::new(&incident_db_path).is_absolute() {
                std::path::PathBuf::from(&incident_db_path)
            } else {
                std::env::current_dir()
                    .unwrap_or_default()
                    .join(&incident_db_path)
            }
        });

    let mut db_path_valid = true;
    if let Some(parent) = incident_db_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            warn!(
                "[cognitod] Failed to create incident DB directory {}: {}",
                parent.display(),
                e
            );
            db_path_valid = false;
        } else {
            let test_file = parent.join(".write_test");
            if let Err(e) = std::fs::write(&test_file, "") {
                warn!(
                    "[cognitod] Incident DB directory {} not writable: {}",
                    parent.display(),
                    e
                );
                db_path_valid = false;
            } else {
                let _ = std::fs::remove_file(&test_file);
            }
        }
    }

    let incident_store: Option<Arc<cognitod::IncidentStore>> = if db_path_valid {
        let db_path_str = incident_db_path.to_string_lossy().to_string();
        match cognitod::IncidentStore::new(&db_path_str).await {
            Ok(store) => {
                info!(
                    "[cognitod] Incident store initialized at {}",
                    incident_db_path.display()
                );
                Some(Arc::new(store))
            }
            Err(e) => {
                warn!("[cognitod] Failed to initialize incident store: {}", e);
                None
            }
        }
    } else {
        None
    };

    // Incident retention: prune rows older than the configured TTL on a
    // background loop. Best-effort by design — a failed prune logs a warning
    // and retries on the next cycle; it never blocks inserts or breaks the
    // monitoring loop. Unset or 0 disables pruning entirely (retain forever).
    const INCIDENT_PRUNE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
    // First prune runs shortly after startup so a long-configured TTL takes
    // effect promptly instead of waiting out a full interval.
    const INCIDENT_PRUNE_STARTUP_DELAY: Duration = Duration::from_secs(60);
    let retention_days = config.incidents.retention_days;
    match retention_days {
        Some(days) if days > 0 => match incident_store.clone() {
            Some(store) => {
                info!(
                    "[cognitod] Incident retention: pruning incidents older than {} days every 24h",
                    days
                );
                tokio::spawn(async move {
                    tokio::time::sleep(INCIDENT_PRUNE_STARTUP_DELAY).await;
                    loop {
                        if let Some(cutoff) = cognitod::incidents::retention_cutoff_unix(
                            Some(days),
                            chrono::Utc::now().timestamp(),
                        ) {
                            match store.prune_older_than(cutoff).await {
                                Ok(deleted) => info!(
                                    "[cognitod] Incident retention: pruned {} incident(s) older than {} days",
                                    deleted, days
                                ),
                                Err(e) => warn!(
                                    "[cognitod] Incident retention: prune failed ({}); will retry on the next cycle",
                                    e
                                ),
                            }
                        }
                        tokio::time::sleep(INCIDENT_PRUNE_INTERVAL).await;
                    }
                });
            }
            None => warn!(
                "[cognitod] Incident retention configured ({} days) but no incident store is available; pruning disabled",
                days
            ),
        },
        _ => debug!(
            "[cognitod] Incident retention not configured (retention_days unset or 0); keeping incidents forever"
        ),
    }

    let incident_analyzer = if config.reasoner.enabled && !config.reasoner.endpoint.is_empty() {
        match cognitod::IncidentAnalyzer::new(
            config.reasoner.endpoint.clone(),
            config.reasoner.model.clone(),
            Duration::from_millis(config.reasoner.timeout_ms),
        ) {
            Ok(analyzer) => {
                info!("[incident_analyzer] LLM analysis enabled for incidents");
                Some(Arc::new(analyzer))
            }
            Err(e) => {
                warn!("[incident_analyzer] Failed to initialize: {}", e);
                None
            }
        }
    } else {
        None
    };

    // Handlers specified on the command line
    let mut handler_list = HandlerList::new();
    let enforcement_queue = Some(Arc::new(enforcement::EnforcementQueue::new(300)));
    let mut alert_tx = None;
    for h in handler {
        if let Some(path) = h.strip_prefix("jsonl:") {
            if let Ok(hdl) = JsonlHandler::new(path).await {
                handler_list.register(hdl);
            }
        } else if let Some(path) = h.strip_prefix("rules:") {
            match RuleEngine::from_path(
                path,
                config.logging.alerts_file.clone(),
                config.logging.journald,
                Arc::clone(&metrics),
            ) {
                Ok(engine) => {
                    let rule_count = engine.rule_count();
                    let broadcaster = engine.broadcaster();
                    info!(
                        "[cognitod] Rules handler loaded from {} ({} rules)",
                        path, rule_count
                    );
                    metrics.add_active_rules(rule_count);
                    alert_tx = Some(broadcaster);
                    handler_list.register(engine);
                }
                Err(e) => warn!("[cognitod] failed to load rules from {}: {e}", path),
            }
        }
    }

    // Load rules engine from config if not specified via CLI
    if alert_tx.is_none() {
        let rules_path = &config.rules.path;
        match RuleEngine::from_path(
            rules_path,
            config.logging.alerts_file.clone(),
            config.logging.journald,
            Arc::clone(&metrics),
        ) {
            Ok(engine) => {
                let rule_count = engine.rule_count();
                let broadcaster = engine.broadcaster();
                info!(
                    "[cognitod] Rules handler loaded from config {} ({} rules)",
                    rules_path, rule_count
                );
                metrics.add_active_rules(rule_count);
                alert_tx = Some(broadcaster);
                handler_list.register(engine);
            }
            Err(e) => warn!(
                "[cognitod] rules engine unavailable; failed to load {}: {e}",
                rules_path
            ),
        }
    }

    if let Some(path) = config.logging.incident_context_file.clone() {
        if let Some(sender) = alert_tx.clone() {
            let mut rx = sender.subscribe();
            let log_path = PathBuf::from(path);
            tokio::spawn(async move {
                if let Some(parent) = log_path.parent()
                    && let Err(err) = tokio::fs::create_dir_all(parent).await
                {
                    warn!(
                        "[cognitod] failed to create incident log directory {:?}: {}",
                        parent, err
                    );
                    return;
                }
                let file = match OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log_path)
                    .await
                {
                    Ok(f) => f,
                    Err(err) => {
                        warn!(
                            "[cognitod] failed to open incident context log {}: {}",
                            log_path.display(),
                            err
                        );
                        return;
                    }
                };
                let mut writer = BufWriter::new(file);
                loop {
                    match rx.recv().await {
                        Ok(alert) => {
                            let line = alert.incident_context_line();
                            if let Err(err) = writer.write_all(line.as_bytes()).await {
                                warn!(
                                    "[cognitod] incident log write failed ({}): {}",
                                    log_path.display(),
                                    err
                                );
                                break;
                            }
                            if let Err(err) = writer.write_all(b"\n").await {
                                warn!(
                                    "[cognitod] incident log newline write failed ({}): {}",
                                    log_path.display(),
                                    err
                                );
                                break;
                            }
                            if let Err(err) = writer.flush().await {
                                warn!(
                                    "[cognitod] incident log flush failed ({}): {}",
                                    log_path.display(),
                                    err
                                );
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        } else {
            warn!("[cognitod] incident context logging requested but no alert handler is active");
        }
    }

    // Spawn Apprise notifier if configured
    if let Some(ref notif_config) = config.notifications
        && let Some(ref apprise_config) = notif_config.apprise
    {
        if let Some(alert_tx) = &alert_tx {
            let apprise_rx = alert_tx.subscribe();
            let url_count = apprise_config.urls.len();

            let apprise_config_owned = apprise_config.clone();
            tokio::spawn(async move {
                let notifier =
                    cognitod::notifications::AppriseNotifier::new(apprise_config_owned, apprise_rx);
                notifier.run().await;
            });

            info!(
                "[cognitod] Apprise notifier started with {} URL(s)",
                url_count
            );
        } else {
            warn!("[cognitod] Apprise notifications requested but no alert handler is active");
        }
    }

    // KB Index removed (YAGNI cleanup)

    // Blame metrics live for the process lifetime: the PSI monitor writes to
    // them and /metrics/prometheus reads them, so a scrape never has to query
    // the incident database.
    // Without Kubernetes, the node is named as the cloud exporter names it:
    // `[cloud] node_id`, then NODE_NAME, HOSTNAME and the OS hostname.
    let node_name = k8s_context
        .as_ref()
        .map(|ctx| ctx.node_name.clone())
        .unwrap_or_else(|| {
            cognitod::cloud::identity::resolve_node_id(config.cloud.node_id.as_deref())
        });
    let blame_metrics = Arc::new(cognitod::attribution::BlameMetrics::new(node_name.clone()));

    // Linnix Cloud exporter: strictly opt-in. Spawns only when [cloud] is
    // explicitly enabled with an endpoint, tenant, and token; anything that
    // fails here logs and continues — export can never break monitoring or
    // the local API. Absent or disabled config means no task and no network.
    {
        let cloud = &config.cloud;
        let env_token = std::env::var("LINNIX_CLOUD_TOKEN").ok();
        if cloud.usable(env_token.as_deref()) {
            if !cloud.endpoint_allows_plaintext() {
                warn!(
                    "[cognitod] [cloud] endpoint {:?} rejected: plain http:// is only allowed for loopback test targets; cloud export disabled",
                    cloud.endpoint.as_deref().unwrap_or("")
                );
            } else if let Some(store) = incident_store.clone() {
                let token = cognitod::config::effective_cloud_token(
                    env_token.as_deref(),
                    cloud.bearer_token.as_deref(),
                )
                .expect("usable() checked the token");
                // Identity and spool live next to the incident database.
                let state_dir = incident_db_path
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| std::path::PathBuf::from("."));
                let exporter_config = cognitod::cloud::ExporterConfig {
                    endpoint: cloud
                        .endpoint
                        .clone()
                        .expect("usable() checked the endpoint"),
                    token,
                    tenant_id: cloud
                        .tenant_id
                        .clone()
                        .expect("usable() checked the tenant"),
                    cluster_id_override: cloud.cluster_id.clone(),
                    node_id_override: cloud.node_id.clone(),
                    export_process_identity: cloud.export_process_identity,
                    cgroup_roots: config.attribution.cgroup_roots.clone(),
                    heartbeat_interval_secs: cloud.heartbeat_interval_seconds,
                    state_dir,
                    loss_counters: Some(Arc::clone(&metrics)),
                    quality: cognitod::cloud::QualitySnapshot {
                        transport: transport.to_string(),
                        btf_available: probe_state.btf_available,
                        rss_probe: match probe_state.rss_probe {
                            RssProbeMode::Disabled => "unavailable".to_string(),
                            _ => "measured".to_string(),
                        },
                    },
                };
                cognitod::cloud::spawn_exporter(exporter_config, store, blame_metrics.clone());
                info!("[cognitod] cloud exporter enabled");
            } else {
                warn!(
                    "[cognitod] [cloud] enabled but the incident store failed to initialize; cloud export disabled"
                );
            }
        }
    }

    // Start PSI monitor (after incident store is ready). It pairs pods when
    // there is a Kubernetes context, and agentd leaves on any configured
    // `[attribution] cgroup_roots`, with or without one.
    if k8s_context.is_some() || !config.attribution.cgroup_roots.is_empty() {
        let sink = Arc::new(
            cognitod::attribution::AttributionSink::new(
                blame_metrics.clone(),
                alert_tx
                    .clone()
                    .map(|tx| cognitod::attribution::AlertOutput::new(tx, Arc::clone(&metrics))),
                node_name.clone(),
            )
            .with_threshold_us(config.psi.attribution_threshold_ms.saturating_mul(1_000))
            .with_cooldown(std::time::Duration::from_secs(
                config.psi.attribution_cooldown_seconds,
            )),
        );
        let psi_monitor = cognitod::collectors::psi::PsiMonitor::new(
            k8s_context.clone(),
            context.clone(),
            incident_store.clone(),
            config.psi.sustained_pressure_seconds,
            sink,
        )
        .with_workload_roots(config.attribution.cgroup_roots.clone())
        .with_episode_capture(config.episode_capture.clone());
        tokio::spawn(async move {
            psi_monitor.run().await;
        });
    }

    // Generic cgroup pressure monitor: per-cgroup stall attribution for
    // everything PsiMonitor doesn't cover (systemd slices, non-K8s containers,
    // hand-rolled cgroups). Runs on every host, K8s or not -- kubepods paths
    // are skipped here because PsiMonitor owns them when a K8s context exists.
    {
        let monitor = cognitod::collectors::cgroup_pressure::CgroupPressureMonitor::new(
            std::time::Duration::from_secs(10),
        )
        // On Kubernetes hosts PsiMonitor owns kubepods pressure; the monitor
        // then also drops aggregate ancestors (e.g. the root cgroup) whose
        // hierarchical counters include kubepods stalls, so the same stall
        // isn't reported twice.
        .with_kubernetes(k8s_context.is_some())
        // PsiMonitor pairs the agentd leaves under configured roots.
        .with_owned_roots(config.attribution.cgroup_roots.clone())
        // Stall findings become queryable incidents for the API and MCP
        // tools, not just log lines.
        .with_incident_store(incident_store.clone());
        tokio::spawn(async move {
            monitor.run().await;
        });
    }

    // Fork storm monitor: userspace fork-rate detection with no eBPF. The
    // /proc/stat `processes` counter gives an exact system-wide fork rate
    // (measured); per-parent attribution comes from PID-set diffs (inferred,
    // best-effort). Runs on every host — fork storms are host-global, not
    // cgroup-scoped.
    {
        let monitor = cognitod::collectors::fork_storm::ForkStormMonitor::new(
            std::time::Duration::from_millis(500),
        )
        // Storm findings become queryable incidents for the API and MCP
        // tools, not just log lines.
        .with_incident_store(incident_store.clone());
        tokio::spawn(async move {
            monitor.run().await;
        });
    }

    // Per-process contention probe: GET /processes/{pid}/contention
    // measures the named PID on demand (two schedstat samples ~1s
    // apart), independent of the monitor's top-50 poll loop.
    let contention_probe = std::sync::Arc::new(
        cognitod::collectors::runqueue_starvation::ContentionProbe::new(std::path::PathBuf::from(
            "/proc",
        )),
    );

    // Runqueue starvation monitor: per-thread schedstat runqueue-wait Δ
    // over a 10s window, polled every 5s. The victim's wait is measured;
    // offender identity is eBPF-only and stays unlabeled. Degrades
    // gracefully on kernels without CONFIG_SCHEDSTATS.
    //
    // Latency/SLO watch mode: the API endpoint feeds p99 samples into the
    // monitor over this channel. The sender rides on AppState; the
    // receiver goes to the monitor. Watch mode is armed only when
    // `[watch]` holds at least one valid target.
    let (watch_latency_tx, watch_latency_rx) =
        tokio::sync::mpsc::channel::<cognitod::collectors::runqueue_starvation::LatencySample>(
            cognitod::collectors::runqueue_starvation::WATCH_LATENCY_CHANNEL_CAP,
        );
    {
        let monitor = cognitod::collectors::runqueue_starvation::RunqueueStarvationMonitor::new(
            std::time::Duration::from_secs(5),
        )
        // Starvation findings become queryable incidents for the API and
        // MCP tools, not just log lines.
        .with_incident_store(incident_store.clone())
        // Watch targets from `[watch]` (invalid entries are skipped with a
        // warning inside the builder) plus the p99 sample channel.
        .with_watch_config(config.watch.clone())
        .with_latency_receiver(watch_latency_rx);
        tokio::spawn(async move {
            monitor.run().await;
        });
    }

    // Block-IO stall monitor: per-process wchan sampling (tier B) every 2s
    // over a 60s window, cross-checked against /proc/<pid>/io deltas. The
    // wait fraction is inferred (sampled peeks, not delay accounting);
    // tier A (taskstats netlink) is the documented upgrade path.
    {
        let monitor = cognitod::collectors::blkio_stall::BlkioStallMonitor::new(
            std::time::Duration::from_secs(2),
        )
        // Stall findings become queryable incidents for the API and MCP
        // tools, not just log lines.
        .with_incident_store(incident_store.clone());
        tokio::spawn(async move {
            monitor.run().await;
        });
    }

    // Memory leak trend monitor: per-process RSS from /proc/<pid>/statm
    // sampled every 30s, least-squares fit over a 15-min window. Fires on a
    // sustained positive trend (R² > 0.8, >50MB fitted growth) — reported
    // as "consistent with a leak", never a leak (inferred).
    {
        let monitor = cognitod::collectors::memory_leak::MemoryLeakMonitor::new(
            std::time::Duration::from_secs(30),
        )
        // Leak findings become queryable incidents for the API and MCP
        // tools, not just log lines.
        .with_incident_store(incident_store.clone());
        tokio::spawn(async move {
            monitor.run().await;
        });
    }

    // OOM kill witness: /proc/vmstat oom_kill Δ (host-wide, measured) plus
    // per-cgroup memory.events max Δ (deepest cgroup attributed), with
    // best-effort victim identity from the kernel ring buffer. Complements
    // the cgroup pressure monitor's OomKill stall verdict with a dedicated
    // incident type and victim attribution.
    {
        let monitor = cognitod::collectors::oom_witness::OomWitnessMonitor::new(
            std::time::Duration::from_secs(10),
        )
        // Kill findings become queryable incidents for the API and MCP
        // tools, not just log lines.
        .with_incident_store(incident_store.clone());
        tokio::spawn(async move {
            monitor.run().await;
        });
    }

    // Initialize Slack Notifier
    let _slack_notifier = if let Some(ref notif_cfg) = config.notifications {
        if let Some(ref slack_cfg) = notif_cfg.slack {
            if let Some(ref tx) = alert_tx {
                // SlackNotifier workaround: create two instances because run() consumes self.
                // One for the alert loop, one for ILM insights (with dummy channel).
                let (_dummy_tx, dummy_rx) = tokio::sync::broadcast::channel(1);
                let notifier_ilm = Arc::new(cognitod::notifications::SlackNotifier::new(
                    slack_cfg.clone(),
                    dummy_rx,
                ));

                let notifier_alerts =
                    cognitod::notifications::SlackNotifier::new(slack_cfg.clone(), tx.subscribe());
                tokio::spawn(async move {
                    notifier_alerts.run().await;
                });

                Some(notifier_ilm)
            } else {
                // No alert_tx (e.g. rules disabled), but we might still want ILM insights to go to Slack.
                // We still need a dummy rx.
                let (_dummy_tx, dummy_rx) = tokio::sync::broadcast::channel(1);
                let notifier = Arc::new(cognitod::notifications::SlackNotifier::new(
                    slack_cfg.clone(),
                    dummy_rx,
                ));
                Some(notifier)
            }
        } else {
            None
        }
    } else {
        None
    };

    // LocalIlmHandlerRag removed (YAGNI cleanup)

    let handlers = Arc::new(handler_list);
    // Pass metrics to your listener
    if !perf_buffers.is_empty() {
        start_perf_listener(
            perf_buffers,
            Arc::clone(&context),
            Arc::clone(&metrics),
            Arc::clone(&handlers),
            Arc::clone(&offline_guard),
            config.runtime.events_rate_cap,
            config.runtime.event_queue_capacity,
        );
    }

    // 🔁 Periodically refresh system snapshot (conditional on activity)
    let ctx_clone = Arc::clone(&context);
    let handlers_clone = Arc::clone(&handlers);
    let metrics_clone = Arc::clone(&metrics);
    let sample_interval = config.telemetry.sample_interval();
    let min_eps_to_enable = config.telemetry.min_eps_to_enable;
    tokio::spawn(async move {
        loop {
            // Only forward snapshots when the system is busy enough to be worth
            // describing. Threshold and interval come from [telemetry]; both
            // default to the values they were previously hardcoded to.
            let eps = metrics_clone.events_per_sec();
            let is_active = eps >= min_eps_to_enable;

            // Always update system snapshot for dashboard
            ctx_clone.update_system_snapshot();

            if is_active {
                let snap = ctx_clone.get_system_snapshot();
                handlers_clone.on_snapshot(&snap).await;
            }

            sleep(sample_interval).await;
        }
    });

    // 🔁 Periodically update process stats for breaker/offender selection.
    let ctx_clone = Arc::clone(&context);
    tokio::spawn(async move {
        loop {
            ctx_clone.update_process_stats();
            // Heals live processes whose k8s metadata resolution raced the
            // pod watcher at Fork/Exec time and lost (see context.rs).
            ctx_clone.rescan_unresolved_k8s_metadata();

            sleep(sample_interval).await;
        }
    });

    // PSI-based circuit breaker with grace period
    if let Some(ref queue) = enforcement_queue {
        let cb_cfg = config.circuit_breaker.clone();
        let ctx_clone = Arc::clone(&context);
        let metrics_clone = Arc::clone(&metrics);
        let queue_clone = Arc::clone(queue);
        let incident_store_clone = incident_store.clone();
        let incident_analyzer_clone = incident_analyzer.clone();

        tokio::spawn(async move {
            if !cb_cfg.enabled {
                info!("[circuit_breaker] disabled by config");
                return;
            }

            info!(
                "[circuit_breaker] enabled - CPU>{}% AND PSI>{}% sustained for {}s triggers kill (mode: {})",
                cb_cfg.cpu_usage_threshold,
                cb_cfg.cpu_psi_threshold,
                cb_cfg.grace_period_secs,
                cb_cfg.mode
            );

            let mut breach_started_at: Option<std::time::Instant> = None;

            loop {
                let snapshot = ctx_clone.get_system_snapshot();

                metrics_clone.set_psi_cpu(snapshot.psi_cpu_some_avg10);
                metrics_clone.set_psi_memory_some(snapshot.psi_memory_some_avg10);
                metrics_clone.set_psi_memory_full(snapshot.psi_memory_full_avg10);

                let is_breaching = snapshot.cpu_percent > cb_cfg.cpu_usage_threshold
                    && snapshot.psi_cpu_some_avg10 > cb_cfg.cpu_psi_threshold;

                if is_breaching {
                    if breach_started_at.is_none() {
                        breach_started_at = Some(std::time::Instant::now());
                        info!(
                            "[circuit_breaker] BREACH DETECTED - CPU={:.1}% PSI={:.1}% - grace period started",
                            snapshot.cpu_percent, snapshot.psi_cpu_some_avg10
                        );
                    } else {
                        let duration = breach_started_at
                            .expect("breach_started_at should be Some when in breach")
                            .elapsed()
                            .as_secs();
                        info!(
                            "[circuit_breaker] BREACH SUSTAINED - CPU={:.1}% PSI={:.1}% - {}s/{}s",
                            snapshot.cpu_percent,
                            snapshot.psi_cpu_some_avg10,
                            duration,
                            cb_cfg.grace_period_secs
                        );

                        if duration >= cb_cfg.grace_period_secs {
                            metrics_clone.inc_circuit_breaker_cpu_trip();
                            breach_started_at = None;

                            ctx_clone.update_process_stats();
                            let mut top_cpu_procs = ctx_clone.top_cpu_processes(1);
                            if top_cpu_procs.is_empty() {
                                top_cpu_procs = ctx_clone.top_cpu_processes_systemwide(1);
                            }

                            if let Some(proc) = top_cpu_procs.first() {
                                let reason = format!(
                                    "CPU thrashing sustained {}s: CPU={:.1}% PSI={:.1}%",
                                    duration, snapshot.cpu_percent, snapshot.psi_cpu_some_avg10
                                );
                                let auto_approve = circuit_breaker_auto_approve(&cb_cfg);
                                let incident_action = circuit_breaker_incident_action(auto_approve);

                                match queue_clone
                                    .propose_auto(
                                        cognitod::enforcement::ActionType::KillProcess {
                                            pid: proc.pid,
                                            signal: 9,
                                        },
                                        reason.clone(),
                                        "circuit_breaker".to_string(),
                                        None,
                                        auto_approve,
                                    )
                                    .await
                                {
                                    Ok(action_id) => {
                                        if auto_approve {
                                            warn!(
                                                "[circuit_breaker] KILL APPROVED {}({}) action_id={}: {}",
                                                proc.comm, proc.pid, action_id, reason
                                            );
                                        } else {
                                            warn!(
                                                "[circuit_breaker] KILL PROPOSED {}({}) action_id={} pending approval: {}",
                                                proc.comm, proc.pid, action_id, reason
                                            );
                                        }

                                        if let Some(store) = incident_store_clone.as_ref() {
                                            let incident = cognitod::Incident {
                                                id: None,
                                                timestamp: chrono::Utc::now().timestamp(),
                                                event_type: "circuit_breaker_cpu".to_string(),
                                                psi_cpu: snapshot.psi_cpu_some_avg10,
                                                psi_memory: snapshot.psi_memory_full_avg10,
                                                cpu_percent: snapshot.cpu_percent,
                                                load_avg: format!(
                                                    "{:.2},{:.2},{:.2}",
                                                    snapshot.load_avg[0],
                                                    snapshot.load_avg[1],
                                                    snapshot.load_avg[2]
                                                ),
                                                action: incident_action.to_string(),
                                                target_pid: Some(proc.pid as i32),
                                                target_name: Some(proc.comm.clone()),
                                                system_snapshot: serde_json::to_string(&snapshot)
                                                    .ok(),
                                                llm_analysis: None,
                                                llm_analyzed_at: None,
                                                investigation: None,
                                                recovery_time_ms: None,
                                                psi_after: None,
                                            };

                                            let store_clone = Arc::clone(store);
                                            let analyzer_clone = incident_analyzer_clone.clone();
                                            let psi_threshold = cb_cfg.cpu_psi_threshold;
                                            let watch_queue = Arc::clone(&queue_clone);
                                            let watch_action_id = action_id.clone();
                                            tokio::spawn(async move {
                                                if let Ok(id) = store_clone.insert(&incident).await
                                                {
                                                    info!(
                                                        "[circuit_breaker] Incident #{} recorded",
                                                        id
                                                    );

                                                    // Watch what the action actually achieved.
                                                    // Spawned separately from the analyzer: the
                                                    // measurement is the part that must happen
                                                    // whether or not a model is configured.
                                                    let outcome_store = Arc::clone(&store_clone);
                                                    let outcome_queue = Arc::clone(&watch_queue);
                                                    tokio::spawn(async move {
                                                        // Ordering — wait for execution, then
                                                        // measure — lives in one tested function
                                                        // rather than being a convention here.
                                                        let Some(outcome) = cognitod::incidents::outcome::verify_action_outcome(
                                                            &outcome_queue,
                                                            &watch_action_id,
                                                            || {
                                                                // Not `PsiMetrics::read`: that
                                                                // degrades to zeros when
                                                                // /proc/pressure is unreadable,
                                                                // and zero is below every
                                                                // threshold, so a failed read
                                                                // would score as an instant
                                                                // recovery.
                                                                cognitod::utils::psi::PsiMetrics::read_cpu_some_avg10()
                                                            },
                                                            cognitod::incidents::outcome::RecoveryWatch::with_threshold(
                                                                psi_threshold,
                                                            ),
                                                        )
                                                        .await
                                                        else {
                                                            info!(
                                                                "[circuit_breaker] Incident #{} left unverified: the action did not run, or pressure could not be read",
                                                                id
                                                            );
                                                            return;
                                                        };

                                                        match (
                                                            outcome.recovery_time_ms,
                                                            outcome.psi_after,
                                                        ) {
                                                            (Some(ms), psi) => info!(
                                                                "[circuit_breaker] Incident #{} recovered after {}ms (PSI {:?})",
                                                                id, ms, psi
                                                            ),
                                                            (None, psi) => warn!(
                                                                "[circuit_breaker] Incident #{} did not recover: PSI still {:?} after the watch window",
                                                                id, psi
                                                            ),
                                                        }

                                                        if let Err(e) = outcome_store
                                                            .record_outcome(id, &outcome)
                                                            .await
                                                        {
                                                            warn!(
                                                                "[circuit_breaker] Incident #{} outcome not recorded: {}",
                                                                id, e
                                                            );
                                                        }
                                                    });

                                                    if let Some(analyzer) = analyzer_clone {
                                                        tokio::spawn(async move {
                                                            match analyzer.analyze(&incident).await
                                                            {
                                                                Ok(outcome) => {
                                                                    if let Some(err) =
                                                                        &outcome.parse_error
                                                                    {
                                                                        warn!(
                                                                            "[incident_analyzer] Incident #{} reply did not ground: {}",
                                                                            id, err
                                                                        );
                                                                    }
                                                                    let _ = store_clone
                                                                        .add_llm_analysis(
                                                                            id, &outcome,
                                                                        )
                                                                        .await;
                                                                }
                                                                Err(e) => warn!(
                                                                    "[incident_analyzer] Failed: {}",
                                                                    e
                                                                ),
                                                            }
                                                        });
                                                    }
                                                }
                                            });
                                        }

                                        sleep(Duration::from_secs(30)).await;
                                    }
                                    Err(e) => {
                                        metrics_clone.inc_circuit_breaker_safety_veto();
                                        warn!("[circuit_breaker] safety veto: {}", e);
                                    }
                                }
                            }
                        }
                    }
                } else if breach_started_at.is_some() {
                    info!("[circuit_breaker] conditions normalized - grace period reset");
                    breach_started_at = None;
                }

                sleep(Duration::from_secs(cb_cfg.check_interval_secs)).await;
            }
        });
    }

    // Resource monitoring loop
    {
        let runtime_cfg = config.runtime.clone();
        tokio::spawn(async move {
            use procfs::{page_size, process::Process, ticks_per_second};
            let ticks = ticks_per_second() as f64;
            let page_kb = page_size() / 1024;
            let mut prev_total = 0u64;
            loop {
                if let Ok(stat) = Process::myself().and_then(|proc| proc.stat()) {
                    let total = stat.utime + stat.stime;
                    let dt = total.saturating_sub(prev_total);

                    if prev_total > 0 {
                        let cpu_pct = (dt as f64 / ticks) * 100.0;
                        let rss_mb = stat.rss * page_kb / 1024;
                        if cpu_pct > runtime_cfg.cpu_target_pct as f64 {
                            warn!(
                                "cpu usage {:.1}% exceeds target {}",
                                cpu_pct, runtime_cfg.cpu_target_pct
                            );
                        }
                        if rss_mb > runtime_cfg.rss_cap_mb {
                            warn!("rss {}MB exceeds cap {}", rss_mb, runtime_cfg.rss_cap_mb);
                        }
                    }
                    prev_total = total;
                }
                sleep(Duration::from_secs(1)).await;
            }
        });
    }

    // Enforcement executor loop - actually executes approved actions
    if let Some(ref queue) = enforcement_queue {
        let queue_clone = Arc::clone(queue);
        tokio::spawn(async move {
            loop {
                for action in queue_clone.get_all().await {
                    if action.status == cognitod::enforcement::ActionStatus::Approved
                        && let Err(err) = queue_clone.execute_approved(&action.id).await
                    {
                        warn!("[enforcement] action {} failed: {}", action.id, err);
                    }
                }
                sleep(Duration::from_secs(1)).await;
            }
        });
    }

    use tokio::net::TcpListener;
    use tokio::signal::unix::{SignalKind, signal};

    // --- Create AppState and pass to axum ---
    // Create alert history storage
    let alert_history = Arc::new(api::AlertHistory::new(1000));

    // Subscribe to alerts and populate history
    if let Some(ref tx) = alert_tx {
        let mut alert_rx = tx.subscribe();
        let history = Arc::clone(&alert_history);
        tokio::spawn(async move {
            while let Ok(alert) = alert_rx.recv().await {
                history.add_alert(alert).await;
            }
        });
    }

    let auth_token = configured_auth_token(
        std::env::var("LINNIX_API_TOKEN").ok(),
        config.api.auth_token.clone(),
    );
    let slack_signing_secret = configured_slack_signing_secret(
        std::env::var("LINNIX_SLACK_SIGNING_SECRET").ok(),
        config
            .notifications
            .as_ref()
            .and_then(|notifications| notifications.slack.as_ref())
            .and_then(|slack| slack.signing_secret.clone()),
    );

    let app_state = Arc::new(AppState {
        context: Arc::clone(&context),
        metrics: Arc::clone(&metrics),
        alerts: alert_tx,
        insights: Arc::clone(&insight_store),
        offline: Arc::clone(&offline_guard),
        transport,
        probe_state,
        require_kernel_instrumentation: config.api.require_kernel_instrumentation,
        reasoner: config.reasoner.clone(),
        prometheus_enabled: config.outputs.prometheus,
        alert_history: Arc::clone(&alert_history),
        auth_token: auth_token.clone(),
        slack_signing_secret,
        enforcement: enforcement_queue.clone(),
        incident_store: incident_store.clone(),
        incident_retention_days: retention_days.filter(|d| *d > 0),
        k8s: k8s_context.clone(),
        blame_metrics: blame_metrics.clone(),
        // The latency endpoint 503s when watch mode is disarmed so a
        // misconfigured client finds out instead of having samples
        // silently dropped.
        watch_latency_tx: config
            .watch
            .targets
            .iter()
            .any(|t| t.is_valid())
            .then_some(watch_latency_tx),
        // The on-demand contention probe for
        // GET /processes/{pid}/contention.
        process_contention: Some(contention_probe),
    });

    let listen_addr = std::env::var("LINNIX_LISTEN_ADDR").unwrap_or(config.api.listen_addr.clone());
    validate_api_auth(&listen_addr, auth_token.as_deref())?;

    let api = all_routes(app_state.clone());
    let listener = TcpListener::bind(&listen_addr).await?;

    let metrics_listen_addr = std::env::var("LINNIX_METRICS_LISTEN_ADDR")
        .unwrap_or(config.outputs.metrics_listen_addr.clone());
    let metrics_listener = TcpListener::bind(&metrics_listen_addr)
        .await
        .with_context(|| {
            format!("failed to bind operational metrics listener on {metrics_listen_addr}")
        })?;
    info!(
        "[cognitod] operational metrics server on http://{}",
        metrics_listen_addr
    );

    info!("[cognitod] HTTP server on http://{}", listen_addr);
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, api).await {
            eprintln!("server error: {e}");
        }
    });

    let metrics_api = metrics_routes(app_state.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(metrics_listener, metrics_api).await {
            eprintln!("metrics server error: {e}");
        }
    });

    // ── Unix domain socket listener (peer-credential auth) ──
    let uds_path = std::env::var("LINNIX_UDS_PATH")
        .ok()
        .or_else(|| config.api.unix_socket.clone());

    if let Some(ref socket_path) = uds_path {
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::UnixListener;

        // Remove stale socket file if it exists
        let _ = std::fs::remove_file(socket_path);

        // Ensure parent directory exists
        if let Some(parent) = std::path::Path::new(socket_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        match UnixListener::bind(socket_path) {
            Ok(uds_listener) => {
                // Set socket permissions: owner + group read/write (0o660)
                if let Err(e) =
                    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))
                {
                    warn!("Failed to set UDS permissions: {}", e);
                }

                let uds_api = api::uds_routes(app_state.clone());
                info!(
                    "[cognitod] UDS server on {} (SO_PEERCRED peer auth)",
                    socket_path
                );
                tokio::spawn(async move {
                    if let Err(e) = axum::serve(uds_listener, uds_api).await {
                        eprintln!("UDS server error: {e}");
                    }
                });
            }
            Err(e) => {
                warn!(
                    "Failed to bind UDS at {}: {}. UDS disabled.",
                    socket_path, e
                );
            }
        }
    }

    tokio::spawn(async {
        let mut sigterm = signal(SignalKind::terminate()).unwrap();
        sigterm.recv().await;
        println!("[cognitod] SIGTERM received, shutting down...");
        std::process::exit(0);
    });

    println!("[cognitod] Running. Press Ctrl+C to exit.");
    tokio::signal::ctrl_c().await?;
    println!("[cognitod] Shutting down...");
    // Try graceful shutdown for 3 seconds
    if timeout(std::time::Duration::from_secs(3), async {
        // Place any graceful shutdown logic here if needed
        // e.g., notify background tasks to stop, flush logs, etc.
    })
    .await
    .is_err()
    {
        println!("[cognitod] Graceful shutdown timed out, forcing exit.");
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_api_without_a_token_is_rejected() {
        let error = validate_api_auth("0.0.0.0:3000", None)
            .expect_err("a publicly bound API must require authentication");
        assert!(error.to_string().contains("without authentication"));

        assert!(validate_api_auth("[::]:3000", None).is_err());
        assert!(validate_api_auth("127.0.0.1:3000", None).is_ok());
        assert!(validate_api_auth("0.0.0.0:3000", Some("token-from-secret")).is_ok());
    }

    #[test]
    fn circuit_breaker_monitor_mode_never_auto_approves() {
        let mut cfg = config::CircuitBreakerConfig {
            mode: "monitor".to_string(),
            require_human_approval: false,
            ..Default::default()
        };

        assert!(!circuit_breaker_auto_approve(&cfg));
        assert_eq!(
            circuit_breaker_incident_action(circuit_breaker_auto_approve(&cfg)),
            "pending_approval"
        );

        cfg.require_human_approval = true;
        assert!(!circuit_breaker_auto_approve(&cfg));
    }

    #[test]
    fn circuit_breaker_enforce_mode_without_human_approval_records_approval_not_execution() {
        let cfg = config::CircuitBreakerConfig {
            mode: "enforce".to_string(),
            require_human_approval: false,
            ..Default::default()
        };

        assert!(circuit_breaker_auto_approve(&cfg));
        assert_eq!(
            circuit_breaker_incident_action(circuit_breaker_auto_approve(&cfg)),
            "approved_kill"
        );
    }

    #[test]
    fn bpf_search_paths_canonical_order() {
        let paths = bpf_search_paths("test-bpf");

        // Should start with production install locations
        assert_eq!(paths[0], "/usr/local/share/linnix/test-bpf");
        assert_eq!(paths[1], "/usr/local/share/linnix/test-bpf.o");

        // Then development release builds (with relative path variants)
        assert_eq!(paths[2], "target/bpfel-unknown-none/release/test-bpf");
        assert_eq!(paths[3], "./target/bpfel-unknown-none/release/test-bpf");
        assert_eq!(paths[4], "../target/bpfel-unknown-none/release/test-bpf");
        assert_eq!(paths[5], "../../target/bpfel-unknown-none/release/test-bpf");

        // Finally legacy build paths
        assert_eq!(paths[6], "target/bpf/test-bpf.o");
        assert_eq!(paths[7], "./target/bpf/test-bpf.o");
        assert_eq!(paths[8], "../target/bpf/test-bpf.o");
        assert_eq!(paths[9], "../../target/bpf/test-bpf.o");

        // Total should match old implementation (10 paths)
        assert_eq!(
            paths.len(),
            10,
            "Should maintain same number of search locations"
        );
    }

    #[test]
    fn bpf_search_paths_maintains_backward_compatibility() {
        // Verify that all paths from the old CANDIDATES arrays are still covered
        let old_main_paths = [
            "/usr/local/share/linnix/linnix-ai-ebpf-ebpf",
            "/usr/local/share/linnix/linnix-ai-ebpf-ebpf.o",
            "target/bpfel-unknown-none/release/linnix-ai-ebpf-ebpf",
            "./target/bpfel-unknown-none/release/linnix-ai-ebpf-ebpf",
            "../target/bpfel-unknown-none/release/linnix-ai-ebpf-ebpf",
            "../../target/bpfel-unknown-none/release/linnix-ai-ebpf-ebpf",
            "target/bpf/linnix-ai-ebpf-ebpf.o",
            "./target/bpf/linnix-ai-ebpf-ebpf.o",
            "../target/bpf/linnix-ai-ebpf-ebpf.o",
            "../../target/bpf/linnix-ai-ebpf-ebpf.o",
        ];

        let new_paths = bpf_search_paths("linnix-ai-ebpf-ebpf");

        for (idx, old_path) in old_main_paths.iter().enumerate() {
            assert_eq!(
                &new_paths[idx], old_path,
                "Path order must be identical to preserve deployment compatibility"
            );
        }
    }
}
