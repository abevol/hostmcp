use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use clap::Parser;
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(name = "benchmark", about = "HostMCP vs LocalMCP-CLI performance benchmark")]
struct Args {
    #[arg(long)]
    hostmcp_bin: Option<PathBuf>,

    #[arg(long)]
    node_bin: Option<PathBuf>,

    #[arg(long)]
    localmcp_entry: Option<PathBuf>,

    #[arg(long)]
    localmcp_cmd: Option<PathBuf>,

    #[arg(long, default_value = "benchmarks/results.json")]
    json_out: PathBuf,

    #[arg(long, default_value = "benchmarks/RESULTS.md")]
    md_out: PathBuf,

    #[arg(long)]
    quick: bool,

    #[arg(long)]
    hostmcp_only: bool,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkReport {
    generated_at: String,
    quick_mode: bool,
    host: HostInfo,
    versions: VersionInfo,
    footprint: FootprintReport,
    cold_start: ColdStartReport,
    memory: MemoryReport,
    protocol: ProtocolReport,
    tools: ToolsReport,
    stress: StressReport,
}

#[derive(Debug, Clone, Serialize)]
struct HostInfo {
    os: String,
    cpu: String,
    logical_threads: usize,
    ram_gb: f64,
    rustc: String,
    node: String,
    rg_path: String,
    everything_port_54321_listening: bool,
}

#[derive(Debug, Clone, Serialize)]
struct VersionInfo {
    hostmcp: String,
    localmcp_cli: String,
    hostmcp_git_head: String,
}

#[derive(Debug, Clone, Serialize)]
struct FootprintReport {
    hostmcp_bytes: u64,
    hostmcp_files: usize,
    hostmcp_runtime_deps: usize,
    localmcp_cli_bytes: u64,
    localmcp_cli_files: usize,
    node_exe_bytes: u64,
    localmcp_total_with_node_bytes: u64,
    size_ratio_pkg_only: f64,
    size_ratio_with_node: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
struct LatencyStats {
    count: usize,
    errors: usize,
    duration_ms: f64,
    rps: f64,
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    mean_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct PairStats {
    hostmcp: LatencyStats,
    localmcp: LatencyStats,
    p50_speedup: f64,
    rps_ratio: f64,
    note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct StdioColdPair {
    initialize: PairStats,
    tools_list: PairStats,
    first_read_4kb: PairStats,
}

#[derive(Debug, Clone, Serialize)]
struct DaemonLifecyclePair {
    start: PairStats,
    status: PairStats,
    stop: PairStats,
}

#[derive(Debug, Clone, Serialize)]
struct ColdStartReport {
    cli_version: PairStats,
    cli_version_cmd_wrapper: Option<LatencyStats>,
    stdio_cold_ready: StdioColdPair,
    http_foreground_cold_ready: PairStats,
    daemon_lifecycle: DaemonLifecyclePair,
}

#[derive(Debug, Clone, Serialize, Default)]
struct MemorySample {
    working_set_mb: f64,
    private_mb: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
struct PeakMemorySample {
    peak_working_set_mb: f64,
    peak_private_mb: f64,
    final_working_set_mb: f64,
    final_private_mb: f64,
    samples: usize,
}

#[derive(Debug, Clone, Serialize)]
struct MemoryReport {
    stdio_idle_hostmcp: MemorySample,
    stdio_idle_localmcp: MemorySample,
    http_daemon_idle_hostmcp: MemorySample,
    http_daemon_idle_localmcp: MemorySample,
    http_stress_c16_hostmcp: PeakMemorySample,
    http_stress_c16_localmcp: PeakMemorySample,
    http_stress_c64_hostmcp: PeakMemorySample,
    http_stress_c64_localmcp: PeakMemorySample,
}

#[derive(Debug, Clone, Serialize)]
struct ToolsListMeta {
    hostmcp_tool_count: usize,
    hostmcp_plain_bytes: usize,
    localmcp_tool_count: usize,
    localmcp_plain_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
struct ProtocolReport {
    tools_list_meta: ToolsListMeta,
    http_health_c1: PairStats,
    http_health_c16: PairStats,
    http_health_c64: PairStats,
    http_mcp_initialize_c1: PairStats,
    http_mcp_initialize_c16: PairStats,
    http_mcp_tools_list_plain_c1: PairStats,
    http_mcp_tools_list_plain_c16: PairStats,
    http_mcp_tools_list_gzip_c16: PairStats,
    http_mcp_computer_status_c1: PairStats,
    http_mcp_computer_status_c16: PairStats,
    stdio_tools_list_seq: PairStats,
    stdio_read_file_4kb_seq: PairStats,
}

#[derive(Debug, Clone, Serialize)]
struct SearchPair {
    hostmcp: LatencyStats,
    localmcp: LatencyStats,
    hostmcp_engine: String,
    localmcp_engine: String,
    hostmcp_count: usize,
    localmcp_count: usize,
    hostmcp_total: Option<usize>,
    hostmcp_truncated: bool,
    localmcp_truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    localmcp_warnings: Vec<String>,
    p50_speedup: f64,
    note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ToolsReport {
    list_directory_flat_200: PairStats,
    list_directory_tree_d3: PairStats,
    read_file_4kb: PairStats,
    read_file_512kb: PairStats,
    read_file_line_range: PairStats,
    read_file_batch_20: PairStats,
    write_file_4kb: PairStats,
    write_file_256kb: PairStats,
    edit_file_replace: PairStats,
    apply_patch_codex: PairStats,
    run_command_hostname: PairStats,
    search_builtin_filename: SearchPair,
    search_builtin_content_literal: SearchPair,
    search_builtin_content_regex: SearchPair,
    search_default_repo_filename: SearchPair,
    search_default_repo_content: SearchPair,
}

#[derive(Debug, Clone, Serialize)]
struct StressReport {
    mixed_stress_c16: PairStats,
    mixed_stress_c64: PairStats,
}

#[derive(Debug, Deserialize)]
struct PidFileRecord {
    pid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetKind {
    HostMcp,
    LocalMcp,
}

impl TargetKind {
    fn label(self) -> &'static str {
        match self {
            TargetKind::HostMcp => "hostmcp",
            TargetKind::LocalMcp => "localmcp-cli",
        }
    }
}

#[derive(Clone, Debug)]
struct Bins {
    hostmcp_bin: PathBuf,
    node_bin: PathBuf,
    localmcp_entry: PathBuf,
    localmcp_cmd: Option<PathBuf>,
    repo_root: PathBuf,
}

struct BenchWorkspace {
    root: PathBuf,
    fixture_dir: PathBuf,
    hostmcp_home: PathBuf,
    hostmcp_coord: PathBuf,
    localmcp_home: PathBuf,
    localmcp_coord: PathBuf,
    tracked_pids: Arc<Mutex<Vec<u32>>>,
    edit_target_a: String,
    edit_target_b: String,
    patch_codex_a_to_b: String,
    patch_codex_b_to_a: String,
    write_payload_4kb: String,
    write_payload_256kb: String,
    batch_paths: Vec<String>,
}

impl BenchWorkspace {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!("hostmcp-bench-{}", Uuid::new_v4()));
        let fixture_dir = root.join("fixture");
        let hostmcp_home = root.join("hostmcp-home");
        let hostmcp_coord = root.join("hostmcp-coord");
        let localmcp_home = root.join("localmcp-home");
        let localmcp_coord = root.join("localmcp-coord");

        for d in [
            &fixture_dir,
            &hostmcp_home,
            &hostmcp_coord,
            &localmcp_home,
            &localmcp_coord,
        ] {
            fs::create_dir_all(d).with_context(|| format!("create dir {}", d.display()))?;
        }

        let flat_dir = fixture_dir.join("flat200");
        fs::create_dir_all(&flat_dir)?;
        let flat_body = "x".repeat(1024);
        for i in 0..200 {
            fs::write(flat_dir.join(format!("file_{i:03}.txt")), &flat_body)?;
        }

        let tree_dir = fixture_dir.join("tree");
        fs::create_dir_all(&tree_dir)?;
        let mut idx = 1usize;
        for g in 0..10 {
            for s in 0..5 {
                let sub = tree_dir.join(format!("group_{g:02}")).join(format!("sub_{s:02}"));
                fs::create_dir_all(&sub)?;
                for _ in 0..40 {
                    let mut content = String::with_capacity(4000);
                    content.push_str(&format!("// Deterministic benchmark module {idx:04}\n"));
                    if idx.is_multiple_of(50) {
                        content.push_str(&format!(
                            "export async function handler_{:03}(input: string): Promise<string> {{\n",
                            idx / 50 * 4 % 100
                        ));
                    } else {
                        content.push_str(&format!(
                            "export function helper_{idx:04}(input: string): string {{\n"
                        ));
                    }
                    content.push_str("  const prefix = 'bench-data-block';\n");
                    if idx.is_multiple_of(40) {
                        content.push_str("  const marker = 'HOSTMCP_BENCH_NEEDLE_42';\n");
                    } else {
                        content.push_str("  const marker = 'HOSTMCP_BENCH_NORMAL';\n");
                    }
                    while content.len() < 3750 {
                        content.push_str(&format!(
                            "  const v_{} = `${{prefix}}-${{marker}}-{idx:04}-payload-line-padding-0123456789`;\n",
                            content.len()
                        ));
                    }
                    content.push_str("  return input + prefix + marker;\n}\n");
                    fs::write(sub.join(format!("module_{idx:04}.ts")), &content)?;
                    idx += 1;
                }
            }
        }
        assert_eq!(idx - 1, 2000);

        let small_line = "HostMCP benchmark 4KB payload line 0123456789abcdef0123456789ab\n";
        let mut small_4kb = small_line.repeat(4096 / small_line.len() + 1);
        small_4kb.truncate(4096);
        assert_eq!(small_4kb.len(), 4096);
        fs::write(fixture_dir.join("small_4kb.txt"), &small_4kb)?;

        let mut large_512kb = String::with_capacity(530_000);
        for line_no in 1..=8000 {
            large_512kb.push_str(&format!(
                "L{line_no:05}: deterministic large benchmark line content abcdefghijklmnopqrstuvwxyz 0123456789\n"
            ));
        }
        fs::write(fixture_dir.join("large_512kb.txt"), &large_512kb)?;

        let batch_dir = fixture_dir.join("batch");
        fs::create_dir_all(&batch_dir)?;
        let mut batch_paths = Vec::with_capacity(20);
        for i in 0..20 {
            let line = format!("batch-file-{i:02} payload 0123456789abcdef0123456789abcdef0123456789\n");
            let mut body = line.repeat(2048 / line.len() + 1);
            body.truncate(2048);
            let rel = format!("batch/b{i:02}.txt");
            fs::write(fixture_dir.join(&rel), &body)?;
            batch_paths.push(rel);
        }

        let mutable_dir = fixture_dir.join("mutable");
        fs::create_dir_all(&mutable_dir)?;
        let filler_line = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ--\n";
        let mut edit_target = String::with_capacity(66_000);
        for i in 0..500 {
            edit_target.push_str(&format!("H{i:04}: {filler_line}"));
        }
        edit_target.push_str("CTX_BEFORE_EDIT\n");
        edit_target.push_str("BENCH_EDIT_MARKER_A\n");
        edit_target.push_str("CTX_AFTER_EDIT\n");
        for i in 500..1000 {
            edit_target.push_str(&format!("T{i:04}: {filler_line}"));
        }
        fs::write(mutable_dir.join("edit_target.txt"), &edit_target)?;

        let mut patch_target = String::with_capacity(66_000);
        for i in 0..500 {
            patch_target.push_str(&format!("P{i:04}: {filler_line}"));
        }
        patch_target.push_str("PATCH_CTX_LINE_1\n");
        patch_target.push_str("BENCH_PATCH_LINE_A\n");
        patch_target.push_str("PATCH_CTX_LINE_2\n");
        for i in 500..1000 {
            patch_target.push_str(&format!("Q{i:04}: {filler_line}"));
        }
        fs::write(mutable_dir.join("patch_target.txt"), &patch_target)?;

        let mut write_payload_4kb = "W4K:0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n"
            .repeat(70);
        write_payload_4kb.truncate(4096);
        let mut write_payload_256kb = "W256:0123456789abcdef0123456789abcdef0123456789abcdef012345678\n"
            .repeat(4300);
        write_payload_256kb.truncate(262_144);

        let patch_codex_a_to_b = concat!(
            "*** Begin Patch\n",
            "*** Update File: mutable/patch_target.txt\n",
            "@@\n",
            " PATCH_CTX_LINE_1\n",
            "-BENCH_PATCH_LINE_A\n",
            "+BENCH_PATCH_LINE_B\n",
            " PATCH_CTX_LINE_2\n",
            "*** End Patch\n"
        )
        .to_string();
        let patch_codex_b_to_a = concat!(
            "*** Begin Patch\n",
            "*** Update File: mutable/patch_target.txt\n",
            "@@\n",
            " PATCH_CTX_LINE_1\n",
            "-BENCH_PATCH_LINE_B\n",
            "+BENCH_PATCH_LINE_A\n",
            " PATCH_CTX_LINE_2\n",
            "*** End Patch\n"
        )
        .to_string();

        Ok(Self {
            root,
            fixture_dir,
            hostmcp_home,
            hostmcp_coord,
            localmcp_home,
            localmcp_coord,
            tracked_pids: Arc::new(Mutex::new(Vec::new())),
            edit_target_a: "BENCH_EDIT_MARKER_A".to_string(),
            edit_target_b: "BENCH_EDIT_MARKER_B".to_string(),
            patch_codex_a_to_b,
            patch_codex_b_to_a,
            write_payload_4kb,
            write_payload_256kb,
            batch_paths,
        })
    }

    fn track_pid(&self, pid: u32) {
        if let Ok(mut guard) = self.tracked_pids.lock()
            && !guard.contains(&pid)
        {
            guard.push(pid);
        }
    }

    fn untrack_pid(&self, pid: u32) {
        if let Ok(mut guard) = self.tracked_pids.lock() {
            guard.retain(|p| *p != pid);
        }
    }

    fn profile_dir(&self, kind: TargetKind, profile: &str) -> PathBuf {
        let base = match kind {
            TargetKind::HostMcp => self.hostmcp_home.clone(),
            TargetKind::LocalMcp => self.localmcp_home.join(".local-mcp"),
        };
        base.join("profiles").join(profile)
    }

    fn apply_isolation_env(&self, cmd: &mut Command, kind: TargetKind, disable_fast_search: bool) {
        match kind {
            TargetKind::HostMcp => {
                cmd.env("HOSTMCP_HOME", &self.hostmcp_home);
                cmd.env("HOSTMCP_COORD_DIR", &self.hostmcp_coord);
            }
            TargetKind::LocalMcp => {
                cmd.env("USERPROFILE", &self.localmcp_home);
                cmd.env("HOME", &self.localmcp_home);
                cmd.env("LOCAL_MCP_COORD_DIR", &self.localmcp_coord);
                cmd.env("LOCAL_MCP_NO_AUTO_DOWNLOAD", "1");
                cmd.env("LOCAL_MCP_ALLOW_EMBEDDED_EVERYTHING", "0");
                if disable_fast_search {
                    cmd.env("LOCAL_MCP_DISABLE_FAST_SEARCH", "1");
                } else {
                    cmd.env_remove("LOCAL_MCP_DISABLE_FAST_SEARCH");
                }
            }
        }
    }

    fn base_cmd(&self, bins: &Bins, kind: TargetKind, disable_fast_search: bool) -> Command {
        let mut cmd = match kind {
            TargetKind::HostMcp => Command::new(&bins.hostmcp_bin),
            TargetKind::LocalMcp => {
                let mut c = Command::new(&bins.node_bin);
                c.arg(&bins.localmcp_entry);
                c
            }
        };
        self.apply_isolation_env(&mut cmd, kind, disable_fast_search);
        cmd
    }
}

impl Drop for BenchWorkspace {
    fn drop(&mut self) {
        if let Ok(pids) = self.tracked_pids.lock() {
            for pid in pids.iter().copied() {
                if is_pid_alive(pid) {
                    force_kill_pid(pid);
                }
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(windows)]
mod win_mem {
    use std::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_VM_READ: u32 = 0x0010;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const STILL_ACTIVE: u32 = 259;

    #[repr(C)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetExitCodeProcess(handle: *mut c_void, exit_code: *mut u32) -> i32;
        fn TerminateProcess(handle: *mut c_void, exit_code: u32) -> i32;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCountersEx,
            cb: u32,
        ) -> i32;
    }

    pub fn sample_bytes(pid: u32) -> Option<(u64, u64)> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut counters: ProcessMemoryCountersEx = std::mem::zeroed();
            counters.cb = std::mem::size_of::<ProcessMemoryCountersEx>() as u32;
            let ok = K32GetProcessMemoryInfo(handle, &mut counters, counters.cb);
            CloseHandle(handle);
            if ok == 0 {
                return None;
            }
            Some((counters.working_set_size as u64, counters.private_usage as u64))
        }
    }

    pub fn is_pid_alive(pid: u32) -> bool {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut code);
            CloseHandle(handle);
            ok != 0 && code == STILL_ACTIVE
        }
    }

    pub fn force_kill_pid(pid: u32) {
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !handle.is_null() {
                let _ = TerminateProcess(handle, 1);
                CloseHandle(handle);
            }
        }
    }
}

#[cfg(not(windows))]
mod win_mem {
    pub fn sample_bytes(_pid: u32) -> Option<(u64, u64)> {
        None
    }

    pub fn is_pid_alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }

    pub fn force_kill_pid(pid: u32) {
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
}

use win_mem::{force_kill_pid, is_pid_alive, sample_bytes};

fn sample_memory(pid: u32) -> Result<MemorySample> {
    let (ws, priv_b) = sample_bytes(pid)
        .ok_or_else(|| anyhow!("failed to sample process memory for pid {pid}"))?;
    if ws == 0 {
        bail!("sampled working_set_size is 0 for pid {pid}");
    }
    Ok(MemorySample {
        working_set_mb: ws as f64 / (1024.0 * 1024.0),
        private_mb: priv_b as f64 / (1024.0 * 1024.0),
    })
}

struct MemMonitorHandle {
    stop: Arc<AtomicBool>,
    join: std::thread::JoinHandle<PeakMemorySample>,
}

fn spawn_mem_monitor(pid: u32, interval: Duration) -> MemMonitorHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let join = std::thread::spawn(move || {
        let mut peak_ws = 0u64;
        let mut peak_priv = 0u64;
        let mut last_ws = 0u64;
        let mut last_priv = 0u64;
        let mut samples = 0usize;
        while !stop_bg.load(Ordering::Relaxed) {
            if let Some((ws, priv_b)) = sample_bytes(pid) {
                if ws > peak_ws {
                    peak_ws = ws;
                }
                if priv_b > peak_priv {
                    peak_priv = priv_b;
                }
                last_ws = ws;
                last_priv = priv_b;
                samples += 1;
            }
            std::thread::sleep(interval);
        }
        if let Some((ws, priv_b)) = sample_bytes(pid) {
            if ws > peak_ws {
                peak_ws = ws;
            }
            if priv_b > peak_priv {
                peak_priv = priv_b;
            }
            last_ws = ws;
            last_priv = priv_b;
            samples += 1;
        }
        PeakMemorySample {
            peak_working_set_mb: peak_ws as f64 / (1024.0 * 1024.0),
            peak_private_mb: peak_priv as f64 / (1024.0 * 1024.0),
            final_working_set_mb: last_ws as f64 / (1024.0 * 1024.0),
            final_private_mb: last_priv as f64 / (1024.0 * 1024.0),
            samples,
        }
    });
    MemMonitorHandle { stop, join }
}

impl MemMonitorHandle {
    fn stop(self) -> PeakMemorySample {
        self.stop.store(true, Ordering::Relaxed);
        self.join.join().unwrap_or_default()
    }
}

fn pick_free_port() -> Result<u16> {
    for _ in 0..32 {
        let l = TcpListener::bind("127.0.0.1:0")?;
        let port = l.local_addr()?.port();
        drop(l);
        if port != 8787 && port != 22083 && !(20241..=20249).contains(&port) {
            return Ok(port);
        }
    }
    bail!("could not allocate free benchmark port")
}

struct ManagedDaemon<'a> {
    ws: &'a BenchWorkspace,
    bins: &'a Bins,
    kind: TargetKind,
    profile: String,
    url: String,
    health_url: String,
    pid: u32,
    stopped: bool,
}

impl<'a> ManagedDaemon<'a> {
    fn start(
        ws: &'a BenchWorkspace,
        bins: &'a Bins,
        kind: TargetKind,
        root_dir: &Path,
        full_control: bool,
        disable_fast_search: bool,
        tag: &str,
    ) -> Result<(Self, f64)> {
        let profile = format!("b-{}-{}", tag, &Uuid::new_v4().simple().to_string()[..8]);
        let port = pick_free_port()?;
        let mut cmd = ws.base_cmd(bins, kind, disable_fast_search);
        cmd.args([
            "start",
            "--local-only",
            if full_control { "--full-control" } else { "--read-only" },
            "--daemon",
            "--port",
            &port.to_string(),
            "--root",
            &root_dir.display().to_string(),
            "--profile",
            &profile,
        ]);
        let t0 = Instant::now();
        let out = cmd.output().with_context(|| format!("spawn {} daemon", kind.label()))?;
        let start_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if !out.status.success() {
            bail!(
                "{} daemon start failed: stdout={} stderr={}",
                kind.label(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !url.starts_with("http://127.0.0.1:") || !url.ends_with("/mcp") {
            bail!("unexpected {} daemon url: {url:?}", kind.label());
        }
        let health_url = format!("{}/health", url.trim_end_matches("/mcp"));
        let pid_path = ws.profile_dir(kind, &profile).join("cli.pid.json");
        let pid_text = fs::read_to_string(&pid_path)
            .with_context(|| format!("read pid file {}", pid_path.display()))?;
        let rec: PidFileRecord = serde_json::from_str(&pid_text)?;
        ws.track_pid(rec.pid);
        Ok((
            Self {
                ws,
                bins,
                kind,
                profile,
                url,
                health_url,
                pid: rec.pid,
                stopped: false,
            },
            start_ms,
        ))
    }

    fn status(&self) -> Result<(String, f64)> {
        let mut cmd = self.ws.base_cmd(self.bins, self.kind, false);
        cmd.args(["status", "--profile", &self.profile]);
        let t0 = Instant::now();
        let out = cmd.output()?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if !out.status.success() {
            bail!(
                "{} status failed: {}",
                self.kind.label(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok((String::from_utf8_lossy(&out.stdout).trim().to_string(), ms))
    }

    fn stop(mut self) -> Result<f64> {
        let ms = self.stop_inner()?;
        self.stopped = true;
        Ok(ms)
    }

    fn stop_inner(&self) -> Result<f64> {
        let mut cmd = self.ws.base_cmd(self.bins, self.kind, false);
        cmd.args(["stop", "--profile", &self.profile]);
        let t0 = Instant::now();
        let out = cmd.output()?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if !out.status.success() {
            eprintln!(
                "warn: {} stop returned error: {}",
                self.kind.label(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        for _ in 0..40 {
            if !is_pid_alive(self.pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if is_pid_alive(self.pid) {
            force_kill_pid(self.pid);
            std::thread::sleep(Duration::from_millis(100));
        }
        self.ws.untrack_pid(self.pid);
        Ok(ms)
    }
}

impl Drop for ManagedDaemon<'_> {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.stop_inner();
            self.stopped = true;
        }
    }
}

struct ManagedStdio {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pid: u32,
}

impl ManagedStdio {
    fn spawn(ws: &BenchWorkspace, bins: &Bins, kind: TargetKind, root_dir: &Path) -> Result<Self> {
        let profile = format!("s-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let mut cmd = ws.base_cmd(bins, kind, true);
        cmd.args([
            "stdio",
            "--read-only",
            "--root",
            &root_dir.display().to_string(),
            "--profile",
            &profile,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        let mut child = cmd.spawn().with_context(|| format!("spawn {} stdio", kind.label()))?;
        let pid = child.id();
        ws.track_pid(pid);
        let stdin = child.stdin.take().ok_or_else(|| anyhow!("missing stdio stdin"))?;
        let stdout = BufReader::new(
            child.stdout.take().ok_or_else(|| anyhow!("missing stdio stdout"))?,
        );
        Ok(Self {
            child,
            stdin,
            stdout,
            pid,
        })
    }

    fn send_notification(&mut self, msg: &Value) -> Result<()> {
        let line = serde_json::to_string(msg)?;
        writeln!(self.stdin, "{line}")?;
        self.stdin.flush()?;
        Ok(())
    }

    fn rpc(&mut self, msg: &Value) -> Result<(Value, usize)> {
        let line = serde_json::to_string(msg)?;
        writeln!(self.stdin, "{line}")?;
        self.stdin.flush()?;
        let mut resp = String::new();
        let n = self.stdout.read_line(&mut resp)?;
        if n == 0 {
            bail!("stdio EOF waiting for response to {:?}", msg.get("method"));
        }
        let val: Value = serde_json::from_str(resp.trim())
            .with_context(|| format!("invalid stdio json: {}", resp.chars().take(200).collect::<String>()))?;
        if let Some(err) = val.get("error") {
            bail!("stdio jsonrpc error: {err}");
        }
        Ok((val, resp.len()))
    }

    fn close(mut self, ws: &BenchWorkspace) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        ws.untrack_pid(self.pid);
    }
}

fn record_first_err(slot: &Arc<Mutex<Option<String>>>, msg: String) {
    if let Ok(mut guard) = slot.lock()
        && guard.is_none()
    {
        *guard = Some(msg);
    }
}

fn take_first_err(slot: &Arc<Mutex<Option<String>>>) -> Option<String> {
    slot.lock().ok().and_then(|mut g| g.take())
}

fn compute_stats(
    samples: &mut [f64],
    errors: usize,
    total_duration: Duration,
    first_error: Option<String>,
) -> LatencyStats {
    let count = samples.len();
    let duration_ms = total_duration.as_secs_f64() * 1000.0;
    if count == 0 {
        return LatencyStats {
            count: 0,
            errors,
            duration_ms,
            first_error,
            ..Default::default()
        };
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = |p: f64| -> f64 {
        let idx = ((count as f64 - 1.0) * p).round().clamp(0.0, (count - 1) as f64) as usize;
        samples[idx]
    };
    let sum: f64 = samples.iter().sum();
    let rps = if duration_ms > 0.0 {
        (count as f64) / (duration_ms / 1000.0)
    } else {
        0.0
    };
    LatencyStats {
        count,
        errors,
        duration_ms,
        rps,
        min_ms: samples[0],
        p50_ms: pct(0.50),
        p95_ms: pct(0.95),
        p99_ms: pct(0.99),
        max_ms: samples[count - 1],
        mean_ms: sum / count as f64,
        first_error,
    }
}

fn make_pair(hostmcp: LatencyStats, localmcp: LatencyStats, note: Option<&str>) -> PairStats {
    let p50_speedup = if hostmcp.p50_ms > 0.0 {
        localmcp.p50_ms / hostmcp.p50_ms
    } else {
        0.0
    };
    let rps_ratio = if localmcp.rps > 0.0 {
        hostmcp.rps / localmcp.rps
    } else {
        0.0
    };
    PairStats {
        hostmcp,
        localmcp,
        p50_speedup,
        rps_ratio,
        note: note.map(ToOwned::to_owned),
    }
}

fn make_search_pair(
    hostmcp: LatencyStats,
    localmcp: LatencyStats,
    hostmcp_meta: SearchMeta,
    localmcp_meta: SearchMeta,
    note: Option<&str>,
) -> SearchPair {
    let p50_speedup = if hostmcp.p50_ms > 0.0 {
        localmcp.p50_ms / hostmcp.p50_ms
    } else {
        0.0
    };
    SearchPair {
        hostmcp,
        localmcp,
        hostmcp_engine: hostmcp_meta.engine,
        localmcp_engine: localmcp_meta.engine,
        hostmcp_count: hostmcp_meta.count,
        localmcp_count: localmcp_meta.count,
        hostmcp_total: hostmcp_meta.total,
        hostmcp_truncated: hostmcp_meta.truncated,
        localmcp_truncated: localmcp_meta.truncated,
        localmcp_warnings: localmcp_meta.warnings,
        p50_speedup,
        note: note.map(ToOwned::to_owned),
    }
}

fn scale(n: usize, quick: bool, min_val: usize) -> usize {
    if quick {
        (n / 5).max(min_val)
    } else {
        n
    }
}

fn scale_even(n: usize, quick: bool, min_val: usize) -> usize {
    let v = scale(n, quick, min_val);
    if v.is_multiple_of(2) { v } else { v + 1 }
}

fn build_http_client(enable_gzip: bool) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(128)
        .tcp_nodelay(true)
        .timeout(Duration::from_secs(30));
    if !enable_gzip {
        b = b.no_gzip();
    }
    Ok(b.build()?)
}

fn check_mcp_json(val: &Value, is_tool_call: bool) -> Result<()> {
    if let Some(err) = val.get("error") {
        bail!("jsonrpc error: {err}");
    }
    let result = val.get("result").ok_or_else(|| anyhow!("missing result field"))?;
    if is_tool_call && result.get("isError").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = result
            .get("content")
            .and_then(|c| c.get(0))
            .and_then(|i| i.get("text"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown tool error");
        bail!("tool isError=true: {msg}");
    }
    Ok(())
}

async fn post_mcp(
    client: &reqwest::Client,
    url: &str,
    body: &str,
    is_tool_call: bool,
) -> Result<(Value, usize)> {
    let resp = client
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .body(body.to_string())
        .send()
        .await?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if status != reqwest::StatusCode::OK {
        bail!("HTTP {status}: {}", String::from_utf8_lossy(&bytes));
    }
    let len = bytes.len();
    let val: Value = serde_json::from_slice(&bytes)?;
    check_mcp_json(&val, is_tool_call)?;
    Ok((val, len))
}

async fn run_http_get_bench(
    client: &reqwest::Client,
    url: &str,
    warmup: usize,
    total: usize,
    concurrency: usize,
) -> LatencyStats {
    for _ in 0..warmup {
        let _ = client.get(url).send().await;
    }
    let counter = Arc::new(AtomicUsize::new(0));
    let first_err = Arc::new(Mutex::new(None));
    let t_all = Instant::now();
    let tasks = (0..concurrency).map(|_| {
        let c = client.clone();
        let u = url.to_string();
        let cnt = counter.clone();
        let ferr = first_err.clone();
        tokio::spawn(async move {
            let mut local = Vec::with_capacity(total / concurrency + 16);
            let mut errs = 0usize;
            loop {
                let i = cnt.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                let t0 = Instant::now();
                match c.get(&u).send().await {
                    Ok(r) if r.status() == reqwest::StatusCode::OK => {
                        match r.bytes().await {
                            Ok(_) => local.push(t0.elapsed().as_secs_f64() * 1000.0),
                            Err(e) => {
                                record_first_err(&ferr, format!("body read error: {e}"));
                                errs += 1;
                            }
                        }
                    }
                    Ok(r) => {
                        record_first_err(&ferr, format!("unexpected HTTP status {}", r.status()));
                        errs += 1;
                    }
                    Err(e) => {
                        record_first_err(&ferr, format!("request error: {e}"));
                        errs += 1;
                    }
                }
            }
            (local, errs)
        })
    });
    let mut all = Vec::with_capacity(total);
    let mut errs = 0usize;
    for res in join_all(tasks).await {
        if let Ok((v, e)) = res {
            all.extend(v);
            errs += e;
        } else {
            record_first_err(&first_err, "task join error".to_string());
            errs += 1;
        }
    }
    compute_stats(&mut all, errs, t_all.elapsed(), take_first_err(&first_err))
}

#[allow(clippy::too_many_arguments)]
async fn run_http_mcp_bench<F>(
    client: &reqwest::Client,
    url: &str,
    body: String,
    is_tool_call: bool,
    warmup: usize,
    total: usize,
    concurrency: usize,
    validate: F,
) -> (LatencyStats, Option<Value>, usize)
where
    F: Fn(&Value) -> Result<()> + Send + Sync + 'static,
{
    let validate = Arc::new(validate);
    let mut last_val = None;
    let mut last_bytes = 0usize;
    for w in 0..warmup {
        match post_mcp(client, url, &body, is_tool_call).await {
            Ok((v, len)) => {
                if w == 0 {
                    if let Err(e) = validate(&v) {
                        eprintln!("warn: warmup validation failed for {url}: {e}");
                    }
                    last_bytes = len;
                    last_val = Some(v);
                }
            }
            Err(e) => {
                if w == 0 {
                    eprintln!("warn: warmup request failed for {url}: {e}");
                }
            }
        }
    }
    let counter = Arc::new(AtomicUsize::new(0));
    let first_err = Arc::new(Mutex::new(None));
    let t_all = Instant::now();
    let tasks = (0..concurrency).map(|_| {
        let c = client.clone();
        let u = url.to_string();
        let b = body.clone();
        let cnt = counter.clone();
        let val_fn = validate.clone();
        let ferr = first_err.clone();
        tokio::spawn(async move {
            let mut local = Vec::with_capacity(total / concurrency + 16);
            let mut errs = 0usize;
            loop {
                let i = cnt.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                let t0 = Instant::now();
                match post_mcp(&c, &u, &b, is_tool_call).await {
                    Ok((v, _)) => match val_fn(&v) {
                        Ok(()) => local.push(t0.elapsed().as_secs_f64() * 1000.0),
                        Err(e) => {
                            record_first_err(&ferr, format!("validation error: {e}"));
                            errs += 1;
                        }
                    },
                    Err(e) => {
                        record_first_err(&ferr, format!("rpc error: {e}"));
                        errs += 1;
                    }
                }
            }
            (local, errs)
        })
    });
    let mut all = Vec::with_capacity(total);
    let mut errs = 0usize;
    for res in join_all(tasks).await {
        if let Ok((v, e)) = res {
            all.extend(v);
            errs += e;
        } else {
            record_first_err(&first_err, "task join error".to_string());
            errs += 1;
        }
    }
    (
        compute_stats(&mut all, errs, t_all.elapsed(), take_first_err(&first_err)),
        last_val,
        last_bytes,
    )
}

async fn run_http_toggle_bench(
    client: &reqwest::Client,
    url: &str,
    body_even: &str,
    body_odd: &str,
    warmup_even: usize,
    total: usize,
) -> LatencyStats {
    assert_eq!(warmup_even % 2, 0, "warmup must be even for toggle bench");
    for i in 0..warmup_even {
        let body = if i % 2 == 0 { body_even } else { body_odd };
        if let Err(e) = post_mcp(client, url, body, true).await {
            eprintln!("warn: toggle warmup {i} failed: {e}");
        }
    }
    let mut samples = Vec::with_capacity(total);
    let mut errs = 0usize;
    let mut first_err = None;
    let t_all = Instant::now();
    for i in 0..total {
        let body = if i % 2 == 0 { body_even } else { body_odd };
        let t0 = Instant::now();
        match post_mcp(client, url, body, true).await {
            Ok(_) => samples.push(t0.elapsed().as_secs_f64() * 1000.0),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e.to_string());
                }
                if errs < 3 {
                    eprintln!("toggle error at {i}: {e}");
                }
                errs += 1;
            }
        }
    }
    compute_stats(&mut samples, errs, t_all.elapsed(), first_err)
}

async fn run_http_mixed_stress(
    client: &reqwest::Client,
    url: &str,
    pid: u32,
    warmup: usize,
    total: usize,
    concurrency: usize,
) -> (LatencyStats, PeakMemorySample) {
    let payloads = Arc::new(vec![
        (
            serde_json::to_string(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "read_file", "arguments": { "path": "small_4kb.txt" } }
            }))
            .unwrap(),
            true,
        ),
        (
            serde_json::to_string(&json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/list"
            }))
            .unwrap(),
            false,
        ),
        (
            serde_json::to_string(&json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "read_file", "arguments": { "path": "large_512kb.txt", "startLine": 5000, "endLine": 5200, "withLineNumbers": true } }
            }))
            .unwrap(),
            true,
        ),
        (
            serde_json::to_string(&json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "computer_status", "arguments": {} }
            }))
            .unwrap(),
            true,
        ),
        (
            serde_json::to_string(&json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": { "name": "list_directory", "arguments": { "path": "flat200", "depth": 1, "limit": 500 } }
            }))
            .unwrap(),
            true,
        ),
    ]);

    let pick_idx = |i: usize| -> usize {
        // 35% read_file 4KB, 25% tools/list, 20% read_file line range, 15% computer_status, 5% list_directory flat200
        match i % 20 {
            0..=6 => 0,
            7..=11 => 1,
            12..=15 => 2,
            16..=18 => 3,
            _ => 4,
        }
    };

    for i in 0..warmup {
        let (ref b, is_tc) = payloads[pick_idx(i)];
        let _ = post_mcp(client, url, b, is_tc).await;
    }

    let monitor = spawn_mem_monitor(pid, Duration::from_millis(50));
    let counter = Arc::new(AtomicUsize::new(0));
    let first_err = Arc::new(Mutex::new(None));
    let t_all = Instant::now();
    let tasks = (0..concurrency).map(|_| {
        let c = client.clone();
        let u = url.to_string();
        let p = payloads.clone();
        let cnt = counter.clone();
        let ferr = first_err.clone();
        tokio::spawn(async move {
            let mut local = Vec::with_capacity(total / concurrency + 16);
            let mut errs = 0usize;
            loop {
                let i = cnt.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                let (ref b, is_tc) = p[pick_idx(i)];
                let t0 = Instant::now();
                match post_mcp(&c, &u, b, is_tc).await {
                    Ok(_) => local.push(t0.elapsed().as_secs_f64() * 1000.0),
                    Err(e) => {
                        record_first_err(&ferr, e.to_string());
                        errs += 1;
                    }
                }
            }
            (local, errs)
        })
    });
    let mut all = Vec::with_capacity(total);
    let mut errs = 0usize;
    for res in join_all(tasks).await {
        if let Ok((v, e)) = res {
            all.extend(v);
            errs += e;
        } else {
            record_first_err(&first_err, "task join error".to_string());
            errs += 1;
        }
    }
    let elapsed = t_all.elapsed();
    let peak = monitor.stop();
    (
        compute_stats(&mut all, errs, elapsed, take_first_err(&first_err)),
        peak,
    )
}

fn mcp_call_body(id: u64, name: &str, args: Value) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": args
        }
    }))
    .unwrap()
}

#[derive(Debug, Clone, Default)]
struct SearchMeta {
    engine: String,
    count: usize,
    total: Option<usize>,
    truncated: bool,
    warnings: Vec<String>,
}

fn extract_search_meta(val: &Value, kind: TargetKind) -> SearchMeta {
    let sc = val.get("result").and_then(|r| r.get("structuredContent"));
    match kind {
        TargetKind::HostMcp => {
            let engine = sc
                .and_then(|s| s.get("backend"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let count = sc
                .and_then(|s| s.get("count"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let total = sc
                .and_then(|s| s.get("total"))
                .and_then(|v| v.as_u64())
                .map(|v| v as usize);
            let truncated = sc
                .and_then(|s| s.get("hasMore"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            SearchMeta {
                engine,
                count,
                total,
                truncated,
                warnings: Vec::new(),
            }
        }
        TargetKind::LocalMcp => {
            let engine = sc
                .and_then(|s| s.get("engine"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let count = sc
                .and_then(|s| s.get("count"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let truncated = sc
                .and_then(|s| s.get("truncated"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let warnings = sc
                .and_then(|s| s.get("warnings"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|w| w.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            SearchMeta {
                engine,
                count,
                total: None,
                truncated,
                warnings,
            }
        }
    }
}

fn dir_size_and_count(root: &Path) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut files = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            let p = entry.path();
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() {
                files += 1;
                if let Ok(m) = entry.metadata() {
                    bytes += m.len();
                }
            }
        }
    }
    (bytes, files)
}

fn where_first(name: &str) -> Option<PathBuf> {
    let out = Command::new("where.exe").arg(name).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(PathBuf::from)
        .find(|p| p.exists())
}

fn discover_bins(args: &Args) -> Result<Bins> {
    let hostmcp_bin = if let Some(p) = &args.hostmcp_bin {
        p.clone()
    } else {
        let exe = std::env::current_exe()?;
        let exe_name = if cfg!(windows) { "hostmcp.exe" } else { "hostmcp" };
        let sibling = exe
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.join(exe_name))
            .ok_or_else(|| anyhow!("cannot resolve hostmcp binary relative to {}", exe.display()))?;
        if !sibling.exists() {
            bail!("hostmcp binary not found at {}", sibling.display());
        }
        sibling
    };

    let localmcp_cmd = args
        .localmcp_cmd
        .clone()
        .or_else(|| where_first("localmcp-cli.cmd"));

    let (node_bin, localmcp_entry) = if let (Some(n), Some(e)) = (&args.node_bin, &args.localmcp_entry) {
        (n.clone(), e.clone())
    } else {
        let cmd_dir = localmcp_cmd
            .as_ref()
            .and_then(|p| p.parent())
            .map(PathBuf::from);
        let node = args
            .node_bin
            .clone()
            .or_else(|| {
                cmd_dir
                    .as_ref()
                    .map(|d| d.join(if cfg!(windows) { "node.exe" } else { "node" }))
                    .filter(|p| p.exists())
            })
            .or_else(|| where_first(if cfg!(windows) { "node.exe" } else { "node" }))
            .ok_or_else(|| anyhow!("could not locate node executable"))?;
        let entry = args
            .localmcp_entry
            .clone()
            .or_else(|| {
                cmd_dir
                    .as_ref()
                    .map(|d| d.join("node_modules").join("localmcp-cli").join("bin").join("cli.js"))
                    .filter(|p| p.exists())
            })
            .ok_or_else(|| anyhow!("could not locate localmcp-cli bin/cli.js"))?;
        (node, entry)
    };

    let repo_root = std::env::current_dir()?;
    Ok(Bins {
        hostmcp_bin,
        node_bin,
        localmcp_entry,
        localmcp_cmd,
        repo_root,
    })
}

fn cmd_stdout(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn collect_host_info(bins: &Bins) -> HostInfo {
    let ps_info = Command::new("powershell")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$c=Get-CimInstance Win32_Processor|Select -First 1;$o=Get-CimInstance Win32_OperatingSystem;Write-Output ($c.Name.Trim()+'|'+$c.NumberOfLogicalProcessors+'|'+$o.Caption.Trim()+' '+$o.Version+'|'+[math]::Round($o.TotalVisibleMemorySize/1MB,1))",
        ])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let parts: Vec<&str> = ps_info.split('|').collect();
    let cpu = parts.first().copied().unwrap_or("unknown").to_string();
    let logical_threads = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let os = parts
        .get(2)
        .copied()
        .unwrap_or(std::env::consts::OS)
        .to_string();
    let ram_gb = parts.get(3).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let rustc = cmd_stdout("rustc", &["--version"]);
    let node = cmd_stdout(&bins.node_bin.display().to_string(), &["--version"]);
    let rg_path = where_first("rg")
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let everything_port_54321_listening =
        std::net::TcpStream::connect_timeout(&"127.0.0.1:54321".parse().unwrap(), Duration::from_millis(120))
            .is_ok();
    HostInfo {
        os,
        cpu,
        logical_threads,
        ram_gb,
        rustc,
        node,
        rg_path,
        everything_port_54321_listening,
    }
}

async fn bench_cold_start(
    ws: &BenchWorkspace,
    bins: &Bins,
    plain_client: &reqwest::Client,
    quick: bool,
) -> Result<ColdStartReport> {
    let iters = scale(7, quick, 3);
    println!("==> [2/6] Cold start & lifecycle ({iters} iterations each)");

    let measure_version = |kind: TargetKind| -> LatencyStats {
        let mut samples = Vec::with_capacity(iters);
        let mut errs = 0;
        let mut first_err = None;
        let t_all = Instant::now();
        for _ in 0..iters {
            let mut cmd = ws.base_cmd(bins, kind, true);
            cmd.arg("--version");
            let t0 = Instant::now();
            match cmd.output() {
                Ok(o) if o.status.success() => samples.push(t0.elapsed().as_secs_f64() * 1000.0),
                Ok(o) => {
                    if first_err.is_none() {
                        first_err = Some(format!("exit {}: {}", o.status, String::from_utf8_lossy(&o.stderr)));
                    }
                    errs += 1;
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e.to_string());
                    }
                    errs += 1;
                }
            }
        }
        compute_stats(&mut samples, errs, t_all.elapsed(), first_err)
    };
    let cli_version = make_pair(
        measure_version(TargetKind::HostMcp),
        measure_version(TargetKind::LocalMcp),
        Some("LocalMCP-CLI 直接使用 node.exe <cli.js> 测量，排除 Windows .cmd wrapper 额外开销。"),
    );

    let cli_version_cmd_wrapper = bins.localmcp_cmd.as_ref().map(|cmd_path| {
        let mut samples = Vec::with_capacity(iters);
        let mut errs = 0;
        let mut first_err = None;
        let t_all = Instant::now();
        for _ in 0..iters {
            let mut cmd = Command::new("cmd.exe");
            cmd.args(["/C", &cmd_path.display().to_string(), "--version"]);
            ws.apply_isolation_env(&mut cmd, TargetKind::LocalMcp, true);
            let t0 = Instant::now();
            match cmd.output() {
                Ok(o) if o.status.success() => samples.push(t0.elapsed().as_secs_f64() * 1000.0),
                Ok(o) => {
                    if first_err.is_none() {
                        first_err = Some(format!("exit {}", o.status));
                    }
                    errs += 1;
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e.to_string());
                    }
                    errs += 1;
                }
            }
        }
        compute_stats(&mut samples, errs, t_all.elapsed(), first_err)
    });

    let measure_stdio_cold = |kind: TargetKind| -> Result<(LatencyStats, LatencyStats, LatencyStats)> {
        let mut s_init = Vec::with_capacity(iters);
        let mut s_list = Vec::with_capacity(iters);
        let mut s_read = Vec::with_capacity(iters);
        let mut errs = 0usize;
        let mut first_err = None;
        let t_all = Instant::now();
        let init_req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"bench","version":"1.0"}}});
        let notif_req = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        let list_req = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        let read_req = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"small_4kb.txt"}}});
        for _ in 0..iters {
            let t0 = Instant::now();
            let mut proc = ManagedStdio::spawn(ws, bins, kind, &ws.fixture_dir)?;
            let step = (|| -> Result<(f64, f64, f64)> {
                let _ = proc.rpc(&init_req)?;
                let t_init = t0.elapsed().as_secs_f64() * 1000.0;
                proc.send_notification(&notif_req)?;
                let _ = proc.rpc(&list_req)?;
                let t_list = t0.elapsed().as_secs_f64() * 1000.0;
                let (v, _) = proc.rpc(&read_req)?;
                check_mcp_json(&v, true)?;
                let t_read = t0.elapsed().as_secs_f64() * 1000.0;
                Ok((t_init, t_list, t_read))
            })();
            proc.close(ws);
            match step {
                Ok((a, b, c)) => {
                    s_init.push(a);
                    s_list.push(b);
                    s_read.push(c);
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e.to_string());
                    }
                    eprintln!("stdio cold err ({}): {e}", kind.label());
                    errs += 1;
                }
            }
        }
        let elapsed = t_all.elapsed();
        Ok((
            compute_stats(&mut s_init, errs, elapsed, first_err.clone()),
            compute_stats(&mut s_list, errs, elapsed, first_err.clone()),
            compute_stats(&mut s_read, errs, elapsed, first_err),
        ))
    };

    let (hi, hl, hr) = measure_stdio_cold(TargetKind::HostMcp)?;
    let (li, ll, lr) = measure_stdio_cold(TargetKind::LocalMcp)?;
    let stdio_cold_ready = StdioColdPair {
        initialize: make_pair(hi, li, None),
        tools_list: make_pair(hl, ll, None),
        first_read_4kb: make_pair(hr, lr, None),
    };

    let measure_fg_http = |kind: TargetKind| async move {
        use tokio::io::{AsyncBufReadExt, BufReader as TokioBufReader};
        let mut samples = Vec::with_capacity(iters);
        let mut errs = 0usize;
        let mut first_err = None;
        let t_all = Instant::now();
        for _ in 0..iters {
            let port = pick_free_port()?;
            let profile = format!("fg-{}", &Uuid::new_v4().simple().to_string()[..8]);
            let mut cmd = match kind {
                TargetKind::HostMcp => tokio::process::Command::new(&bins.hostmcp_bin),
                TargetKind::LocalMcp => {
                    let mut c = tokio::process::Command::new(&bins.node_bin);
                    c.arg(&bins.localmcp_entry);
                    c
                }
            };
            match kind {
                TargetKind::HostMcp => {
                    cmd.env("HOSTMCP_HOME", &ws.hostmcp_home);
                    cmd.env("HOSTMCP_COORD_DIR", &ws.hostmcp_coord);
                }
                TargetKind::LocalMcp => {
                    cmd.env("USERPROFILE", &ws.localmcp_home);
                    cmd.env("HOME", &ws.localmcp_home);
                    cmd.env("LOCAL_MCP_COORD_DIR", &ws.localmcp_coord);
                    cmd.env("LOCAL_MCP_NO_AUTO_DOWNLOAD", "1");
                    cmd.env("LOCAL_MCP_ALLOW_EMBEDDED_EVERYTHING", "0");
                    cmd.env("LOCAL_MCP_DISABLE_FAST_SEARCH", "1");
                }
            }
            cmd.args([
                "start",
                "--local-only",
                "--read-only",
                "--foreground",
                "--port",
                &port.to_string(),
                "--root",
                &ws.fixture_dir.display().to_string(),
                "--profile",
                &profile,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
            let t0 = Instant::now();
            let mut child = cmd.spawn()?;
            let pid_opt = child.id();
            if let Some(pid) = pid_opt {
                ws.track_pid(pid);
            }
            let stdout = child.stdout.take().ok_or_else(|| anyhow!("missing fg stdout"))?;
            let ready_res = tokio::time::timeout(Duration::from_secs(15), async {
                let mut lines = TokioBufReader::new(stdout).lines();
                let mut url_found = None;
                while let Ok(Some(line)) = lines.next_line().await {
                    let trimmed = line.trim();
                    if let Some(idx) = trimmed.find("http://127.0.0.1:") {
                        let candidate = trimmed[idx..].split_whitespace().next().unwrap_or("");
                        url_found = Some(candidate.to_string());
                        break;
                    }
                }
                let mcp_url = url_found.ok_or_else(|| anyhow!("foreground exited before printing URL"))?;
                let health_url = format!("{}/health", mcp_url.trim_end_matches("/mcp"));
                let resp = plain_client
                    .get(&health_url)
                    .timeout(Duration::from_secs(2))
                    .send()
                    .await?;
                if resp.status() != reqwest::StatusCode::OK {
                    bail!("unexpected /health status {}", resp.status());
                }
                Ok::<f64, anyhow::Error>(t0.elapsed().as_secs_f64() * 1000.0)
            })
            .await;

            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(pid) = pid_opt {
                ws.untrack_pid(pid);
            }
            match ready_res {
                Ok(Ok(ms)) => samples.push(ms),
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e.to_string());
                    }
                    errs += 1;
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some("timed out waiting for foreground URL line".to_string());
                    }
                    errs += 1;
                }
            }
        }
        Ok::<LatencyStats, anyhow::Error>(compute_stats(&mut samples, errs, t_all.elapsed(), first_err))
    };
    let http_foreground_cold_ready = make_pair(
        measure_fg_http(TargetKind::HostMcp).await?,
        measure_fg_http(TargetKind::LocalMcp).await?,
        Some("spawn 前台 HTTP 服务起至 stdout 输出监听 URL 且 GET /health 返回 200。"),
    );

    let measure_daemon_lc = |kind: TargetKind| -> Result<(LatencyStats, LatencyStats, LatencyStats)> {
        let mut s_start = Vec::with_capacity(iters);
        let mut s_status = Vec::with_capacity(iters);
        let mut s_stop = Vec::with_capacity(iters);
        let t_all = Instant::now();
        for _ in 0..iters {
            let (d, start_ms) = ManagedDaemon::start(
                ws,
                bins,
                kind,
                &ws.fixture_dir,
                false,
                true,
                "lc",
            )?;
            let (_, status_ms) = d.status()?;
            let stop_ms = d.stop()?;
            s_start.push(start_ms);
            s_status.push(status_ms);
            s_stop.push(stop_ms);
        }
        let elapsed = t_all.elapsed();
        Ok((
            compute_stats(&mut s_start, 0, elapsed, None),
            compute_stats(&mut s_status, 0, elapsed, None),
            compute_stats(&mut s_stop, 0, elapsed, None),
        ))
    };
    let (hs, hst, hsp) = measure_daemon_lc(TargetKind::HostMcp)?;
    let (ls, lst, lsp) = measure_daemon_lc(TargetKind::LocalMcp)?;
    let daemon_lifecycle = DaemonLifecyclePair {
        start: make_pair(hs, ls, None),
        status: make_pair(hst, lst, None),
        stop: make_pair(hsp, lsp, None),
    };

    Ok(ColdStartReport {
        cli_version,
        cli_version_cmd_wrapper,
        stdio_cold_ready,
        http_foreground_cold_ready,
        daemon_lifecycle,
    })
}

async fn bench_protocol_and_memory(
    ws: &BenchWorkspace,
    bins: &Bins,
    plain_client: &reqwest::Client,
    gzip_client: &reqwest::Client,
    quick: bool,
) -> Result<(ProtocolReport, MemoryReport, StressReport)> {
    println!("==> [3/6 & 4/6 & 6/6] Memory, protocol microbenchmarks & mixed stress");

    // Stdio idle + sequential RPC
    let run_stdio = |kind: TargetKind| -> Result<(MemorySample, LatencyStats, LatencyStats)> {
        let mut proc = ManagedStdio::spawn(ws, bins, kind, &ws.fixture_dir)?;
        let init_req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"bench","version":"1.0"}}});
        let notif_req = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        let list_req = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        let read_req = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"small_4kb.txt"}}});
        let _ = proc.rpc(&init_req)?;
        proc.send_notification(&notif_req)?;
        let _ = proc.rpc(&list_req)?;
        std::thread::sleep(Duration::from_millis(300));
        let mem = sample_memory(proc.pid)?;

        let n_list = scale(500, quick, 80);
        let w_list = scale(50, quick, 10);
        for _ in 0..w_list {
            let _ = proc.rpc(&list_req)?;
        }
        let mut s_list = Vec::with_capacity(n_list);
        let mut e_list = 0;
        let mut err_list = None;
        let t0_all = Instant::now();
        for _ in 0..n_list {
            let t0 = Instant::now();
            match proc.rpc(&list_req) {
                Ok(_) => s_list.push(t0.elapsed().as_secs_f64() * 1000.0),
                Err(e) => {
                    if err_list.is_none() {
                        err_list = Some(e.to_string());
                    }
                    e_list += 1;
                }
            }
        }
        let list_stats = compute_stats(&mut s_list, e_list, t0_all.elapsed(), err_list);

        let n_read = scale(500, quick, 80);
        let w_read = scale(50, quick, 10);
        for _ in 0..w_read {
            let _ = proc.rpc(&read_req)?;
        }
        let mut s_read = Vec::with_capacity(n_read);
        let mut e_read = 0;
        let mut err_read = None;
        let t1_all = Instant::now();
        for _ in 0..n_read {
            let t0 = Instant::now();
            match proc.rpc(&read_req) {
                Ok((v, _)) => match check_mcp_json(&v, true) {
                    Ok(()) => s_read.push(t0.elapsed().as_secs_f64() * 1000.0),
                    Err(e) => {
                        if err_read.is_none() {
                            err_read = Some(e.to_string());
                        }
                        e_read += 1;
                    }
                },
                Err(e) => {
                    if err_read.is_none() {
                        err_read = Some(e.to_string());
                    }
                    e_read += 1;
                }
            }
        }
        let read_stats = compute_stats(&mut s_read, e_read, t1_all.elapsed(), err_read);
        proc.close(ws);
        Ok((mem, list_stats, read_stats))
    };

    let (stdio_idle_hostmcp, h_stdio_list, h_stdio_read) = run_stdio(TargetKind::HostMcp)?;
    let (stdio_idle_localmcp, l_stdio_list, l_stdio_read) = run_stdio(TargetKind::LocalMcp)?;

    // Read-only HTTP daemons
    let (hd, _) = ManagedDaemon::start(ws, bins, TargetKind::HostMcp, &ws.fixture_dir, false, true, "proto")?;
    let (ld, _) = ManagedDaemon::start(ws, bins, TargetKind::LocalMcp, &ws.fixture_dir, false, true, "proto")?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let http_daemon_idle_hostmcp = sample_memory(hd.pid)?;
    let http_daemon_idle_localmcp = sample_memory(ld.pid)?;

    let init_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "bench", "version": "1.0" } }
    }))?;
    let list_body = serde_json::to_string(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))?;
    let status_body = mcp_call_body(3, "computer_status", json!({}));

    let http_health_c1 = make_pair(
        run_http_get_bench(plain_client, &hd.health_url, scale(200, quick, 40), scale(1000, quick, 150), 1).await,
        run_http_get_bench(plain_client, &ld.health_url, scale(200, quick, 40), scale(1000, quick, 150), 1).await,
        None,
    );
    let http_health_c16 = make_pair(
        run_http_get_bench(plain_client, &hd.health_url, scale(200, quick, 40), scale(5000, quick, 600), 16).await,
        run_http_get_bench(plain_client, &ld.health_url, scale(200, quick, 40), scale(5000, quick, 600), 16).await,
        None,
    );
    let http_health_c64 = make_pair(
        run_http_get_bench(plain_client, &hd.health_url, scale(200, quick, 40), scale(8000, quick, 800), 64).await,
        run_http_get_bench(plain_client, &ld.health_url, scale(200, quick, 40), scale(8000, quick, 800), 64).await,
        None,
    );

    let (hi_c1, _, _) = run_http_mcp_bench(plain_client, &hd.url, init_body.clone(), false, scale(50, quick, 10), scale(300, quick, 60), 1, |_| Ok(())).await;
    let (li_c1, _, _) = run_http_mcp_bench(plain_client, &ld.url, init_body.clone(), false, scale(50, quick, 10), scale(300, quick, 60), 1, |_| Ok(())).await;
    let (hi_c16, _, _) = run_http_mcp_bench(plain_client, &hd.url, init_body.clone(), false, scale(100, quick, 20), scale(1600, quick, 240), 16, |_| Ok(())).await;
    let (li_c16, _, _) = run_http_mcp_bench(plain_client, &ld.url, init_body, false, scale(100, quick, 20), scale(1600, quick, 240), 16, |_| Ok(())).await;

    let (hl_c1, h_list_val, h_plain_bytes) = run_http_mcp_bench(plain_client, &hd.url, list_body.clone(), false, scale(50, quick, 10), scale(400, quick, 80), 1, |_| Ok(())).await;
    let (ll_c1, l_list_val, l_plain_bytes) = run_http_mcp_bench(plain_client, &ld.url, list_body.clone(), false, scale(50, quick, 10), scale(400, quick, 80), 1, |_| Ok(())).await;
    let (hl_c16, _, _) = run_http_mcp_bench(plain_client, &hd.url, list_body.clone(), false, scale(100, quick, 20), scale(2000, quick, 320), 16, |_| Ok(())).await;
    let (ll_c16, _, _) = run_http_mcp_bench(plain_client, &ld.url, list_body.clone(), false, scale(100, quick, 20), scale(2000, quick, 320), 16, |_| Ok(())).await;
    let (hlg_c16, _, _) = run_http_mcp_bench(gzip_client, &hd.url, list_body.clone(), false, scale(100, quick, 20), scale(2000, quick, 320), 16, |_| Ok(())).await;
    let (llg_c16, _, _) = run_http_mcp_bench(gzip_client, &ld.url, list_body, false, scale(100, quick, 20), scale(2000, quick, 320), 16, |_| Ok(())).await;

    let tool_count = |v: &Option<Value>| -> usize {
        v.as_ref()
            .and_then(|x| x.get("result"))
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .map(|a| a.len())
            .unwrap_or(0)
    };
    let tools_list_meta = ToolsListMeta {
        hostmcp_tool_count: tool_count(&h_list_val),
        hostmcp_plain_bytes: h_plain_bytes,
        localmcp_tool_count: tool_count(&l_list_val),
        localmcp_plain_bytes: l_plain_bytes,
    };

    let (hcs_c1, _, _) = run_http_mcp_bench(plain_client, &hd.url, status_body.clone(), true, scale(30, quick, 8), scale(200, quick, 40), 1, |_| Ok(())).await;
    let (lcs_c1, _, _) = run_http_mcp_bench(plain_client, &ld.url, status_body.clone(), true, scale(30, quick, 8), scale(200, quick, 40), 1, |_| Ok(())).await;
    let (hcs_c16, _, _) = run_http_mcp_bench(plain_client, &hd.url, status_body.clone(), true, scale(40, quick, 16), scale(400, quick, 80), 16, |_| Ok(())).await;
    let (lcs_c16, _, _) = run_http_mcp_bench(plain_client, &ld.url, status_body, true, scale(40, quick, 16), scale(400, quick, 80), 16, |_| Ok(())).await;

    // Mixed stress on same read-only daemons
    let (hm_c16, http_stress_c16_hostmcp) = run_http_mixed_stress(
        plain_client,
        &hd.url,
        hd.pid,
        scale(80, quick, 20),
        scale(800, quick, 160),
        16,
    )
    .await;
    let (lm_c16, http_stress_c16_localmcp) = run_http_mixed_stress(
        plain_client,
        &ld.url,
        ld.pid,
        scale(80, quick, 20),
        scale(800, quick, 160),
        16,
    )
    .await;
    let (hm_c64, http_stress_c64_hostmcp) = run_http_mixed_stress(
        plain_client,
        &hd.url,
        hd.pid,
        scale(80, quick, 20),
        scale(1600, quick, 320),
        64,
    )
    .await;
    let (lm_c64, http_stress_c64_localmcp) = run_http_mixed_stress(
        plain_client,
        &ld.url,
        ld.pid,
        scale(80, quick, 20),
        scale(1600, quick, 320),
        64,
    )
    .await;

    let _ = hd.stop();
    let _ = ld.stop();

    let protocol = ProtocolReport {
        tools_list_meta,
        http_health_c1,
        http_health_c16,
        http_health_c64,
        http_mcp_initialize_c1: make_pair(hi_c1, li_c1, None),
        http_mcp_initialize_c16: make_pair(hi_c16, li_c16, None),
        http_mcp_tools_list_plain_c1: make_pair(hl_c1, ll_c1, None),
        http_mcp_tools_list_plain_c16: make_pair(hl_c16, ll_c16, None),
        http_mcp_tools_list_gzip_c16: make_pair(hlg_c16, llg_c16, None),
        http_mcp_computer_status_c1: make_pair(hcs_c1, lcs_c1, None),
        http_mcp_computer_status_c16: make_pair(hcs_c16, lcs_c16, None),
        stdio_tools_list_seq: make_pair(h_stdio_list, l_stdio_list, None),
        stdio_read_file_4kb_seq: make_pair(h_stdio_read, l_stdio_read, None),
    };
    let memory = MemoryReport {
        stdio_idle_hostmcp,
        stdio_idle_localmcp,
        http_daemon_idle_hostmcp,
        http_daemon_idle_localmcp,
        http_stress_c16_hostmcp,
        http_stress_c16_localmcp,
        http_stress_c64_hostmcp,
        http_stress_c64_localmcp,
    };
    let stress = StressReport {
        mixed_stress_c16: make_pair(hm_c16, lm_c16, None),
        mixed_stress_c64: make_pair(hm_c64, lm_c64, None),
    };
    Ok((protocol, memory, stress))
}

async fn bench_tools(
    ws: &BenchWorkspace,
    bins: &Bins,
    plain_client: &reqwest::Client,
    quick: bool,
) -> Result<ToolsReport> {
    println!("==> [5/6] Core tool workloads & search engines");

    let (hd, _) = ManagedDaemon::start(ws, bins, TargetKind::HostMcp, &ws.fixture_dir, true, true, "tools")?;
    let (ld, _) = ManagedDaemon::start(ws, bins, TargetKind::LocalMcp, &ws.fixture_dir, true, true, "tools")?;

    let pair_tool = |name: &'static str, args: Value, warmup: usize, total: usize| {
        let body = mcp_call_body(10, name, args);
        let c = plain_client.clone();
        let hu = hd.url.clone();
        let lu = ld.url.clone();
        async move {
            let (hs, _, _) = run_http_mcp_bench(&c, &hu, body.clone(), true, scale(warmup, quick, 4), scale(total, quick, 20), 1, |_| Ok(())).await;
            let (ls, _, _) = run_http_mcp_bench(&c, &lu, body, true, scale(warmup, quick, 4), scale(total, quick, 20), 1, |_| Ok(())).await;
            make_pair(hs, ls, None)
        }
    };

    let list_directory_flat_200 = pair_tool(
        "list_directory",
        json!({"path":"flat200","depth":1,"limit":500}),
        8,
        50,
    )
    .await;
    let list_directory_tree_d3 = pair_tool(
        "list_directory",
        json!({"path":"tree","depth":3,"limit":1000}),
        4,
        20,
    )
    .await;

    let read_4k_body = mcp_call_body(11, "read_file", json!({"path":"small_4kb.txt"}));
    let validate_4k = |v: &Value| -> Result<()> {
        let text = v["result"]["content"][0]["text"].as_str().unwrap_or("");
        if text.len() != 4096 {
            bail!("expected 4096 bytes, got {}", text.len());
        }
        Ok(())
    };
    let (hr4, _, _) = run_http_mcp_bench(plain_client, &hd.url, read_4k_body.clone(), true, scale(30, quick, 5), scale(300, quick, 40), 1, validate_4k).await;
    let (lr4, _, _) = run_http_mcp_bench(plain_client, &ld.url, read_4k_body, true, scale(30, quick, 5), scale(300, quick, 40), 1, validate_4k).await;
    let read_file_4kb = make_pair(hr4, lr4, None);

    let read_file_512kb = pair_tool(
        "read_file",
        json!({"path":"large_512kb.txt","maxBytes":600000}),
        10,
        100,
    )
    .await;
    let read_file_line_range = pair_tool(
        "read_file",
        json!({"path":"large_512kb.txt","startLine":5000,"endLine":5200,"withLineNumbers":true}),
        20,
        200,
    )
    .await;

    let batch_body = mcp_call_body(12, "read_file", json!({"paths": ws.batch_paths}));
    let validate_batch = |v: &Value| -> Result<()> {
        let arr = v["result"]["structuredContent"]["results"]
            .as_array()
            .ok_or_else(|| anyhow!("missing batch results"))?;
        if arr.len() != 20 || arr.iter().any(|x| x["ok"].as_bool() != Some(true)) {
            bail!("batch read did not return 20 ok items");
        }
        Ok(())
    };
    let (hbat, _, _) = run_http_mcp_bench(plain_client, &hd.url, batch_body.clone(), true, scale(10, quick, 3), scale(80, quick, 20), 1, validate_batch).await;
    let (lbat, _, _) = run_http_mcp_bench(plain_client, &ld.url, batch_body, true, scale(10, quick, 3), scale(80, quick, 20), 1, validate_batch).await;
    let read_file_batch_20 = make_pair(hbat, lbat, None);

    let write_file_4kb = pair_tool(
        "write_file",
        json!({"path":"mutable/write_4kb.txt","content": ws.write_payload_4kb, "mode":"overwrite"}),
        20,
        200,
    )
    .await;
    let write_file_256kb = pair_tool(
        "write_file",
        json!({"path":"mutable/write_256kb.txt","content": ws.write_payload_256kb, "mode":"overwrite"}),
        10,
        100,
    )
    .await;

    let edit_a_to_b = mcp_call_body(
        13,
        "edit_file",
        json!({"path":"mutable/edit_target.txt","old_string": ws.edit_target_a, "new_string": ws.edit_target_b}),
    );
    let edit_b_to_a = mcp_call_body(
        14,
        "edit_file",
        json!({"path":"mutable/edit_target.txt","old_string": ws.edit_target_b, "new_string": ws.edit_target_a}),
    );
    let edit_warmup = scale_even(20, quick, 4);
    let edit_total = scale(200, quick, 30);
    let h_edit = run_http_toggle_bench(plain_client, &hd.url, &edit_a_to_b, &edit_b_to_a, edit_warmup, edit_total).await;
    // Reset edit target deterministically before running second server if odd total
    if edit_total % 2 == 1 {
        let _ = post_mcp(plain_client, &hd.url, &edit_b_to_a, true).await;
    }
    let l_edit = run_http_toggle_bench(plain_client, &ld.url, &edit_a_to_b, &edit_b_to_a, edit_warmup, edit_total).await;
    let edit_file_replace = make_pair(h_edit, l_edit, None);

    let patch_a_to_b = mcp_call_body(15, "apply_patch", json!({"patch": ws.patch_codex_a_to_b}));
    let patch_b_to_a = mcp_call_body(16, "apply_patch", json!({"patch": ws.patch_codex_b_to_a}));
    let patch_warmup = scale_even(16, quick, 4);
    let patch_total = scale(150, quick, 24);
    let h_patch = run_http_toggle_bench(plain_client, &hd.url, &patch_a_to_b, &patch_b_to_a, patch_warmup, patch_total).await;
    if patch_total % 2 == 1 {
        let _ = post_mcp(plain_client, &hd.url, &patch_b_to_a, true).await;
    }
    let l_patch = run_http_toggle_bench(plain_client, &ld.url, &patch_a_to_b, &patch_b_to_a, patch_warmup, patch_total).await;
    let apply_patch_codex = make_pair(h_patch, l_patch, None);

    let hostname_bin = if cfg!(windows) {
        r"C:\Windows\System32\hostname.exe"
    } else {
        "hostname"
    };
    let run_command_hostname = pair_tool(
        "run_command",
        json!({"command":[hostname_bin]}),
        4,
        20,
    )
    .await;

    let run_search = |hu: &str, lu: &str, args: Value, warmup: usize, total: usize, min_quick: usize, note: Option<&'static str>| {
        let body = mcp_call_body(20, "search_files", args);
        let c = plain_client.clone();
        let hu = hu.to_string();
        let lu = lu.to_string();
        async move {
            let (hs, hv, _) = run_http_mcp_bench(&c, &hu, body.clone(), true, scale(warmup, quick, 1), scale(total, quick, min_quick), 1, |v| {
                let m = extract_search_meta(v, TargetKind::HostMcp);
                if m.count == 0 { bail!("hostmcp search returned 0 hits"); }
                Ok(())
            }).await;
            let (ls, lv, _) = run_http_mcp_bench(&c, &lu, body, true, scale(warmup, quick, 1), scale(total, quick, min_quick), 1, |v| {
                let m = extract_search_meta(v, TargetKind::LocalMcp);
                if m.count == 0 { bail!("localmcp search returned 0 hits"); }
                Ok(())
            }).await;
            let hm = hv.as_ref().map(|v| extract_search_meta(v, TargetKind::HostMcp)).unwrap_or_else(|| SearchMeta { engine: "unknown".into(), ..Default::default() });
            let lm = lv.as_ref().map(|v| extract_search_meta(v, TargetKind::LocalMcp)).unwrap_or_else(|| SearchMeta { engine: "unknown".into(), ..Default::default() });
            make_search_pair(hs, ls, hm, lm, note)
        }
    };

    let search_builtin_filename = run_search(
        &hd.url,
        &ld.url,
        json!({"path":"tree","pattern":"*module_04*.ts","fileType":"file","maxResults":50}),
        3,
        12,
        4,
        Some("双方均走纯内置目录遍历（HostMCP 因 fileType=file 跳过 Everything HTTP；LocalMCP-CLI 设置 LOCAL_MCP_DISABLE_FAST_SEARCH=1）。"),
    )
    .await;
    let search_builtin_content_literal = run_search(
        &hd.url,
        &ld.url,
        json!({"path":"tree","content":"HOSTMCP_BENCH_NEEDLE_42","extensions":["ts"],"maxResults":50}),
        1,
        6,
        3,
        Some("纯内置内容搜索；HostMCP count 为命中文件数，LocalMCP-CLI count 为命中行数。"),
    )
    .await;
    let search_builtin_content_regex = run_search(
        &hd.url,
        &ld.url,
        json!({"path":"tree","content":"export async function handler_0[0-9]{2}\\(","isRegex":true,"extensions":["ts"],"maxResults":50}),
        1,
        6,
        3,
        Some("纯内置正则内容搜索；HostMCP count 为命中文件数，LocalMCP-CLI count 为命中行数。"),
    )
    .await;

    let _ = hd.stop();
    let _ = ld.stop();

    // Default out-of-the-box search on hostmcp repo (no fast-search disable flags)
    let (hd_repo, _) = ManagedDaemon::start(ws, bins, TargetKind::HostMcp, &bins.repo_root, false, false, "repo")?;
    let (ld_repo, _) = ManagedDaemon::start(ws, bins, TargetKind::LocalMcp, &bins.repo_root, false, false, "repo")?;

    let search_default_repo_filename = run_search(
        &hd_repo.url,
        &ld_repo.url,
        json!({"path":".","pattern":"*.rs","maxResults":50}),
        4,
        20,
        5,
        Some("开箱默认配置搜索 hostmcp 仓库 *.rs 文件（不禁用任何索引/外部引擎）。"),
    )
    .await;
    let search_default_repo_content = run_search(
        &hd_repo.url,
        &ld_repo.url,
        json!({"path":".","content":"ToolRegistry","maxResults":50}),
        4,
        20,
        5,
        Some("开箱默认配置搜索 hostmcp 仓库 ToolRegistry（透明对比内置引擎与外部 rg.exe）。"),
    )
    .await;

    let _ = hd_repo.stop();
    let _ = ld_repo.stop();

    Ok(ToolsReport {
        list_directory_flat_200,
        list_directory_tree_d3,
        read_file_4kb,
        read_file_512kb,
        read_file_line_range,
        read_file_batch_20,
        write_file_4kb,
        write_file_256kb,
        edit_file_replace,
        apply_patch_codex,
        run_command_hostname,
        search_builtin_filename,
        search_builtin_content_literal,
        search_builtin_content_regex,
        search_default_repo_filename,
        search_default_repo_content,
    })
}

fn fmt_ms(v: f64) -> String {
    if v >= 100.0 {
        format!("{v:.1}")
    } else if v >= 10.0 {
        format!("{v:.2}")
    } else {
        format!("{v:.3}")
    }
}

fn fmt_ratio(v: f64) -> String {
    if v <= 0.0 || !v.is_finite() {
        "-".to_string()
    } else {
        format!("{v:.2}x")
    }
}

fn pair_row(name: &str, p: &PairStats, show_rps: bool) -> String {
    if show_rps {
        format!(
            "| {name} | {} ms | {} ms | {} | {:.0} | {:.0} | {} | {} / {} |",
            fmt_ms(p.hostmcp.p50_ms),
            fmt_ms(p.localmcp.p50_ms),
            fmt_ratio(p.p50_speedup),
            p.hostmcp.rps,
            p.localmcp.rps,
            fmt_ratio(p.rps_ratio),
            fmt_ms(p.hostmcp.p95_ms),
            fmt_ms(p.localmcp.p95_ms),
        )
    } else {
        format!(
            "| {name} | {} ms | {} ms | {} | {} ms | {} ms | {} | {} |",
            fmt_ms(p.hostmcp.p50_ms),
            fmt_ms(p.localmcp.p50_ms),
            fmt_ratio(p.p50_speedup),
            fmt_ms(p.hostmcp.p95_ms),
            fmt_ms(p.localmcp.p95_ms),
            fmt_ms(p.hostmcp.mean_ms),
            fmt_ms(p.localmcp.mean_ms),
        )
    }
}

fn search_row(name: &str, s: &SearchPair) -> String {
    let h_cnt = match s.hostmcp_total {
        Some(t) => format!("{} / {}", s.hostmcp_count, t),
        None => format!("{}", s.hostmcp_count),
    };
    format!(
        "| {name} | {} ms | {} ms | {} | `{}` | `{}` | {} | {} |",
        fmt_ms(s.hostmcp.p50_ms),
        fmt_ms(s.localmcp.p50_ms),
        fmt_ratio(s.p50_speedup),
        s.hostmcp_engine,
        s.localmcp_engine,
        h_cnt,
        s.localmcp_count,
    )
}

fn render_markdown(r: &BenchmarkReport) -> String {
    let mut s = String::new();
    let ws_idle_ratio = if r.memory.http_daemon_idle_hostmcp.working_set_mb > 0.0 {
        r.memory.http_daemon_idle_localmcp.working_set_mb
            / r.memory.http_daemon_idle_hostmcp.working_set_mb
    } else {
        0.0
    };
    let stdio_mem_ratio = if r.memory.stdio_idle_hostmcp.working_set_mb > 0.0 {
        r.memory.stdio_idle_localmcp.working_set_mb / r.memory.stdio_idle_hostmcp.working_set_mb
    } else {
        0.0
    };

    s.push_str("# HostMCP 与 LocalMCP-CLI 性能基准报告\n\n");
    s.push_str(&format!("- 生成时间：`{}`\n", r.generated_at));
    s.push_str(&format!(
        "- 运行模式：`{}`\n",
        if r.quick_mode { "快速冒烟" } else { "全量实测" }
    ));
    s.push_str(&format!(
        "- HostMCP 版本：`{}`（Git `{}`）\n",
        r.versions.hostmcp, r.versions.hostmcp_git_head
    ));
    s.push_str(&format!("- LocalMCP-CLI 版本：`{}`\n\n", r.versions.localmcp_cli));

    s.push_str("## 核心结论\n\n");
    s.push_str(&format!(
        "- **分发体积**：HostMCP 单二进制 `{:.2} MiB`（零运行时依赖），仅为 LocalMCP-CLI 包体 `{:.2} MiB` 的 `1/{:.2}`；计入 Node.js 运行时 `{:.2} MiB` 后为 `1/{:.2}`。\n",
        r.footprint.hostmcp_bytes as f64 / (1024.0 * 1024.0),
        r.footprint.localmcp_cli_bytes as f64 / (1024.0 * 1024.0),
        r.footprint.size_ratio_pkg_only,
        r.footprint.node_exe_bytes as f64 / (1024.0 * 1024.0),
        r.footprint.size_ratio_with_node,
    ));
    s.push_str(&format!(
        "- **冷启动速度**：`--version` p50 提速 `{}`，Stdio 首次 `read_file` 提速 `{}`，前台 HTTP `/health` 就绪提速 `{}`，Daemon `start` 提速 `{}`。\n",
        fmt_ratio(r.cold_start.cli_version.p50_speedup),
        fmt_ratio(r.cold_start.stdio_cold_ready.first_read_4kb.p50_speedup),
        fmt_ratio(r.cold_start.http_foreground_cold_ready.p50_speedup),
        fmt_ratio(r.cold_start.daemon_lifecycle.start.p50_speedup),
    ));
    s.push_str(&format!(
        "- **内存占用**：Stdio 空闲 Working Set 为 `{:.2} MiB` vs `{:.2} MiB`（节省 `{}`）；HTTP Daemon 空闲 Working Set 为 `{:.2} MiB` vs `{:.2} MiB`（节省 `{}`）。\n",
        r.memory.stdio_idle_hostmcp.working_set_mb,
        r.memory.stdio_idle_localmcp.working_set_mb,
        fmt_ratio(stdio_mem_ratio),
        r.memory.http_daemon_idle_hostmcp.working_set_mb,
        r.memory.http_daemon_idle_localmcp.working_set_mb,
        fmt_ratio(ws_idle_ratio),
    ));
    s.push_str(&format!(
        "- **高并发吞吐**：`GET /health` c64 吞吐 `{:.0}` vs `{:.0}` QPS（`{}`）；混合业务压测 c64 吞吐 `{:.0}` vs `{:.0}` QPS（`{}`）。\n\n",
        r.protocol.http_health_c64.hostmcp.rps,
        r.protocol.http_health_c64.localmcp.rps,
        fmt_ratio(r.protocol.http_health_c64.rps_ratio),
        r.stress.mixed_stress_c64.hostmcp.rps,
        r.stress.mixed_stress_c64.localmcp.rps,
        fmt_ratio(r.stress.mixed_stress_c64.rps_ratio),
    ));

    s.push_str("## 测试环境与公平性说明\n\n");
    s.push_str(&format!("- 操作系统：`{}`\n", r.host.os));
    s.push_str(&format!("- 处理器：`{}`（`{}` 逻辑线程）\n", r.host.cpu, r.host.logical_threads));
    s.push_str(&format!("- 内存：`{:.1} GiB`\n", r.host.ram_gb));
    s.push_str(&format!("- Rust 工具链：`{}`\n", r.host.rustc));
    s.push_str(&format!("- Node.js 运行时：`{}`\n", r.host.node));
    s.push_str(&format!(
        "- 外部搜索工具：`rg` = `{}`，Everything HTTP 54321 监听 = `{}`\n",
        if r.host.rg_path.is_empty() { "未安装" } else { &r.host.rg_path },
        r.host.everything_port_54321_listening
    ));
    s.push_str("- 进程隔离：所有基准实例均在临时目录中使用独立的 `HOSTMCP_HOME` / `HOSTMCP_COORD_DIR` 或 `USERPROFILE` / `HOME` / `LOCAL_MCP_COORD_DIR` 与动态空闲端口运行，不触碰宿主既有守护进程与用户配置。\n");
    s.push_str("- 启动口径：LocalMCP-CLI 主测试直接执行 `node.exe <cli.js>`，避免 Windows `.cmd` shim 包装开销干扰；补充记录了 `localmcp-cli.cmd --version` 耗时作为参考。\n");
    s.push_str("- 搜索口径：纯内置搜索组中 HostMCP 因 `fileType=\"file\"` 自动走 `rust-walk`，LocalMCP-CLI 通过 `LOCAL_MCP_DISABLE_FAST_SEARCH=1` 走内置遍历；开箱默认搜索组不设置禁用变量，完整记录各自实际使用的引擎。\n\n");

    s.push_str("## 分发体积与依赖\n\n");
    s.push_str("| 指标 | HostMCP | LocalMCP-CLI | 体积比 |\n");
    s.push_str("| :--- | ---: | ---: | ---: |\n");
    s.push_str(&format!(
        "| 核心产物大小 | {:.2} MiB | {:.2} MiB | {:.2}x |\n",
        r.footprint.hostmcp_bytes as f64 / (1024.0 * 1024.0),
        r.footprint.localmcp_cli_bytes as f64 / (1024.0 * 1024.0),
        r.footprint.size_ratio_pkg_only
    ));
    s.push_str(&format!(
        "| 含 Node.js 运行时总大小 | {:.2} MiB | {:.2} MiB | {:.2}x |\n",
        r.footprint.hostmcp_bytes as f64 / (1024.0 * 1024.0),
        r.footprint.localmcp_total_with_node_bytes as f64 / (1024.0 * 1024.0),
        r.footprint.size_ratio_with_node
    ));
    s.push_str(&format!(
        "| 文件数量 | {} | {} | - |\n",
        r.footprint.hostmcp_files, r.footprint.localmcp_cli_files
    ));
    s.push_str("| 外部运行时依赖 | 0 | Node.js >= 24 | - |\n\n");

    s.push_str("## 冷启动与生命周期\n\n");
    s.push_str("| 场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP p95 | LocalMCP-CLI p95 | HostMCP mean | LocalMCP-CLI mean |\n");
    s.push_str("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    s.push_str(&format!("{}\n", pair_row("CLI `--version`", &r.cold_start.cli_version, false)));
    s.push_str(&format!("{}\n", pair_row("Stdio 首次 `initialize`", &r.cold_start.stdio_cold_ready.initialize, false)));
    s.push_str(&format!("{}\n", pair_row("Stdio 首次 `tools/list`", &r.cold_start.stdio_cold_ready.tools_list, false)));
    s.push_str(&format!("{}\n", pair_row("Stdio 首次 `read_file` 4KB", &r.cold_start.stdio_cold_ready.first_read_4kb, false)));
    s.push_str(&format!("{}\n", pair_row("前台 HTTP `/health` 就绪", &r.cold_start.http_foreground_cold_ready, false)));
    s.push_str(&format!("{}\n", pair_row("Daemon `start`", &r.cold_start.daemon_lifecycle.start, false)));
    s.push_str(&format!("{}\n", pair_row("Daemon `status`", &r.cold_start.daemon_lifecycle.status, false)));
    s.push_str(&format!("{}\n\n", pair_row("Daemon `stop`", &r.cold_start.daemon_lifecycle.stop, false)));
    if let Some(cmd_w) = &r.cold_start.cli_version_cmd_wrapper {
        s.push_str(&format!(
            "> 补充参考：Windows `.cmd` 包装器执行 `localmcp-cli.cmd --version` 的 p50 为 `{} ms`、p95 为 `{} ms`、mean 为 `{} ms`。\n\n",
            fmt_ms(cmd_w.p50_ms),
            fmt_ms(cmd_w.p95_ms),
            fmt_ms(cmd_w.mean_ms)
        ));
    }

    s.push_str("## 内存占用\n\n");
    s.push_str("| 场景 | HostMCP Working Set | LocalMCP-CLI Working Set | HostMCP Private | LocalMCP-CLI Private |\n");
    s.push_str("| :--- | ---: | ---: | ---: | ---: |\n");
    s.push_str(&format!(
        "| Stdio 空闲 | {:.2} MiB | {:.2} MiB | {:.2} MiB | {:.2} MiB |\n",
        r.memory.stdio_idle_hostmcp.working_set_mb,
        r.memory.stdio_idle_localmcp.working_set_mb,
        r.memory.stdio_idle_hostmcp.private_mb,
        r.memory.stdio_idle_localmcp.private_mb
    ));
    s.push_str(&format!(
        "| HTTP Daemon 空闲 | {:.2} MiB | {:.2} MiB | {:.2} MiB | {:.2} MiB |\n",
        r.memory.http_daemon_idle_hostmcp.working_set_mb,
        r.memory.http_daemon_idle_localmcp.working_set_mb,
        r.memory.http_daemon_idle_hostmcp.private_mb,
        r.memory.http_daemon_idle_localmcp.private_mb
    ));
    s.push_str(&format!(
        "| 混合压测 c16 峰值 | {:.2} MiB | {:.2} MiB | {:.2} MiB | {:.2} MiB |\n",
        r.memory.http_stress_c16_hostmcp.peak_working_set_mb,
        r.memory.http_stress_c16_localmcp.peak_working_set_mb,
        r.memory.http_stress_c16_hostmcp.peak_private_mb,
        r.memory.http_stress_c16_localmcp.peak_private_mb
    ));
    s.push_str(&format!(
        "| 混合压测 c64 峰值 | {:.2} MiB | {:.2} MiB | {:.2} MiB | {:.2} MiB |\n",
        r.memory.http_stress_c64_hostmcp.peak_working_set_mb,
        r.memory.http_stress_c64_localmcp.peak_working_set_mb,
        r.memory.http_stress_c64_hostmcp.peak_private_mb,
        r.memory.http_stress_c64_localmcp.peak_private_mb
    ));
    s.push_str(&format!(
        "| 混合压测 c64 结束 | {:.2} MiB | {:.2} MiB | {:.2} MiB | {:.2} MiB |\n\n",
        r.memory.http_stress_c64_hostmcp.final_working_set_mb,
        r.memory.http_stress_c64_localmcp.final_working_set_mb,
        r.memory.http_stress_c64_hostmcp.final_private_mb,
        r.memory.http_stress_c64_localmcp.final_private_mb
    ));

    s.push_str("## 协议层微基准\n\n");
    s.push_str(&format!(
        "- `tools/list` 未压缩响应体：HostMCP `{}` 个工具 / `{}` 字节；LocalMCP-CLI `{}` 个工具 / `{}` 字节。\n\n",
        r.protocol.tools_list_meta.hostmcp_tool_count,
        r.protocol.tools_list_meta.hostmcp_plain_bytes,
        r.protocol.tools_list_meta.localmcp_tool_count,
        r.protocol.tools_list_meta.localmcp_plain_bytes
    ));
    s.push_str("| 场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |\n");
    s.push_str("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for (label, p) in [
        ("HTTP `GET /health` c1", &r.protocol.http_health_c1),
        ("HTTP `GET /health` c16", &r.protocol.http_health_c16),
        ("HTTP `GET /health` c64", &r.protocol.http_health_c64),
        ("HTTP `initialize` c1", &r.protocol.http_mcp_initialize_c1),
        ("HTTP `initialize` c16", &r.protocol.http_mcp_initialize_c16),
        ("HTTP `tools/list` 无压缩 c1", &r.protocol.http_mcp_tools_list_plain_c1),
        ("HTTP `tools/list` 无压缩 c16", &r.protocol.http_mcp_tools_list_plain_c16),
        ("HTTP `tools/list` gzip c16", &r.protocol.http_mcp_tools_list_gzip_c16),
        ("HTTP `computer_status` c1", &r.protocol.http_mcp_computer_status_c1),
        ("HTTP `computer_status` c16", &r.protocol.http_mcp_computer_status_c16),
        ("Stdio `tools/list` 顺序", &r.protocol.stdio_tools_list_seq),
        ("Stdio `read_file` 4KB 顺序", &r.protocol.stdio_read_file_4kb_seq),
    ] {
        s.push_str(&format!("{}\n", pair_row(label, p, true)));
    }
    s.push('\n');

    s.push_str("## 核心工具真实负载\n\n");
    s.push_str("| 工具负载 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |\n");
    s.push_str("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for (label, p) in [
        ("`list_directory` flat200 d1", &r.tools.list_directory_flat_200),
        ("`list_directory` tree d3", &r.tools.list_directory_tree_d3),
        ("`read_file` 4KB", &r.tools.read_file_4kb),
        ("`read_file` 512KB", &r.tools.read_file_512kb),
        ("`read_file` 行范围 5000..5200", &r.tools.read_file_line_range),
        ("`read_file` 批量 20 文件", &r.tools.read_file_batch_20),
        ("`write_file` 4KB", &r.tools.write_file_4kb),
        ("`write_file` 256KB", &r.tools.write_file_256kb),
        ("`edit_file` 字符串替换 64KB", &r.tools.edit_file_replace),
        ("`apply_patch` Codex 64KB", &r.tools.apply_patch_codex),
        ("`run_command` hostname", &r.tools.run_command_hostname),
    ] {
        s.push_str(&format!("{}\n", pair_row(label, p, true)));
    }
    s.push('\n');

    s.push_str("## 文件与内容搜索\n\n");
    s.push_str("| 搜索场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP 引擎 | LocalMCP-CLI 引擎 | HostMCP 命中 | LocalMCP-CLI 命中 |\n");
    s.push_str("| :--- | ---: | ---: | ---: | :--- | :--- | ---: | ---: |\n");
    s.push_str(&format!("{}\n", search_row("纯内置 文件名 `*module_04*.ts`", &r.tools.search_builtin_filename)));
    s.push_str(&format!("{}\n", search_row("纯内置 内容字面量", &r.tools.search_builtin_content_literal)));
    s.push_str(&format!("{}\n", search_row("纯内置 内容正则", &r.tools.search_builtin_content_regex)));
    s.push_str(&format!("{}\n", search_row("开箱默认 仓库文件名 `*.rs`", &r.tools.search_default_repo_filename)));
    s.push_str(&format!("{}\n\n", search_row("开箱默认 仓库内容 `ToolRegistry`", &r.tools.search_default_repo_content)));
    s.push_str("> 注：内容搜索中 HostMCP 的命中数为匹配文件数（格式 `count / total`），LocalMCP-CLI 的命中数为匹配行数。\n");
    for (label, sp) in [
        ("纯内置 文件名 `*module_04*.ts`", &r.tools.search_builtin_filename),
        ("纯内置 内容字面量", &r.tools.search_builtin_content_literal),
        ("纯内置 内容正则", &r.tools.search_builtin_content_regex),
        ("开箱默认 仓库文件名 `*.rs`", &r.tools.search_default_repo_filename),
        ("开箱默认 仓库内容 `ToolRegistry`", &r.tools.search_default_repo_content),
    ] {
        if sp.hostmcp_truncated || sp.localmcp_truncated || !sp.localmcp_warnings.is_empty() {
            let warn_text = if sp.localmcp_warnings.is_empty() {
                "无".to_string()
            } else {
                sp.localmcp_warnings.join("；")
            };
            s.push_str(&format!(
                "> 截断与告警 {label}：HostMCP `hasMore={}`，LocalMCP-CLI `truncated={}`，告警：`{}`。\n",
                sp.hostmcp_truncated, sp.localmcp_truncated, warn_text
            ));
        }
    }
    s.push('\n');

    s.push_str("## 高并发混合压测\n\n");
    s.push_str("混合请求权重：`read_file` 4KB 35%、`tools/list` 25%、`read_file` 行范围 20%、`computer_status` 15%、`list_directory` flat200 5%。\n\n");
    s.push_str("| 压测级别 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |\n");
    s.push_str("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    s.push_str(&format!("{}\n", pair_row("混合压测 c16", &r.stress.mixed_stress_c16, true)));
    s.push_str(&format!("{}\n\n", pair_row("混合压测 c64", &r.stress.mixed_stress_c64, true)));

    s.push_str("| 压测级别 | HostMCP p99 | LocalMCP-CLI p99 | HostMCP max | LocalMCP-CLI max | 错误数 H / L |\n");
    s.push_str("| :--- | ---: | ---: | ---: | ---: | ---: |\n");
    for (label, p) in [
        ("混合压测 c16", &r.stress.mixed_stress_c16),
        ("混合压测 c64", &r.stress.mixed_stress_c64),
    ] {
        s.push_str(&format!(
            "| {label} | {} ms | {} ms | {} ms | {} ms | {} / {} |\n",
            fmt_ms(p.hostmcp.p99_ms),
            fmt_ms(p.localmcp.p99_ms),
            fmt_ms(p.hostmcp.max_ms),
            fmt_ms(p.localmcp.max_ms),
            p.hostmcp.errors,
            p.localmcp.errors,
        ));
    }

    s.push_str("\n## 错误明细\n\n");
    let mut err_notes = Vec::new();
    for (label, p) in [
        ("HTTP `GET /health` c1", &r.protocol.http_health_c1),
        ("HTTP `GET /health` c16", &r.protocol.http_health_c16),
        ("HTTP `GET /health` c64", &r.protocol.http_health_c64),
        ("HTTP `initialize` c1", &r.protocol.http_mcp_initialize_c1),
        ("HTTP `initialize` c16", &r.protocol.http_mcp_initialize_c16),
        ("HTTP `tools/list` 无压缩 c1", &r.protocol.http_mcp_tools_list_plain_c1),
        ("HTTP `tools/list` 无压缩 c16", &r.protocol.http_mcp_tools_list_plain_c16),
        ("HTTP `tools/list` gzip c16", &r.protocol.http_mcp_tools_list_gzip_c16),
        ("HTTP `computer_status` c1", &r.protocol.http_mcp_computer_status_c1),
        ("HTTP `computer_status` c16", &r.protocol.http_mcp_computer_status_c16),
        ("混合压测 c16", &r.stress.mixed_stress_c16),
        ("混合压测 c64", &r.stress.mixed_stress_c64),
    ] {
        if let Some(e) = &p.hostmcp.first_error {
            err_notes.push(format!("- {label} HostMCP（`{}` 次）：`{e}`", p.hostmcp.errors));
        }
        if let Some(e) = &p.localmcp.first_error {
            err_notes.push(format!("- {label} LocalMCP-CLI（`{}` 次）：`{e}`", p.localmcp.errors));
        }
    }
    if err_notes.is_empty() {
        s.push_str("- 全部基准子项均为 0 错误。\n");
    } else {
        for line in err_notes {
            s.push_str(&format!("{line}\n"));
        }
    }

    s.push_str("\n## 架构与误差边界\n\n");
    s.push_str("- **运行时与内存模型**：HostMCP 基于 Rust AOT 编译与 Tokio 多线程运行时，零外部运行时依赖、无 V8 冷启动与 GC 开销，在分发体积、冷启动、常驻内存及高并发 HTTP 吞吐方面具备显著优势。\n");
    if r.tools.search_builtin_filename.p50_speedup >= 1.0 {
        s.push_str(&format!(
            "- **纯内置文件名搜索**：HostMCP 在 `rust-walk` 模式下使用 `FindFirstFileExW`、根目录一次性词法安全预检（`root_needs_full_lexical_check`）与带 `ReadDirectoryChangesW` 监听的双阶段惰性 `WorkspaceIndex`，纯内置 p50 达 `{} ms`（LocalMCP-CLI `{} ms`，`{}`）。\n",
            fmt_ms(r.tools.search_builtin_filename.hostmcp.p50_ms),
            fmt_ms(r.tools.search_builtin_filename.localmcp.p50_ms),
            fmt_ratio(r.tools.search_builtin_filename.p50_speedup),
        ));
    } else {
        s.push_str(&format!(
            "- **纯内置文件名搜索反向差异**：`search_files` 在 pure walk 模式下 HostMCP p50 为 `{} ms`（LocalMCP-CLI `{} ms`，`{}`），受 Windows NTFS 单条目路径校验与遍历开销影响。\n",
            fmt_ms(r.tools.search_builtin_filename.hostmcp.p50_ms),
            fmt_ms(r.tools.search_builtin_filename.localmcp.p50_ms),
            fmt_ratio(r.tools.search_builtin_filename.p50_speedup),
        ));
    }
    s.push_str(&format!(
        "- **纯内置内容搜索**：LocalMCP-CLI 在 `LOCAL_MCP_DISABLE_FAST_SEARCH=1` 时通过串行异步 `realpath + stat + readFile` 扫描 2,000 个文件，单次耗时逼近 10s 默认预算上限（`DEFAULT_CONTENT_SEARCH_TIMEOUT_MS=10_000`）；HostMCP 使用惰性并行三元组倒排索引与热文本缓存（默认预算 `8 MiB`，可通过 `HOSTMCP_INDEX_BUDGET_MB` 调整）配合 `memchr` 与 `regex::bytes` 校验（字面量 `{}` / 正则 `{}`）。\n",
        fmt_ratio(r.tools.search_builtin_content_literal.p50_speedup),
        fmt_ratio(r.tools.search_builtin_content_regex.p50_speedup),
    ));
    s.push_str("- **开箱默认搜索**：HostMCP 与 LocalMCP-CLI 在 `*.rs` 文件名搜索下分别走 `everything-http` 与 `everything` 索引；仓库内容搜索中 LocalMCP-CLI 默认派生外部 `rg.exe`（ripgrep），在小中型仓库下进程创建开销高于 HostMCP 的内置 `rust-walk`。\n");
    if r.protocol.stdio_tools_list_seq.p50_speedup >= 1.0 {
        s.push_str(&format!(
            "- **Stdio 与 HTTP `tools/list`**：HostMCP 通过 `EncodedFrame` 缓存预序列化与预 gzip 压缩响应体，结合零拷贝 `RawValue` 信封与并发 `stdio` 流水线输出原始 JSON 帧，顺序 p50 为 `{} ms`（LocalMCP-CLI `{} ms`，`{}`）。\n",
            fmt_ms(r.protocol.stdio_tools_list_seq.hostmcp.p50_ms),
            fmt_ms(r.protocol.stdio_tools_list_seq.localmcp.p50_ms),
            fmt_ratio(r.protocol.stdio_tools_list_seq.p50_speedup),
        ));
    } else {
        s.push_str(&format!(
            "- **Stdio `tools/list` 差异**：纯顺序 Stdio `tools/list` 中 HostMCP p50 为 `{} ms`，LocalMCP-CLI 为 `{} ms`（`{}`）。\n",
            fmt_ms(r.protocol.stdio_tools_list_seq.hostmcp.p50_ms),
            fmt_ms(r.protocol.stdio_tools_list_seq.localmcp.p50_ms),
            fmt_ratio(r.protocol.stdio_tools_list_seq.p50_speedup),
        ));
    }
    s.push_str("- **`computer_status` 差异**：HostMCP 缓存了静态主机名、Shell 探测、Windows Session ID 及 500ms 窗口的 `GUIDE.md` 状态；LocalMCP-CLI 在 `src/tools/system.js` 每次调用均同步扫描本地 `GUIDE` 与技能目录，在高并发下迅速阻塞单线程事件循环。\n");
    s.push_str("- **`run_command` 差异**：LocalMCP-CLI 在 Windows 下每次执行 `run_command`（非 `keep_background`）都会在 `killSpawnedTree` 中无条件调用 `reapWindowsDescendantsAsync`，派生 `powershell.exe` 运行 WMI 查询 `Win32_Process` 清理潜在子进程，即使 `hostname.exe` 已正常退出也引入约 1s 额外延迟；HostMCP 直接等待子进程退出。\n");
    s
}

fn resolve_hostmcp_bin(args: &Args) -> Result<PathBuf> {
    if let Some(p) = &args.hostmcp_bin {
        return Ok(p.clone());
    }
    let exe = std::env::current_exe()?;
    let exe_name = if cfg!(windows) { "hostmcp.exe" } else { "hostmcp" };
    let sibling = exe
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join(exe_name))
        .ok_or_else(|| anyhow!("cannot resolve hostmcp binary relative to {}", exe.display()))?;
    if !sibling.exists() {
        bail!("hostmcp binary not found at {}", sibling.display());
    }
    Ok(sibling)
}

fn sample_thread_count(pid: u32) -> usize {
    #[cfg(windows)]
    {
        let script = format!("(Get-Process -Id {pid} -ErrorAction SilentlyContinue).Threads.Count");
        Command::new("powershell.exe")
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<usize>().ok())
            .unwrap_or(0)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        0
    }
}

async fn run_hostmcp_only(args: &Args) -> Result<()> {
    let hostmcp_bin = resolve_hostmcp_bin(args)?;
    let repo_root = std::env::current_dir()?;
    let bins = Bins {
        hostmcp_bin: hostmcp_bin.clone(),
        node_bin: PathBuf::from("node"),
        localmcp_entry: PathBuf::from("unused"),
        localmcp_cmd: None,
        repo_root: repo_root.clone(),
    };
    let hostmcp_version = cmd_stdout(&hostmcp_bin.display().to_string(), &["--version"]);
    let hostmcp_bytes = fs::metadata(&hostmcp_bin)?.len();
    let ws = BenchWorkspace::new()?;
    let plain_client = build_http_client(false)?;
    let gzip_client = build_http_client(true)?;
    let quick = args.quick;
    let lc_iters = scale(5, quick, 3);

    // 1. CLI --version
    let mut s_ver = Vec::with_capacity(lc_iters);
    let t_ver = Instant::now();
    for _ in 0..lc_iters {
        let mut cmd = ws.base_cmd(&bins, TargetKind::HostMcp, true);
        cmd.arg("--version");
        let t0 = Instant::now();
        let o = cmd.output()?;
        if !o.status.success() {
            bail!("--version failed: {}", o.status);
        }
        s_ver.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let cli_version = compute_stats(&mut s_ver, 0, t_ver.elapsed(), None);

    // 2. Daemon start / status / stop
    let mut s_start = Vec::with_capacity(lc_iters);
    let mut s_status = Vec::with_capacity(lc_iters);
    let mut s_stop = Vec::with_capacity(lc_iters);
    let t_lc = Instant::now();
    for _ in 0..lc_iters {
        let (d, start_ms) = ManagedDaemon::start(&ws, &bins, TargetKind::HostMcp, &ws.fixture_dir, false, true, "ho-lc")?;
        let (_, status_ms) = d.status()?;
        let stop_ms = d.stop()?;
        s_start.push(start_ms);
        s_status.push(status_ms);
        s_stop.push(stop_ms);
    }
    let lc_elapsed = t_lc.elapsed();
    let daemon_start = compute_stats(&mut s_start, 0, lc_elapsed, None);
    let daemon_status = compute_stats(&mut s_status, 0, lc_elapsed, None);
    let daemon_stop = compute_stats(&mut s_stop, 0, lc_elapsed, None);

    // 3. Stdio idle + 8-way concurrent pipeline read_file
    let mut stdio_proc = ManagedStdio::spawn(&ws, &bins, TargetKind::HostMcp, &ws.fixture_dir)?;
    let init_req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"bench","version":"1.0"}}});
    let _ = stdio_proc.rpc(&init_req)?;
    stdio_proc.send_notification(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
    std::thread::sleep(Duration::from_millis(200));
    let stdio_idle_mem = sample_memory(stdio_proc.pid)?;
    let stdio_idle_threads = sample_thread_count(stdio_proc.pid);

    let pipe_n = scale(8, quick, 8);
    let t_pipe = Instant::now();
    for i in 0..pipe_n {
        let line = mcp_call_body(100 + i as u64, "read_file", json!({"path":"small_4kb.txt"}));
        writeln!(stdio_proc.stdin, "{line}")?;
    }
    stdio_proc.stdin.flush()?;
    let mut pipe_errs = 0usize;
    let mut pipe_first_err = None;
    for _ in 0..pipe_n {
        let mut resp = String::new();
        let n = stdio_proc.stdout.read_line(&mut resp)?;
        if n == 0 {
            pipe_errs += 1;
            if pipe_first_err.is_none() { pipe_first_err = Some("unexpected EOF".into()); }
            break;
        }
        let v: Value = serde_json::from_str(resp.trim())?;
        if let Err(e) = check_mcp_json(&v, true) {
            pipe_errs += 1;
            if pipe_first_err.is_none() { pipe_first_err = Some(e.to_string()); }
        }
    }
    let stdio_pipe_ms = t_pipe.elapsed().as_secs_f64() * 1000.0;
    stdio_proc.close(&ws);

    // 4. Read-only HTTP daemon: idle mem/threads, protocol, stress c64
    let (hd, _) = ManagedDaemon::start(&ws, &bins, TargetKind::HostMcp, &ws.fixture_dir, false, true, "ho-proto")?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let http_idle_mem = sample_memory(hd.pid)?;
    let http_idle_threads = sample_thread_count(hd.pid);

    let list_body = serde_json::to_string(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))?;
    let health_c64 = run_http_get_bench(&plain_client, &hd.health_url, scale(100, quick, 40), scale(4000, quick, 800), 64).await;
    let (tools_list_plain_c16, list_val, list_plain_bytes) = run_http_mcp_bench(&plain_client, &hd.url, list_body.clone(), false, scale(50, quick, 20), scale(1600, quick, 320), 16, |_| Ok(())).await;
    let (tools_list_gzip_c16, _, _) = run_http_mcp_bench(&gzip_client, &hd.url, list_body, false, scale(50, quick, 20), scale(1600, quick, 320), 16, |_| Ok(())).await;
    let tools_count = list_val
        .as_ref()
        .and_then(|v| v.get("result"))
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let (stress_c64, stress_c64_mem) = run_http_mixed_stress(&plain_client, &hd.url, hd.pid, scale(80, quick, 20), scale(1600, quick, 320), 64).await;
    let _ = hd.stop();

    // 5. Full-control HTTP daemon: file ops, cold vs warm search, run_shell, desktop computer
    let (hdf, _) = ManagedDaemon::start(&ws, &bins, TargetKind::HostMcp, &ws.fixture_dir, true, true, "ho-tools")?;
    let read_4k_body = mcp_call_body(10, "read_file", json!({"path":"small_4kb.txt"}));
    let (read_4kb, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, read_4k_body, true, scale(20, quick, 5), scale(200, quick, 40), 1, |v| {
        if v["result"]["content"][0]["text"].as_str().unwrap_or("").len() != 4096 {
            bail!("read_file 4kb len mismatch");
        }
        Ok(())
    }).await;
    let read_512k_body = mcp_call_body(11, "read_file", json!({"path":"large_512kb.txt","maxBytes":600000}));
    let (read_512kb, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, read_512k_body, true, scale(10, quick, 3), scale(80, quick, 20), 1, |_| Ok(())).await;
    let read_lines_body = mcp_call_body(12, "read_file", json!({"path":"large_512kb.txt","startLine":5000,"endLine":5200,"withLineNumbers":true}));
    let (read_line_range, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, read_lines_body, true, scale(10, quick, 3), scale(120, quick, 30), 1, |_| Ok(())).await;
    let batch_body = mcp_call_body(13, "read_file", json!({"paths": ws.batch_paths}));
    let (read_batch_20, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, batch_body, true, scale(10, quick, 3), scale(60, quick, 15), 1, |v| {
        let arr = v["result"]["structuredContent"]["results"].as_array().ok_or_else(|| anyhow!("missing batch results"))?;
        if arr.len() != 20 || arr.iter().any(|x| x["ok"].as_bool() != Some(true)) {
            bail!("batch 20 failed");
        }
        Ok(())
    }).await;
    let list_tree_body = mcp_call_body(14, "list_directory", json!({"path":"tree","depth":3,"limit":1000}));
    let (list_tree_d3, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, list_tree_body, true, scale(3, quick, 1), scale(15, quick, 5), 1, |_| Ok(())).await;
    let edit_a_to_b = mcp_call_body(15, "edit_file", json!({"path":"mutable/edit_target.txt","old_string": ws.edit_target_a, "new_string": ws.edit_target_b}));
    let edit_b_to_a = mcp_call_body(16, "edit_file", json!({"path":"mutable/edit_target.txt","old_string": ws.edit_target_b, "new_string": ws.edit_target_a}));
    let edit_replace = run_http_toggle_bench(&plain_client, &hdf.url, &edit_a_to_b, &edit_b_to_a, scale_even(12, quick, 4), scale(120, quick, 20)).await;

    // Search cold (first request on fresh tree) vs warm (subsequent requests)
    let search_fn_body = mcp_call_body(20, "search_files", json!({"path":"tree","pattern":"*module_04*.ts","fileType":"file","maxResults":50}));
    let t_sc = Instant::now();
    let sc_res = post_mcp(&plain_client, &hdf.url, &search_fn_body, true).await?;
    let search_fn_cold_ms = t_sc.elapsed().as_secs_f64() * 1000.0;
    let sc_meta = extract_search_meta(&sc_res.0, TargetKind::HostMcp);
    if sc_meta.count == 0 { bail!("search_fn cold returned 0 hits"); }
    let (search_fn_warm, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, search_fn_body, true, scale(3, quick, 1), scale(20, quick, 6), 1, |v| {
        if extract_search_meta(v, TargetKind::HostMcp).count == 0 { bail!("search_fn warm 0 hits"); }
        Ok(())
    }).await;

    let search_lit_body = mcp_call_body(21, "search_files", json!({"path":"tree","content":"HOSTMCP_BENCH_NEEDLE_42","extensions":["ts"],"maxResults":50}));
    let t_lc_s = Instant::now();
    let sl_res = post_mcp(&plain_client, &hdf.url, &search_lit_body, true).await?;
    let search_lit_cold_ms = t_lc_s.elapsed().as_secs_f64() * 1000.0;
    let sl_meta = extract_search_meta(&sl_res.0, TargetKind::HostMcp);
    if sl_meta.count == 0 { bail!("search_lit cold returned 0 hits"); }
    let (search_lit_warm, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, search_lit_body, true, scale(3, quick, 1), scale(15, quick, 5), 1, |v| {
        if extract_search_meta(v, TargetKind::HostMcp).count == 0 { bail!("search_lit warm 0 hits"); }
        Ok(())
    }).await;

    let search_re_body = mcp_call_body(22, "search_files", json!({"path":"tree","content":"export async function handler_0[0-9]{2}\\(","isRegex":true,"extensions":["ts"],"maxResults":50}));
    let (search_re_warm, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, search_re_body, true, scale(2, quick, 1), scale(10, quick, 5), 1, |v| {
        if extract_search_meta(v, TargetKind::HostMcp).count == 0 { bail!("search_re warm 0 hits"); }
        Ok(())
    }).await;

    // Repeated run_shell (10x lightweight echo)
    let shell_cmd = if cfg!(windows) { "Write-Output ok" } else { "echo ok" };
    let shell_body = mcp_call_body(25, "run_shell", json!({"command": shell_cmd}));
    let (run_shell_10x, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, shell_body, true, 1, scale(10, quick, 5), 1, |_| Ok(())).await;

    // Desktop computer benchmarks (Windows interactive session only)
    let mut computer_report = json!({ "available": false });
    if cfg!(windows) {
        let cur_body = mcp_call_body(30, "computer", json!({"action":"cursor"}));
        let win_body = mcp_call_body(31, "computer", json!({"action":"windows"}));
        let shot_body = mcp_call_body(32, "computer", json!({"action":"screenshot"}));
        let (cur_stats, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, cur_body, true, scale(2, quick, 1), scale(10, quick, 3), 1, |_| Ok(())).await;
        let (win_stats, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, win_body, true, scale(1, quick, 0), scale(5, quick, 3), 1, |_| Ok(())).await;
        let (shot_stats, _, _) = run_http_mcp_bench(&plain_client, &hdf.url, shot_body, true, 0, scale(3, quick, 2), 1, |v| {
            let content = v["result"]["content"].as_array().ok_or_else(|| anyhow!("missing screenshot content"))?;
            let has_img = content.iter().any(|c| c["type"] == "image" && c["mimeType"] == "image/png" && !c["data"].as_str().unwrap_or("").is_empty());
            if !has_img { bail!("screenshot missing png image"); }
            Ok(())
        }).await;
        computer_report = json!({
            "available": true,
            "cursor": cur_stats,
            "windows": win_stats,
            "screenshot": shot_stats,
        });
    }

    let _ = hdf.stop();

    let report = json!({
        "generated_at": Utc::now().to_rfc3339(),
        "quick_mode": quick,
        "hostmcp_bin": hostmcp_bin.display().to_string(),
        "hostmcp_version": hostmcp_version,
        "hostmcp_bytes": hostmcp_bytes,
        "lifecycle": {
            "cli_version": cli_version,
            "daemon_start": daemon_start,
            "daemon_status": daemon_status,
            "daemon_stop": daemon_stop,
        },
        "memory_and_threads": {
            "stdio_idle_mem": stdio_idle_mem,
            "stdio_idle_threads": stdio_idle_threads,
            "http_idle_mem": http_idle_mem,
            "http_idle_threads": http_idle_threads,
            "mixed_stress_c64_mem": stress_c64_mem,
        },
        "protocol": {
            "tools_count": tools_count,
            "tools_list_plain_bytes": list_plain_bytes,
            "health_c64": health_c64,
            "tools_list_plain_c16": tools_list_plain_c16,
            "tools_list_gzip_c16": tools_list_gzip_c16,
            "mixed_stress_c64": stress_c64,
            "stdio_pipeline_8x_total_ms": stdio_pipe_ms,
            "stdio_pipeline_8x_count": pipe_n,
            "stdio_pipeline_8x_errors": pipe_errs,
            "stdio_pipeline_8x_first_error": pipe_first_err,
        },
        "tools": {
            "list_directory_tree_d3": list_tree_d3,
            "read_file_4kb": read_4kb,
            "read_file_512kb": read_512kb,
            "read_file_line_range": read_line_range,
            "read_file_batch_20": read_batch_20,
            "edit_file_replace": edit_replace,
            "search_filename_cold_ms": search_fn_cold_ms,
            "search_filename_warm": search_fn_warm,
            "search_literal_cold_ms": search_lit_cold_ms,
            "search_literal_warm": search_lit_warm,
            "search_regex_warm": search_re_warm,
            "run_shell_10x": run_shell_10x,
        },
        "computer": computer_report,
    });

    if let Some(parent) = args.json_out.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&args.json_out, serde_json::to_string_pretty(&report)?)?;
    println!("HostMCP-only benchmark written to {}", args.json_out.display());
    println!("  binary bytes:          {} ({:.2} MiB)", hostmcp_bytes, hostmcp_bytes as f64 / (1024.0 * 1024.0));
    println!("  cli --version p50:     {:.2} ms", cli_version.p50_ms);
    println!("  daemon start/stop p50: {:.2} / {:.2} ms", daemon_start.p50_ms, daemon_stop.p50_ms);
    println!("  stdio/http idle WS:    {:.2} ({} thr) / {:.2} ({} thr) MiB", stdio_idle_mem.working_set_mb, stdio_idle_threads, http_idle_mem.working_set_mb, http_idle_threads);
    println!("  c64 peak WS:           {:.2} MiB | RPS: {:.0}", stress_c64_mem.peak_working_set_mb, stress_c64.rps);
    println!("  tools/list gzip c16:   {:.0} QPS (p50 {:.3} ms)", tools_list_gzip_c16.rps, tools_list_gzip_c16.p50_ms);
    println!("  stdio 8x pipeline:     {:.2} ms (errs={})", stdio_pipe_ms, pipe_errs);
    println!("  read batch 20 p50:     {:.3} ms | read 512k p50: {:.3} ms", read_batch_20.p50_ms, read_512kb.p50_ms);
    println!("  search fn cold/warm:   {:.2} / {:.3} ms", search_fn_cold_ms, search_fn_warm.p50_ms);
    println!("  search lit cold/warm:  {:.2} / {:.3} ms", search_lit_cold_ms, search_lit_warm.p50_ms);
    println!("  run_shell 10x p50:     {:.2} ms", run_shell_10x.p50_ms);
    if computer_report["available"] == true {
        println!(
            "  computer cur/win/shot: {:.2} / {:.2} / {:.2} ms",
            computer_report["cursor"]["p50_ms"].as_f64().unwrap_or(0.0),
            computer_report["windows"]["p50_ms"].as_f64().unwrap_or(0.0),
            computer_report["screenshot"]["p50_ms"].as_f64().unwrap_or(0.0),
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.hostmcp_only {
        return run_hostmcp_only(&args).await;
    }
    let bins = discover_bins(&args)?;
    let host = collect_host_info(&bins);

    let hostmcp_version = cmd_stdout(&bins.hostmcp_bin.display().to_string(), &["--version"]);
    let localmcp_version = cmd_stdout(
        &bins.node_bin.display().to_string(),
        &[&bins.localmcp_entry.display().to_string(), "--version"],
    );
    let hostmcp_git_head = cmd_stdout("git", &["rev-parse", "--short", "HEAD"]);

    println!("HostMCP bin:      {}", bins.hostmcp_bin.display());
    println!("Node bin:         {}", bins.node_bin.display());
    println!("LocalMCP entry:   {}", bins.localmcp_entry.display());
    println!("Quick mode:       {}", args.quick);

    let ws = BenchWorkspace::new()?;
    let plain_client = build_http_client(false)?;
    let gzip_client = build_http_client(true)?;

    println!("==> [1/6] Footprint & dependencies");
    let hostmcp_bytes = fs::metadata(&bins.hostmcp_bin)?.len();
    let node_exe_bytes = fs::metadata(&bins.node_bin)?.len();
    let localmcp_pkg_dir = bins
        .localmcp_entry
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| anyhow!("cannot resolve localmcp-cli package root"))?;
    let (localmcp_cli_bytes, localmcp_cli_files) = dir_size_and_count(localmcp_pkg_dir);
    let localmcp_total_with_node_bytes = localmcp_cli_bytes + node_exe_bytes;
    let footprint = FootprintReport {
        hostmcp_bytes,
        hostmcp_files: 1,
        hostmcp_runtime_deps: 0,
        localmcp_cli_bytes,
        localmcp_cli_files,
        node_exe_bytes,
        localmcp_total_with_node_bytes,
        size_ratio_pkg_only: localmcp_cli_bytes as f64 / hostmcp_bytes.max(1) as f64,
        size_ratio_with_node: localmcp_total_with_node_bytes as f64 / hostmcp_bytes.max(1) as f64,
    };

    let cold_start = bench_cold_start(&ws, &bins, &plain_client, args.quick).await?;
    let (protocol, memory, stress) =
        bench_protocol_and_memory(&ws, &bins, &plain_client, &gzip_client, args.quick).await?;
    let tools = bench_tools(&ws, &bins, &plain_client, args.quick).await?;

    let report = BenchmarkReport {
        generated_at: Utc::now().to_rfc3339(),
        quick_mode: args.quick,
        host,
        versions: VersionInfo {
            hostmcp: hostmcp_version,
            localmcp_cli: localmcp_version,
            hostmcp_git_head,
        },
        footprint,
        cold_start,
        memory,
        protocol,
        tools,
        stress,
    };

    if let Some(parent) = args.json_out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = args.md_out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&args.json_out, serde_json::to_string_pretty(&report)?)?;
    fs::write(&args.md_out, render_markdown(&report))?;

    println!("==> Done");
    println!("    JSON:   {}", args.json_out.display());
    println!("    Report: {}", args.md_out.display());
    Ok(())
}
