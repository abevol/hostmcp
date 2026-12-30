use crate::core::config::child_environment;
use crate::mcp::protocol::truncate_text;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use uuid::Uuid;

const MAX_BG_JOBS: usize = 16;
const RING_BUF_CAP: usize = 256 * 1024;
const MAX_IDLE_PER_SHELL: usize = 2;
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const REAPER_INTERVAL: Duration = Duration::from_secs(15);

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

struct RingBuf {
    data: VecDeque<u8>,
    cap: usize,
    truncated: bool,
}

impl RingBuf {
    fn new(cap: usize) -> Self {
        Self {
            data: VecDeque::with_capacity(cap.min(4096)),
            cap,
            truncated: false,
        }
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if bytes.len() >= self.cap {
            self.data.clear();
            self.data.extend(&bytes[bytes.len() - self.cap..]);
            self.truncated = true;
            return;
        }
        let overflow = (self.data.len() + bytes.len()).saturating_sub(self.cap);
        if overflow > 0 {
            self.data.drain(..overflow);
            self.truncated = true;
        }
        self.data.extend(bytes);
    }

    fn len(&self) -> usize {
        self.data.len()
    }

    fn to_string_lossy(&self) -> (String, bool) {
        let (a, b) = self.data.as_slices();
        let mut out = Vec::with_capacity(a.len() + b.len());
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        (String::from_utf8_lossy(&out).into_owned(), self.truncated)
    }
}

struct BgJobEntry {
    id: String,
    pid: u32,
    label: String,
    started_ms: i64,
    running: Arc<AtomicBool>,
    exit_code: Arc<Mutex<Option<i32>>>,
    stdout: Arc<Mutex<RingBuf>>,
    stderr: Arc<Mutex<RingBuf>>,
}

impl BgJobEntry {
    fn summary(&self) -> Value {
        let running = self.running.load(Ordering::Acquire);
        let exit_code = self.exit_code.lock().ok().and_then(|g| *g);
        let stdout_bytes = self.stdout.lock().map(|g| g.len()).unwrap_or(0);
        let stderr_bytes = self.stderr.lock().map(|g| g.len()).unwrap_or(0);
        json!({
            "jobId": self.id,
            "pid": self.pid,
            "label": self.label,
            "running": running,
            "exitCode": exit_code,
            "stdoutBytes": stdout_bytes,
            "stderrBytes": stderr_bytes,
            "startedMs": self.started_ms,
        })
    }
}

#[derive(Default)]
pub struct BackgroundJobManager {
    jobs: Mutex<VecDeque<BgJobEntry>>,
}

impl BackgroundJobManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn spawn_job(&self, mut cmd: Command, label: String) -> Result<Value, String> {
        {
            let mut guard = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            while guard.len() >= MAX_BG_JOBS {
                if let Some(pos) = guard.iter().position(|j| !j.running.load(Ordering::Acquire)) {
                    guard.remove(pos);
                } else {
                    return Err("JOB_LIMIT_REACHED: Maximum 16 active background jobs.".into());
                }
            }
        }

        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .kill_on_drop(false);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);

        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let pid = child.id().unwrap_or(0);
        let id = format!("job_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let running = Arc::new(AtomicBool::new(true));
        let exit_code = Arc::new(Mutex::new(None));
        let stdout = Arc::new(Mutex::new(RingBuf::new(RING_BUF_CAP)));
        let stderr = Arc::new(Mutex::new(RingBuf::new(RING_BUF_CAP)));

        if let Some(mut out_pipe) = child.stdout.take() {
            let buf_arc = Arc::clone(&stdout);
            tokio::spawn(async move {
                let mut tmp = [0u8; 4096];
                while let Ok(n) = out_pipe.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut g) = buf_arc.lock() {
                        g.push_slice(&tmp[..n]);
                    }
                }
            });
        }
        if let Some(mut err_pipe) = child.stderr.take() {
            let buf_arc = Arc::clone(&stderr);
            tokio::spawn(async move {
                let mut tmp = [0u8; 4096];
                while let Ok(n) = err_pipe.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut g) = buf_arc.lock() {
                        g.push_slice(&tmp[..n]);
                    }
                }
            });
        }
        {
            let run_arc = Arc::clone(&running);
            let ec_arc = Arc::clone(&exit_code);
            tokio::spawn(async move {
                let code = child.wait().await.ok().and_then(|s| s.code()).unwrap_or(1);
                if let Ok(mut g) = ec_arc.lock() {
                    *g = Some(code);
                }
                run_arc.store(false, Ordering::Release);
            });
        }

        let entry = BgJobEntry {
            id: id.clone(),
            pid,
            label,
            started_ms: now_unix_ms(),
            running,
            exit_code,
            stdout,
            stderr,
        };
        let mut guard = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        guard.push_back(entry);

        Ok(json!({
            "ok": true,
            "jobId": id,
            "pid": pid,
            "running": true,
        }))
    }

    pub fn handle_action(&self, action: &str, job_id: Option<&str>) -> Result<Value, (&'static str, String)> {
        match action {
            "list" => {
                let guard = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
                let jobs: Vec<Value> = guard.iter().map(BgJobEntry::summary).collect();
                Ok(json!({ "ok": true, "action": "list", "count": jobs.len(), "jobs": jobs }))
            }
            "status" => {
                let id = job_id.filter(|s| !s.is_empty()).ok_or(("INVALID_ARGUMENTS", "jobId is required.".into()))?;
                let guard = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
                let job = guard.iter().find(|j| j.id == id).ok_or(("NOT_FOUND", format!("Background job \"{id}\" not found.")))?;
                let mut payload = job.summary();
                if let Some(m) = payload.as_object_mut() {
                    m.insert("ok".into(), json!(true));
                    m.insert("action".into(), json!("status"));
                }
                Ok(payload)
            }
            "output" => {
                let id = job_id.filter(|s| !s.is_empty()).ok_or(("INVALID_ARGUMENTS", "jobId is required.".into()))?;
                let guard = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
                let job = guard.iter().find(|j| j.id == id).ok_or(("NOT_FOUND", format!("Background job \"{id}\" not found.")))?;
                let (stdout, out_trunc) = job.stdout.lock().map(|g| g.to_string_lossy()).unwrap_or_default();
                let (stderr, err_trunc) = job.stderr.lock().map(|g| g.to_string_lossy()).unwrap_or_default();
                let running = job.running.load(Ordering::Acquire);
                let exit_code = job.exit_code.lock().ok().and_then(|g| *g);
                Ok(json!({
                    "ok": true,
                    "action": "output",
                    "jobId": job.id,
                    "pid": job.pid,
                    "running": running,
                    "exitCode": exit_code,
                    "stdout": stdout,
                    "stderr": stderr,
                    "stdoutTruncated": out_trunc,
                    "stderrTruncated": err_trunc,
                }))
            }
            "kill" => {
                let id = job_id.filter(|s| !s.is_empty()).ok_or(("INVALID_ARGUMENTS", "jobId is required.".into()))?;
                let (pid, was_running) = {
                    let guard = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
                    let job = guard.iter().find(|j| j.id == id).ok_or(("NOT_FOUND", format!("Background job \"{id}\" not found.")))?;
                    (job.pid, job.running.load(Ordering::Acquire))
                };
                let killed = if was_running && pid > 0 {
                    crate::core::coord::terminate_pid(pid, true)
                } else {
                    false
                };
                Ok(json!({
                    "ok": true,
                    "action": "kill",
                    "jobId": id,
                    "pid": pid,
                    "wasRunning": was_running,
                    "killed": killed,
                }))
            }
            _ => Err(("INVALID_ARGUMENTS", format!("Unsupported jobAction \"{action}\". Use status, output, kill, or list."))),
        }
    }
}

struct PooledWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr: BufReader<ChildStderr>,
    last_used: Instant,
}

impl PooledWorker {
    async fn kill(mut self) {
        let _ = self.child.kill().await;
    }
}

#[derive(Debug)]
pub struct PoolExecResult {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: String,
    pub stdout_truncated: bool,
    pub stderr: String,
    pub stderr_truncated: bool,
}

pub struct ShellPool {
    enabled: bool,
    idle: Arc<Mutex<BTreeMap<String, Vec<PooledWorker>>>>,
    reaper_running: Arc<AtomicBool>,
}

fn has_statement_exit(script: &str) -> bool {
    script
        .split(['\n', '\r', ';', '&', '|', '(', ')', '{', '}'])
        .any(|seg| {
            let first = seg.split_whitespace().next().unwrap_or("");
            first.eq_ignore_ascii_case("exit")
        })
}

impl ShellPool {
    pub fn from_env_str(raw: Option<&str>) -> Self {
        let enabled = raw.map(|s| s.trim() != "0").unwrap_or(true);
        Self {
            enabled,
            idle: Arc::new(Mutex::new(BTreeMap::new())),
            reaper_running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_eligible(&self, shell: &str, script: &str, has_custom_env: bool, keep_bg: bool) -> bool {
        if !self.enabled || has_custom_env || keep_bg {
            return false;
        }
        match shell {
            "powershell" | "pwsh" => !has_statement_exit(script),
            "bash" | "gitbash" | "zsh" => true,
            "cmd" => !script.contains('\n') && !script.contains('\r') && !has_statement_exit(script),
            _ => false,
        }
    }

    fn take_idle(&self, shell: &str) -> Option<PooledWorker> {
        let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let list = guard.get_mut(shell)?;
        while let Some(mut w) = list.pop() {
            if w.last_used.elapsed() <= WORKER_IDLE_TIMEOUT && matches!(w.child.try_wait(), Ok(None)) {
                return Some(w);
            }
            let _ = w.child.start_kill();
        }
        None
    }

    fn return_idle(&self, shell: &str, mut worker: PooledWorker) {
        if !matches!(worker.child.try_wait(), Ok(None)) {
            let _ = worker.child.start_kill();
            return;
        }
        worker.last_used = Instant::now();
        let should_spawn_reaper = {
            let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let list = guard.entry(shell.to_string()).or_default();
            if list.len() >= MAX_IDLE_PER_SHELL {
                let _ = worker.child.start_kill();
                return;
            }
            list.push(worker);
            self.reaper_running
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        };
        if should_spawn_reaper {
            let idle_arc = Arc::clone(&self.idle);
            let flag = Arc::clone(&self.reaper_running);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(REAPER_INTERVAL).await;
                    let mut expired = Vec::new();
                    let empty = {
                        let mut guard = idle_arc.lock().unwrap_or_else(|e| e.into_inner());
                        for list in guard.values_mut() {
                            let mut keep = Vec::with_capacity(list.len());
                            for mut w in list.drain(..) {
                                if w.last_used.elapsed() <= WORKER_IDLE_TIMEOUT
                                    && matches!(w.child.try_wait(), Ok(None))
                                {
                                    keep.push(w);
                                } else {
                                    expired.push(w);
                                }
                            }
                            *list = keep;
                        }
                        guard.retain(|_, v| !v.is_empty());
                        guard.is_empty()
                    };
                    for w in expired {
                        w.kill().await;
                    }
                    if empty {
                        flag.store(false, Ordering::Release);
                        let recheck_empty = idle_arc.lock().map(|g| g.is_empty()).unwrap_or(true);
                        if recheck_empty {
                            break;
                        }
                        if flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
                            break;
                        }
                    }
                }
            });
        }
    }

    async fn spawn_worker(shell: &str) -> Result<PooledWorker, String> {
        let mut cmd = match shell {
            "pwsh" => {
                let mut c = Command::new("pwsh.exe");
                c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-"]);
                c
            }
            "powershell" => {
                let mut c = Command::new("powershell.exe");
                c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-"]);
                c
            }
            "cmd" => {
                let mut c = Command::new("cmd.exe");
                c.args(["/d", "/q"]);
                c
            }
            "gitbash" => {
                let mut c = Command::new("bash.exe");
                c.arg("-s");
                c
            }
            "zsh" => {
                let mut c = Command::new("zsh");
                c.arg("-s");
                c
            }
            _ => {
                let mut c = Command::new("bash");
                c.arg("-s");
                c
            }
        };
        cmd.envs(child_environment(None))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);

        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let mut stdin = child.stdin.take().ok_or("Missing worker stdin")?;
        let stdout = child.stdout.take().ok_or("Missing worker stdout")?;
        let stderr = child.stderr.take().ok_or("Missing worker stderr")?;

        if matches!(shell, "powershell" | "pwsh") {
            let init = b"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); $OutputEncoding=[System.Text.UTF8Encoding]::new($false); $ProgressPreference='SilentlyContinue'\n";
            stdin.write_all(init).await.map_err(|e| e.to_string())?;
            stdin.flush().await.map_err(|e| e.to_string())?;
        } else if shell == "cmd" {
            let init = b"@echo off\r\nchcp 65001 >nul\r\n";
            stdin.write_all(init).await.map_err(|e| e.to_string())?;
            stdin.flush().await.map_err(|e| e.to_string())?;
        }

        Ok(PooledWorker {
            child,
            stdin,
            stdout: BufReader::with_capacity(8192, stdout),
            stderr: BufReader::with_capacity(8192, stderr),
            last_used: Instant::now(),
        })
    }

    pub async fn exec(
        &self,
        shell: &str,
        script: &str,
        cwd: &Path,
        strict: bool,
        timeout_ms: u64,
        max_output_chars: usize,
    ) -> Result<PoolExecResult, String> {
        let mut attempt = 0usize;
        loop {
            let reused = self.take_idle(shell);
            let was_reused = reused.is_some();
            let mut worker = match reused {
                Some(w) => w,
                None => Self::spawn_worker(shell).await?,
            };
            match run_on_worker(&mut worker, shell, script, cwd, strict, timeout_ms, max_output_chars).await {
                Ok(res) => {
                    if res.timed_out {
                        worker.kill().await;
                    } else {
                        self.return_idle(shell, worker);
                    }
                    return Ok(res);
                }
                Err(WorkerErr::DeadBeforeOutput) if was_reused && attempt == 0 => {
                    worker.kill().await;
                    attempt += 1;
                    continue;
                }
                Err(WorkerErr::DeadBeforeOutput) => {
                    worker.kill().await;
                    return Err("Shell worker terminated unexpectedly.".into());
                }
                Err(WorkerErr::Io(msg)) => {
                    worker.kill().await;
                    return Err(format!("Shell worker I/O error: {msg}"));
                }
            }
        }
    }
}

enum WorkerErr {
    DeadBeforeOutput,
    Io(String),
}

fn format_worker_command(shell: &str, script: &str, cwd: &Path, strict: bool, id: &str) -> String {
    let cwd_str = cwd.display().to_string();
    match shell {
        "powershell" | "pwsh" => {
            let cwd_b64 = B64.encode(cwd_str.as_bytes());
            let script_b64 = B64.encode(script.as_bytes());
            let pref = if strict { "$ErrorActionPreference='Stop';" } else { "$ErrorActionPreference='Continue';" };
            format!(
                "$global:LASTEXITCODE=0; $__hm_ec=0; try {{ Set-Location -LiteralPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{cwd_b64}'))) -ErrorAction Stop; $__hm_s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{script_b64}')); & {{ {pref} . ([ScriptBlock]::Create($__hm_s)) }} | Out-Default; if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) {{ $__hm_ec=[int]$LASTEXITCODE }} elseif (-not $?) {{ $__hm_ec=1 }} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); $__hm_ec=if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {{ [int]$LASTEXITCODE }} else {{ 1 }} }} finally {{ $global:LASTEXITCODE=0; [Console]::Error.WriteLine('__HMCP_ERR_{id}__'); [Console]::Out.WriteLine(\"__HMCP_OUT_{id}_${{__hm_ec}}__\"); [Console]::Out.Flush(); [Console]::Error.Flush() }}\n"
            )
        }
        "cmd" => {
            let safe_cwd = cwd_str.replace('"', "");
            format!(
                "cd /d \"{safe_cwd}\" && ({script}) & call echo __HMCP_OUT_{id}_%errorlevel%__ & echo __HMCP_ERR_{id}__ 1>&2\r\n"
            )
        }
        _ => {
            let cwd_b64 = B64.encode(cwd_str.as_bytes());
            let script_b64 = B64.encode(script.as_bytes());
            let opt = if strict { "set -euo pipefail; " } else { "" };
            format!(
                "( __hm_d=$(printf '%s' '{cwd_b64}' | base64 -d); __hm_s=$(printf '%s' '{script_b64}' | base64 -d); cd -- \"$__hm_d\" && {{ {opt}eval \"$__hm_s\"; }} ); __hm_ec=$?; printf '__HMCP_ERR_{id}__\\n' >&2; printf '__HMCP_OUT_{id}_%d__\\n' \"$__hm_ec\"\n"
            )
        }
    }
}

async fn read_until_out_sentinel(
    reader: &mut BufReader<ChildStdout>,
    prefix: &str,
    capture_cap: usize,
) -> Result<(String, i32), WorkerErr> {
    let mut raw = Vec::new();
    let mut line_buf = Vec::with_capacity(512);
    loop {
        line_buf.clear();
        let n = reader.read_until(b'\n', &mut line_buf).await.map_err(|e| WorkerErr::Io(e.to_string()))?;
        if n == 0 {
            return if raw.is_empty() {
                Err(WorkerErr::DeadBeforeOutput)
            } else {
                Err(WorkerErr::Io("EOF before stdout sentinel".into()))
            };
        }
        let line_str = String::from_utf8_lossy(&line_buf);
        if let Some(pos) = line_str.find(prefix) {
            if pos > 0 && raw.len() < capture_cap {
                let take = (capture_cap - raw.len()).min(pos);
                raw.extend_from_slice(&line_str.as_bytes()[..take]);
            }
            let after = &line_str[pos + prefix.len()..];
            let ec_str = after.split("__").next().unwrap_or("0").trim();
            let exit_code = ec_str.parse::<i32>().unwrap_or(0);
            return Ok((String::from_utf8_lossy(&raw).into_owned(), exit_code));
        }
        if raw.len() < capture_cap {
            let take = (capture_cap - raw.len()).min(line_buf.len());
            raw.extend_from_slice(&line_buf[..take]);
        }
    }
}

async fn read_until_err_sentinel(
    reader: &mut BufReader<ChildStderr>,
    marker: &str,
    capture_cap: usize,
) -> Result<String, WorkerErr> {
    let mut raw = Vec::new();
    let mut line_buf = Vec::with_capacity(512);
    loop {
        line_buf.clear();
        let n = reader.read_until(b'\n', &mut line_buf).await.map_err(|e| WorkerErr::Io(e.to_string()))?;
        if n == 0 {
            return if raw.is_empty() {
                Err(WorkerErr::DeadBeforeOutput)
            } else {
                Err(WorkerErr::Io("EOF before stderr sentinel".into()))
            };
        }
        let line_str = String::from_utf8_lossy(&line_buf);
        if let Some(pos) = line_str.find(marker) {
            if pos > 0 && raw.len() < capture_cap {
                let take = (capture_cap - raw.len()).min(pos);
                raw.extend_from_slice(&line_str.as_bytes()[..take]);
            }
            return Ok(String::from_utf8_lossy(&raw).into_owned());
        }
        if raw.len() < capture_cap {
            let take = (capture_cap - raw.len()).min(line_buf.len());
            raw.extend_from_slice(&line_buf[..take]);
        }
    }
}

async fn run_on_worker(
    worker: &mut PooledWorker,
    shell: &str,
    script: &str,
    cwd: &Path,
    strict: bool,
    timeout_ms: u64,
    max_output_chars: usize,
) -> Result<PoolExecResult, WorkerErr> {
    let id = Uuid::new_v4().simple().to_string();
    let out_prefix = format!("__HMCP_OUT_{id}_");
    let err_marker = format!("__HMCP_ERR_{id}__");
    let cmd_line = format_worker_command(shell, script, cwd, strict, &id);

    if worker.stdin.write_all(cmd_line.as_bytes()).await.is_err()
        || worker.stdin.flush().await.is_err()
    {
        return Err(WorkerErr::DeadBeforeOutput);
    }

    let capture_cap = max_output_chars.saturating_mul(4).max(4096);
    let fut = async {
        tokio::join!(
            read_until_out_sentinel(&mut worker.stdout, &out_prefix, capture_cap),
            read_until_err_sentinel(&mut worker.stderr, &err_marker, capture_cap),
        )
    };
    match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok((Ok((out_raw, exit_code)), Ok(err_raw))) => {
            let (stdout, out_trunc, _) = truncate_text(&out_raw, max_output_chars);
            let (stderr, err_trunc, _) = truncate_text(&err_raw, max_output_chars);
            Ok(PoolExecResult {
                exit_code,
                timed_out: false,
                stdout,
                stdout_truncated: out_trunc,
                stderr,
                stderr_truncated: err_trunc,
            })
        }
        Ok((Err(e), _)) => Err(e),
        Ok((_, Err(e))) => Err(e),
        Err(_) => Ok(PoolExecResult {
            exit_code: 124,
            timed_out: true,
            stdout: String::new(),
            stdout_truncated: false,
            stderr: format!("Timed out after {timeout_ms}ms"),
            stderr_truncated: false,
        }),
    }
}
