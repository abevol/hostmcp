use crate::core::audit::build_audit_stats;
use crate::core::config::{child_environment, platform_label};
use crate::mcp::protocol::{error_result, ok_result, truncate_text};
use crate::tools::desktop::detect_desktop_environment;
use crate::tools::{ToolContext, ToolFuture, ToolHandler};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;

const RESERVED_ENV_KEYS: &[&str] = &[
    "SECRET_KEY",
    "HOSTMCP_CONTROL_PIN",
    "HOSTMCP_ENV_FILE",
    "HOSTMCP_GUIDE_FILE",
    "HOSTMCP_DAEMON_HANDSHAKE",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
];

fn hostname_str() -> &'static str {
    static HOSTNAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HOSTNAME
        .get_or_init(|| {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "unknown".to_string())
        })
        .as_str()
}

fn resolve_active_shell(default_shell: &str) -> &'static str {
    if cfg!(windows) {
        match default_shell {
            "powershell" => "powershell",
            "cmd" => "cmd",
            "gitbash" | "bash" => "gitbash",
            _ => {
                static HAS_PWSH: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
                if *HAS_PWSH.get_or_init(|| which_exists("pwsh.exe")) {
                    "pwsh"
                } else {
                    "powershell"
                }
            }
        }
    } else if cfg!(target_os = "macos") {
        match default_shell {
            "bash" => "bash",
            "applescript" => "applescript",
            _ => "zsh",
        }
    } else {
        match default_shell {
            "zsh" => "zsh",
            _ => "bash",
        }
    }
}

pub fn which_exists(cmd: &str) -> bool {
    let p = Path::new(cmd);
    if p.is_absolute() && p.exists() {
        return true;
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(cmd);
        if cand.is_file() {
            return true;
        }
    }
    false
}

fn validate_custom_env(raw: Option<&Value>) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let Some(val) = raw else {
        return Ok(out);
    };
    let Some(map) = val.as_object() else {
        return Err("env must be an object of string key-value pairs.".into());
    };
    for (k, v) in map {
        let upper = k.to_ascii_uppercase();
        if RESERVED_ENV_KEYS.contains(&upper.as_str()) {
            return Err(format!("Environment key \"{k}\" is reserved."));
        }
        let Some(s) = v.as_str() else {
            return Err(format!("Environment value for \"{k}\" must be a string."));
        };
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

async fn spawn_collected(
    mut cmd: Command,
    timeout_ms: u64,
    max_output_chars: usize,
    keep_background: bool,
) -> Result<(i32, bool, String, bool, String, bool), String> {
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .kill_on_drop(!keep_background);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);

    let child = cmd.spawn().map_err(|e| e.to_string())?;
    let pid = child.id().unwrap_or(0);
    match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait_with_output()).await {
        Ok(Ok(out)) => {
            let stdout_raw = String::from_utf8_lossy(&out.stdout);
            let stderr_raw = String::from_utf8_lossy(&out.stderr);
            let (stdout, out_trunc, _) = truncate_text(&stdout_raw, max_output_chars);
            let (stderr, err_trunc, _) = truncate_text(&stderr_raw, max_output_chars);
            Ok((out.status.code().unwrap_or(1), false, stdout, out_trunc, stderr, err_trunc))
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => {
            if !keep_background && pid > 0 {
                let _ = crate::core::coord::terminate_pid(pid, true);
            }
            Ok((124, true, String::new(), false, format!("Timed out after {timeout_ms}ms"), false))
        }
    }
}

struct ComputerStatusTool;
impl ToolHandler for ComputerStatusTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "computer_status",
            "title": "Computer status",
            "description": "Host status, allowed roots, capabilities, desktop availability, GUIDE.md rules, and runtime info.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        })
    }

    fn call<'a>(&'a self, _args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }
            let st = ctx.config.snapshot();
            let guide = ctx.config.load_guide_state();
            let desktop = detect_desktop_environment(&ctx.config).info();
            let payload = json!({
                "name": st.server_name,
                "deviceId": st.device_id,
                "version": st.version,
                "platform": st.platform,
                "platformLabel": platform_label(st.platform),
                "arch": st.arch,
                "hostname": hostname_str(),
                "cwd": st.cwd,
                "allowedRoots": st.allowed_roots,
                "defaultShell": st.default_shell,
                "activeShell": resolve_active_shell(&st.default_shell),
                "capabilities": st.capabilities(),
                "desktop": desktop,
                "guide": guide,
                "runtime": {
                    "port": st.port,
                    "connectionMode": st.connection_mode.as_str(),
                    "publicMcpUrl": st.public_mcp_url,
                    "quickTunnel": st.quick_tunnel,
                },
                "caller": ctx.auth_ctx.caller(),
                "uptimeSeconds": st.started_instant.elapsed().as_secs(),
            });
            ok_result(payload.to_string(), Some(payload))
        })
    }
}

struct HostMcpInfoTool;
impl ToolHandler for HostMcpInfoTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "hostmcp_info",
            "title": "HostMCP info",
            "description": "Server info, audit stats, hot reload, and sanitized local issue summary.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "action": { "type": "string", "enum": ["info", "status", "stats", "reload", "report_issue"] },
                    "issue_title": { "type": "string" },
                    "issue_summary": { "type": "string" },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let raw_action = args.get("action").and_then(|v| v.as_str()).unwrap_or("info").trim().to_ascii_lowercase();
            let action = if raw_action == "status" { "info" } else { raw_action.as_str() };
            let pin = args.get("control_pin").and_then(|v| v.as_str());

            if action == "reload" {
                if let Err(e) = ctx.auth.require_control_auth(pin, &ctx.auth_ctx) {
                    return error_result(e.message, Some(e.code));
                }
                let reloaded = ctx.config.reload(true);
                let notified = ctx.tools_changed_tx.send(()).unwrap_or(0);
                let st = ctx.config.snapshot();
                let payload = json!({
                    "ok": true,
                    "action": "reload",
                    "reloaded": reloaded,
                    "notifiedToolsChanged": notified,
                    "capabilities": st.capabilities(),
                    "allowedRoots": st.allowed_roots,
                });
                return ok_result(payload.to_string(), Some(payload));
            }

            if let Err(e) = ctx.auth.require_read_auth(&ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }

            match action {
                "stats" => {
                    let entries = ctx.audit.read_all_bounded();
                    let stats = build_audit_stats(&entries);
                    let mut payload = serde_json::to_value(stats).unwrap_or_else(|_| json!({}));
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert("ok".into(), json!(true));
                        obj.insert("action".into(), json!("stats"));
                    }
                    ok_result(payload.to_string(), Some(payload))
                }
                "report_issue" => {
                    let st = ctx.config.snapshot();
                    let entries = ctx.audit.read_all_bounded();
                    let stats = build_audit_stats(&entries);
                    let failures: Vec<Value> = entries
                        .iter()
                        .filter(|e| !e.ok)
                        .rev()
                        .take(10)
                        .map(|e| json!({ "time": e.time, "tool": e.tool, "errorCode": e.error_code, "error": e.error }))
                        .collect();
                    let title = args
                        .get("issue_title")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("[Bug] HostMCP v{} ({}/{})", st.version, st.platform, st.arch));
                    let summary = args.get("issue_summary").and_then(|v| v.as_str()).unwrap_or("");
                    let payload = json!({
                        "ok": true,
                        "action": "report_issue",
                        "networkSent": false,
                        "issueTitle": title,
                        "issueSummary": summary,
                        "environment": {
                            "version": st.version,
                            "platform": st.platform,
                            "arch": st.arch,
                        },
                        "capabilities": st.capabilities(),
                        "statsSummary": {
                            "totalCalls": stats.total_calls,
                            "last24hCalls": stats.last_24h_calls,
                            "failCount": stats.fail_count,
                        },
                        "recentFailures": failures,
                    });
                    ok_result(payload.to_string(), Some(payload))
                }
                _ => {
                    let st = ctx.config.snapshot();
                    let payload = json!({
                        "ok": true,
                        "action": "info",
                        "name": "hostmcp",
                        "serverName": st.server_name,
                        "deviceId": st.device_id,
                        "version": st.version,
                        "license": "Apache-2.0",
                        "capabilities": st.capabilities(),
                        "desktop": detect_desktop_environment(&ctx.config).info(),
                        "mcpPath": st.mcp_path,
                        "publicMcpUrl": st.public_mcp_url,
                        "uptimeSeconds": st.started_instant.elapsed().as_secs(),
                    });
                    ok_result(payload.to_string(), Some(payload))
                }
            }
        })
    }
}

struct RunCommandTool;
impl ToolHandler for RunCommandTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "run_command",
            "title": "Run command",
            "description": "Run argv directly without shell (SAFE_EXECUTABLES enforced) or manage background jobs.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "command": { "type": "array", "minItems": 1, "items": { "type": "string" } },
                    "cwd": { "type": "string" },
                    "timeoutMs": { "type": "integer", "minimum": 1000, "maximum": 120000 },
                    "keep_background": { "type": "boolean" },
                    "jobAction": { "type": "string", "enum": ["status", "output", "kill", "list"] },
                    "jobId": { "type": "string" },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").and_then(|v| v.as_str());
            let st = ctx.config.snapshot();
            if let Err(e) = ctx.auth.require_capability("ALLOW_SHELL", st.allow_shell, pin, &ctx.auth_ctx) {
                return error_result(e.message, Some(e.code));
            }
            if let Some(job_action) = args.get("jobAction").and_then(|v| v.as_str()) {
                let job_id = args.get("jobId").and_then(|v| v.as_str());
                return match ctx.config.job_manager().handle_action(job_action, job_id) {
                    Ok(payload) => ok_result(payload.to_string(), Some(payload)),
                    Err((code, msg)) => error_result(msg, Some(code)),
                };
            }
            let Some(arr) = args.get("command").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) else {
                return error_result("command must be a non-empty array of strings.", Some("INVALID_ARGUMENTS"));
            };
            let parts: Vec<String> = arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect();
            if parts.len() != arr.len() {
                return error_result("command elements must be strings.", Some("INVALID_ARGUMENTS"));
            }
            let exe = &parts[0];
            if !st.allow_unsafe_shell && !st.safe_executables.contains(exe) {
                return error_result(
                    format!("Executable \"{exe}\" is not in SAFE_EXECUTABLES. Enable ALLOW_UNSAFE_SHELL=1 for trusted sessions."),
                    Some("CAPABILITY_DISABLED"),
                );
            }
            let raw_cwd = args
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| st.allowed_roots[0].display().to_string());
            let work_dir = match ctx.config.resolve_allowed_path(&raw_cwd, true, "read") {
                Ok(p) => p,
                Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
            };
            let timeout_ms = args
                .get("timeoutMs")
                .and_then(|v| v.as_u64())
                .unwrap_or(st.command_timeout_ms)
                .clamp(1000, 120_000);
            let keep_bg = args.get("keep_background").and_then(|v| v.as_bool()).unwrap_or(false);

            let mut cmd = if cfg!(windows) && (exe.to_ascii_lowercase().ends_with(".cmd") || exe.to_ascii_lowercase().ends_with(".bat")) {
                let mut c = Command::new("cmd.exe");
                c.arg("/d").arg("/s").arg("/c").arg(exe).args(&parts[1..]);
                c
            } else {
                let mut c = Command::new(exe);
                c.args(&parts[1..]);
                c
            };
            cmd.current_dir(&work_dir).envs(child_environment(None));
            if keep_bg {
                return match ctx.config.job_manager().spawn_job(cmd, parts.join(" ")) {
                    Ok(payload) => ok_result(payload.to_string(), Some(payload)),
                    Err(msg) => error_result(msg, Some("JOB_LIMIT_REACHED")),
                };
            }

            match spawn_collected(cmd, timeout_ms, st.max_command_output_chars, false).await {
                Ok((exit_code, timed_out, stdout, out_t, stderr, err_t)) => {
                    let mut payload = json!({
                        "command": parts,
                        "cwd": work_dir.display().to_string(),
                        "exitCode": exit_code,
                        "stdout": stdout,
                        "stderr": stderr,
                    });
                    if timed_out { payload["timedOut"] = json!(true); }
                    if out_t || err_t { payload["bufferTruncated"] = json!(true); }
                    ok_result(payload.to_string(), Some(payload))
                }
                Err(err) => {
                    #[cfg(windows)]
                    {
                        if err.to_ascii_lowercase().contains("program not found") && !exe.contains('.') {
                            let cmd_name = format!("{exe}.cmd");
                            if which_exists(&cmd_name) {
                                let mut retry = Command::new("cmd.exe");
                                retry
                                    .arg("/d")
                                    .arg("/s")
                                    .arg("/c")
                                    .arg(&cmd_name)
                                    .args(&parts[1..])
                                    .current_dir(&work_dir)
                                    .envs(child_environment(None));
                                if let Ok((exit_code, timed_out, stdout, out_t, stderr, err_t)) =
                                    spawn_collected(retry, timeout_ms, st.max_command_output_chars, keep_bg).await
                                {
                                    let mut payload = json!({
                                        "command": parts,
                                        "cwd": work_dir.display().to_string(),
                                        "exitCode": exit_code,
                                        "stdout": stdout,
                                        "stderr": stderr,
                                    });
                                    if timed_out { payload["timedOut"] = json!(true); }
                                    if out_t || err_t { payload["bufferTruncated"] = json!(true); }
                                    return ok_result(payload.to_string(), Some(payload));
                                }
                            }
                        }
                    }
                    error_result(err, Some("INTERNAL_ERROR"))
                }
            }
        })
    }
}

struct RunShellTool;
impl ToolHandler for RunShellTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "run_shell",
            "title": "Run shell",
            "description": "Run shell script (pipes/multi-step) or manage background jobs; prefer run_command for simple argv.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "command": { "type": "string", "minLength": 1 },
                    "cwd": { "type": "string" },
                    "workdir": { "type": "string" },
                    "shell": { "type": "string", "enum": ["auto", "pwsh", "powershell", "cmd", "gitbash", "bash", "zsh", "applescript"] },
                    "env": { "type": "object", "additionalProperties": { "type": "string" } },
                    "strict": { "type": "boolean" },
                    "timeoutMs": { "type": "integer", "minimum": 1000, "maximum": 120000 },
                    "keep_background": { "type": "boolean" },
                    "jobAction": { "type": "string", "enum": ["status", "output", "kill", "list"] },
                    "jobId": { "type": "string" },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").and_then(|v| v.as_str());
            let st = ctx.config.snapshot();
            let req_shell = args
                .get("shell")
                .and_then(|v| v.as_str())
                .unwrap_or(&st.default_shell)
                .trim()
                .to_ascii_lowercase();
            let chosen = if req_shell == "auto" {
                resolve_active_shell(&st.default_shell).to_string()
            } else {
                req_shell
            };

            if chosen == "applescript" {
                if let Err(e) = ctx.auth.require_capability("ALLOW_APPLESCRIPT", st.allow_apple_script, pin, &ctx.auth_ctx) {
                    return error_result(e.message, Some(e.code));
                }
                if st.platform != "darwin" {
                    return error_result("AppleScript is only supported on macOS.", Some("INVALID_ARGUMENTS"));
                }
            } else if let Err(e) = ctx.auth.require_capability(
                "ALLOW_SHELL + ALLOW_UNSAFE_SHELL",
                st.allow_shell && st.allow_unsafe_shell,
                pin,
                &ctx.auth_ctx,
            ) {
                return error_result(e.message, Some(e.code));
            }

            if let Some(job_action) = args.get("jobAction").and_then(|v| v.as_str()) {
                let job_id = args.get("jobId").and_then(|v| v.as_str());
                return match ctx.config.job_manager().handle_action(job_action, job_id) {
                    Ok(payload) => ok_result(payload.to_string(), Some(payload)),
                    Err((code, msg)) => error_result(msg, Some(code)),
                };
            }
            let custom_env = match validate_custom_env(args.get("env")) {
                Ok(m) => m,
                Err(msg) => return error_result(msg, Some("INVALID_ARGUMENTS")),
            };
            let raw_cwd = args
                .get("cwd")
                .or_else(|| args.get("workdir"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| st.allowed_roots[0].display().to_string());
            let work_dir = match ctx.config.resolve_allowed_path(&raw_cwd, true, "read") {
                Ok(p) => p,
                Err(e) => return error_result(e.to_string(), Some("PATH_DENIED")),
            };
            let Some(script) = args.get("command").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                return error_result("command is required.", Some("INVALID_ARGUMENTS"));
            };
            let strict = args.get("strict").and_then(|v| v.as_bool()).unwrap_or(true);
            let keep_bg = args.get("keep_background").and_then(|v| v.as_bool()).unwrap_or(false);
            let timeout_ms = args
                .get("timeoutMs")
                .and_then(|v| v.as_u64())
                .unwrap_or(st.command_timeout_ms)
                .clamp(1000, 120_000);

            if ctx.config.shell_pool().is_eligible(&chosen, script, !custom_env.is_empty(), keep_bg) {
                match ctx
                    .config
                    .shell_pool()
                    .exec(&chosen, script, &work_dir, strict, timeout_ms, st.max_command_output_chars)
                    .await
                {
                    Ok(res) => {
                        let mut payload = json!({
                            "shell": chosen,
                            "cwd": work_dir.display().to_string(),
                            "exitCode": res.exit_code,
                            "stdout": res.stdout,
                            "stderr": res.stderr,
                            "pooled": true,
                        });
                        if res.timed_out { payload["timedOut"] = json!(true); }
                        if res.stdout_truncated || res.stderr_truncated { payload["bufferTruncated"] = json!(true); }
                        return ok_result(payload.to_string(), Some(payload));
                    }
                    Err(e) => return error_result(e, Some("INTERNAL_ERROR")),
                }
            }

            let mut cmd = match chosen.as_str() {
                "applescript" => {
                    let mut c = Command::new("/usr/bin/osascript");
                    c.arg("-e").arg(script);
                    c
                }
                "pwsh" => {
                    if !cfg!(windows) {
                        return error_result("Shell \"pwsh\" is only supported on Windows.", Some("INVALID_ARGUMENTS"));
                    }
                    let wrapped = if strict {
                        format!("$ErrorActionPreference='Stop'; {script}")
                    } else {
                        script.to_string()
                    };
                    let mut c = Command::new("pwsh.exe");
                    c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", &wrapped]);
                    c
                }
                "powershell" => {
                    if !cfg!(windows) {
                        return error_result("Shell \"powershell\" is only supported on Windows.", Some("INVALID_ARGUMENTS"));
                    }
                    let wrapped = if strict {
                        format!("$ErrorActionPreference='Stop'; {script}")
                    } else {
                        script.to_string()
                    };
                    let mut c = Command::new("powershell.exe");
                    c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", &wrapped]);
                    c
                }
                "cmd" => {
                    if !cfg!(windows) {
                        return error_result("Shell \"cmd\" is only supported on Windows.", Some("INVALID_ARGUMENTS"));
                    }
                    let mut c = Command::new("cmd.exe");
                    c.args(["/d", "/s", "/c", script]);
                    c
                }
                "gitbash" => {
                    if !cfg!(windows) {
                        return error_result("Shell \"gitbash\" is only supported on Windows.", Some("INVALID_ARGUMENTS"));
                    }
                    let mut c = Command::new("bash.exe");
                    let flag = if strict { "-euo" } else { "-c" };
                    if strict {
                        c.args(["-euo", "pipefail", "-c", script]);
                    } else {
                        c.args([flag, script]);
                    }
                    c
                }
                "zsh" => {
                    if cfg!(windows) {
                        return error_result("Shell \"zsh\" is only supported on macOS/Linux.", Some("INVALID_ARGUMENTS"));
                    }
                    let mut c = Command::new("zsh");
                    if strict {
                        c.args(["-euo", "pipefail", "-c", script]);
                    } else {
                        c.args(["-c", script]);
                    }
                    c
                }
                _ => {
                    let mut c = Command::new("bash");
                    if strict {
                        c.args(["-euo", "pipefail", "-c", script]);
                    } else {
                        c.args(["-c", script]);
                    }
                    c
                }
            };
            let mut env = child_environment(None);
            for (k, v) in custom_env {
                env.insert(k, v);
            }
            cmd.current_dir(&work_dir).envs(env);
            if keep_bg {
                let label: String = script.chars().take(80).collect();
                return match ctx.config.job_manager().spawn_job(cmd, label) {
                    Ok(payload) => ok_result(payload.to_string(), Some(payload)),
                    Err(msg) => error_result(msg, Some("JOB_LIMIT_REACHED")),
                };
            }

            match spawn_collected(cmd, timeout_ms, st.max_command_output_chars, false).await {
                Ok((exit_code, timed_out, stdout, out_t, stderr, err_t)) => {
                    let mut payload = json!({
                        "shell": chosen,
                        "cwd": work_dir.display().to_string(),
                        "exitCode": exit_code,
                        "stdout": stdout,
                        "stderr": stderr,
                    });
                    if timed_out { payload["timedOut"] = json!(true); }
                    if out_t || err_t { payload["bufferTruncated"] = json!(true); }
                    ok_result(payload.to_string(), Some(payload))
                }
                Err(e) => error_result(e, Some("INTERNAL_ERROR")),
            }
        })
    }
}

pub fn build_system_tools() -> Vec<Arc<dyn ToolHandler>> {
    vec![
        Arc::new(ComputerStatusTool),
        Arc::new(HostMcpInfoTool),
        Arc::new(RunCommandTool),
        Arc::new(RunShellTool),
    ]
}
