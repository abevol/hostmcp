use crate::core::config::child_environment;
use crate::mcp::protocol::{error_result, ok_result};
use crate::tools::{ToolContext, ToolFuture, ToolHandler};
use regex::Regex;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;

const MAX_DIAGNOSTICS: usize = 200;

struct CodeDiagnosticsTool;

async fn exec_diag(bin: &str, args: &[&str], cwd: &Path, timeout_ms: u64) -> Result<(i32, String, String, bool), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(cwd)
        .envs(child_environment(None))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);

    let child = cmd.spawn().map_err(|e| e.to_string())?;
    match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait_with_output()).await {
        Ok(Ok(out)) => Ok((
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
            false,
        )),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Ok((124, String::new(), String::new(), true)),
    }
}

fn parse_tsc(stdout: &str) -> Vec<Value> {
    let re = Regex::new(r"(?m)^(.+?)\((\d+),(\d+)\):\s+(error|warning)\s+([^:\s]+):\s+(.*)$").unwrap();
    re.captures_iter(stdout)
        .map(|c| {
            json!({
                "file": &c[1],
                "line": c[2].parse::<u64>().unwrap_or(1),
                "column": c[3].parse::<u64>().unwrap_or(1),
                "severity": &c[4],
                "code": &c[5],
                "message": &c[6],
                "source": "tsc"
            })
        })
        .collect()
}

fn parse_eslint(stdout: &str) -> Result<Vec<Value>, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| format!("ESLint JSON parse failed: {e}"))?;
    let arr = val.as_array().ok_or_else(|| "ESLint output is not a JSON array.".to_string())?;
    let mut out = Vec::new();
    for entry in arr {
        let file = entry.get("filePath").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(msgs) = entry.get("messages").and_then(|v| v.as_array()) {
            for m in msgs {
                out.push(json!({
                    "file": file,
                    "line": m.get("line").and_then(|v| v.as_u64()).unwrap_or(1),
                    "column": m.get("column").and_then(|v| v.as_u64()).unwrap_or(1),
                    "severity": if m.get("severity").and_then(|v| v.as_u64()) == Some(2) { "error" } else { "warning" },
                    "code": m.get("ruleId").and_then(|v| v.as_str()).unwrap_or(""),
                    "message": m.get("message").and_then(|v| v.as_str()).unwrap_or(""),
                    "source": "eslint"
                }));
            }
        }
    }
    Ok(out)
}

fn parse_ruff(stdout: &str) -> Result<Vec<Value>, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| format!("Ruff JSON parse failed: {e}"))?;
    let arr = val.as_array().ok_or_else(|| "Ruff output is not a JSON array.".to_string())?;
    let mut out = Vec::new();
    for item in arr {
        let code = item.get("code").and_then(|v| v.as_str()).unwrap_or("");
        out.push(json!({
            "file": item.get("filename").and_then(|v| v.as_str()).unwrap_or(""),
            "line": item.get("location").and_then(|l| l.get("row")).and_then(|v| v.as_u64()).unwrap_or(1),
            "column": item.get("location").and_then(|l| l.get("column")).and_then(|v| v.as_u64()).unwrap_or(1),
            "severity": if code.starts_with('E') { "error" } else { "warning" },
            "code": code,
            "message": item.get("message").and_then(|v| v.as_str()).unwrap_or(""),
            "source": "ruff"
        }));
    }
    Ok(out)
}

impl ToolHandler for CodeDiagnosticsTool {
    fn descriptor(&self) -> Value {
        json!({
            "name": "code_diagnostics",
            "title": "Code diagnostics",
            "description": "Run project-local tsc, ESLint, and ruff diagnostics.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false,
                "idempotentHint": false
            },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string" },
                    "timeoutMs": { "type": "integer", "minimum": 1000, "maximum": 120000 },
                    "control_pin": { "type": "string" }
                }
            }
        })
    }

    fn call<'a>(&'a self, args: Value, ctx: &'a ToolContext) -> ToolFuture<'a> {
        Box::pin(async move {
            let pin = args.get("control_pin").and_then(|v| v.as_str());
            let allow_shell = ctx.config.snapshot().allow_shell;
            if let Err(err) = ctx.auth.require_capability("ALLOW_SHELL", allow_shell, pin, &ctx.auth_ctx) {
                return error_result(err.message, Some(err.code));
            }
            let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let project_path = match ctx.config.resolve_allowed_path(raw_path, true, "read") {
                Ok(p) => p,
                Err(err) => return error_result(err.to_string(), Some("PATH_DENIED")),
            };
            let timeout_ms = args
                .get("timeoutMs")
                .and_then(|v| v.as_u64())
                .unwrap_or(60_000)
                .clamp(1000, 120_000);

            let mut checks = Vec::new();
            let mut diagnostics = Vec::new();
            let mut total_findings = 0usize;

            let tsc_bin = project_path.join("node_modules").join("typescript").join("bin").join("tsc");
            if project_path.join("package.json").exists() && tsc_bin.exists() {
                let tsc_str = tsc_bin.display().to_string();
                match exec_diag("node", &[&tsc_str, "--noEmit", "--pretty", "false"], &project_path, timeout_ms).await {
                    Ok((_, _, _, true)) => checks.push(json!({ "name": "tsc", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") })),
                    Ok((code, stdout, stderr, false)) => {
                        let parsed = parse_tsc(&stdout);
                        if code != 0 && parsed.is_empty() && stdout.trim().is_empty() && !stderr.trim().is_empty() {
                            checks.push(json!({ "name": "tsc", "ran": false, "detail": stderr.trim().chars().take(400).collect::<String>() }));
                        } else {
                            total_findings += parsed.len();
                            checks.push(json!({ "name": "tsc", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }));
                            for item in parsed {
                                if diagnostics.len() >= MAX_DIAGNOSTICS { break; }
                                diagnostics.push(item);
                            }
                        }
                    }
                    Err(e) => checks.push(json!({ "name": "tsc", "ran": false, "detail": e })),
                }
            } else {
                checks.push(json!({ "name": "tsc", "ran": false, "detail": "TypeScript not installed in this project." }));
            }

            let eslint_bin = project_path.join("node_modules").join("eslint").join("bin").join("eslint.js");
            if eslint_bin.exists() {
                let es_str = eslint_bin.display().to_string();
                match exec_diag("node", &[&es_str, "-f", "json", "."], &project_path, timeout_ms).await {
                    Ok((_, _, _, true)) => checks.push(json!({ "name": "eslint", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") })),
                    Ok((code, stdout, stderr, false)) => match parse_eslint(&stdout) {
                        Ok(parsed) => {
                            total_findings += parsed.len();
                            checks.push(json!({ "name": "eslint", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }));
                            for item in parsed {
                                if diagnostics.len() >= MAX_DIAGNOSTICS { break; }
                                diagnostics.push(item);
                            }
                        }
                        Err(e) => {
                            let detail = if stderr.trim().is_empty() { e } else { stderr.trim().chars().take(400).collect() };
                            checks.push(json!({ "name": "eslint", "ran": false, "detail": detail }));
                        }
                    },
                    Err(e) => checks.push(json!({ "name": "eslint", "ran": false, "detail": e })),
                }
            } else {
                checks.push(json!({ "name": "eslint", "ran": false, "detail": "ESLint not installed in this project." }));
            }

            let has_ruff = project_path.join("ruff.toml").exists()
                || project_path.join(".ruff.toml").exists()
                || project_path.join("pyproject.toml").exists();
            if has_ruff {
                let py_bin = if cfg!(windows) { "python" } else { "python3" };
                match exec_diag(py_bin, &["-m", "ruff", "check", "--output-format", "json", "."], &project_path, timeout_ms).await {
                    Ok((_, _, _, true)) => checks.push(json!({ "name": "ruff", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") })),
                    Ok((code, stdout, stderr, false)) => match parse_ruff(&stdout) {
                        Ok(parsed) => {
                            total_findings += parsed.len();
                            checks.push(json!({ "name": "ruff", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }));
                            for item in parsed {
                                if diagnostics.len() >= MAX_DIAGNOSTICS { break; }
                                diagnostics.push(item);
                            }
                        }
                        Err(e) => {
                            let detail = if stderr.trim().is_empty() { e } else { stderr.trim().chars().take(400).collect() };
                            checks.push(json!({ "name": "ruff", "ran": false, "detail": detail }));
                        }
                    },
                    Err(e) => checks.push(json!({ "name": "ruff", "ran": false, "detail": e })),
                }
            } else {
                checks.push(json!({ "name": "ruff", "ran": false, "detail": "No ruff.toml or pyproject.toml found." }));
            }

            let omitted = total_findings.saturating_sub(diagnostics.len());
            let payload = json!({
                "path": project_path.display().to_string(),
                "checks": checks,
                "diagnostics": diagnostics,
                "totalFindings": total_findings,
                "omittedCount": omitted,
                "truncated": total_findings > MAX_DIAGNOSTICS,
            });
            ok_result(payload.to_string(), Some(payload))
        })
    }
}

pub fn build_diagnostics_tools() -> Vec<Arc<dyn ToolHandler>> {
    vec![Arc::new(CodeDiagnosticsTool)]
}
