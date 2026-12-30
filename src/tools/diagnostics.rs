use crate::core::config::child_environment;
use crate::mcp::protocol::{error_result, ok_result};
use crate::tools::{ToolContext, ToolFuture, ToolHandler};
use regex::Regex;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, OnceLock};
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
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?m)^(.+?)\((\d+),(\d+)\):\s+(error|warning)\s+([^:\s]+):\s+(.*)$").unwrap()
    });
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

fn parse_cargo(stdout: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if v.get("reason").and_then(|r| r.as_str()) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = v.get("message") else { continue };
        let level = msg.get("level").and_then(|l| l.as_str()).unwrap_or("warning");
        if level != "error" && level != "warning" {
            continue;
        }
        let span = msg.get("spans").and_then(|s| s.as_array()).and_then(|a| a.iter().find(|s| s.get("is_primary").and_then(|p| p.as_bool()) == Some(true)).or_else(|| a.first()));
        let (file, line_no, col_no) = match span {
            Some(sp) => (
                sp.get("file_name").and_then(|x| x.as_str()).unwrap_or(""),
                sp.get("line_start").and_then(|x| x.as_u64()).unwrap_or(1),
                sp.get("column_start").and_then(|x| x.as_u64()).unwrap_or(1),
            ),
            None => ("", 1, 1),
        };
        let code = msg.get("code").and_then(|c| c.get("code")).and_then(|c| c.as_str()).unwrap_or("");
        out.push(json!({
            "file": file,
            "line": line_no,
            "column": col_no,
            "severity": level,
            "code": code,
            "message": msg.get("message").and_then(|m| m.as_str()).unwrap_or(""),
            "source": "cargo",
        }));
    }
    out
}

fn parse_go_vet(stderr: &str) -> Vec<Value> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?m)^(.+?\.go):(\d+):(\d+):\s+(.*)$").unwrap());
    re.captures_iter(stderr)
        .map(|c| {
            json!({
                "file": &c[1],
                "line": c[2].parse::<u64>().unwrap_or(1),
                "column": c[3].parse::<u64>().unwrap_or(1),
                "severity": "warning",
                "code": "govet",
                "message": &c[4],
                "source": "go",
            })
        })
        .collect()
}

fn parse_biome(stdout: &str) -> Result<Vec<Value>, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| format!("Biome JSON parse failed: {e}"))?;
    let mut out = Vec::new();
    if let Some(arr) = val.get("diagnostics").and_then(|d| d.as_array()) {
        for item in arr {
            let sev = item.get("severity").and_then(|s| s.as_str()).unwrap_or("warning");
            let loc = item.get("location");
            let file = loc.and_then(|l| l.get("path")).and_then(|p| p.get("file")).and_then(|f| f.as_str()).unwrap_or("");
            out.push(json!({
                "file": file,
                "line": 1,
                "column": 1,
                "severity": if sev == "error" || sev == "fatal" { "error" } else { "warning" },
                "code": item.get("category").and_then(|c| c.as_str()).unwrap_or(""),
                "message": item.get("description").or_else(|| item.get("message")).and_then(|m| m.as_str()).unwrap_or(""),
                "source": "biome",
            }));
        }
    }
    Ok(out)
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
            "description": "Run local diagnostics concurrently (tsc, ESLint, ruff, cargo, go vet, Biome).",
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
            let run_tsc = project_path.join("package.json").exists() && tsc_bin.exists();
            let eslint_bin = project_path.join("node_modules").join("eslint").join("bin").join("eslint.js");
            let run_eslint = eslint_bin.exists();
            let run_ruff = project_path.join("ruff.toml").exists()
                || project_path.join(".ruff.toml").exists()
                || project_path.join("pyproject.toml").exists();
            let run_cargo = project_path.join("Cargo.toml").exists();
            let run_go = project_path.join("go.mod").exists();
            let run_biome = project_path.join("biome.json").exists() || project_path.join("biome.jsonc").exists();

            let tsc_fut = async {
                if !run_tsc {
                    return (json!({ "name": "tsc", "ran": false, "detail": "TypeScript not installed in this project." }), Vec::new());
                }
                let tsc_str = tsc_bin.display().to_string();
                match exec_diag("node", &[&tsc_str, "--noEmit", "--pretty", "false"], &project_path, timeout_ms).await {
                    Ok((_, _, _, true)) => (json!({ "name": "tsc", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") }), Vec::new()),
                    Ok((code, stdout, stderr, false)) => {
                        let parsed = parse_tsc(&stdout);
                        if code != 0 && parsed.is_empty() && stdout.trim().is_empty() && !stderr.trim().is_empty() {
                            (json!({ "name": "tsc", "ran": false, "detail": stderr.trim().chars().take(400).collect::<String>() }), Vec::new())
                        } else {
                            (json!({ "name": "tsc", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }), parsed)
                        }
                    }
                    Err(e) => (json!({ "name": "tsc", "ran": false, "detail": e }), Vec::new()),
                }
            };
            let eslint_fut = async {
                if !run_eslint {
                    return (json!({ "name": "eslint", "ran": false, "detail": "ESLint not installed in this project." }), Vec::new());
                }
                let es_str = eslint_bin.display().to_string();
                match exec_diag("node", &[&es_str, "-f", "json", "."], &project_path, timeout_ms).await {
                    Ok((_, _, _, true)) => (json!({ "name": "eslint", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") }), Vec::new()),
                    Ok((code, stdout, stderr, false)) => match parse_eslint(&stdout) {
                        Ok(parsed) => (json!({ "name": "eslint", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }), parsed),
                        Err(e) => {
                            let detail = if stderr.trim().is_empty() { e } else { stderr.trim().chars().take(400).collect() };
                            (json!({ "name": "eslint", "ran": false, "detail": detail }), Vec::new())
                        }
                    },
                    Err(e) => (json!({ "name": "eslint", "ran": false, "detail": e }), Vec::new()),
                }
            };
            let ruff_fut = async {
                if !run_ruff {
                    return (json!({ "name": "ruff", "ran": false, "detail": "No ruff.toml or pyproject.toml found." }), Vec::new());
                }
                let py_bin = if cfg!(windows) { "python" } else { "python3" };
                match exec_diag(py_bin, &["-m", "ruff", "check", "--output-format", "json", "."], &project_path, timeout_ms).await {
                    Ok((_, _, _, true)) => (json!({ "name": "ruff", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") }), Vec::new()),
                    Ok((code, stdout, stderr, false)) => match parse_ruff(&stdout) {
                        Ok(parsed) => (json!({ "name": "ruff", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }), parsed),
                        Err(e) => {
                            let detail = if stderr.trim().is_empty() { e } else { stderr.trim().chars().take(400).collect() };
                            (json!({ "name": "ruff", "ran": false, "detail": detail }), Vec::new())
                        }
                    },
                    Err(e) => (json!({ "name": "ruff", "ran": false, "detail": e }), Vec::new()),
                }
            };
            let cargo_fut = async {
                if !run_cargo {
                    return None;
                }
                Some(match exec_diag("cargo", &["check", "--message-format=json", "--quiet"], &project_path, timeout_ms).await {
                    Ok((_, _, _, true)) => (json!({ "name": "cargo", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") }), Vec::new()),
                    Ok((code, stdout, stderr, false)) => {
                        let parsed = parse_cargo(&stdout);
                        if code != 0 && parsed.is_empty() && stdout.trim().is_empty() && !stderr.trim().is_empty() {
                            (json!({ "name": "cargo", "ran": false, "detail": stderr.trim().chars().take(400).collect::<String>() }), Vec::new())
                        } else {
                            (json!({ "name": "cargo", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }), parsed)
                        }
                    }
                    Err(e) => (json!({ "name": "cargo", "ran": false, "detail": e }), Vec::new()),
                })
            };
            let go_fut = async {
                if !run_go {
                    return None;
                }
                Some(match exec_diag("go", &["vet", "./..."], &project_path, timeout_ms).await {
                    Ok((_, _, _, true)) => (json!({ "name": "go", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") }), Vec::new()),
                    Ok((code, _stdout, stderr, false)) => {
                        let parsed = parse_go_vet(&stderr);
                        (json!({ "name": "go", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }), parsed)
                    }
                    Err(e) => (json!({ "name": "go", "ran": false, "detail": e }), Vec::new()),
                })
            };
            let biome_fut = async {
                if !run_biome {
                    return None;
                }
                let local_biome = project_path.join("node_modules").join("@biomejs").join("biome").join("bin").join("biome");
                let res = if local_biome.exists() {
                    let b = local_biome.display().to_string();
                    exec_diag("node", &[&b, "check", "--reporter=json", "."], &project_path, timeout_ms).await
                } else {
                    exec_diag("biome", &["check", "--reporter=json", "."], &project_path, timeout_ms).await
                };
                Some(match res {
                    Ok((_, _, _, true)) => (json!({ "name": "biome", "ran": false, "detail": format!("Timed out after {timeout_ms}ms") }), Vec::new()),
                    Ok((code, stdout, stderr, false)) => match parse_biome(&stdout) {
                        Ok(parsed) => (json!({ "name": "biome", "ran": true, "detail": format!("{} finding(s), exit code {code}", parsed.len()) }), parsed),
                        Err(e) => {
                            let detail = if stderr.trim().is_empty() { e } else { stderr.trim().chars().take(400).collect() };
                            (json!({ "name": "biome", "ran": false, "detail": detail }), Vec::new())
                        }
                    },
                    Err(e) => (json!({ "name": "biome", "ran": false, "detail": e }), Vec::new()),
                })
            };

            let (tsc_res, es_res, ruff_res, cargo_res, go_res, biome_res) =
                tokio::join!(tsc_fut, eslint_fut, ruff_fut, cargo_fut, go_fut, biome_fut);
            let mut pairs = vec![tsc_res, es_res, ruff_res];
            if let Some(p) = cargo_res { pairs.push(p); }
            if let Some(p) = go_res { pairs.push(p); }
            if let Some(p) = biome_res { pairs.push(p); }
            for (chk, parsed) in pairs {
                total_findings += parsed.len();
                checks.push(chk);
                for item in parsed {
                    if diagnostics.len() >= MAX_DIAGNOSTICS { break; }
                    diagnostics.push(item);
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tsc_cargo_go_and_biome() {
        let tsc = parse_tsc("src/a.ts(3,5): error TS2322: Type mismatch");
        assert_eq!(tsc.len(), 1);
        assert_eq!(tsc[0]["source"], "tsc");
        assert_eq!(tsc[0]["code"], "TS2322");

        let cargo_line = r#"{"reason":"compiler-message","message":{"level":"error","message":"cannot find x","code":{"code":"E0425"},"spans":[{"file_name":"src/lib.rs","line_start":12,"column_start":4,"is_primary":true}]}}"#;
        let cargo = parse_cargo(cargo_line);
        assert_eq!(cargo.len(), 1);
        assert_eq!(cargo[0]["source"], "cargo");
        assert_eq!(cargo[0]["code"], "E0425");
        assert_eq!(cargo[0]["line"], 12);

        let go = parse_go_vet("main.go:8:2: unreachable code");
        assert_eq!(go.len(), 1);
        assert_eq!(go[0]["source"], "go");
        assert_eq!(go[0]["line"], 8);

        let biome = parse_biome(r#"{"diagnostics":[{"severity":"error","category":"lint/style","description":"bad","location":{"path":{"file":"a.js"}}}]}"#).unwrap();
        assert_eq!(biome.len(), 1);
        assert_eq!(biome[0]["source"], "biome");
        assert_eq!(biome[0]["file"], "a.js");
    }
}
