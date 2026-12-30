use crate::cli::daemon::{local_admin_request, query_running_state_sync};
use crate::core::config::resolve_profile_home;
use crate::core::coord::{is_pid_alive, resolve_coord_dir, ActiveInstanceRecord};
use crate::core::logging::{read_json_file, write_bytes_atomic};
use crate::core::types::{CliLang, PidRecord, ProfileSlug, SavedCliConfig};
use crate::tools::system::which_exists;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn collect_instances() -> Vec<Value> {
    let mut seen_pids = BTreeSet::new();
    let mut items = Vec::new();

    // 1. Profile cli.pid.json files (default + profiles/*)
    let home_root = dirs::home_dir().unwrap_or_else(std::env::temp_dir).join(".hostmcp");
    let mut pid_files = vec![("default".to_string(), home_root.join("cli.pid.json"))];
    if let Ok(rd) = fs::read_dir(home_root.join("profiles")) {
        for entry in rd.flatten() {
            let p = entry.path().join("cli.pid.json");
            if p.is_file() {
                let slug = entry.file_name().to_string_lossy().into_owned();
                pid_files.push((slug, p));
            }
        }
    }
    for (profile_name, pf) in pid_files {
        let Ok(Some(rec)) = read_json_file::<PidRecord>(&pf) else { continue };
        let alive = is_pid_alive(rec.pid);
        let healthy = alive
            && local_admin_request(rec.port, "GET", "/__local_admin/ping", &rec.key, None, 500)
                .is_some_and(|(s, _)| (200..300).contains(&s));
        seen_pids.insert(rec.pid);
        items.push(json!({
            "profile": profile_name,
            "pid": rec.pid,
            "port": rec.port,
            "provider": rec.provider,
            "url": rec.url,
            "alive": alive,
            "healthy": healthy,
            "source": pf.display().to_string(),
        }));
    }

    // 2. Coord active instance records
    let inst_dir = resolve_coord_dir().join("instances");
    if let Ok(rd) = fs::read_dir(inst_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(Some(rec)) = read_json_file::<ActiveInstanceRecord>(&p) else { continue };
            if seen_pids.contains(&rec.pid) {
                continue;
            }
            let alive = is_pid_alive(rec.pid);
            seen_pids.insert(rec.pid);
            items.push(json!({
                "profile": rec.instance_id,
                "pid": rec.pid,
                "port": rec.port,
                "provider": rec.provider,
                "url": rec.public_origin,
                "alive": alive,
                "healthy": alive,
                "source": p.display().to_string(),
            }));
        }
    }

    items
}

pub fn cmd_ps(json_out: bool, lang: CliLang) -> Result<(), String> {
    let items = collect_instances();
    if json_out {
        println!("{}", json!({ "ok": true, "count": items.len(), "instances": items }));
        return Ok(());
    }
    if items.is_empty() {
        println!("{}", lang.t("No HostMCP instances found.", "未发现 HostMCP 实例。", "HostMCP インスタンスはありません。"));
        return Ok(());
    }
    println!("{:<14} {:<8} {:<7} {:<10} {:<16} URL", "PROFILE", "PID", "PORT", "STATE", "PROVIDER");
    for it in items {
        let state = if it["healthy"] == true {
            "healthy"
        } else if it["alive"] == true {
            "alive"
        } else {
            "stale"
        };
        println!(
            "{:<14} {:<8} {:<7} {:<10} {:<16} {}",
            it["profile"].as_str().unwrap_or("-"),
            it["pid"].as_u64().unwrap_or(0),
            it["port"].as_u64().unwrap_or(0),
            state,
            it["provider"].as_str().unwrap_or("-"),
            it["url"].as_str().unwrap_or("-"),
        );
    }
    Ok(())
}

pub fn cmd_doctor(json_out: bool, lang: CliLang) -> Result<(), String> {
    let mut checks = Vec::new();
    let exe_path = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "unknown".into());
    checks.push(json!({
        "name": "binary",
        "ok": true,
        "detail": format!("hostmcp {} ({exe_path})", env!("CARGO_PKG_VERSION")),
    }));

    let home = resolve_profile_home(&ProfileSlug::default());
    let writable = fs::create_dir_all(&home)
        .and_then(|_| {
            let probe = home.join(".doctor-write-test");
            fs::write(&probe, b"ok")?;
            fs::remove_file(&probe)
        })
        .is_ok();
    checks.push(json!({
        "name": "runtime_dir",
        "ok": writable,
        "detail": home.display().to_string(),
        "fix": if writable { Value::Null } else { json!("Check directory permissions for ~/.hostmcp or set HOSTMCP_RUNTIME_DIR.") },
    }));

    let stale_pids: Vec<String> = collect_instances()
        .into_iter()
        .filter(|it| it["alive"] != true)
        .map(|it| format!("PID {} ({})", it["pid"], it["source"].as_str().unwrap_or("")))
        .collect();
    checks.push(json!({
        "name": "stale_pids",
        "ok": stale_pids.is_empty(),
        "detail": if stale_pids.is_empty() { "none".into() } else { stale_pids.join(", ") },
        "fix": if stale_pids.is_empty() { Value::Null } else { json!("Run `hostmcp stop` or remove stale cli.pid.json files.") },
    }));

    let port_8787_free = TcpListener::bind("127.0.0.1:8787").is_ok();
    checks.push(json!({
        "name": "port_8787",
        "ok": port_8787_free,
        "detail": if port_8787_free { "available" } else { "in use" },
        "fix": if port_8787_free { Value::Null } else { json!("Run `hostmcp ps` or pass `--port <N>` when starting.") },
    }));

    let tools: &[&str] = if cfg!(windows) {
        &["cloudflared.exe", "tailscale.exe", "frpc.exe", "pwsh.exe", "powershell.exe", "rg.exe"]
    } else {
        &["cloudflared", "tailscale", "frpc", "pwsh", "bash", "rg"]
    };
    for tool in tools {
        let found = which_exists(tool);
        checks.push(json!({
            "name": format!("bin:{tool}"),
            "ok": found,
            "optional": true,
            "detail": if found { "found" } else { "not on PATH" },
        }));
    }

    let ev_addr = SocketAddr::from(([127, 0, 0, 1], 54321));
    let ev_ok = TcpStream::connect_timeout(&ev_addr, Duration::from_millis(100)).is_ok();
    checks.push(json!({
        "name": "everything_http_54321",
        "ok": ev_ok,
        "optional": true,
        "detail": if ev_ok { "listening" } else { "not listening (falls back to built-in index)" },
    }));

    let all_required_ok = checks
        .iter()
        .all(|c| c["optional"] == true || c["ok"] == true);

    if json_out {
        println!("{}", json!({ "ok": all_required_ok, "checks": checks }));
        return Ok(());
    }
    println!("{}", lang.t("HostMCP Doctor", "HostMCP 环境体检", "HostMCP 診断"));
    for c in checks {
        let tag = if c["ok"] == true {
            "OK  "
        } else if c["optional"] == true {
            "INFO"
        } else {
            "FAIL"
        };
        println!("  [{tag}] {:<24} {}", c["name"].as_str().unwrap_or(""), c["detail"].as_str().unwrap_or(""));
        if let Some(fix) = c.get("fix").and_then(|v| v.as_str()) {
            println!("         fix: {fix}");
        }
    }
    Ok(())
}

fn default_connect_path(target: &str) -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    match target {
        "claude-desktop" => {
            if cfg!(windows) {
                appdata.map(|d| d.join("Claude").join("claude_desktop_config.json"))
            } else if cfg!(target_os = "macos") {
                Some(home.join("Library/Application Support/Claude/claude_desktop_config.json"))
            } else {
                Some(home.join(".config/Claude/claude_desktop_config.json"))
            }
        }
        "claude-code" => Some(home.join(".claude.json")),
        "cursor" => Some(home.join(".cursor/mcp.json")),
        "codex" => Some(home.join(".codex/config.toml")),
        "vscode" => {
            if cfg!(windows) {
                appdata.map(|d| d.join("Code/User/mcp.json"))
            } else if cfg!(target_os = "macos") {
                Some(home.join("Library/Application Support/Code/User/mcp.json"))
            } else {
                Some(home.join(".config/Code/User/mcp.json"))
            }
        }
        "windsurf" => Some(home.join(".codeium/windsurf/mcp_config.json")),
        "antigravity" => Some(home.join(".gemini/antigravity/mcp_config.json")),
        "gemini-cli" => Some(home.join(".gemini/settings.json")),
        _ => None,
    }
}

pub fn apply_connect_to_path(
    target: &str,
    config_path: &Path,
    server_name: &str,
    entry_value: &Value,
) -> Result<Value, String> {
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create config directory \"{}\".\nCause: {e}\nNext: check write permissions or use `hostmcp connect print`.",
                parent.display()
            )
        })?;
    }
    let backup_path = if config_path.exists() {
        let bak = PathBuf::from(format!("{}.bak", config_path.display()));
        fs::copy(config_path, &bak).map_err(|e| format!("Backup failed: {e}"))?;
        Some(bak.display().to_string())
    } else {
        None
    };

    if target == "codex" {
        let existing = fs::read_to_string(config_path).unwrap_or_default();
        let header = format!("[mcp_servers.{server_name}]");
        let mut kept = Vec::new();
        let mut skipping = false;
        for line in existing.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                skipping = trimmed == header;
            }
            if !skipping {
                kept.push(line);
            }
        }
        let mut out = kept.join("\n");
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&header);
        out.push('\n');
        if let Some(url) = entry_value.get("url").and_then(|v| v.as_str()) {
            out.push_str(&format!("url = \"{url}\"\n"));
        } else if let Some(cmd) = entry_value.get("command").and_then(|v| v.as_str()) {
            let args: Vec<String> = entry_value
                .get("args")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| format!("\"{}\"", s.replace('\\', "\\\\")))).collect())
                .unwrap_or_default();
            out.push_str(&format!("command = \"{}\"\nargs = [{}]\n", cmd.replace('\\', "\\\\"), args.join(", ")));
        }
        write_bytes_atomic(config_path, out.as_bytes()).map_err(|e| e.to_string())?;
    } else {
        let top_key = if target == "vscode" { "servers" } else { "mcpServers" };
        let mut root: Value = if config_path.exists() {
            let txt = fs::read_to_string(config_path).map_err(|e| e.to_string())?;
            if txt.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&txt).map_err(|e| {
                    format!(
                        "Existing config \"{}\" is not valid JSON.\nCause: {e}\nNext: fix the file or run `hostmcp connect print` and merge manually.",
                        config_path.display()
                    )
                })?
            }
        } else {
            json!({})
        };
        let obj = root.as_object_mut().ok_or_else(|| "Existing JSON config root is not an object.".to_string())?;
        let servers = obj.entry(top_key.to_string()).or_insert_with(|| json!({}));
        let srv_obj = servers.as_object_mut().ok_or_else(|| format!("\"{top_key}\" in config is not a JSON object."))?;
        srv_obj.insert(server_name.to_string(), entry_value.clone());
        let serialized = serde_json::to_vec_pretty(&root).map_err(|e| e.to_string())?;
        write_bytes_atomic(config_path, &serialized).map_err(|e| e.to_string())?;
    }

    Ok(json!({
        "ok": true,
        "applied": true,
        "target": target,
        "serverName": server_name,
        "path": config_path.display().to_string(),
        "backup": backup_path,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_connect(
    target_opt: Option<&str>,
    apply: bool,
    stdio: bool,
    name: &str,
    profile: &ProfileSlug,
    json_out: bool,
    _lang: CliLang,
) -> Result<(), String> {
    let target = target_opt.unwrap_or("print").trim().to_ascii_lowercase();
    let valid = ["claude-desktop", "claude-code", "cursor", "codex", "vscode", "windsurf", "antigravity", "gemini-cli", "print"];
    if !valid.contains(&target.as_str()) {
        return Err(format!(
            "Unsupported connect target \"{target}\".\nCause: expected one of {}.\nNext: run `hostmcp connect print` or pick a supported client.",
            valid.join(", ")
        ));
    }

    let entry = if stdio {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut args = vec!["stdio".to_string()];
        if !profile.is_empty() {
            args.push("--profile".into());
            args.push(profile.as_str().to_string());
        }
        json!({ "command": exe.display().to_string(), "args": args })
    } else if let Some(inst) = query_running_state_sync(profile) {
        if target == "vscode" {
            json!({ "type": "http", "url": inst.url })
        } else if target == "antigravity" || target == "cursor" || target == "windsurf" || target == "claude-desktop" {
            json!({ "url": inst.url, "serverUrl": inst.url })
        } else {
            json!({ "url": inst.url })
        }
    } else {
        let saved_path = resolve_profile_home(profile).join("cli.json");
        let saved = read_json_file::<SavedCliConfig>(&saved_path)
            .ok()
            .flatten()
            .ok_or_else(|| {
                "No running HostMCP instance or saved config found.\nCause: neither a live daemon nor cli.json exists for this profile.\nNext: run `hostmcp start --local-only --daemon` or pass `--stdio`.".to_string()
            })?;
        let url = format!("http://127.0.0.1:{}/mcp", saved.port);
        json!({ "url": url })
    };

    if target == "print" || !apply {
        let target_path = default_connect_path(&target).map(|p| p.display().to_string());
        let top_key = if target == "vscode" { "servers" } else { "mcpServers" };
        let snippet = json!({ top_key: { name: entry } });
        if json_out {
            println!("{}", json!({
                "ok": true,
                "applied": false,
                "dryRun": true,
                "target": target,
                "path": target_path,
                "serverName": name,
                "snippet": snippet,
            }));
        } else {
            if let Some(p) = target_path {
                println!("Target: {p} (dry-run; add --apply to write with .bak backup)");
            }
            println!("{}", serde_json::to_string_pretty(&snippet).unwrap_or_default());
        }
        return Ok(());
    }

    let cfg_path = default_connect_path(&target).ok_or_else(|| {
        format!("Could not determine config path for target \"{target}\".\nCause: home directory unavailable.\nNext: run `hostmcp connect print`.")
    })?;
    let res = apply_connect_to_path(&target, &cfg_path, name, &entry)?;
    if json_out {
        println!("{res}");
    } else {
        println!("Configured {target} ({}) at {}", name, res["path"].as_str().unwrap_or(""));
        if let Some(bak) = res.get("backup").and_then(|v| v.as_str()) {
            println!("Backup: {bak}");
        }
    }
    Ok(())
}

fn tail_file(path: &Path, lines: usize, follow: bool) -> Result<(), String> {
    if !path.exists() {
        return Err(format!(
            "Log file \"{}\" does not exist yet.\nCause: no logs have been written for this profile.\nNext: start the instance with `hostmcp start --daemon`.",
            path.display()
        ));
    }
    let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(lines.max(1));
    for line in &all[start..] {
        println!("{line}");
    }
    if !follow {
        return Ok(());
    }
    let mut offset = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    loop {
        std::thread::sleep(Duration::from_millis(250));
        let Ok(meta) = fs::metadata(path) else { continue };
        if meta.len() < offset {
            offset = 0;
        }
        if meta.len() > offset
            && let Ok(mut f) = fs::File::open(path)
            && f.seek(SeekFrom::Start(offset)).is_ok()
        {
            let mut chunk = String::new();
            if f.read_to_string(&mut chunk).is_ok() && !chunk.is_empty() {
                print!("{chunk}");
                offset = meta.len();
            }
        }
    }
}

pub fn cmd_logs(profile: &ProfileSlug, lines: usize, follow: bool, _lang: CliLang) -> Result<(), String> {
    let path = resolve_profile_home(profile).join("cli.log");
    tail_file(&path, lines, follow)
}

pub fn cmd_audit(profile: &ProfileSlug, lines: usize, follow: bool, json_out: bool, _lang: CliLang) -> Result<(), String> {
    let audit_dir = resolve_profile_home(profile).join("audit");
    let path = audit_dir.join("events.jsonl");
    if json_out && !follow {
        if !path.exists() {
            println!("{}", json!({ "ok": true, "count": 0, "events": [] }));
            return Ok(());
        }
        let content = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let all: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
        let start = all.len().saturating_sub(lines.max(1));
        let events: Vec<Value> = all[start..]
            .iter()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        println!("{}", json!({ "ok": true, "count": events.len(), "events": events }));
        return Ok(());
    }
    tail_file(&path, lines, follow)
}

pub fn cmd_reload(profile: &ProfileSlug, json_out: bool, _lang: CliLang) -> Result<(), String> {
    let inst = query_running_state_sync(profile).ok_or_else(|| {
        "No running HostMCP instance found.\nCause: cannot reload a stopped daemon.\nNext: run `hostmcp start --daemon` or check `hostmcp ps`.".to_string()
    })?;
    let (status, body) = local_admin_request(inst.port, "POST", "/__local_admin/reload", &inst.key, None, 3000)
        .ok_or_else(|| "Reload request failed.\nCause: local admin endpoint did not respond.\nNext: check `hostmcp logs` and `hostmcp status`.".to_string())?;
    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&body) }));
    if !(200..300).contains(&status) {
        return Err(format!("Reload failed with HTTP {status}: {parsed}"));
    }
    if json_out {
        println!("{parsed}");
    } else {
        println!("Reloaded PID {} (port {}).", inst.pid, inst.port);
    }
    Ok(())
}

pub fn cmd_rotate_key(profile: &ProfileSlug, json_out: bool, _lang: CliLang) -> Result<(), String> {
    let home = resolve_profile_home(profile);
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let new_key = hex::encode(raw);

    let env_path = home.join(".env");
    if env_path.exists() {
        let txt = fs::read_to_string(&env_path).map_err(|e| e.to_string())?;
        let mut updated = Vec::new();
        let mut replaced = false;
        for line in txt.lines() {
            if line.trim_start().starts_with("SECRET_KEY=") {
                updated.push(format!("SECRET_KEY={new_key}"));
                replaced = true;
            } else {
                updated.push(line.to_string());
            }
        }
        if !replaced {
            updated.push(format!("SECRET_KEY={new_key}"));
        }
        let content = updated.join("\n") + "\n";
        write_bytes_atomic(&env_path, content.as_bytes()).map_err(|e| e.to_string())?;
    }

    let cli_path = home.join("cli.json");
    if let Ok(Some(mut saved)) = read_json_file::<SavedCliConfig>(&cli_path) {
        saved.secret_key = Some(new_key.clone());
        let data = serde_json::to_vec_pretty(&saved).map_err(|e| e.to_string())?;
        write_bytes_atomic(&cli_path, &data).map_err(|e| e.to_string())?;
    }

    let mut reloaded = false;
    if let Some(inst) = query_running_state_sync(profile)
        && local_admin_request(inst.port, "POST", "/__local_admin/reload", &inst.key, None, 3000)
            .is_some_and(|(s, _)| (200..300).contains(&s))
    {
        reloaded = true;
    }

    let masked = format!("{}...{}", &new_key[..6], &new_key[new_key.len() - 4..]);
    if json_out {
        println!("{}", json!({
            "ok": true,
            "secretKeyPreview": masked,
            "secretKey": new_key,
            "reloaded": reloaded,
        }));
    } else {
        println!("Rotated SECRET_KEY ({masked}). Reloaded running daemon: {reloaded}.");
    }
    Ok(())
}

pub fn cmd_ui(profile: &ProfileSlug, no_open: bool, _lang: CliLang) -> Result<(), String> {
    let inst = query_running_state_sync(profile).ok_or_else(|| {
        "No running HostMCP instance found.\nCause: local dashboard is served by the running daemon.\nNext: run `hostmcp start --local-only --daemon` then `hostmcp ui`.".to_string()
    })?;
    let url = format!("http://127.0.0.1:{}/__local_admin/ui#key={}", inst.port, inst.key);
    println!("{url}");
    if !no_open {
        open_browser_url(&url);
    }
    Ok(())
}

fn open_browser_url(url: &str) {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let op: Vec<u16> = OsStr::new("open").encode_wide().chain(std::iter::once(0)).collect();
        let target: Vec<u16> = OsStr::new(url).encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            ShellExecuteW(std::ptr::null_mut(), op.as_ptr(), target.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_connect_creates_backup_and_merges_idempotently() {
        let dir = std::env::temp_dir().join(format!("hostmcp-connect-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("mcp.json");
        fs::write(&cfg, r#"{"mcpServers":{"existing":{"url":"http://127.0.0.1:9999/mcp"}}}"#).unwrap();

        let entry = json!({ "url": "http://127.0.0.1:8787/mcp" });
        let r1 = apply_connect_to_path("cursor", &cfg, "hostmcp", &entry).unwrap();
        assert_eq!(r1["ok"], true);
        assert!(dir.join("mcp.json.bak").exists());

        // Apply twice to confirm idempotency & sibling preservation.
        let _ = apply_connect_to_path("cursor", &cfg, "hostmcp", &entry).unwrap();
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(parsed["mcpServers"]["existing"]["url"], "http://127.0.0.1:9999/mcp");
        assert_eq!(parsed["mcpServers"]["hostmcp"]["url"], "http://127.0.0.1:8787/mcp");

        // Codex TOML idempotent merge
        let toml_path = dir.join("config.toml");
        fs::write(&toml_path, "[other]\nfoo = 1\n\n[mcp_servers.hostmcp]\nurl = \"old\"\n").unwrap();
        let _ = apply_connect_to_path("codex", &toml_path, "hostmcp", &entry).unwrap();
        let toml_txt = fs::read_to_string(&toml_path).unwrap();
        assert!(toml_txt.contains("[other]"));
        assert!(toml_txt.contains("http://127.0.0.1:8787/mcp"));
        assert!(!toml_txt.contains("\"old\""));
        assert_eq!(toml_txt.matches("[mcp_servers.hostmcp]").count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
